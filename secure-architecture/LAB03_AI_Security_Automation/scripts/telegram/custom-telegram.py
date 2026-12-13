#!/usr/bin/python3
"""Send selected, minimized Wazuh and Suricata alerts to Telegram."""
import hashlib
import ipaddress
import json
import re
import socket
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.request
from contextlib import closing
from datetime import datetime
from pathlib import Path

SETTINGS = Path("/var/ossec/etc/custom-telegram/telegram.json")
SECRETS = SETTINGS.with_name("secrets.json")
STATE = Path("/var/ossec/queue/custom-telegram/delivery.sqlite3")
TEST_LOCATION = "/var/ossec/logs/lab03-telegram-test.json"
TEST_MARKER = "LAB03_TELEGRAM_SAFE_TEST"
TOKEN_RE = re.compile(r"[0-9]{5,16}:[A-Za-z0-9_-]{25,100}\Z")
ID_RE = re.compile(r"[0-9]{1,16}\Z")
SSH_RULES = {
    "5710": ("Вход SSH с неизвестной учётной записью", "SSH-аутентификация не пройдена."),
    "5712": ("Серия неудачных входов SSH", "Менеджер сопоставил несколько отказов SSH."),
    "5716": ("Ошибка аутентификации SSH", "Зарегистрирована неудачная аутентификация."),
    "100001": ("Локальное правило SSH", "Обнаружено событие SSH по локальному правилу."),
}
LOCAL_SIDS = {
    "1000001": "Лабораторный ICMP echo от Kali",
    "1002001": "Лабораторный ICMP echo-запрос",
    "1002002": "Серия TCP SYN в лабораторной сети",
    "1002003": "Повторные подключения SSH",
    "1002004": "Запрос к лабораторному HTTP-серверу",
    "1002005": "Учебная сигнатура HTTP-маркера",
}
CATEGORIES = {
    "Attempted Information Leak": "Попытка раскрытия информации",
    "Potentially Bad Traffic": "Подозрительный трафик",
    "Generic Protocol Command Decode": "Событие сетевого протокола",
    "Attempted Administrator Privilege Gain": "Возможное повышение привилегий",
    "Web Application Attack": "Событие безопасности веб-приложения",
    "Detection of a Network Scan": "Обнаружение сетевого сканирования",
    "Misc activity": "Другая сетевая активность",
}
PROTOCOLS = {"TCP", "UDP", "ICMP", "ICMPV6", "IPv6-ICMP", "SCTP"}
WAF_ACTIONS = {"detected": "Обнаружено", "blocked": "Заблокировано", "error": "Служебная ошибка"}
WAF_SAFE_PATHS = {"/", "/lab03-waf-missing", "/wazuh-lab-test"}


def object_or_empty(value):
    return value if isinstance(value, dict) else {}


def number(value, minimum, maximum):
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,16}", str(value)):
        return None
    number_value = int(value)
    return number_value if minimum <= number_value <= maximum else None


def identifier(value):
    return str(value) if ID_RE.fullmatch(str(value)) else None


def ip(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        normalized = re.sub(r"([+-][0-9]{2})([0-9]{2})$", r"\1:\2", value.replace("Z", "+00:00"))
        return datetime.fromisoformat(normalized).isoformat(sep=" ")
    except ValueError:
        return None


def read_json(path, limit=1024 * 1024):
    with Path(path).open("rb") as handle:
        content = handle.read(limit + 1)
    if len(content) > limit:
        raise ValueError("file too large")
    result = json.loads(content)
    if not isinstance(result, dict):
        raise ValueError("expected an object")
    return result


def validate(settings):
    for source in (("suricata", "wazuh", "waf") if "waf" in settings else ("suricata", "wazuh")):
        scope = settings[source]
        if number(scope["min_level"], 0, 16) is None:
            raise ValueError("invalid level")
        ids, groups = scope["rule_ids"], scope["groups"]
        if not isinstance(ids, list) or not ids or not all(identifier(x) == x for x in ids):
            raise ValueError("invalid rule list")
        if not isinstance(groups, list) or not groups or not all(
            isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", x) for x in groups
        ):
            raise ValueError("invalid group list")
    scope = settings["suricata"]
    if not isinstance(scope["signature_ids"], list) or not all(
        identifier(x) == x for x in scope["signature_ids"]
    ) or number(scope["max_suricata_severity"], 1, 3) is None:
        raise ValueError("invalid Suricata filter")
    for key, bounds in {
        "messages_per_minute": (1, 60),
        "duplicate_seconds": (30, 86400),
        "max_attempts": (1, 4),
        "max_retry_wait_seconds": (1, 20),
        "request_timeout_seconds": (1, 15),
    }.items():
        if number(settings["limits"][key], *bounds) is None:
            raise ValueError("invalid limits")


def normalize(alert, settings, force_test=False):
    rule = object_or_empty(alert.get("rule"))
    data = object_or_empty(alert.get("data"))
    signature = object_or_empty(data.get("alert"))
    agent = object_or_empty(alert.get("agent"))
    groups = rule.get("groups")
    groups = {group for group in groups if isinstance(group, str)} if isinstance(groups, list) else set()
    rule_id = identifier(rule.get("id"))
    level = number(rule.get("level"), 0, 16)
    if "lab03_waf" in groups and data.get("waf_source") == "modsecurity":
        source = "waf"
    else:
        source = "suricata" if "suricata" in groups and data.get("event_type") == "alert" else "wazuh"
    scope = settings.get(source)
    if scope is None:
        return None
    if level is None or level < int(scope["min_level"]) or rule_id not in scope["rule_ids"]:
        return None
    if not set(scope["groups"]).issubset(groups):
        return None

    sid = identifier(signature.get("signature_id")) if source == "suricata" else None
    signature_severity = number(signature.get("severity"), 1, 3) if sid else None
    if source == "suricata":
        if scope["signature_ids"] and sid not in scope["signature_ids"]:
            return None
        if signature_severity is not None and signature_severity > int(scope["max_suricata_severity"]):
            return None
    native_test = (
        alert.get("location") == TEST_LOCATION and data.get("lab03_test") == TEST_MARKER
    )
    test = force_test or native_test
    # Use fixed, locally controlled labels. Event text and HTTP content are omitted.
    if source == "suricata":
        title = "Проверка Wazuh Integrator" if native_test else LOCAL_SIDS.get(sid, "Сигнатура Suricata")
        description = (
            "Обработана синтетическая запись лабораторного журнала."
            if native_test else "Сетевой датчик зарегистрировал совпадение с сигнатурой."
        )
        category_value = signature.get("category")
        category = CATEGORIES.get(category_value, "Сетевое обнаружение") if isinstance(category_value, str) else "Сетевое обнаружение"
    elif source == "waf":
        kind, action, mode = (data.get(key) for key in ("waf_kind", "waf_action", "waf_mode"))
        status = number(data.get("waf_http_status"), 100, 599)
        tx = data.get("waf_transaction")
        if not isinstance(tx, str) or not re.fullmatch(r"[A-Za-z0-9_@-]{8,96}", tx):
            return None
        if not isinstance(action, str) or action not in WAF_ACTIONS or mode not in ("On", "DetectionOnly"):
            return None
        if action == "blocked" and (mode != "On" or status != 403):
            return None
        if kind not in ("control", "detected", "blocked", "service"):
            return None
        if (kind == "control" and (identifier(data.get("waf_rule_id")) != "10013" or action == "error")) or (
            kind != "control" and action != ("error" if kind == "service" else kind)
        ):
            return None
        method = data.get("waf_http_method")
        path = data.get("waf_safe_uri")
        waf = {
            "waf_action": action, "waf_mode": mode, "waf_status": status, "waf_tx": tx,
            "waf_sid": identifier(data.get("waf_rule_id")),
            "waf_method": method if isinstance(method, str) and re.fullmatch(r"[A-Z]{1,16}", method) else None,
            "waf_uri": path if isinstance(path, str) and path in WAF_SAFE_PATHS else "/[redacted]",
            "waf_score": number(data.get("waf_anomaly_score"), 0, 99999),
        }
        test = force_test or kind == "control"
        title = "Контроль ModSecurity" if test else "Событие ModSecurity"
        description = WAF_ACTIONS[action] + " по журналу WAF."
        category = "Веб-защита"
    else:
        title, description = SSH_RULES.get(
            rule_id, ("Правило Wazuh", "Wazuh зарегистрировал событие безопасности.")
        )
        category = "Аутентификация SSH"
    name = agent.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", name):
        name = None
    proto = data.get("proto")
    if not isinstance(proto, str) or proto.upper() not in PROTOCOLS:
        proto = None
    event = {
        "test": test, "source": source, "level": level, "rule": rule_id, "sid": sid,
        "suricata_severity": signature_severity, "category": category, "title": title,
        "description": description, "agent_id": identifier(agent.get("id")), "agent_name": name,
        "src_ip": ip(data.get("src_ip") or data.get("srcip")),
        "dst_ip": ip(data.get("dest_ip") or data.get("dstip")),
        "src_port": number(data.get("src_port", data.get("srcport")), 0, 65535),
        "dst_port": number(data.get("dest_port", data.get("dstport")), 0, 65535),
        "protocol": proto.upper() if proto else None,
        "timestamp": timestamp(data.get("timestamp")) or timestamp(alert.get("timestamp")),
    }
    if source == "waf":
        event.update(waf)
    return event


def render(event):
    level = event["level"]
    band, icon = next(
        (label, icon) for upper, label, icon in (
            (2, "INFO", "ℹ️"), (5, "LOW", "🟢"), (9, "MEDIUM", "🟡"),
            (12, "HIGH", "🟠"), (16, "CRITICAL", "🔴"),
        ) if level <= upper
    )
    source = {"suricata": "Suricata", "wazuh": "Wazuh", "waf": "WAF / ModSecurity"}[event["source"]]
    prefix = "🧪 TEST · " if event["test"] else ""
    lines = [f"{prefix}{icon} {band} · Уведомление безопасности",
             f"Источник: {source} · Уровень Wazuh: {level}",
             f"Правило {event['rule']} · {event['title']}", event["description"]]
    if event["agent_name"] is not None or event["agent_id"] is not None:
        label = event["agent_name"] or "агент"
        lines.append(f"Агент: {label}" + (f" (ID {event['agent_id']})" if event["agent_id"] else ""))
    for label, field in (
        ("IP источника", "src_ip"), ("Порт источника", "src_port"),
        ("IP назначения", "dst_ip"), ("Порт назначения", "dst_port"),
        ("Протокол", "protocol"), ("Время события", "timestamp"),
        ("SID Suricata", "sid"), ("Значимость Suricata", "suricata_severity"),
        ("Категория", "category"),
    ):
        if event[field] is not None:
            lines.append(f"{label}: {event[field]}")
    if event["source"] == "waf":
        for label, key in (("Правило ModSecurity", "waf_sid"), ("HTTP-метод", "waf_method"),
                           ("URI", "waf_uri"), ("HTTP-код", "waf_status"), ("Режим", "waf_mode"),
                           ("Транзакция", "waf_tx"), ("Оценка CRS", "waf_score")):
            if event[key] is not None:
                lines.append(f"{label}: {event[key]}")
    return "\n".join(lines)


def reserve(path, event, limits, now=None):
    now = time.time() if now is None else now
    # Source ports and timestamps commonly change across repeats.
    fields = ("test", "source", "rule", "sid", "agent_id", "src_ip", "dst_ip", "dst_port", "protocol")
    if event["source"] == "waf":
        fields += ("waf_action", "waf_sid", "waf_method", "waf_uri", "waf_status")
    digest = hashlib.sha256(json.dumps([event[k] for k in fields]).encode()).hexdigest()
    with closing(sqlite3.connect(str(path), timeout=3, isolation_level=None)) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS dedup (fingerprint TEXT PRIMARY KEY, expires REAL)")
        connection.execute("CREATE TABLE IF NOT EXISTS slots (time REAL)")
        connection.execute("BEGIN IMMEDIATE")
        try:
            connection.execute("DELETE FROM dedup WHERE expires <= ?", (now,))
            connection.execute("DELETE FROM slots WHERE time <= ?", (now - 60,))
            if connection.execute("SELECT 1 FROM dedup WHERE fingerprint = ?", (digest,)).fetchone():
                return "duplicate"
            if connection.execute("SELECT count(*) FROM slots").fetchone()[0] >= int(limits["messages_per_minute"]):
                return "rate_limited"
            connection.execute("INSERT INTO dedup VALUES (?, ?)", (digest, now + int(limits["duplicate_seconds"])))
            connection.execute("INSERT INTO slots VALUES (?)", (now,))
            return "reserved"
        finally:
            connection.execute("COMMIT" if sys.exc_info()[0] is None else "ROLLBACK")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def telegram_request(token, payload, timeout):
    # Prevent proxy variables and redirects from forwarding a URL containing credentials.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    request = urllib.request.Request(
        "https://api.telegram.org/bot" + token + "/sendMessage",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(request, timeout=timeout) as response:
        return json.loads(response.read(65536))


def retry_delay(error):
    try:
        data = json.loads(error.read(4096))
    except (OSError, ValueError):
        data = {}
    seconds = number(object_or_empty(object_or_empty(data).get("parameters")).get("retry_after"), 1, 86400)
    return seconds or number(error.headers.get("Retry-After") if error.headers else None, 1, 86400)


def deliver(text, credentials, limits, request=telegram_request, sleep=time.sleep):
    token, chat = credentials.get("token"), credentials.get("chat_id")
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token) or not re.fullmatch(r"-?[0-9]{5,20}", str(chat)):
        return "invalid_credentials", None
    attempts = int(limits["max_attempts"])
    wait_cap = int(limits["max_retry_wait_seconds"])
    for attempt in range(attempts):
        delay = min(wait_cap, 2 ** attempt)
        try:
            result = request(token, {"chat_id": str(chat), "text": text}, int(limits["request_timeout_seconds"]))
            result = object_or_empty(result)
            message_id = identifier(object_or_empty(result.get("result")).get("message_id"))
            return ("sent", message_id) if result.get("ok") is True and message_id else ("api_response_invalid", None)
        except urllib.error.HTTPError as error:
            if error.code == 429:
                delay = retry_delay(error) or delay
                status = "http_429"
            elif error.code in {500, 502, 503, 504}:
                status = "http_" + str(error.code)
            else:
                return "http_" + str(error.code), None
        except urllib.error.URLError as error:
            if isinstance(error.reason, ssl.SSLError):
                return "tls_error", None
            status = "network_error"
        except ssl.SSLError:
            return "tls_error", None
        except (TimeoutError, socket.timeout, OSError):
            status = "network_error"
        except (UnicodeError, ValueError):
            return "api_response_invalid", None
        if attempt + 1 >= attempts or delay > wait_cap:
            return status, None
        sleep(delay)
    return "network_error", None


def report(status, event=None, message_id=None, cli=False):
    parts = [f"status={status}"]
    if event:
        parts += [f"source={event['source']}", f"rule={event['rule']}", f"test={int(event['test'])}"]
        if event["source"] == "waf":
            parts += [f"transaction={event['waf_tx']}", f"action={event['waf_action']}"]
    if message_id:
        parts.append(f"message_id={message_id}")
    line = " ".join(parts)
    if cli:
        print(line)
    else:
        import syslog
        syslog.openlog("lab03-custom-telegram", facility=syslog.LOG_AUTHPRIV)
        syslog.syslog(syslog.LOG_INFO, line)


def main(args):
    force_test = bool(args and args[0] == "--test")
    args = args[1:] if force_test else args
    try:
        if not args:
            raise ValueError("missing alert file")
        settings = read_json(SETTINGS, 65536)
        validate(settings)
        event = normalize(read_json(args[0]), settings, force_test=force_test)
        if event is None:
            report("filtered", cli=force_test)
            return 0
        limits = settings["limits"]
        status = reserve(STATE, event, limits)
        if status != "reserved":
            report(status, event, cli=force_test)
            return 0
        status, message_id = deliver(render(event), read_json(SECRETS, 8192), limits)
        report(status, event, message_id, force_test)
        return 0 if status == "sent" else 1
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        report("input_or_local_error", cli=force_test)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
