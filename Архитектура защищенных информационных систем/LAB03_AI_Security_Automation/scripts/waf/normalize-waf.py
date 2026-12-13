#!/usr/bin/env python3
"""Tail bounded ModSecurity AHZ audit records and enrich with Apache access metadata."""
import datetime as dt
import ipaddress
import json
import os
import re
import sqlite3
import time
from pathlib import Path

LOG = Path("/var/log/lab03-waf")
STATE = Path("/var/lib/lab03-waf-events")
LIMIT = 1024 * 1024
BOUNDARY = re.compile(r"(?m)^--([0-9a-fA-F]+)-A--\r?$")
META = re.compile(r"^\[([^\]]+)\]\s+(\S+)\s+(\S+)\s+\d+\s+(\S+)\s+\d+\s*$")
ACCESS = re.compile(r'^\S+ \[[^\]]+\] ([A-Z]{1,16}) (\d{3}) \d+ (\S+)(?: (\S+))?$')
VALID_TX = re.compile(r"^[A-Za-z0-9_@-]{8,96}$")
SAFE_PATHS = {"/", "/lab03-waf-missing", "/wazuh-lab-test"}
RULE = re.compile(r'\[id "(\d{1,12})"\]')
SCORE = re.compile(r"(?:Total|Anomaly) Score:\s*(\d{1,5})", re.I)


def tail(path):
    try:
        with path.open("rb") as f:
            start = max(0, os.fstat(f.fileno()).st_size - LIMIT)
            f.seek(start)
            if start:
                f.readline()
            return f.read(LIMIT).decode("utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def logs(path):
    return tail(path.with_suffix(path.suffix + ".1")) + "\n" + tail(path)


def access_records(content):
    result = {}
    for line in content.splitlines():
        match = ACCESS.fullmatch(line)
        if not match:
            continue
        method, status, tx, url = match.groups()
        if VALID_TX.fullmatch(tx):
            result[tx] = (method, int(status), url if url in SAFE_PATHS else "/[redacted]")
    return result


def audit_records(content):
    for match in BOUNDARY.finditer(content):
        boundary = match.group(1)
        end = content.find("\n--" + boundary + "-Z--", match.end())
        if end < 0:
            continue
        block = content[match.end():end]
        head, sep, detail = block.partition("\n--" + boundary + "-H--\n")
        if not sep:
            continue
        metadata = META.fullmatch(head.strip())
        if not metadata:
            continue
        when, tx, source, destination = metadata.groups()
        if not VALID_TX.fullmatch(tx):
            continue
        try:
            stamp = dt.datetime.strptime(when, "%d/%b/%Y:%H:%M:%S.%f %z")
            source, destination = str(ipaddress.ip_address(source)), str(ipaddress.ip_address(destination))
        except ValueError:
            continue
        yield stamp, tx, source, destination, detail


def normalize(audit, access):
    stamp, tx, source, destination, detail = audit
    mode = {"DETECTION_ONLY": "DetectionOnly", "ENABLED": "On", "ON": "On"}.get(
        next((m.group(1) for line in detail.splitlines()
              if (m := re.fullmatch(r'Engine-Mode: "([A-Z_]+)"', line))), "")
    )
    if mode is None:
        return None
    messages = [line for line in detail.splitlines() if line.startswith("Message: ")]
    ids = list(dict.fromkeys(rid for line in messages for rid in RULE.findall(line)))[:16]
    method, status, path = access
    intercept = any(line.startswith("Action: Intercepted") for line in detail.splitlines())
    denied = any(line.startswith("Message: Access denied with code 403") for line in messages)
    blocked = mode == "On" and status == 403 and (intercept or denied)
    service = status >= 500 and not ids
    if not ids and not blocked and not service:
        return None
    control = "10013" in ids
    action = "blocked" if blocked else ("error" if service else "detected")
    kind = "control" if control else ("service" if service else action)
    event = {
        "waf_source": "modsecurity", "waf_kind": kind, "waf_action": action,
        "waf_mode": mode, "waf_transaction": tx,
        "waf_rule_id": "10013" if control else (ids[0] if ids else "0"),
        "waf_rule_ids": ",".join(ids) or "0", "waf_http_method": method,
        "waf_http_status": status, "waf_safe_uri": path,
        "srcip": source, "dstip": destination, "timestamp": stamp.isoformat(),
    }
    scores = [int(score) for line in messages for score in SCORE.findall(line)]
    if scores:
        event["waf_anomaly_score"] = max(scores)
    return event


def main():
    conn = sqlite3.connect(STATE / "seen.sqlite3")
    conn.execute("CREATE TABLE IF NOT EXISTS seen (tx TEXT PRIMARY KEY, time REAL)")
    cutoff = float((STATE / "start-epoch").read_text())
    while True:
        try:
            access = access_records(logs(LOG / "access.log"))
            written = set()
            for line in logs(STATE / "events.json").splitlines():
                try:
                    written.add(json.loads(line)["waf_transaction"])
                except (ValueError, KeyError, TypeError):
                    continue
            with conn:
                conn.execute("DELETE FROM seen WHERE time < ?", (time.time() - 8 * 86400,))
                for audit in audit_records(logs(LOG / "audit.log")):
                    stamp, tx, *_ = audit
                    if stamp.timestamp() < max(cutoff, time.time() - 8 * 86400) or tx not in access or tx in written:
                        continue
                    if conn.execute("SELECT 1 FROM seen WHERE tx=?", (tx,)).fetchone():
                        continue
                    event = normalize(audit, access[tx])
                    if event is None:
                        continue
                    with (STATE / "events.json").open("a", encoding="utf-8") as f:
                        f.write(json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n")
                    conn.execute("INSERT INTO seen VALUES (?, ?)", (tx, stamp.timestamp()))
                    written.add(tx)
        except (OSError, ValueError, sqlite3.Error) as error:
            print("normalizer_error=" + type(error).__name__, flush=True)
        time.sleep(2)


if __name__ == "__main__":
    main()
