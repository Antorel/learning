"""Импорт JSONL из коллекторов Windows Security и OpenSSH."""

import argparse
import json
import os
import re
import sys
from contextlib import suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from authcorrelator.logging_config import configure_logging
from authcorrelator.models import AuthEvent

SSH_RESULT = re.compile(
    r"^(?P<result>Accepted|Failed) [\w@./+-]+ for (?:invalid user )?"
    r"(?P<username>\S+) from (?P<address>\S+) port (?P<port>[0-9]{1,5})(?=\s|$)"
)


class UnsupportedRecord(ValueError):
    """Запись не относится к поддерживаемым событиям аутентификации."""


def parse_timestamp(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        raise ValueError("Временная метка должна содержать часовой пояс.")
    return timestamp.astimezone(UTC)


def _text(record: dict, field: str) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {field} должно содержать непустой текст.")
    value.encode("utf-8")
    return value.strip()


def _number(value: object) -> int:
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        return int(value)
    raise ValueError("Требуется неотрицательное целое число.")


def _source_ip(value: str | None) -> str | None:
    if value is None or isinstance(value, str) and value.strip() in {"", "-"}:
        return None
    if not isinstance(value, str):
        raise ValueError("Адрес источника должен быть строкой.")
    address = ip_address(value.strip())
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def _event_id(*parts: object) -> str:
    key = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
    return str(uuid5(NAMESPACE_URL, f"authcorrelator/import/v1/{key}"))


def parse_windows(record: dict) -> AuthEvent:
    code = _number(record.get("event_id"))
    if code not in (4624, 4625):
        raise UnsupportedRecord()
    hostname = _text(record, "hostname")
    timestamp = parse_timestamp(_text(record, "timestamp"))
    record_id = _number(record.get("record_id"))
    logon_type = record.get("logon_type")
    return AuthEvent(
        event_id=_event_id("windows", hostname.casefold(), timestamp.isoformat(), record_id, code),
        timestamp=timestamp, platform="windows", service="windows_security", hostname=hostname,
        source_ip=_source_ip(record.get("source_ip")), username=_text(record, "username"),
        outcome="success" if code == 4624 else "failure", original_event_id=code,
        logon_type=_number(logon_type) if logon_type not in (None, "", "-") else None,
    )


def parse_ssh_message(message: str) -> re.Match[str]:
    """Выделить запись результата входа, оставив служебные сообщения вне импорта."""
    if not message.startswith(("Accepted ", "Failed ")):
        raise UnsupportedRecord()
    match = SSH_RESULT.match(message)
    if match is None or not 0 < int(match["port"]) <= 65535:
        raise ValueError("Некорректная запись результата SSH.")
    if _source_ip(match["address"]) is None:
        raise ValueError("В записи результата SSH отсутствует адрес источника.")
    return match


def parse_linux(record: dict) -> AuthEvent:
    origin = record.get("source")
    if origin not in ("journal", "auth.log"):
        raise UnsupportedRecord()
    match = parse_ssh_message(_text(record, "message"))
    hostname = _text(record, "hostname")
    timestamp = parse_timestamp(_text(record, "timestamp"))
    address = _source_ip(match["address"])
    if origin == "journal":
        identity = (hostname.casefold(), _text(record, "cursor"))
    else:
        pid = _number(record["pid"]) if record.get("pid") is not None else None
        identity = (hostname.casefold(), timestamp.isoformat(), pid, match[0])

    return AuthEvent(
        event_id=_event_id("linux", origin, *identity), timestamp=timestamp, platform="linux",
        service="sshd", hostname=hostname, source_ip=address, username=match["username"],
        outcome="success" if match["result"] == "Accepted" else "failure",
    )


@dataclass(slots=True)
class ImportReport:
    imported: int = 0
    skipped: int = 0
    duplicates: int = 0
    invalid: int = 0


def import_events(
    *, windows: list[Path], linux: list[Path],
) -> tuple[list[AuthEvent], ImportReport]:
    """Прочитать выгрузки и вернуть события в порядке UTC, без повторных записей."""
    events: dict[str, AuthEvent] = {}
    report = ImportReport()
    for paths, parse in ((windows, parse_windows), (linux, parse_linux)):
        for path in paths:
            with path.open("rb") as stream:
                for line_number, raw in enumerate(stream, 1):
                    if not raw.strip() and line_number != 1:
                        continue
                    try:
                        line = raw.decode("utf-8-sig" if line_number == 1 else "utf-8")
                        if not line.strip():
                            continue
                        record = json.loads(line)
                        if not isinstance(record, dict):
                            raise ValueError("Ожидается объект JSON.")
                        event = parse(record)
                    except UnsupportedRecord:
                        report.skipped += 1
                    except (ValueError, OverflowError, RecursionError):
                        report.invalid += 1
                    else:
                        if event.event_id in events:
                            report.duplicates += 1
                        else:
                            events[event.event_id] = event
                            report.imported += 1
    return sorted(events.values(), key=lambda event: (event.timestamp, event.event_id)), report


def write_import(output: Path, events: list[AuthEvent], report: ImportReport, *, origin: str) -> None:
    output.mkdir(parents=True)
    directory_identity = output.lstat()
    created = {}

    def open_new(name: str):
        path = output / name
        stream = path.open("x", encoding="utf-8", newline="\n")
        created[path] = os.fstat(stream.fileno())
        return stream

    try:
        with open_new("events.jsonl") as stream:
            for event in events:
                stream.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")
        with open_new("import_report.json") as stream:
            json.dump({**asdict(report), "origin": origin}, stream, indent=2)
            stream.write("\n")
    except (OSError, ValueError):
        for path, identity in created.items():
            with suppress(OSError):
                if os.path.samestat(identity, path.lstat()):
                    path.unlink()
        with suppress(OSError):
            if os.path.samestat(directory_identity, output.lstat()):
                output.rmdir()
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Импортировать локальные выгрузки аутентификации.")
    parser.add_argument("--windows", type=Path, action="append", default=[], help="Windows JSONL")
    parser.add_argument("--linux", type=Path, action="append", default=[], help="Linux JSONL")
    parser.add_argument("--origin", choices=("real", "example"), default="real",
                        help="происхождение данных для отчёта (по умолчанию real)")
    parser.add_argument("--output", type=Path, required=True, help="новый выходной каталог")
    args = parser.parse_args(argv)
    if not (args.windows or args.linux):
        parser.error("Укажите хотя бы одну выгрузку через --windows или --linux.")
    logger = configure_logging()
    try:
        events, report = import_events(windows=args.windows, linux=args.linux)
        write_import(args.output, events, report, origin=args.origin)
    except OSError as error:
        logger.error("Импорт выгрузок завершился ошибкой ввода-вывода.")
        print(f"Ошибка импорта: {error}", file=sys.stderr)
        return 1
    if report.skipped or report.invalid:
        logger.warning("При импорте обнаружены неподдерживаемые или некорректные записи.")
    logger.info("Импорт журналов аутентификации завершён.")
    print(f"Импортировано: {report.imported}; пропущено: {report.skipped}; "
          f"дубликатов: {report.duplicates}; некорректных: {report.invalid}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
