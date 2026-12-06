"""Локальный сбор записей OpenSSH из системного journal или auth.log."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from tempfile import TemporaryFile
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from authcorrelator.models import utc_timestamp
from authcorrelator.parsers import UnsupportedRecord, parse_ssh_message, parse_timestamp

EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
SSHD_IDENTIFIERS = ("sshd", "sshd-session", "sshd-auth")
AUTHLOG_ENTRY = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d)\s+"
    r"(?P<hostname>\S+)\s+(?:sshd|sshd-session|sshd-auth)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)
MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}


def _journal(since: datetime, until: datetime, stream) -> None:
    command = [
        "journalctl", "--system", "--no-pager", "--output=json",
        "--output-fields=MESSAGE,_HOSTNAME",
        "--since", since.strftime("%Y-%m-%d %H:%M:%S.%f UTC"),
        "--until", until.strftime("%Y-%m-%d %H:%M:%S.%f UTC"),
    ]
    command.extend(f"--identifier={identifier}" for identifier in SSHD_IDENTIFIERS)
    try:
        result = subprocess.run(command, stdout=stream, stderr=subprocess.PIPE,
                                env={**os.environ, "LC_ALL": "C"}, check=False)
    except FileNotFoundError as error:
        raise ValueError("journalctl недоступен. Если есть auth.log, используйте --source authlog.") from error
    diagnostic = result.stderr.lower()
    if b"permission" in diagnostic or b"not seeing messages" in diagnostic:
        raise PermissionError("Полный доступ к системному journal отсутствует.")
    if b"no journal files" in diagnostic:
        raise ValueError("Системный journal не найден. Проверьте наличие auth.log.")
    if result.returncode:
        raise ValueError(f"Чтение системного journal завершилось с кодом {result.returncode}.")
    stream.seek(0)


def _legacy_time(raw: str, anchor: datetime) -> datetime:
    month, day, clock = raw.split()
    hour, minute, second = map(int, clock.split(":"))
    local_anchor = anchor.replace(tzinfo=None)
    for year in range(anchor.year, anchor.year - 4 - 1, -1):
        try:
            local = datetime(year, MONTHS[month], int(day), hour, minute, second)
        except (ValueError, KeyError):
            continue
        if local > local_anchor:
            continue
        possibilities = set()
        for fold in (0, 1):
            zoned = local.replace(tzinfo=anchor.tzinfo, fold=fold)
            utc = zoned.astimezone(UTC)
            if utc.astimezone(anchor.tzinfo).replace(tzinfo=None) == local:
                possibilities.add(utc)
        if len(possibilities) != 1:
            raise ValueError("Неоднозначная локальная метка в auth.log.")
        return possibilities.pop()
    raise ValueError("Не удалось восстановить дату записи auth.log.")


def _journal_record(line: bytes) -> tuple[datetime, dict]:
    raw = json.loads(line.decode("utf-8"))
    timestamp = EPOCH + timedelta(microseconds=int(raw["__REALTIME_TIMESTAMP"]))
    hostname, cursor, message = (raw["_HOSTNAME"], raw["__CURSOR"], raw["MESSAGE"])
    if not all(isinstance(value, str) and value.strip() for value in (hostname, cursor, message)):
        raise ValueError("Некорректная запись journal.")
    return timestamp, {"source": "journal", "hostname": hostname, "cursor": cursor, "message": message}


def _authlog_record(line: bytes, anchor: datetime) -> tuple[datetime, dict]:
    match = AUTHLOG_ENTRY.match(line.decode("utf-8").rstrip("\r\n"))
    if not match:
        raise UnsupportedRecord()
    raw_time = match["timestamp"]
    timestamp = parse_timestamp(raw_time) if raw_time[0].isdigit() else _legacy_time(raw_time, anchor)
    record = {"source": "auth.log", "hostname": match["hostname"], "message": match["message"]}
    if match["pid"] is not None:
        record["pid"] = int(match["pid"])
    return timestamp, record


def _collect(stream, read_record, target, since: datetime, until: datetime) -> tuple[int, int]:
    count = invalid = 0
    for line in stream:
        if not line.strip():
            continue
        try:
            timestamp, record = read_record(line)
            if not since <= timestamp < until:
                continue
            match = parse_ssh_message(record["message"])
            record["timestamp"] = utc_timestamp(timestamp)
            # Ключи и диагностические хвосты после номера порта не сохраняются.
            record["message"] = match[0]
            exported = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
        except UnsupportedRecord:
            continue
        except (KeyError, TypeError, ValueError, OverflowError, RecursionError):
            invalid += 1
            continue
        target.write(exported)
        count += 1
    return count, invalid


def _authlog_zone(name: str | None) -> tzinfo:
    if name:
        return ZoneInfo(name) if name != "UTC" else UTC
    with Path("/etc/localtime").open("rb") as stream:
        return ZoneInfo.from_file(stream)


def collect(
    source: str, output: Path, since: datetime, until: datetime,
    auth_log: Path, zone: str | None,
) -> tuple[int, int]:
    with TemporaryFile(mode="w+b") as staged:
        if source == "journal":
            with TemporaryFile(mode="w+b") as journal:
                _journal(since, until, journal)
                count, invalid = _collect(journal, _journal_record, staged, since, until)
        else:
            with auth_log.open("rb") as stream:
                anchor = datetime.fromtimestamp(os.fstat(stream.fileno()).st_mtime, _authlog_zone(zone))
                count, invalid = _collect(
                    stream, lambda line: _authlog_record(line, anchor), staged, since, until,
                )
        staged.seek(0)
        output.parent.mkdir(parents=True, exist_ok=True)
        stream = open(output, "xb", opener=lambda name, flags: os.open(name, flags, 0o600))
        try:
            with stream:
                shutil.copyfileobj(staged, stream)
        except OSError:
            output.unlink()
            raise
    return count, invalid


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Экспорт результатов входа OpenSSH в JSONL.")
    parser.add_argument("--output", type=Path, required=True, help="новый выходной файл")
    parser.add_argument("--source", choices=("journal", "authlog"), default="journal")
    parser.add_argument("--since", help="начало периода, ISO 8601 с часовым поясом")
    parser.add_argument("--until", help="конец периода, ISO 8601 с часовым поясом")
    parser.add_argument("--auth-log", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument("--auth-log-timezone", help="часовой пояс старых записей auth.log, например UTC")
    args = parser.parse_args(argv)
    try:
        until = parse_timestamp(args.until) if args.until else datetime.now(UTC)
        since = parse_timestamp(args.since) if args.since else until - timedelta(hours=1)
        if since >= until:
            raise ValueError("Начало периода должно предшествовать его окончанию.")
        if args.output.exists():
            raise FileExistsError("Выходной путь уже существует. Укажите новый файл.")
        count, invalid = collect(args.source, args.output, since, until, args.auth_log,
                                 args.auth_log_timezone)
    except PermissionError:
        print("Ошибка: доступ запрещён. Проверьте права чтения источника и записи в каталог экспорта.",
              file=sys.stderr)
        return 1
    except (OSError, ValueError, ZoneInfoNotFoundError) as error:
        print(f"Ошибка сбора Linux: {error}", file=sys.stderr)
        return 1
    if count:
        print(f"Экспортировано записей SSH: {count}.")
    else:
        print("В указанном периоде записи результатов входа SSH отсутствуют. Создан пустой JSONL.")
    if invalid:
        print(f"Пропущено некорректных записей источника: {invalid}.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
