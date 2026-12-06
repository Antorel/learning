"""Потоковое воспроизведение events.jsonl и запись alerts.jsonl."""

import argparse
import json
import math
import os
import sys
import time
from collections.abc import Iterable, Iterator
from contextlib import suppress
from dataclasses import fields
from datetime import timedelta
from pathlib import Path

from authcorrelator.engine import Alert, CorrelationEngine
from authcorrelator.logging_config import configure_logging
from authcorrelator.models import AuthEvent
from authcorrelator.parsers import parse_timestamp
from authcorrelator.sigma import load_rules

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules"
EVENT_FIELDS = {field.name for field in fields(AuthEvent)}
TEXT_FIELDS = ("event_id", "timestamp", "platform", "service", "hostname", "username", "outcome")


def read_events(path: Path) -> Iterator[AuthEvent]:
    with path.open("rb") as stream:
        for number, raw in enumerate(stream, 1):
            try:
                line = raw.decode("utf-8-sig" if number == 1 else "utf-8")
                if not line.strip():
                    continue
                data = json.loads(line)
                if not isinstance(data, dict) or data.keys() - EVENT_FIELDS:
                    raise ValueError("Ожидается JSON-объект только с полями AuthEvent.")
                for field in TEXT_FIELDS:
                    value = data.get(field)
                    if not isinstance(value, str) or not value.strip():
                        raise ValueError(f"Поле {field} должно содержать непустую строку.")
                    value.encode("utf-8")
                source = data.get("source_ip")
                if source is not None:
                    if not isinstance(source, str):
                        raise ValueError("Поле source_ip должно содержать строку или null.")
                    source.encode("utf-8")
                logon_type = data.get("logon_type")
                if logon_type is not None and type(logon_type) is not int:
                    raise ValueError("Поле logon_type должно содержать целое число или null.")
                original = data.get("original_event_id")
                if original is not None and type(original) not in (str, int):
                    raise ValueError("Поле original_event_id должно содержать строку, целое число или null.")
                data["timestamp"] = parse_timestamp(data["timestamp"])
                yield AuthEvent(**data)
            except (ValueError, OverflowError, RecursionError) as error:
                raise ValueError(f"Строка {number}: {error}") from error


def replay(
    events: Iterable[AuthEvent], engine: CorrelationEngine, *, speed: float = 0,
) -> Iterator[Alert]:
    """При speed=0 обработать поток без пауз, иначе делить интервалы на speed."""
    if not math.isfinite(speed) or speed != 0 and speed < 1:
        raise ValueError("Скорость должна быть равна 0 или не меньше 1.")
    for event in events:
        previous = engine.last_timestamp
        if speed and previous is not None and event.timestamp > previous:
            time.sleep((event.timestamp - previous).total_seconds() / speed)
        yield from engine.process(event)


def _write_alerts(output: Path, alerts: Iterable[Alert]) -> int:
    output.parent.mkdir(parents=True, exist_ok=True)
    stream = output.open("x", encoding="utf-8", newline="\n")
    identity = os.fstat(stream.fileno())
    count = 0
    try:
        with stream:
            for alert in alerts:
                stream.write(json.dumps(alert.to_dict(), ensure_ascii=False) + "\n")
                count += 1
    except (OSError, ValueError, KeyboardInterrupt):
        with suppress(OSError):
            if os.path.samestat(identity, output.lstat()):
                output.unlink()
        raise
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Воспроизвести поток AuthEvent и записать алерты.")
    parser.add_argument("--events", type=Path, required=True, help="входной events.jsonl")
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES, help="каталог YAML-правил")
    parser.add_argument("--output", type=Path, required=True, help="новый alerts.jsonl")
    parser.add_argument("--speed", type=float, default=0, help="ускорение, 0 для запуска без пауз")
    parser.add_argument("--cooldown-seconds", type=int, default=60,
                        help="подавление повторов для группы, 0 отключает")
    args = parser.parse_args(argv)
    logger = configure_logging()
    try:
        rules = load_rules(args.rules)
        engine = CorrelationEngine(rules, cooldown=timedelta(seconds=args.cooldown_seconds))
        count = _write_alerts(args.output, replay(read_events(args.events), engine, speed=args.speed))
    except (OSError, ValueError, OverflowError) as error:
        logger.error("Воспроизведение потока завершилось ошибкой.")
        print(f"Ошибка воспроизведения: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        logger.warning("Воспроизведение потока прервано.")
        return 130
    logger.info("Воспроизведение потока завершено.")
    print(f"Записано алертов: {count}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
