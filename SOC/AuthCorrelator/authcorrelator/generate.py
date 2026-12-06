"""CLI для записи синтетического датасета."""

import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from authcorrelator.logging_config import configure_logging
from authcorrelator.synthetic import DATASET_DEFAULTS, Dataset, generate_dataset


def write_dataset(dataset: Dataset, output: Path) -> None:
    """Подготовить файлы и поместить их в новый выходной каталог."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".authcorrelator-", dir=output.parent) as staged:
        staging = Path(staged)
        for name, rows in (("events.jsonl", dataset.events), ("labels.jsonl", dataset.labels)):
            with (staging / name).open("w", encoding="utf-8", newline="\n") as stream:
                for row in rows:
                    stream.write(json.dumps(row.to_dict(), ensure_ascii=False) + "\n")
        (staging / "episodes.json").write_text(
            json.dumps(dataset.episodes, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n",
        )
        (staging / "metadata.json").write_text(
            json.dumps(dataset.metadata, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n",
        )

        output.mkdir()
        published = []
        try:
            # Метаданные появляются последними и обозначают завершение записи.
            for name in ("events.jsonl", "labels.jsonl", "episodes.json", "metadata.json"):
                published.append((staging / name).rename(output / name))
        except OSError:
            for file in published:
                file.unlink()
            output.rmdir()
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Создать локальный синтетический набор событий.")
    parser.add_argument("--output", type=Path, required=True, help="новый выходной каталог")
    parser.add_argument(
        "--split", choices=DATASET_DEFAULTS, default="tuning",
        help="назначение набора (по умолчанию tuning)",
    )
    parser.add_argument(
        "--hours", type=float,
        help="часы фона (по умолчанию 24 для tuning и test, 2 для demo, минимум 1 для demo)",
    )
    parser.add_argument("--seed", type=int, help="случайное зерно (tuning 42, test 43, demo 44)")
    parser.add_argument(
        "--background-events", type=int, default=2400,
        help="количество фоновых событий (по умолчанию 2400, минимум 41)",
    )
    args = parser.parse_args(argv)
    logger = configure_logging()
    try:
        if args.output.exists():
            raise FileExistsError("Выходной каталог уже существует. Укажите новый каталог.")
        dataset = generate_dataset(
            split=args.split, hours=args.hours, seed=args.seed, background_events=args.background_events,
        )
        write_dataset(dataset, args.output)
    except (OSError, ValueError) as error:
        logger.error("Создание синтетического набора завершилось ошибкой.")
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1

    logger.info("Синтетический набор успешно создан.")
    print(f"Создан синтетический набор: {dataset.metadata['event_count']} событий, "
          f"{len(dataset.episodes)} эпизод(ов), каталог {args.output}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
