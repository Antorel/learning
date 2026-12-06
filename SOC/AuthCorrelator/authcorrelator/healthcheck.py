"""Проверка окружения первого этапа."""

import argparse
import sys
from importlib import import_module
from pathlib import Path

from authcorrelator.logging_config import configure_logging

REQUIRED_MODULES = ("streamlit", "plotly", "pandas", "yaml", "pytest")


def main() -> int:
    parser = argparse.ArgumentParser(description="Проверить окружение AuthCorrelator.")
    parser.add_argument(
        "--core-only", action="store_true",
        help="проверить Python, виртуальное окружение и журналирование",
    )
    args = parser.parse_args()
    if sys.version_info < (3, 11):
        print("Требуется Python 3.11 или новее.", file=sys.stderr)
        return 1
    if sys.prefix == sys.base_prefix:
        print("Запустите проверку из виртуального окружения.", file=sys.stderr)
        return 1

    logger = configure_logging()
    logger.info("Проверка окружения AuthCorrelator запущена.")
    print(f"Python {sys.version.split()[0]}, окружение {Path(sys.prefix)}.")

    if not args.core_only:
        unavailable = []
        for name in REQUIRED_MODULES:
            try:
                import_module(name)
            except Exception as error:
                unavailable.append(name)
                print(f"{name}: {type(error).__name__}: {error}", file=sys.stderr)
        if unavailable:
            logger.error("При проверке окружения один или несколько импортов завершились ошибкой.")
            return 1

    logger.info("Проверка окружения AuthCorrelator завершена.")
    print("Базовая проверка пройдена." if args.core_only else "Проверка окружения пройдена.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
