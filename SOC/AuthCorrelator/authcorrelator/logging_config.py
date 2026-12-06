"""Настройка журналов приложения."""

import logging
import time
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent.parent / "logs"
MAX_LOG_BYTES = 1024 * 1024
BACKUP_COUNT = 3


def configure_logging() -> logging.Logger:
    """Настроить журналы для служебных сообщений без исходных данных."""
    logger = logging.getLogger("authcorrelator")
    if logger.handlers:
        return logger

    LOG_DIR.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%SZ"
    )
    formatter.converter = time.gmtime

    app_handler = RotatingFileHandler(
        LOG_DIR / "app.log", maxBytes=MAX_LOG_BYTES, backupCount=BACKUP_COUNT,
        encoding="utf-8",
    )
    app_handler.setLevel(logging.INFO)
    app_handler.addFilter(lambda record: record.levelno < logging.ERROR)
    app_handler.setFormatter(formatter)

    try:
        error_handler = RotatingFileHandler(
            LOG_DIR / "error.log", maxBytes=MAX_LOG_BYTES, backupCount=BACKUP_COUNT,
            encoding="utf-8",
        )
    except OSError:
        app_handler.close()
        raise
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(formatter)

    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(app_handler)
    logger.addHandler(error_handler)
    return logger
