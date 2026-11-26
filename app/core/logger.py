"""
Central application logging configuration.

Exposes the shared ``logger`` used by the fraud engine. It does not call
``load_dotenv()`` and does not touch the root logger.

Environment:
    LOG_LEVEL           DEBUG | INFO | WARNING | ERROR | CRITICAL   (default INFO)
    LOG_TO_FILE         true | false                                (default true)
    LOG_DIR             directory for log files                     (default <app>/logs)
    LOG_MAX_BYTES       size cap per file before the next part      (default 52428800)
    LOG_RETENTION_DAYS  days of log files kept, including today         (default 7)

File names (UTC date):
    fraud-analytics_2026-11-19_001.log
    fraud-analytics_2026-11-19_002.log   (only when 001 reached LOG_MAX_BYTES)

Line format (UTC):
    2026-11-19 10:15:42.123 | INFO     | fraud_service.handle_fraud_event:241 | message
"""

from __future__ import annotations

import logging
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

_DEFAULT_LOG_LEVEL = logging.INFO
_LOG_FORMAT = (
    "%(asctime)s.%(msecs)03d | %(levelname)-8s | "
    "%(module)s.%(funcName)s:%(lineno)d | %(message)s"
)
_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
_SERVER_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")

_LOG_BASE_NAME = "fraud-analytics"
_DEFAULT_LOG_DIR = Path(__file__).resolve().parent.parent / "logs"


class DailySizeFileHandler(logging.Handler):
    """
    One file per UTC day, split into numbered parts when a part reaches
    max_bytes. Files are never renamed, so it is safe on Windows. Files older
    than retention_days are deleted when a new day starts.
    """

    def __init__(
        self,
        directory: Path,
        base_name: str,
        max_bytes: int,
        retention_days: int,
        encoding: str = "utf-8",
    ) -> None:
        super().__init__()
        self._directory = Path(directory)
        self._base_name = base_name
        self._max_bytes = max_bytes
        self._retention_days = retention_days
        self._encoding = encoding
        self._stream = None
        self._date: str | None = None
        self._part = 0
        self._size = 0
        self._directory.mkdir(parents=True, exist_ok=True)

    def _path(self, date_str: str, part: int) -> Path:
        return self._directory / f"{self._base_name}_{date_str}_{part:03d}.log"

    def _open(self, date_str: str, part: int) -> None:
        if self._stream is not None:
            self._stream.close()
        path = self._path(date_str, part)
        self._stream = open(path, "a", encoding=self._encoding)
        self._date = date_str
        self._part = part
        self._size = path.stat().st_size

    def _start_day(self, date_str: str) -> None:
        # Resume the newest part of the day so a restart appends, never overwrites.
        part = 1
        while self._path(date_str, part + 1).exists():
            part += 1
        self._open(date_str, part)
        if self._size >= self._max_bytes:
            self._open(date_str, part + 1)
        self._purge_old_files()

    def _purge_old_files(self) -> None:
        cutoff = datetime.now(timezone.utc).date() - timedelta(days=self._retention_days - 1)
        for path in self._directory.glob(f"{self._base_name}_*_*.log"):
            try:
                file_date = datetime.strptime(path.stem.split("_")[-2], "%Y-%m-%d").date()
                if file_date < cutoff:
                    path.unlink()
            except (ValueError, IndexError, OSError):
                continue

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record) + "\n"
            line_bytes = len(line.encode(self._encoding))
            today = time.strftime("%Y-%m-%d", time.gmtime(record.created))

            if self._stream is None or today != self._date:
                self._start_day(today)
            elif self._size > 0 and self._size + line_bytes > self._max_bytes:
                self._open(today, self._part + 1)

            self._stream.write(line)
            self._stream.flush()
            self._size += line_bytes
        except Exception:
            self.handleError(record)

    def close(self) -> None:
        try:
            if self._stream is not None:
                self._stream.close()
                self._stream = None
        finally:
            super().close()


def _resolve_log_level(value: str | None) -> tuple[int, bool]:
    """Resolve LOG_LEVEL and report whether the supplied value was valid."""
    if not value:
        return _DEFAULT_LOG_LEVEL, True
    level = getattr(logging, value.strip().upper(), None)
    if isinstance(level, int):
        return level, True
    return _DEFAULT_LOG_LEVEL, False


def _int_env(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        return default
    return value if value > 0 else default


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _build_handlers(level: int) -> list[logging.Handler]:
    formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)
    formatter.converter = time.gmtime          # UTC, same as the database

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]

    if _bool_env("LOG_TO_FILE", True):
        log_dir = Path(os.getenv("LOG_DIR", "").strip() or _DEFAULT_LOG_DIR)
        handlers.append(
            DailySizeFileHandler(
                directory=log_dir,
                base_name=_LOG_BASE_NAME,
                max_bytes=_int_env("LOG_MAX_BYTES", 50 * 1024 * 1024),
                retention_days=_int_env("LOG_RETENTION_DAYS", 7),
            )
        )

    for handler in handlers:
        handler.setLevel(level)
        handler.setFormatter(formatter)
    return handlers


def _configure_logger() -> logging.Logger:
    """Configure the fraud-engine logger and align uvicorn's loggers with it."""
    configured_level = os.getenv("LOG_LEVEL", "INFO")
    level, is_valid = _resolve_log_level(configured_level)

    application_logger = logging.getLogger("fraud-engine")
    application_logger.setLevel(level)
    application_logger.propagate = False

    if not application_logger.handlers:
        for handler in _build_handlers(level):
            application_logger.addHandler(handler)

        for name in _SERVER_LOGGERS:
            server_logger = logging.getLogger(name)
            server_logger.handlers = list(application_logger.handlers)
            server_logger.propagate = False
            server_logger.setLevel(level)

    if not is_valid:
        application_logger.warning(
            "Invalid LOG_LEVEL=%r; falling back to INFO", configured_level
        )

    return application_logger


logger = _configure_logger()