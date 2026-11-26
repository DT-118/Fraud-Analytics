"""
Thread-safe hot-reloading YAML configuration loader.

A cached config is reloaded on the next get() when ANY of these is true:
    - the per-instance TTL expired (safety net)
    - invalidate() was called on this instance
    - the YAML file's modified time changed (checked at most every 2 s)
    - the shared Redis "reload epoch" changed (admin reload endpoint; reaches
      every worker process and every HotConfig)

Reload policy:
    - Initial load failure: fail fast.
    - Later reload failure: keep the last known-good config, log it once, and
      do not retry until the file changes again (or the TTL/epoch triggers).

Concurrency:
    - Cache hits do not take the lock.
    - Reload takes the lock and double-checks, so only one thread reads disk.
"""

from __future__ import annotations
import threading
import time
from pathlib import Path
from typing import Any
import yaml
from core.logger import logger
from storage.redis_client import redis_client


DEFAULT_CONFIG_TTL_SECONDS = 300.0   # 5 minutes, final safety net
_FILE_CHECK_INTERVAL_SECONDS = 2.0   # stat() each file at most this often
_FAILED_RELOAD_RETRY_SECONDS = 30.0  # TTL-driven retry spacing for a broken file

# Shared "reload epoch": the admin endpoint bumps this Redis counter and every
# HotConfig in every worker reloads once it sees a new value.
RELOAD_EPOCH_KEY = "config:reload_epoch"
_EPOCH_CHECK_INTERVAL_SECONDS = 2.0  # each process asks Redis at most this often

_epoch_value: str | None = None
_epoch_checked_at = 0.0
_epoch_failing = False
_epoch_lock = threading.Lock()


def _shared_epoch() -> str | None:
    """
    Current reload epoch, refreshed from Redis at most every 2 seconds per
    process. Fails open: if Redis is unreachable the last known value is
    returned, so no forced reloads happen and the other triggers still apply.
    """
    global _epoch_value, _epoch_checked_at, _epoch_failing

    if time.monotonic() - _epoch_checked_at < _EPOCH_CHECK_INTERVAL_SECONDS:
        return _epoch_value

    # One thread does the Redis call; the others keep using the cached value.
    if not _epoch_lock.acquire(blocking=False):
        return _epoch_value
    try:
        if time.monotonic() - _epoch_checked_at < _EPOCH_CHECK_INTERVAL_SECONDS:
            return _epoch_value
        _epoch_checked_at = time.monotonic()
        try:
            _epoch_value = redis_client.get(RELOAD_EPOCH_KEY) or "0"
            if _epoch_failing:
                logger.info("[CONFIG] reload-epoch check recovered")
                _epoch_failing = False
        except Exception as exc:
            if not _epoch_failing:
                logger.warning("[CONFIG] reload-epoch check failed, keeping cached value: %s", exc)
                _epoch_failing = True
        _epoch_checked_at = time.monotonic()
        return _epoch_value
    finally:
        _epoch_lock.release()


def bump_reload_epoch() -> None:
    """Tell every worker process to reload all HotConfigs (within ~2 seconds)."""
    global _epoch_value, _epoch_checked_at
    new_value = str(redis_client.incr(RELOAD_EPOCH_KEY))
    with _epoch_lock:
        _epoch_value = new_value
        _epoch_checked_at = time.monotonic()


class HotConfig:
    """Load and cache a YAML mapping with safe concurrent hot reloads."""

    def __init__(
        self,
        path: Path,
        ttl_seconds: float = DEFAULT_CONFIG_TTL_SECONDS,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be greater than zero")

        self._path = Path(path)
        self._ttl_seconds = float(ttl_seconds)
        self._cache: dict[str, Any] | None = None
        self._loaded_at = 0.0
        self._epoch: str | None = None
        self._mtime: int | None = None
        self._stat_checked_at = 0.0
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # file change detection
    # ------------------------------------------------------------------
    def _current_mtime(self) -> int | None:
        try:
            return self._path.stat().st_mtime_ns
        except OSError:
            return None

    def _file_changed(self, now: float) -> bool:
        """Cheap check, at most once every 2 s per config."""
        if now - self._stat_checked_at < _FILE_CHECK_INTERVAL_SECONDS:
            return False
        self._stat_checked_at = now
        mtime = self._current_mtime()
        return mtime is not None and mtime != self._mtime

    # ------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------
    def get(self) -> dict[str, Any]:
        """Return the cached config while fresh; otherwise reload it."""
        now = time.monotonic()
        epoch = _shared_epoch()

        if (
            self._cache is not None
            and now - self._loaded_at < self._ttl_seconds
            and epoch == self._epoch
            and not self._file_changed(now)
        ):
            return self._cache

        return self._reload(epoch)

    def invalidate(self) -> None:
        """Mark the cached configuration stale so the next get() reloads it."""
        with self._lock:
            self._loaded_at = float("-inf")

    # ------------------------------------------------------------------
    # reload
    # ------------------------------------------------------------------
    def _reload(self, epoch: str | None = None) -> dict[str, Any]:
        """Load the YAML file, retaining the last known-good value on failure."""
        with self._lock:
            now = time.monotonic()
            # Read the mtime BEFORE the file: if the file changes while we read
            # it, the stored mtime is older and the next check reloads again.
            mtime = self._current_mtime()

            # Another thread may have reloaded while this one waited for the lock.
            if (
                self._cache is not None
                and now - self._loaded_at < self._ttl_seconds
                and epoch == self._epoch
                and mtime == self._mtime
            ):
                return self._cache

            try:
                with self._path.open("r", encoding="utf-8") as config_file:
                    data = yaml.safe_load(config_file)

                if data is None:
                    data = {}

                if not isinstance(data, dict):
                    raise ValueError(
                        f"Expected a YAML mapping, got {type(data).__name__}"
                    )

            except Exception as exc:
                if self._cache is not None:
                    self._epoch = epoch
                    self._mtime = mtime   # don't retry this broken version
                    # Back off so a TTL-driven retry isn't hit on every call.
                    self._loaded_at = (
                        time.monotonic()
                        - self._ttl_seconds
                        + min(_FAILED_RELOAD_RETRY_SECONDS, self._ttl_seconds)
                    )
                    logger.warning(
                        "[CONFIG] Reload failed for %s; using last known-good "
                        "configuration: %s",
                        self._path,
                        exc,
                    )
                    return self._cache

                logger.error(
                    "[CONFIG] Initial load failed for %s: %s",
                    self._path,
                    exc,
                )
                raise RuntimeError(
                    f"Required configuration failed to load: {self._path}"
                ) from exc

            self._cache = data
            self._loaded_at = time.monotonic()
            self._epoch = epoch
            self._mtime = mtime

            logger.info("[CONFIG] Loaded %s", self._path)
            return self._cache