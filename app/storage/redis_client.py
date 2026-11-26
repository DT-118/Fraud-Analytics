"""
Lazy Redis client with a circuit breaker and a background recovery probe.

States
  CLOSED  normal. Every call goes to Redis.
  OPEN    Redis is unreachable. Every call raises RuntimeError(REDIS_ERROR)
          immediately, without touching the network.

Transitions
  CLOSED -> OPEN    a call hits a connection/timeout error.
  OPEN   -> CLOSED  a background thread pings Redis every REDIS_PROBE_INTERVAL
                    seconds (own connection, short timeout) and closes the
                    breaker on the first success.

Request threads never probe and never wait for recovery. Only connection and
timeout errors trip the breaker; command errors (WRONGTYPE etc.) pass through.
"""

from __future__ import annotations

import os
import threading
import time

import redis
from redis.backoff import NoBackoff
from redis.retry import Retry

from core.errors import ErrorCode
from core.logger import logger


REDIS_URL = os.getenv("REDIS_URL", "").strip() or None
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))
REDIS_DB_INDEX = int(os.getenv("REDIS_DB", 0))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD") or None

_SOCKET_TIMEOUT = float(os.getenv("REDIS_SOCKET_TIMEOUT", "1.0"))   # request path
_PROBE_TIMEOUT = float(os.getenv("REDIS_PROBE_TIMEOUT", "0.5"))     # probe path
_PROBE_INTERVAL = float(os.getenv("REDIS_PROBE_INTERVAL", "0.2"))   # between probes

_TRIP_ERRORS = (redis.ConnectionError, redis.TimeoutError)


def _build_client(timeout: float, retries: int) -> redis.Redis:
    common = dict(
        socket_connect_timeout=timeout,
        socket_timeout=timeout,
        decode_responses=True,
        # Immediate retries (no sleep) so redis-py's default backoff can't add delay.
        retry=Retry(NoBackoff(), retries),
    )
    if REDIS_URL:
        return redis.from_url(REDIS_URL, **common)
    return redis.Redis(
        host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB_INDEX,
        password=REDIS_PASSWORD, **common,
    )


class _GuardedPipeline:
    """Queuing commands is local; only execute() touches the network."""

    def __init__(self, owner: "_LazyRedisClient", pipe) -> None:
        self._owner = owner
        self._pipe = pipe

    def execute(self, *args, **kwargs):
        return self._owner._call(self._pipe.execute, *args, **kwargs)

    def __getattr__(self, name: str):
        return getattr(self._pipe, name)


class _LazyRedisClient:
    def __init__(self) -> None:
        self._client: redis.Redis | None = None
        self._init_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._open = False
        self._opened_at = 0.0
        self._closed_at = 0.0
        self._probe_thread: threading.Thread | None = None

    @property
    def circuit_open(self) -> bool:
        return self._open

    # -- breaker -------------------------------------------------------------
    def _call(self, fn, *args, **kwargs):
        if self._open:                                  # fail fast, no network
            raise RuntimeError(ErrorCode.REDIS_ERROR)
        started = time.monotonic()
        try:
            return fn(*args, **kwargs)
        except _TRIP_ERRORS as exc:
            self._trip(exc, started)
            raise RuntimeError(ErrorCode.REDIS_ERROR) from exc

    def _trip(self, exc: Exception, started: float) -> None:
        with self._state_lock:
            if self._open:
                return
            # This call began before the breaker last closed: its failure is
            # stale news, so don't re-open on it. A real outage trips on the next call.
            if started < self._closed_at:
                return
            self._open = True
            self._opened_at = time.monotonic()
            logger.warning("[REDIS] circuit OPEN: %s: %s", type(exc).__name__, exc)
            self._probe_thread = threading.Thread(
                target=self._probe_loop, name="redis-probe", daemon=True
            )
            self._probe_thread.start()

    def _close(self) -> None:
        with self._state_lock:
            if not self._open:
                return
            self._open = False
            self._closed_at = time.monotonic()
            self._probe_thread = None       # same critical section as open=False,
            logger.info(                    # so a new trip can always start a new probe
                "[REDIS] circuit CLOSED after %.1fs", self._closed_at - self._opened_at
            )

    def _probe_loop(self) -> None:
        probe = _build_client(_PROBE_TIMEOUT, retries=0)   # own connection, short timeout
        try:
            while True:
                time.sleep(_PROBE_INTERVAL)
                try:
                    probe.ping()
                except Exception:
                    continue
                self._close()
                return
        finally:
            try:
                probe.close()
            except Exception:
                pass

    # -- client --------------------------------------------------------------
    def _get_client(self) -> redis.Redis:
        if self._client is not None:
            return self._client
        with self._init_lock:
            if self._client is None:
                if self._open:      # breaker opened while this thread waited for the lock
                    raise RuntimeError(ErrorCode.REDIS_ERROR)
                client = _build_client(_SOCKET_TIMEOUT, retries=1)
                client.ping()       # connection errors trip the breaker via _call
                self._client = client
                logger.info("[REDIS] Connected")
        return self._client

    def _invoke(self, name: str, *args, **kwargs):
        result = getattr(self._get_client(), name)(*args, **kwargs)
        return _GuardedPipeline(self, result) if name == "pipeline" else result

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)

        def method(*args, **kwargs):
            return self._call(self._invoke, name, *args, **kwargs)

        return method


redis_client = _LazyRedisClient()