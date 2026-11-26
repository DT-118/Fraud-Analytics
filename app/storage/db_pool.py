"""
Thread-safe PostgreSQL connection pool.

Wraps psycopg2's ThreadedConnectionPool, which raises immediately when empty.
A semaphore makes callers WAIT up to DB_POOL_WAIT_SECONDS for a free
connection, then fail with RuntimeError(DATABASE_ERROR), which the API maps to
HTTP 503.

Also:
  - keeps DB_POOL_MIN connections open (psycopg2 closes returned connections
    beyond the minimum, so MIN should be near normal concurrency)
  - TCP keepalives on every connection (dead sockets are noticed in ~60s)
  - an idle connection older than DB_POOL_VALIDATE_AFTER_SECONDS is pinged
    before use; a dead one is discarded and replaced
  - usage counters for GET /v2/admin/db/pool-stats

Env:
  DB_POOL_MIN                       idle connections kept open (default 5)
  DB_POOL_MAX                       hard cap, PER PROCESS (default 20)
  DB_POOL_WAIT_SECONDS              wait for a free connection (default 5)
  DB_POOL_VALIDATE_AFTER_SECONDS    ping idle connections older than this (default 30)
  DB_CONNECT_TIMEOUT_SECONDS, DB_STATEMENT_TIMEOUT_MS, DB_LOCK_TIMEOUT_MS

Sizes are PER PROCESS: workers x DB_POOL_MAX plus other clients (pgAdmin,
psql, backups) must stay below Postgres max_connections.

Callers must return connections with release_db_connection(conn) (or use
pooled_connection()). Never call conn.close() on a pooled connection.
"""

import os
import threading
import time
from contextlib import contextmanager

import psycopg2.extensions
from psycopg2 import pool as pg_pool

from core.errors import ErrorCode
from core.logger import logger

_REQUIRED_ENV_VARS = ("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD")
_SLOW_WAIT_LOG_SECONDS = 0.5
_PG_HEADROOM_CONNECTIONS = 10   # kept free for pgAdmin / psql / backups


class _TrackedConnection(psycopg2.extensions.connection):
    """Connection that remembers its owner pool, checkout state and last use."""
    _owner = None
    checked_out = False
    last_returned = None        # time.monotonic() of the last release, None = never


def _validate_db_env() -> None:
    missing = [name for name in _REQUIRED_ENV_VARS if not os.environ.get(name)]
    if missing:
        raise RuntimeError(
            f"Missing required environment variables: {', '.join(missing)}. "
            "Set these before starting the fraud engine."
        )


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, str(default))
    try:
        return int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer; got {raw!r}") from exc


def _float_env(name: str, default: float, minimum: float) -> float:
    raw = os.environ.get(name, str(default))
    try:
        value = float(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a number; got {raw!r}") from exc
    if value < minimum:
        raise RuntimeError(f"{name} must be >= {minimum}; got {value}")
    return value


class _PoolState:
    """The pool, its slot semaphore and its counters."""

    def __init__(self) -> None:
        _validate_db_env()
        self.min_conn = _int_env("DB_POOL_MIN", 5)
        self.max_conn = _int_env("DB_POOL_MAX", 20)
        if self.min_conn < 1 or self.max_conn < self.min_conn:
            raise RuntimeError("DB_POOL_MIN must be >= 1 and <= DB_POOL_MAX")
        self.wait_seconds = _float_env("DB_POOL_WAIT_SECONDS", 5.0, 0.001)
        self.validate_after = _float_env("DB_POOL_VALIDATE_AFTER_SECONDS", 30.0, 0.0)

        self.slots = threading.BoundedSemaphore(self.max_conn)
        self.lock = threading.Lock()
        self.in_use = 0
        self.waiting = 0
        self.peak_in_use = 0
        self.timeouts = 0
        self.borrows = 0
        self.total_wait_s = 0.0
        self.max_wait_s = 0.0
        self.stale_discards = 0

        connect_timeout = _int_env("DB_CONNECT_TIMEOUT_SECONDS", 5)
        statement_timeout = _int_env("DB_STATEMENT_TIMEOUT_MS", 15000)
        lock_timeout = _int_env("DB_LOCK_TIMEOUT_MS", 5000)
        try:
            self.pool = pg_pool.ThreadedConnectionPool(
                minconn=self.min_conn,
                maxconn=self.max_conn,
                host=os.environ["DB_HOST"],
                port=os.environ["DB_PORT"],
                dbname=os.environ["DB_NAME"],
                user=os.environ["DB_USER"],
                password=os.environ["DB_PASSWORD"],
                connect_timeout=connect_timeout,
                connection_factory=_TrackedConnection,
                application_name="fraud-engine",
                # dead sockets are noticed after ~30 + 3 x 10 = 60s
                keepalives=1,
                keepalives_idle=30,
                keepalives_interval=10,
                keepalives_count=3,
                options=(
                    f"-c TimeZone=UTC -c statement_timeout={statement_timeout} "
                    f"-c lock_timeout={lock_timeout}"
                ),
            )
        except Exception as exc:
            logger.exception("FE-501:DB_POOL_CREATION_FAILED")
            raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

        logger.info(
            "[DB_POOL] created min=%d max=%d wait=%.1fs validate_after=%.0fs "
            "connect_timeout=%ds",
            self.min_conn, self.max_conn, self.wait_seconds,
            self.validate_after, connect_timeout,
        )


_state: _PoolState | None = None
_state_lock = threading.Lock()


def _get_state() -> _PoolState:
    """Return the singleton pool state, creating it on first use."""
    global _state
    if _state is not None:
        return _state
    with _state_lock:
        if _state is None:
            _state = _PoolState()
    return _state


def _is_alive(conn) -> bool:
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
        conn.rollback()            # SELECT opens a transaction; end it
        return True
    except Exception as exc:
        logger.warning(
            "[DB_POOL] idle-connection check failed: %s: %s",
            type(exc).__name__, str(exc).strip()[:200],
        )
        return False


def _needs_check(conn, state: _PoolState) -> bool:
    last = conn.last_returned
    return last is None or (time.monotonic() - last) >= state.validate_after


def _checkout(state: _PoolState):
    """Get a live connection; dead idle ones are discarded until a live (or new) one is found."""
    for _ in range(state.min_conn + 2):
        try:
            conn = state.pool.getconn()
        except Exception as exc:
            logger.exception("FE-501:DB_POOL_GETCONN_FAILED")
            raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

        if not _needs_check(conn, state) or _is_alive(conn):
            return conn

        with state.lock:
            state.stale_discards += 1
        logger.warning("[DB_POOL] discarded a dead idle connection")
        try:
            state.pool.putconn(conn, close=True)
        except Exception:
            pass

    logger.error("FE-501:DB_POOL_NO_LIVE_CONNECTION")
    raise RuntimeError(ErrorCode.DATABASE_ERROR)


def get_db_connection():
    """
    Borrow a connection, waiting up to DB_POOL_WAIT_SECONDS for a free one.
    Raises RuntimeError(DATABASE_ERROR) if none frees up in time or the
    database is unreachable (the API turns that into a 503).
    """
    state = _get_state()

    started = time.monotonic()
    with state.lock:
        state.waiting += 1
    try:
        acquired = state.slots.acquire(timeout=state.wait_seconds)
    finally:
        with state.lock:
            state.waiting -= 1
    waited = time.monotonic() - started

    if not acquired:
        with state.lock:
            state.timeouts += 1
        logger.error(
            "FE-501:DB_POOL_EXHAUSTED waited=%.2fs in_use=%d max=%d",
            waited, state.in_use, state.max_conn,
        )
        raise RuntimeError(ErrorCode.DATABASE_ERROR)

    try:
        conn = _checkout(state)
    except Exception:
        state.slots.release()          # the slot was never used
        raise

    conn._owner = state
    conn.checked_out = True
    with state.lock:
        state.in_use += 1
        state.peak_in_use = max(state.peak_in_use, state.in_use)
        state.borrows += 1
        state.total_wait_s += waited
        state.max_wait_s = max(state.max_wait_s, waited)

    if waited >= _SLOW_WAIT_LOG_SECONDS:
        logger.warning("[DB_POOL] waited %.2fs for a connection", waited)
    return conn


def release_db_connection(conn) -> None:
    """
    Return a connection to the pool (or discard it if broken) and free its
    slot. Safe to call twice or with a connection that did not come from here.
    """
    state = getattr(conn, "_owner", None)
    if state is None or not conn.checked_out:
        logger.warning("[DB_POOL] release ignored: connection unknown or already released")
        return

    conn.checked_out = False
    conn._owner = None
    try:
        is_broken = bool(conn.closed)
        if not is_broken:
            conn.last_returned = time.monotonic()
        state.pool.putconn(conn, close=is_broken)
        if is_broken:
            logger.warning("[DB_POOL] discarded a broken connection instead of reusing it")
    except Exception as exc:
        logger.warning("[DB_POOL] putconn failed: %s", exc)
    finally:
        with state.lock:
            state.in_use -= 1
        state.slots.release()


@contextmanager
def pooled_connection():
    """Context manager that borrows and auto-returns a connection."""
    conn = get_db_connection()
    try:
        yield conn
    finally:
        release_db_connection(conn)


def warm_up_pool() -> None:
    """
    Create the pool now (opens the min connections) and log how it fits
    Postgres's connection limit. Call once at startup. Raises if the database
    is unreachable; the sizing check itself never raises.
    """
    state = _get_state()
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SHOW max_connections")
            pg_max = int(cur.fetchone()[0])
            cur.execute("SHOW superuser_reserved_connections")
            reserved = int(cur.fetchone()[0])
        conn.rollback()
        budget = pg_max - reserved - _PG_HEADROOM_CONNECTIONS
        fits = max(0, budget // state.max_conn)
        logger.info(
            "[DB_POOL] ready min=%d max=%d | Postgres max_connections=%d reserved=%d "
            "| budget=%d => about %d worker process(es) fit at DB_POOL_MAX=%d",
            state.min_conn, state.max_conn, pg_max, reserved, budget, fits, state.max_conn,
        )
        if fits < 1:
            logger.warning(
                "[DB_POOL] DB_POOL_MAX=%d is larger than the Postgres budget (%d): "
                "lower it or raise max_connections", state.max_conn, budget,
            )
    except Exception as exc:
        logger.warning("[DB_POOL] sizing check skipped: %s", exc)
    finally:
        release_db_connection(conn)


def pool_stats() -> dict:
    """Usage counters for THIS process (used by the admin stats endpoint)."""
    state = _state
    if state is None:
        return {"initialized": False}
    with state.lock:
        return {
            "initialized": True,
            "min": state.min_conn,
            "max": state.max_conn,
            "in_use": state.in_use,
            "waiting": state.waiting,
            "peak_in_use": state.peak_in_use,
            "borrows": state.borrows,
            "timeouts": state.timeouts,
            "avg_wait_ms": round(state.total_wait_s / state.borrows * 1000, 2)
                           if state.borrows else 0.0,
            "max_wait_ms": round(state.max_wait_s * 1000, 2),
            "stale_discards": state.stale_discards,
        }


def close_pool() -> None:
    """
    Close every connection and drop the singleton. Call from api.py's lifespan
    shutdown after the async executors are drained. Safe if no pool exists.
    """
    global _state
    with _state_lock:
        state, _state = _state, None
    if state is None:
        return
    try:
        state.pool.closeall()
        logger.info("[DB_POOL] pool closed cleanly on shutdown")
    except Exception as exc:
        logger.warning("[DB_POOL] closeall() failed during shutdown: %s", exc)


@contextmanager
def savepoint(conn, name: str = "sp"):
    """
    Isolate a best-effort statement. If the block raises, roll back to the
    savepoint so the surrounding transaction stays usable, then re-raise.
    """
    with conn.cursor() as cur:
        cur.execute(f"SAVEPOINT {name}")
    try:
        yield
    except Exception:
        with conn.cursor() as cur:
            cur.execute(f"ROLLBACK TO SAVEPOINT {name}")
        raise
    else:
        with conn.cursor() as cur:
            cur.execute(f"RELEASE SAVEPOINT {name}")