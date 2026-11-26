"""
ip_reputation.py

Manages the IP blocklist across two sources: Redis (ip:flagged set — the
hot-path lookup used by features/ip_features.py) and Postgres
(ip_reputation table — durable record + audit trail).

Seeding:
  seed_ip_blocklist_from_db() is called once at startup (api.py lifespan)
  to warm Redis from the DB. It is best-effort and only ADDS IPs; it never
  removes stale ones. A resync that rebuilds the set belongs to item 14.

Runtime writes (all-or-nothing, fail closed):
  flag_ip() / unflag_ip() change Postgres AND Redis, or neither, and commit
  the DB themselves. Order: DB write (uncommitted) -> Redis -> DB commit.
  Redis failure rolls the DB back; a commit failure undoes the Redis change.
  Failures raise RuntimeError(DATABASE_ERROR | REDIS_ERROR) and the API
  returns 503. Called from admin_api.py's POST /v2/admin/ip/flag and
  DELETE /v2/admin/ip/{ip}; the routes must not commit or roll back.

Runtime reads (fail closed):
  list_flagged_ips() reads both sources and reports drift between them.
  A failure in EITHER source raises, because a partial read would make the
  drift report wrong. Called from admin_api.py's GET /v2/admin/ip/flagged.
"""
from core.errors import ErrorCode
from core.logger import logger
from storage.redis_client import redis_client
from storage.redis_utils import redis_failure

REDIS_FLAGGED_KEY  = "ip:flagged"          # public — imported by admin_api
_REDIS_FLAGGED_KEY = REDIS_FLAGGED_KEY     # internal alias, preserves all usages below


# ---------------------------------------------------------------------------
# Runtime management — called at startup to warm the Redis set
# ---------------------------------------------------------------------------

def seed_ip_blocklist_from_db(db_connection) -> int:
    """
    Mirror the active ip_reputation table rows into Redis ip:flagged.

    Call at startup after DB connection is established. This is the sole
    seeding path now that the file source has been retired — Redis is
    ephemeral (can be flushed/restarted), so the DB row set is what
    reconstructs it.
    Returns the number of IPs loaded.
    """
    sql = "SELECT src_ip FROM ip_reputation WHERE is_active = TRUE"
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall()

        ips = [r[0] for r in rows]
        if ips:
            redis_client.sadd(_REDIS_FLAGGED_KEY, *ips)
            logger.info("[IP_REP] Seeded %d IPs into Redis from DB", len(ips))

        return len(ips)

    except Exception as exc:
        logger.warning("[IP_REP] DB seed failed — Redis ip:flagged may be empty: %s", exc)
        return 0


def _redis_undo(action: str, src_ip: str) -> None:
    """
    Best-effort compensation after a failed flag/unflag.

    If Redis is unreachable (breaker open), the original command most likely
    never landed, so this logs a warning rather than a DRIFT error. Any other
    undo failure means the two sources may now disagree.
    """
    try:
        if action == "remove":
            redis_client.srem(_REDIS_FLAGGED_KEY, src_ip)
        else:
            redis_client.sadd(_REDIS_FLAGGED_KEY, src_ip)
    except Exception as exc:
        if redis_client.circuit_open:
            logger.warning(
                "[IP_REP] Redis unreachable, undo (%s) skipped for ip=%s; the original "
                "command most likely did not land. Verify with GET /v2/admin/ip/flagged: %s",
                action, src_ip, exc,
            )
        else:
            logger.error(
                "[IP_REP] DRIFT: could not undo Redis change (%s) for ip=%s — "
                "Redis and DB may disagree, check GET /v2/admin/ip/flagged: %s",
                action, src_ip, exc,
            )


def _safe_rollback(db_connection) -> None:
    try:
        db_connection.rollback()
    except Exception:
        pass


def flag_ip(src_ip: str, reason: str, db_connection, flagged_by: str) -> None:
    """
    Flag an IP in Postgres AND Redis, or in neither. Commits on success.

    Sequence: lock/read the current row, upsert it (uncommitted), SADD to
    Redis, then commit. Raises RuntimeError(DATABASE_ERROR) or
    RuntimeError(REDIS_ERROR); on any raise nothing is left applied (DB rolled
    back, Redis change undone).

    The SELECT ... FOR UPDATE serializes concurrent calls for an existing
    row. For a brand-new IP there is no row to lock, so the upsert's
    ON CONFLICT makes the second caller wait until the first commits.
    was_active is used so an undo never removes an IP that was already
    flagged before this call.
    """
    lock_sql = "SELECT is_active FROM ip_reputation WHERE src_ip = %s FOR UPDATE"
    upsert_sql = """
        INSERT INTO ip_reputation (src_ip, flag_reason, flagged_by)
        VALUES (%s, %s, %s)
        ON CONFLICT (src_ip) DO UPDATE SET
            flag_reason  = EXCLUDED.flag_reason,
            flagged_by   = EXCLUDED.flagged_by,
            flagged_at   = NOW(),
            unflagged_by = NULL,
            unflagged_at = NULL,
            is_active    = TRUE
    """
    # 1-2. lock + DB write (uncommitted)
    try:
        with db_connection.cursor() as cur:
            cur.execute(lock_sql, (src_ip,))
            row = cur.fetchone()
            was_active = bool(row and row[0])
            cur.execute(upsert_sql, (src_ip, reason, flagged_by))
    except Exception as exc:
        _safe_rollback(db_connection)
        logger.error("[IP_REP] DB write failed for ip=%s — flag NOT applied: %s", src_ip, exc)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

    # 3. Redis
    try:
        redis_client.sadd(_REDIS_FLAGGED_KEY, src_ip)
    except Exception as exc:
        _safe_rollback(db_connection)
        if not was_active:
            _redis_undo("remove", src_ip)   # the SADD may have landed before the error
        raise redis_failure("flag IP", exc) from exc

    # 4. commit; undo Redis if it fails
    try:
        db_connection.commit()
    except Exception as exc:
        _safe_rollback(db_connection)
        if not was_active:
            _redis_undo("remove", src_ip)
        logger.error("[IP_REP] DB commit failed for ip=%s — flag NOT applied: %s", src_ip, exc)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

    logger.info("[IP_REP] Flagged ip=%s reason=%s (db + redis)", src_ip, reason)


def unflag_ip(src_ip: str, db_connection, unflagged_by: str) -> bool:
    """
    Unflag an IP in Postgres AND Redis, or in neither. Commits on success.

    Returns True if unflagged, False if the IP had no active flag
    (nothing changed, the caller returns 404). Raises on infrastructure
    failure with nothing left applied.
    """
    sql = """
        UPDATE ip_reputation
        SET is_active = FALSE, unflagged_by = %s, unflagged_at = NOW()
        WHERE src_ip = %s AND is_active = TRUE
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql, (unflagged_by, src_ip))
            found = cur.rowcount > 0
    except Exception as exc:
        _safe_rollback(db_connection)
        logger.error("[IP_REP] DB unflag failed for ip=%s: %s", src_ip, exc)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

    if not found:
        _safe_rollback(db_connection)
        logger.info("[IP_REP] Unflag ip=%s: no active flag in DB", src_ip)
        return False

    try:
        redis_client.srem(_REDIS_FLAGGED_KEY, src_ip)
    except Exception as exc:
        _safe_rollback(db_connection)
        _redis_undo("add", src_ip)          # the SREM may have landed before the error
        raise redis_failure("unflag IP", exc) from exc

    try:
        db_connection.commit()
    except Exception as exc:
        _safe_rollback(db_connection)
        _redis_undo("add", src_ip)
        logger.error("[IP_REP] DB commit failed for ip=%s — unflag NOT applied: %s", src_ip, exc)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

    logger.info("[IP_REP] Unflagged ip=%s (db + redis)", src_ip)
    return True



def list_flagged_ips(db_connection) -> dict:
    """
    Return the flagged-IP state of both sources plus the drift between them
    (GET /v2/admin/ip/flagged).

    Both reads fail closed: a DB error raises DATABASE_ERROR and a Redis
    error raises REDIS_ERROR (API returns 503). A partial result is never
    returned, because it would make the drift report claim that every IP in
    the other source is unenforced or unrecorded.

    Returns:
      {
        "db":    [{"src_ip", "flag_reason", "flagged_by", "flagged_at"}],
                 — active Postgres rows, newest first.
        "redis": [ip, ...]  — members of ip:flagged, which is what
                 IP_BLOCKLIST_MATCH actually reads at scoring time.
        "drift": {
            "in_db_not_redis": [...],  — recorded but NOT enforced
            "in_redis_not_db": [...],  — enforced but no audit record
        }
      }

    "in_db_not_redis" is the one to watch: IP_BLOCKLIST_MATCH is silently
    not blocking an IP the durable record says is blocked (typically a Redis
    flush/restart without a re-seed).
    """
    sql = """
        SELECT i.src_ip, i.flag_reason, u.email, i.flagged_at
        FROM ip_reputation i
        JOIN portal_users u ON u.id = i.flagged_by
        WHERE i.is_active = TRUE
        ORDER BY i.flagged_at DESC
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall()
    except Exception as exc:
        logger.error("[IP_REP] list_flagged_ips DB read failed: %s", exc)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

    db_rows = [
        {
            "src_ip":      r[0],
            "flag_reason": r[1],
            "flagged_by":  r[2],
            "flagged_at":  r[3].isoformat() if r[3] else None,
        }
        for r in rows
    ]

    try:
        redis_ips = set(redis_client.smembers(_REDIS_FLAGGED_KEY) or [])
    except Exception as exc:
        raise redis_failure("flagged IP list", exc) from exc

    db_ips = {row["src_ip"] for row in db_rows}

    return {
        "db":    db_rows,
        "redis": sorted(redis_ips),
        "drift": {
            "in_db_not_redis": sorted(db_ips - redis_ips),
            "in_redis_not_db": sorted(redis_ips - db_ips),
        },
    }