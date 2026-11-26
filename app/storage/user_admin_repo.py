"""
Database repository for portal user administration.

Never returns the password hash and never commits; the caller owns the
transaction.

Users are TARGETED by e-mail at the API layer (lock_user_by_email /
get_user_by_email); internally rows are still keyed by UUID (primary key and
the reviewed_by foreign key stay as they are). `reviewed_by` in every returned
user dict is the REVIEWER'S E-MAIL, resolved with a LEFT JOIN.

Also holds the e-mail delivery state functions (portal_users.email_* columns) used by
service/email_dispatcher.py.
"""

from __future__ import annotations

from typing import Optional

from core.constants import (
    EMAIL_KIND_APPROVED,
    EMAIL_KIND_REJECTED,
    EMAIL_STATUS_FAILED,
    EMAIL_STATUS_PENDING,
    EMAIL_STATUS_SENT,
    ROLE_SUPERADMIN
)
from core.errors import ErrorCode
from core.logger import logger

_USER_COLUMNS = (
    "u.id, u.name, u.mobile, u.username, u.email, u.role, u.status, u.is_active, "
    "r.email, u.reviewed_at, u.created_at, "
    "u.rejection_reason, u.email_kind, u.email_status, u.email_attempts, "
    "u.email_error, u.email_queued_at, u.email_sent_at"
)
_USER_FROM = "FROM portal_users u LEFT JOIN portal_users r ON r.id = u.reviewed_by"

_CLAIM_COLUMNS = (
    "id, email_kind, name, username, email, role, status, "
    "rejection_reason, email_attempts"
)

_EMAIL_OWED_SET = (
    "email_kind = %s, email_status = %s, email_attempts = 0, "
    "email_error = NULL, email_queued_at = NOW(), email_sent_at = NULL"
)


def _iso(value) -> Optional[str]:
    return value.isoformat() if value else None


def _row_to_user(row) -> dict:
    return {
        "id": str(row[0]),
        "name": row[1],
        "mobile": row[2],
        "username": row[3],
        "email": row[4],
        "role": row[5],
        "status": row[6],
        "is_active": row[7],
        "reviewed_by": row[8],            
        "reviewed_at": _iso(row[9]),
        "created_at": row[10].isoformat(),
        "rejection_reason": row[11],
        "email_delivery": (
            {
                "kind": row[12],
                "status": row[13],
                "attempts": row[14],
                "error": row[15],
                "queued_at": _iso(row[16]),
                "sent_at": _iso(row[17]),
            }
            if row[12]
            else None
        ),
    }


def _row_to_claim(row) -> dict:
    return {
        "id": str(row[0]),
        "kind": row[1],
        "name": row[2],
        "username": row[3],
        "email": row[4],
        "role": row[5],
        "status": row[6],
        "rejection_reason": row[7],
        "attempts": row[8],
    }


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _fetch_one(db_connection, sql: str, params: tuple, what: str) -> Optional[dict]:
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
        return _row_to_user(row) if row else None
    except Exception as exc:
        logger.exception("%s failed", what)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def _update_user(db_connection, sql: str, params: tuple, what: str) -> Optional[dict]:
    """
    Run an UPDATE ... RETURNING id, then re-read the row with the reviewer join
    (RETURNING cannot join). Same transaction, so it sees its own write.
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql, params)
            row = cur.fetchone()
    except Exception as exc:
        logger.exception("%s failed", what)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc
    if not row:
        return None
    return get_user_by_id(db_connection, str(row[0]))


def list_users(
    db_connection,
    role: Optional[str],
    status: Optional[str],
    is_active: Optional[bool],
    search: Optional[str],
    limit: int,
    offset: int,
    email_status: Optional[str] = None,
) -> tuple[list[dict], int]:
    conditions: list[str] = ["u.role IS DISTINCT FROM %s"]
    params: list = [ROLE_SUPERADMIN]
    if role is not None:
        conditions.append("u.role = %s")
        params.append(role)
    if status is not None:
        conditions.append("u.status = %s")
        params.append(status)
    if is_active is not None:
        conditions.append("u.is_active = %s")
        params.append(is_active)
    if email_status is not None:
        conditions.append("u.email_status = %s")
        params.append(email_status)
    if search:
        pattern = f"%{_escape_like(search)}%"
        conditions.append("(u.username ILIKE %s OR u.name ILIKE %s OR u.email ILIKE %s)")
        params.extend([pattern, pattern, pattern])

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    count_sql = f"SELECT COUNT(*) FROM portal_users u {where}"
    list_sql = (
        f"SELECT {_USER_COLUMNS} {_USER_FROM} {where} "
        "ORDER BY u.created_at DESC, u.id LIMIT %s OFFSET %s"
    )

    try:
        with db_connection.cursor() as cur:
            cur.execute(count_sql, params)
            total = cur.fetchone()[0]
            cur.execute(list_sql, params + [limit, offset])
            rows = cur.fetchall()
        return [_row_to_user(r) for r in rows], total
    except Exception as exc:
        logger.exception("list_users failed")
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def get_user_by_id(db_connection, user_id: str) -> Optional[dict]:
    return _fetch_one(
        db_connection,
        f"SELECT {_USER_COLUMNS} {_USER_FROM} WHERE u.id = %s",
        (user_id,),
        "get_user_by_id",
    )


def get_user_by_email(db_connection, email: str) -> Optional[dict]:
    return _fetch_one(
        db_connection,
        f"SELECT {_USER_COLUMNS} {_USER_FROM} WHERE u.email = %s",
        (email,),
        "get_user_by_email",
    )


def lock_user_by_email(db_connection, email: str) -> Optional[dict]:
    """Read one user by e-mail and lock that row until the transaction ends."""
    # FOR UPDATE OF u: the reviewer row on the nullable side of the join is not locked.
    return _fetch_one(
        db_connection,
        f"SELECT {_USER_COLUMNS} {_USER_FROM} WHERE u.email = %s FOR UPDATE OF u",
        (email,),
        "lock_user_by_email",
    )


def approve_user(db_connection, user_id: str, role: str, reviewer_id: str) -> dict:
    """Approve and mark the APPROVED e-mail as owed, in the same statement."""
    return _update_user(
        db_connection,
        f"""
        UPDATE portal_users
           SET status = 'APPROVED', role = %s, is_active = TRUE,
               reviewed_by = %s, reviewed_at = NOW(),
               rejection_reason = NULL,
               {_EMAIL_OWED_SET}
         WHERE id = %s
     RETURNING id
        """,
        (role, reviewer_id, EMAIL_KIND_APPROVED, EMAIL_STATUS_PENDING, user_id),
        "approve_user",
    )


def reject_user(
    db_connection, user_id: str, reviewer_id: str, reason: Optional[str] = None
) -> dict:
    """Reject, keep the reason, and mark the REJECTED e-mail as owed."""
    return _update_user(
        db_connection,
        f"""
        UPDATE portal_users
           SET status = 'REJECTED', role = NULL, is_active = FALSE,
               reviewed_by = %s, reviewed_at = NOW(),
               rejection_reason = %s,
               {_EMAIL_OWED_SET}
         WHERE id = %s
     RETURNING id
        """,
        (reviewer_id, reason, EMAIL_KIND_REJECTED, EMAIL_STATUS_PENDING, user_id),
        "reject_user",
    )


def update_user_role(db_connection, user_id: str, role: str) -> dict:
    return _update_user(
        db_connection,
        "UPDATE portal_users SET role = %s WHERE id = %s RETURNING id",
        (role, user_id),
        "update_user_role",
    )


def set_user_active(db_connection, user_id: str, active: bool) -> dict:
    return _update_user(
        db_connection,
        "UPDATE portal_users SET is_active = %s WHERE id = %s RETURNING id",
        (active, user_id),
        "set_user_active",
    )


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------
def fetch_user_stats(db_connection) -> dict:
    """Raw aggregates for the user-management dashboard."""
    NOT_SUPER = "role IS DISTINCT FROM %s"
    p = (ROLE_SUPERADMIN,)
    try:
        with db_connection.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM portal_users WHERE {NOT_SUPER}", p)
            total = cur.fetchone()[0]

            cur.execute(
                f"SELECT status, COUNT(*) FROM portal_users WHERE {NOT_SUPER} GROUP BY status", p
            )
            by_status = {r[0]: r[1] for r in cur.fetchall()}

            cur.execute(
                f"SELECT role, COUNT(*) FROM portal_users "
                f"WHERE role IS NOT NULL AND {NOT_SUPER} GROUP BY role", p
            )
            by_role = {r[0]: r[1] for r in cur.fetchall()}

            cur.execute(
                f"SELECT is_active, COUNT(*) FROM portal_users "
                f"WHERE status = 'APPROVED' AND {NOT_SUPER} GROUP BY is_active", p
            )
            by_active = {bool(r[0]): r[1] for r in cur.fetchall()}

            cur.execute(
                f"SELECT email_status, COUNT(*) FROM portal_users "
                f"WHERE email_status IS NOT NULL AND {NOT_SUPER} GROUP BY email_status", p
            )
            by_email_status = {r[0]: r[1] for r in cur.fetchall()}

            cur.execute(
                f"SELECT COUNT(*) FROM portal_users "
                f"WHERE created_at > NOW() - INTERVAL '7 days' AND {NOT_SUPER}", p
            )
            registered_last_7_days = cur.fetchone()[0]

            cur.execute(
                f"SELECT MIN(created_at) FROM portal_users WHERE status = 'PENDING' AND {NOT_SUPER}", p
            )
            oldest_pending = cur.fetchone()[0]

        return {
            "total": total,
            "by_status": by_status,
            "by_role": by_role,
            "by_active": by_active,
            "by_email_status": by_email_status,
            "registered_last_7_days": registered_last_7_days,
            "oldest_pending_at": _iso(oldest_pending),
        }
    except Exception as exc:
        logger.exception("fetch_user_stats failed")
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

# ---------------------------------------------------------------------------
# E-mail delivery state
# ---------------------------------------------------------------------------

def reset_email_for_resend(db_connection, user_id: str) -> Optional[dict]:
    """
    Put the user's current e-mail back to PENDING with 0 attempts.
    Returns the user, or None when no e-mail has ever been owed to them.
    """
    return _update_user(
        db_connection,
        """
        UPDATE portal_users
           SET email_status = %s, email_attempts = 0, email_error = NULL,
               email_queued_at = NOW(), email_sent_at = NULL
         WHERE id = %s AND email_kind IS NOT NULL
     RETURNING id
        """,
        (EMAIL_STATUS_PENDING, user_id),
        "reset_email_for_resend",
    )


def claim_email(db_connection, user_id: str, kind: str) -> Optional[dict]:
    """
    Atomically claim one e-mail for sending (attempts + 1, queued_at = now).
    Returns the data needed to build it, or None if the row is not PENDING/FAILED
    for this kind any more (already sent, replaced by a newer e-mail, or not found).
    """
    sql = f"""
        UPDATE portal_users
           SET email_attempts = email_attempts + 1, email_queued_at = NOW()
         WHERE id = %s AND email_kind = %s AND email_status IN (%s, %s)
     RETURNING {_CLAIM_COLUMNS}
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql, (user_id, kind, EMAIL_STATUS_PENDING, EMAIL_STATUS_FAILED))
            row = cur.fetchone()
        return _row_to_claim(row) if row else None
    except Exception as exc:
        logger.exception("claim_email failed user_id=%s", user_id)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def claim_due_emails(
    db_connection, max_attempts: int, stale_seconds: int, limit: int
) -> list[dict]:
    """
    Claim up to `limit` e-mails that are PENDING/FAILED, under the attempt cap and
    not touched for `stale_seconds`. FOR UPDATE SKIP LOCKED plus the same UPDATE
    that bumps email_queued_at means concurrent workers never claim the same row.
    """
    sql = f"""
        UPDATE portal_users
           SET email_attempts = email_attempts + 1, email_queued_at = NOW()
         WHERE id IN (
               SELECT id FROM portal_users
                WHERE email_status IN (%s, %s)
                  AND email_attempts < %s
                  AND email_queued_at < NOW() - (%s * INTERVAL '1 second')
                ORDER BY email_queued_at
                LIMIT %s
                  FOR UPDATE SKIP LOCKED
         )
     RETURNING {_CLAIM_COLUMNS}
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(
                sql,
                (EMAIL_STATUS_PENDING, EMAIL_STATUS_FAILED,
                 max_attempts, stale_seconds, limit),
            )
            rows = cur.fetchall()
        return [_row_to_claim(r) for r in rows]
    except Exception as exc:
        logger.exception("claim_due_emails failed")
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def mark_email_result(
    db_connection, user_id: str, kind: str, status: str, error: Optional[str]
) -> bool:
    """
    Record SENT / FAILED / SKIPPED. Matches on email_kind so a late result for an
    old e-mail cannot overwrite a newer one. Returns False if nothing matched.
    """
    sql = """
        UPDATE portal_users
           SET email_status  = %s,
               email_error   = %s,
               email_sent_at = CASE WHEN %s = %s THEN NOW() ELSE email_sent_at END
         WHERE id = %s AND email_kind = %s
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(
                sql, (status, error, status, EMAIL_STATUS_SENT, user_id, kind)
            )
            return cur.rowcount == 1
    except Exception as exc:
        logger.exception("mark_email_result failed user_id=%s", user_id)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc