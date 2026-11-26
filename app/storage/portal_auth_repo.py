"""
storage/portal_auth_repo.py

Database repository for portal authentication. Single home for:

  1. Users            - account persistence and existence checks
  2. Password reset   - forgot/reset password tokens (password_reset_tokens)

Email OTPs are stateless (signed challenge + Redis counters, see
service/portal_auth_service.py) and are not stored in the database.

It is separate from fraud-event and fraud-scoring repositories.

Transaction notes:
  * User functions wrap DB failures in RuntimeError(ErrorCode.DATABASE_ERROR).
  * Password-reset functions take an open connection and do NOT commit;
    the caller owns commit/rollback.
"""

from __future__ import annotations
from typing import Optional
from core.constants import EMAIL_KIND_REGISTRATION_ALERT, EMAIL_STATUS_PENDING
from core.errors import ErrorCode
from core.logger import logger
from psycopg2 import errors as pg_errors
from psycopg2.extras import RealDictCursor

RATE_WINDOW_MINUTES = 60   # rate-limit look-back; also the purge cutoff

# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


def create_user(
    db_connection,
    name: str,
    mobile: str,
    username: str,
    email: str,
    hashed_password: str,
    role: Optional[str],
    status: str,
) -> dict:
    """Create a portal user and return the persisted user fields."""
    sql = """
        INSERT INTO portal_users (name, mobile, username, email, password_hash, role, status,
                           email_kind, email_status, email_queued_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())
        RETURNING id, name, mobile, username, email, role, status, created_at
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql, (
                name, mobile, username, email, hashed_password, role, status,
                EMAIL_KIND_REGISTRATION_ALERT, EMAIL_STATUS_PENDING,
            ))
            row = cur.fetchone()

        return {
            "id": str(row[0]),
            "name": row[1],
            "mobile": row[2],
            "username": row[3],
            "email": row[4],
            "role": row[5],
            "status": row[6],
            "created_at": row[7].isoformat(),
        }

    except pg_errors.UniqueViolation:
        raise
    except Exception as exc:
        logger.exception("create_user failed username=%s", username)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def get_user_by_username(db_connection, username: str) -> Optional[dict]:
    """Return one portal user by username, or None when not found."""
    sql = """
        SELECT id, name, username, password_hash, role, is_active, status, email
        FROM portal_users
        WHERE username = %s
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql, (username,))
            row = cur.fetchone()

        if not row:
            return None

        return {
            "id": str(row[0]),
            "name": row[1],
            "username": row[2],
            "password_hash": row[3],
            "role": row[4],
            "is_active": row[5],
            "status": row[6],
            "email": row[7],
        }

    except Exception as exc:
        logger.exception("get_user_by_username failed username=%s", username)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc



def username_exists(db_connection, username: str) -> bool:
    """Return True when a username already exists."""
    try:
        with db_connection.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM portal_users WHERE username = %s",
                (username,),
            )
            return cur.fetchone() is not None

    except Exception as exc:
        logger.exception(
            "username_exists failed username=%s",
            username,
        )
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def mobile_exists(db_connection, mobile: str) -> bool:
    """Return True when a mobile number already exists."""
    try:
        with db_connection.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM portal_users WHERE mobile = %s",
                (mobile,),
            )
            return cur.fetchone() is not None

    except Exception as exc:
        logger.exception(
            "mobile_exists failed mobile=%s",
            mobile,
        )
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def email_exists(db_connection, email: str) -> bool:
    """Return True when an email address already exists."""
    try:
        with db_connection.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM portal_users WHERE email = %s",
                (email,),
            )
            return cur.fetchone() is not None

    except Exception as exc:
        logger.exception(
            "email_exists failed email=%s",
            email,
        )
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def get_auth_state(db_connection, user_id: str) -> Optional[dict]:
    """
    Minimal per-request lookup used to validate a portal JWT against the DB:
    does the user exist, what is the current role/status, are they active.
    Primary-key lookup, so it is cheap.
    """
    sql = "SELECT id, username, role, status, is_active, email FROM portal_users WHERE id = %s"
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql, (user_id,))
            row = cur.fetchone()

        if not row:
            return None

        return {
            "id": str(row[0]),
            "username": row[1],
            "role": row[2],
            "status": row[3],
            "is_active": row[4],
            "email": row[5],
        }

    except Exception as exc:
        logger.exception("get_auth_state failed user_id=%s", user_id)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def get_superadmin_email(db_connection) -> Optional[str]:
    """Email of the active, approved superadmin (used for new-registration alerts)."""
    sql = """
        SELECT email FROM portal_users
        WHERE role = 'SUPERADMIN' AND status = 'APPROVED' AND is_active
    """
    try:
        with db_connection.cursor() as cur:
            cur.execute(sql)
            row = cur.fetchone()
        return row[0] if row else None
    except Exception as exc:
        logger.exception("get_superadmin_email failed")
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

# ---------------------------------------------------------------------------
# Password reset (password_reset_tokens)
# ---------------------------------------------------------------------------


def find_user_for_reset(db, identifier: str):
    """
    Resolve an email or username to an APPROVED user and lock the row, so
    concurrent forgot-password requests for the same user run one at a time.
    Usernames are restricted to [a-z0-9_], so an '@' means it's an email.
    """
    value = identifier.strip().lower()
    col = "email" if "@" in value else "username"   # fixed strings, never user input
    sql = (
        "SELECT id, name, email, is_active FROM portal_users "
        f"WHERE {col} = %s AND status = 'APPROVED' FOR UPDATE"
    )

    with db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(sql, (value,))
        row = cur.fetchone()
    if row:
        row["id"] = str(row["id"])
    return row


def count_recent_tokens(db, user_id: str, window_minutes: int = RATE_WINDOW_MINUTES) -> int:
    """Count reset tokens issued to the user within the window."""
    with db.cursor() as cur:
        cur.execute(
            """
            SELECT count(*) FROM password_reset_tokens
            WHERE user_id = %s
              AND created_at > now() - make_interval(mins => %s)
            """,
            (user_id, window_minutes),
        )
        return cur.fetchone()[0]

def invalidate_active_tokens(db, user_id: str) -> None:
    """Mark every unused token for this user as consumed."""
    with db.cursor() as cur:
        cur.execute(
            """
            UPDATE password_reset_tokens
               SET consumed_at = now()
             WHERE user_id = %s AND consumed_at IS NULL
            """,
            (user_id,),
        )


def create_reset_token(db, user_id: str, token_hash: str, valid_minutes: int) -> None:
    """Insert a new reset token that expires in valid_minutes."""
    with db.cursor() as cur:
        cur.execute(
            """
            INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
            VALUES (%s, %s, now() + make_interval(mins => %s))
            """,
            (user_id, token_hash, valid_minutes),
        )


def consume_reset_token(db, token_hash: str):
    """
    Atomically mark a valid token as used. Returns user_id (str) or None.
    Two concurrent requests with the same token cannot both succeed.
    """
    with db.cursor() as cur:
        cur.execute(
            """
            UPDATE password_reset_tokens
               SET consumed_at = now()
             WHERE token_hash = %s
               AND consumed_at IS NULL
               AND expires_at > now()
         RETURNING user_id
            """,
            (token_hash,),
        )
        row = cur.fetchone()
    return str(row[0]) if row else None


def update_user_password(db, user_id: str, hashed_password: str):
    """Set the new password for an active, approved user. Returns (name, email) or None."""
    with db.cursor() as cur:
        cur.execute(
            """
            UPDATE portal_users
               SET password_hash = %s
             WHERE id = %s AND is_active AND status = 'APPROVED'
         RETURNING name, email
            """,
            (hashed_password, user_id),
        )
        return cur.fetchone()


def delete_expired_tokens(db) -> int:
    """Startup housekeeping: remove tokens expired more than a day ago."""
    with db.cursor() as cur:
        cur.execute(
            "DELETE FROM password_reset_tokens WHERE expires_at < now() - interval '1 day'"
        )
        return cur.rowcount


def delete_user_tokens(db, user_id: str, older_than_mins: int = 0) -> None:
    """Delete this user's tokens older than N minutes (0 = every existing token)."""
    with db.cursor() as cur:
        cur.execute(
            """
            DELETE FROM password_reset_tokens
             WHERE user_id = %s
               AND created_at < now() - make_interval(mins => %s)
            """,
            (user_id, older_than_mins),
        )


def lock_user_for_token(db, token_hash: str):
    """
    Lock the user row that owns this token. Returns user_id (str) or None.
    Locks only the user, never the token row, so lock order is always
    user -> tokens (same as issue_reset_token), which rules out deadlocks.
    """
    with db.cursor() as cur:
        cur.execute(
            """
            SELECT u.id
              FROM portal_users u
              JOIN password_reset_tokens t ON t.user_id = u.id
             WHERE t.token_hash = %s
               FOR UPDATE OF u
            """,
            (token_hash,),
        )
        row = cur.fetchone()
    return str(row[0]) if row else None