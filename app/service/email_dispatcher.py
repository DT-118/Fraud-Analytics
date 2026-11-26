"""
service/email_dispatcher.py

Sends the three account e-mails whose state lives on the portal_users table:

    REGISTRATION_ALERT  -> active superadmin   (a new registration is waiting)
    APPROVED            -> the user
    REJECTED            -> the user (with rejection_reason)

Triggers (all end up in the same delivery code):
    1. Right after the API commits   -> send_user_email(user_id, kind)  (background task)
    2. Periodic retry sweep          -> run_email_sweep() via email_retry_loop()
    3. Manual resend by superadmin   -> API resets the row, then send_user_email()

Delivery rules:
    - A row is CLAIMED first (attempts + 1, email_queued_at = now) in one atomic
      UPDATE, so two workers or a sweep and a resend cannot send the same e-mail.
    - No DB connection is held while talking to SMTP.
    - The result (SENT / FAILED / SKIPPED) is written WHERE id AND email_kind match,
      so a late result can never overwrite the status of a newer e-mail.
    - Nothing here raises: it runs in background tasks and a loop.
    - Delivery is at-least-once. A crash between the SMTP send and recording SENT
      can cause one duplicate on the next sweep; that is preferred over a lost mail.

Config (env, all optional):
    EMAIL_SWEEP_ENABLED           default true   run the retry loop in this process
    EMAIL_RETRY_INTERVAL_SECONDS  default 60     pause between sweeps
    EMAIL_MAX_ATTEMPTS            default 5      automatic attempts per e-mail
    EMAIL_STALE_AFTER_SECONDS     default 120    a row must be this old to be swept
    EMAIL_SWEEP_BATCH_SIZE        default 50     rows claimed per sweep
    EMAIL_ERROR_MAX_LEN           default 150    stored error text length (max 150)
"""

from __future__ import annotations

import asyncio
import os

from core.constants import (
    EMAIL_KIND_APPROVED,
    EMAIL_KIND_REGISTRATION_ALERT,
    EMAIL_KIND_REJECTED,
    EMAIL_STATUS_FAILED,
    EMAIL_STATUS_SENT,
    EMAIL_STATUS_SKIPPED,
    STATUS_PENDING,
)
from core.email_sender import (
    send_new_registration_email,
    send_registration_approved_email,
    send_registration_rejected_email,
)
from core.logger import logger
from service.portal_auth_service import FRONTEND_URL
from storage import user_admin_repo as repo
from storage.db import get_db_connection, release_db_connection
from storage.portal_auth_repo import get_superadmin_email


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def _int_env(name: str, default: int, minimum: int = 1, maximum: int | None = None) -> int:
    raw = os.getenv(name, str(default))
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer; got {raw!r}") from exc
    if value < minimum or (maximum is not None and value > maximum):
        bound = f">= {minimum}" if maximum is None else f"between {minimum} and {maximum}"
        raise RuntimeError(f"{name} must be {bound}; got {value}")
    return value


def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


EMAIL_SWEEP_ENABLED          = _bool_env("EMAIL_SWEEP_ENABLED", True)
EMAIL_RETRY_INTERVAL_SECONDS = _int_env("EMAIL_RETRY_INTERVAL_SECONDS", 60)
EMAIL_MAX_ATTEMPTS           = _int_env("EMAIL_MAX_ATTEMPTS", 5)
EMAIL_STALE_AFTER_SECONDS    = _int_env("EMAIL_STALE_AFTER_SECONDS", 120)
EMAIL_SWEEP_BATCH_SIZE       = _int_env("EMAIL_SWEEP_BATCH_SIZE", 50)
EMAIL_ERROR_MAX_LEN          = _int_env("EMAIL_ERROR_MAX_LEN", 150, maximum=150)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run(fn, *, commit: bool = True):
    """Run fn(db) on a pooled connection; commit (or roll back) and release."""
    db = get_db_connection()
    try:
        result = fn(db)
        if commit:
            db.commit()
        return result
    except Exception:
        db.rollback()
        raise
    finally:
        release_db_connection(db)


def _short_error(exc: Exception) -> str:
    return f"{type(exc).__name__}: {exc}"[:EMAIL_ERROR_MAX_LEN]


def _deliver(row: dict) -> tuple[str, str | None]:
    """Build and send one claimed e-mail. Returns (status, error). Never raises."""
    kind = row["kind"]
    try:
        if kind == EMAIL_KIND_REGISTRATION_ALERT:
            # The alert is moot once the user has been decided.
            if row["status"] != STATUS_PENDING:
                return EMAIL_STATUS_SKIPPED, None
            to_email = _run(get_superadmin_email, commit=False)
            if not to_email:
                return EMAIL_STATUS_FAILED, "No active superadmin to notify"
            send_new_registration_email(
                to_email, row["name"], row["username"], row["email"], FRONTEND_URL
            )

        elif kind == EMAIL_KIND_APPROVED:
            send_registration_approved_email(
                row["email"], row["name"], row["role"], FRONTEND_URL
            )

        elif kind == EMAIL_KIND_REJECTED:
            send_registration_rejected_email(
                row["email"], row["name"], row["rejection_reason"]
            )

        else:
            return EMAIL_STATUS_FAILED, f"Unknown email kind {kind!r}"

        return EMAIL_STATUS_SENT, None

    except Exception as exc:
        logger.exception(
            "[EMAIL] send failed user_id=%s kind=%s attempt=%s",
            row["id"], kind, row["attempts"],
        )
        return EMAIL_STATUS_FAILED, _short_error(exc)


def _finish(row: dict) -> None:
    """Deliver a claimed row and record the outcome."""
    status, error = _deliver(row)
    try:
        applied = _run(
            lambda db: repo.mark_email_result(db, row["id"], row["kind"], status, error)
        )
    except Exception:
        # Row keeps its claimed timestamp; the sweep will retry it (at-least-once).
        logger.exception(
            "[EMAIL] could not record result user_id=%s kind=%s status=%s",
            row["id"], row["kind"], status,
        )
        return

    logger.info(
        "[EMAIL] user_id=%s kind=%s attempt=%s -> %s%s",
        row["id"], row["kind"], row["attempts"], status,
        "" if applied else " (row moved on, result ignored)",
    )


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------

def send_user_email(user_id: str, kind: str) -> None:
    """Claim and send one e-mail now. Safe as a FastAPI background task."""
    try:
        row = _run(lambda db: repo.claim_email(db, user_id, kind))
        if row is None:
            logger.info(
                "[EMAIL] nothing to send user_id=%s kind=%s (already handled or replaced)",
                user_id, kind,
            )
            return
        _finish(row)
    except Exception:
        logger.exception("[EMAIL] dispatcher failed user_id=%s kind=%s", user_id, kind)


def run_email_sweep() -> int:
    """Claim a batch of due e-mails and send them. Returns how many were attempted."""
    try:
        rows = _run(
            lambda db: repo.claim_due_emails(
                db,
                max_attempts=EMAIL_MAX_ATTEMPTS,
                stale_seconds=EMAIL_STALE_AFTER_SECONDS,
                limit=EMAIL_SWEEP_BATCH_SIZE,
            )
        )
    except Exception:
        logger.exception("[EMAIL] sweep could not claim rows")
        return 0

    for row in rows:
        _finish(row)

    if rows:
        logger.info("[EMAIL] sweep attempted %d e-mail(s)", len(rows))
    return len(rows)


async def email_retry_loop(stop: asyncio.Event) -> None:
    """Run the sweep every EMAIL_RETRY_INTERVAL_SECONDS until `stop` is set."""
    logger.info(
        "[EMAIL] retry loop started interval=%ss max_attempts=%s stale_after=%ss batch=%s",
        EMAIL_RETRY_INTERVAL_SECONDS, EMAIL_MAX_ATTEMPTS,
        EMAIL_STALE_AFTER_SECONDS, EMAIL_SWEEP_BATCH_SIZE,
    )
    while not stop.is_set():
        try:
            await asyncio.to_thread(run_email_sweep)   # SMTP blocks, keep it off the loop
        except Exception:
            logger.exception("[EMAIL] sweep crashed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=EMAIL_RETRY_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            pass
    logger.info("[EMAIL] retry loop stopped")