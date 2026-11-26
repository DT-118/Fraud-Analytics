"""
Service layer for portal user administration.

Business rules for approving/rejecting registrations and managing roles.
Never commits; the caller owns the transaction.

Users are addressed by E-MAIL (unique, lower-cased). Internally the row is still
updated by its UUID primary key, so the reviewed_by foreign key is unchanged.

Rules:
  - the SUPERADMIN account can never be approved, rejected, re-roled or
    deactivated through this layer
  - only ADMIN / REVIEWER can be granted (core.constants.ASSIGNABLE_ROLES)
  - PENDING or REJECTED users can be approved; only PENDING can be rejected
  - role changes and activate/deactivate apply to APPROVED users only
  - approve/reject mark the matching account e-mail as owed (portal_users.email_*);
    sending it is done by service/email_dispatcher.py after the commit
"""

from __future__ import annotations

from typing import Optional

from core.constants import (
    ASSIGNABLE_ROLES,
    EMAIL_STATUSES,
    PORTAL_ROLES,
    ROLE_SUPERADMIN,
    STATUS_APPROVED,
    STATUS_PENDING,
    STATUS_REJECTED,
)
from storage import user_admin_repo as repo

PORTAL_STATUSES = frozenset({STATUS_PENDING, STATUS_APPROVED, STATUS_REJECTED})


class UserAdminError(Exception):
    """Base class for expected, caller-facing failures."""


class InvalidRoleError(UserAdminError):
    pass


class UserNotFoundError(UserAdminError):
    pass


class ProtectedUserError(UserAdminError):
    pass


class InvalidStateError(UserAdminError):
    pass


def _assignable_role(role: str) -> str:
    normalized = (role or "").strip().upper()
    if normalized not in ASSIGNABLE_ROLES:
        raise InvalidRoleError(
            f"Invalid role '{role}'. Must be one of {sorted(ASSIGNABLE_ROLES)}"
        )
    return normalized


def _lock_target(db_connection, target_email: str) -> dict:
    target = repo.lock_user_by_email(db_connection, target_email)
    if target is None:
        raise UserNotFoundError("User not found")
    if target["role"] == ROLE_SUPERADMIN:
        raise ProtectedUserError("The superadmin account cannot be modified")
    return target


def list_users(
    db_connection,
    *,
    role: Optional[str] = None,
    status: Optional[str] = None,
    is_active: Optional[bool] = None,
    search: Optional[str] = None,
    email_status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> dict:
    role_filter = None
    if role:
        role_filter = role.strip().upper()
        if role_filter not in PORTAL_ROLES:
            raise InvalidRoleError(f"Invalid role '{role}'. Must be one of {sorted(PORTAL_ROLES)}")

    status_filter = None
    if status:
        status_filter = status.strip().upper()
        if status_filter not in PORTAL_STATUSES:
            raise InvalidStateError(
                f"Invalid status '{status}'. Must be one of {sorted(PORTAL_STATUSES)}"
            )

    email_status_filter = None
    if email_status:
        email_status_filter = email_status.strip().upper()
        if email_status_filter not in EMAIL_STATUSES:
            raise InvalidStateError(
                f"Invalid email_status '{email_status}'. Must be one of {sorted(EMAIL_STATUSES)}"
            )

    search_term = search.strip() if search else None
    users, total = repo.list_users(
        db_connection,
        role=role_filter,
        status=status_filter,
        is_active=is_active,
        search=search_term or None,
        email_status=email_status_filter,
        limit=limit,
        offset=offset,
    )
    return {"total": total, "limit": limit, "offset": offset, "users": users}


def get_user(db_connection, email: str) -> dict:
    user = repo.get_user_by_email(db_connection, email)
    if user is None or user["role"] == ROLE_SUPERADMIN:
        raise UserNotFoundError("User not found")
    return user


def get_stats(db_connection) -> dict:
    """Counts for the user-management dashboard; every known bucket is present (0 if empty)."""
    raw = repo.fetch_user_stats(db_connection)
    by_status = {s: raw["by_status"].get(s, 0) for s in sorted(PORTAL_STATUSES)}
    by_role = {r: raw["by_role"].get(r, 0) for r in sorted(ASSIGNABLE_ROLES)}
    email_delivery = {s: raw["by_email_status"].get(s, 0) for s in sorted(EMAIL_STATUSES)}
    return {
        "total_users": raw["total"],
        "by_status": by_status,
        "by_role": by_role,
        "approved_active": raw["by_active"].get(True, 0),
        "approved_inactive": raw["by_active"].get(False, 0),
        "pending_approvals": by_status[STATUS_PENDING],
        "oldest_pending_at": raw["oldest_pending_at"],
        "registered_last_7_days": raw["registered_last_7_days"],
        "email_delivery": email_delivery,
        "emails_needing_attention": email_delivery.get("FAILED", 0),
    }


def approve_user(db_connection, *, target_email: str, role: str, reviewer_id: str) -> dict:
    new_role = _assignable_role(role)
    target = _lock_target(db_connection, target_email)
    if target["status"] == STATUS_APPROVED:
        raise InvalidStateError("User is already approved; use the role endpoint to change the role")
    return repo.approve_user(db_connection, target["id"], new_role, reviewer_id)


def reject_user(
    db_connection, *, target_email: str, reviewer_id: str, reason: Optional[str] = None
) -> dict:
    target = _lock_target(db_connection, target_email)
    if target["status"] != STATUS_PENDING:
        raise InvalidStateError(
            "Only pending registrations can be rejected; deactivate an approved user instead"
        )
    clean_reason = (reason or "").strip() or None
    return repo.reject_user(db_connection, target["id"], reviewer_id, clean_reason)


def change_user_role(db_connection, *, target_email: str, new_role: str) -> dict:
    role = _assignable_role(new_role)
    target = _lock_target(db_connection, target_email)
    if target["status"] != STATUS_APPROVED:
        raise InvalidStateError("Only approved users have a role that can be changed")
    previous_role = target["role"]
    if previous_role == role:
        return {"changed": False, "previous_role": previous_role, "user": target}
    updated = repo.update_user_role(db_connection, target["id"], role)
    return {"changed": True, "previous_role": previous_role, "user": updated}


def set_active(db_connection, *, target_email: str, active: bool) -> dict:
    target = _lock_target(db_connection, target_email)
    if target["status"] != STATUS_APPROVED:
        raise InvalidStateError("Only approved users can be activated or deactivated")
    if target["is_active"] == active:
        return {"changed": False, "user": target}
    updated = repo.set_user_active(db_connection, target["id"], active)
    return {"changed": True, "user": updated}


def resend_email(db_connection, *, target_email: str) -> dict:
    """
    Reset the user's latest account e-mail to PENDING (0 attempts) so it can be
    sent again. The caller commits, then queues email_dispatcher.send_user_email.
    """
    target = _lock_target(db_connection, target_email)
    if target["email_delivery"] is None:
        raise InvalidStateError("No account e-mail has been queued for this user")
    return repo.reset_email_for_resend(db_connection, target["id"])