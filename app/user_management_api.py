"""
user_management_api.py

Superadmin-only user management. Authentication is the Bearer JWT from
POST /auth/login (validated against the DB on every request).

Users are addressed by their E-MAIL, not the internal UUID:

  GET    /v2/admin/users                          list (?status=PENDING for the approval queue,
                                                   ?email_status=FAILED for undelivered e-mails,
                                                   ?role, ?is_active, ?search, ?limit, ?offset)
  GET    /v2/admin/users/stats                    counts for the management dashboard
  GET    /v2/admin/users/{email}
  POST   /v2/admin/users/{email}/approve          {"role": "ADMIN" | "REVIEWER"}
  POST   /v2/admin/users/{email}/reject           {"reason": "optional"}
  PUT    /v2/admin/users/{email}/role             {"role": "ADMIN" | "REVIEWER"}
  POST   /v2/admin/users/{email}/activate
  POST   /v2/admin/users/{email}/deactivate
  POST   /v2/admin/users/{email}/resend-email

`reviewed_by` in every user object is the reviewing superadmin's e-mail.

Role changes and deactivation take effect on the user's very next request.

Approve / reject commit first and queue the account e-mail as a background task.
The response never waits for SMTP: each user carries `email_delivery`
({kind, status, attempts, error, queued_at, sent_at}) so the UI can show the state.

NOTE: an e-mail in a URL path ends up in proxy / access logs. If that matters,
move it into the request body.
"""

import re
from typing import Optional
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from psycopg2 import errors as pg_errors
from core.constants import EMAIL_KIND_APPROVED, EMAIL_KIND_REJECTED, ROLE_SUPERADMIN
from core.logger import logger
from core.errors import ErrorCode
from portal_auth_api import rate_limit_portal_user, require_roles
from service import user_admin_service as user_admin
from service.email_dispatcher import send_user_email
from storage.db import get_db_connection, release_db_connection

# One shared callable, so FastAPI resolves it once per request (one DB lookup)
_require_superadmin = require_roles(ROLE_SUPERADMIN)

router = APIRouter(
    prefix="/v2/admin/users",
    tags=["User Management"],
    dependencies=[Depends(_require_superadmin), Depends(rate_limit_portal_user)],
)

_ERROR_STATUS = {
    user_admin.InvalidRoleError:   status.HTTP_400_BAD_REQUEST,
    user_admin.UserNotFoundError:  status.HTTP_404_NOT_FOUND,
    user_admin.ProtectedUserError: status.HTTP_403_FORBIDDEN,
    user_admin.InvalidStateError:  status.HTTP_409_CONFLICT,
}

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _email(value: str) -> str:
    """Normalize the e-mail taken from the URL (same rules as registration)."""
    v = (value or "").strip().lower()
    if len(v) > 254 or not _EMAIL_RE.match(v):
        raise HTTPException(status_code=400, detail="Invalid email address")
    return v


def _http_error(exc: user_admin.UserAdminError) -> HTTPException:
    return HTTPException(
        status_code=_ERROR_STATUS.get(type(exc), status.HTTP_400_BAD_REQUEST),
        detail=str(exc),
    )


def _execute(fn, *, commit: bool):
    """Run fn(db) on a pooled connection, mapping service errors to HTTP errors."""
    db = get_db_connection()
    try:
        result = fn(db)
        if commit:
            db.commit()
        return result
    except user_admin.UserAdminError as exc:
        db.rollback()
        raise _http_error(exc) from exc
    except (pg_errors.QueryCanceled, pg_errors.LockNotAvailable) as exc:
        db.rollback()
        logger.exception("[USER_ADMIN] database timeout (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Database query timed out") from exc
    except RuntimeError as exc:
        db.rollback()
        if exc.args and exc.args[0] in (ErrorCode.DATABASE_ERROR, ErrorCode.REDIS_ERROR):
            raise                      # api.py runtime_error_handler -> 503 + FE code
        logger.error("[USER_ADMIN] runtime failure: %s", exc)
        raise HTTPException(status_code=500, detail="User operation failed") from exc
    except Exception as exc:
        db.rollback()
        logger.exception("[USER_ADMIN] unexpected failure")
        raise HTTPException(status_code=500, detail="User operation failed") from exc
    finally:
        release_db_connection(db)


class ApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str


class RejectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: Optional[str] = Field(None, max_length=150)


class RoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: str


@router.get("", status_code=status.HTTP_200_OK)
def list_portal_users(
    role: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    email_status: Optional[str] = Query(None, description="PENDING|SENT|FAILED|SKIPPED"),
    is_active: Optional[bool] = None,
    search: Optional[str] = Query(None, max_length=100),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    return _execute(
        lambda db: user_admin.list_users(
            db, role=role, status=status_filter, is_active=is_active,
            search=search, email_status=email_status, limit=limit, offset=offset,
        ),
        commit=False,
    )


# Must stay ABOVE "/{email}" so "stats" is never read as an e-mail.
@router.get("/stats", status_code=status.HTTP_200_OK)
def get_portal_user_stats():
    """
    Counts for the role-management dashboard: users by status and role,
    pending approvals (+ oldest waiting), active/inactive approved users,
    registrations in the last 7 days and account e-mail delivery state.
    """
    return {"stats": _execute(user_admin.get_stats, commit=False)}


@router.get("/{email}", status_code=status.HTTP_200_OK)
def get_portal_user(email: str):
    target = _email(email)
    return {"user": _execute(lambda db: user_admin.get_user(db, target), commit=False)}


@router.post("/{email}/approve", status_code=status.HTTP_200_OK)
def approve_portal_user(
    email: str,
    body: ApproveRequest,
    background_tasks: BackgroundTasks,
    actor: dict = Depends(_require_superadmin),
):
    target = _email(email)
    user = _execute(
        lambda db: user_admin.approve_user(
            db, target_email=target, role=body.role, reviewer_id=actor["sub"]
        ),
        commit=True,
    )
    logger.warning("[USER_ADMIN] %s approved %s as %s", actor["email"], user["email"], user["role"])

    # The approval and its PENDING e-mail row are already committed.
    background_tasks.add_task(send_user_email, user["id"], EMAIL_KIND_APPROVED)
    return {"status": "approved", "user": user}


@router.post("/{email}/reject", status_code=status.HTTP_200_OK)
def reject_portal_user(
    email: str,
    background_tasks: BackgroundTasks,
    body: RejectRequest = RejectRequest(),
    actor: dict = Depends(_require_superadmin),
):
    target = _email(email)
    user = _execute(
        lambda db: user_admin.reject_user(
            db, target_email=target, reviewer_id=actor["sub"], reason=body.reason
        ),
        commit=True,
    )
    logger.warning("[USER_ADMIN] %s rejected %s", actor["email"], user["email"])

    background_tasks.add_task(send_user_email, user["id"], EMAIL_KIND_REJECTED)
    return {"status": "rejected", "user": user}


@router.put("/{email}/role", status_code=status.HTTP_200_OK)
def set_portal_user_role(
    email: str,
    body: RoleRequest,
    actor: dict = Depends(_require_superadmin),
):
    target = _email(email)
    result = _execute(
        lambda db: user_admin.change_user_role(db, target_email=target, new_role=body.role),
        commit=True,
    )
    if result["changed"]:
        logger.warning(
            "[USER_ADMIN] %s changed role of %s: %s -> %s",
            actor["email"], result["user"]["email"],
            result["previous_role"], result["user"]["role"],
        )
    return {
        "status": "role_updated" if result["changed"] else "role_unchanged",
        "previous_role": result["previous_role"],
        "user": result["user"],
    }


def _toggle_active(email: str, active: bool, actor: dict) -> dict:
    target = _email(email)
    result = _execute(
        lambda db: user_admin.set_active(db, target_email=target, active=active),
        commit=True,
    )
    if result["changed"]:
        logger.warning(
            "[USER_ADMIN] %s %s %s",
            actor["email"], "activated" if active else "deactivated",
            result["user"]["email"],
        )
    return {
        "status": ("activated" if active else "deactivated") if result["changed"] else "unchanged",
        "user": result["user"],
    }


@router.post("/{email}/activate", status_code=status.HTTP_200_OK)
def activate_portal_user(email: str, actor: dict = Depends(_require_superadmin)):
    return _toggle_active(email, True, actor)


@router.post("/{email}/deactivate", status_code=status.HTTP_200_OK)
def deactivate_portal_user(email: str, actor: dict = Depends(_require_superadmin)):
    return _toggle_active(email, False, actor)


@router.post("/{email}/resend-email", status_code=status.HTTP_200_OK)
def resend_portal_user_email(
    email: str,
    background_tasks: BackgroundTasks,
    actor: dict = Depends(_require_superadmin),
):
    """
    Reset the user's latest account e-mail (alert / approved / rejected) to PENDING
    with 0 attempts and send it again in the background.
    """
    target = _email(email)
    user = _execute(
        lambda db: user_admin.resend_email(db, target_email=target),
        commit=True,
    )
    logger.warning(
        "[USER_ADMIN] %s requested e-mail resend (%s) for %s",
        actor["email"], user["email_delivery"]["kind"], user["email"],
    )
    background_tasks.add_task(send_user_email, user["id"], user["email_delivery"]["kind"])
    return {"status": "resend_queued", "user": user}