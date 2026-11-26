"""
profile_api.py

REST endpoints for dynamic risk profile queries.

  GET /v2/profile/{subscriber_id}
      Returns the full risk profile for a subscriber (composite + per-service).
      404 if the subscriber has never been scored.

  GET /v2/services/{service}/profiles
      Service-wide roster of subscriber risk profiles, paginated.
"""

from fastapi import APIRouter, Depends, HTTPException, Query
from core.errors import ErrorCode
from core.ids import normalize_uuid
from core.logger import logger
from portal_auth_api import require_portal_user
from service.profile_service import get_risk_profile, get_service_subscriber_profiles
from storage.db import get_db_connection, release_db_connection

router = APIRouter(prefix="/v2", tags=["Risk Profiles"], dependencies=[Depends(require_portal_user)])


@router.get("/profile/{subscriber_id}")
def get_profile(subscriber_id: str):
    """ 
    Retrieve the dynamic risk profile for a given subscriber ID.
    """
    try:
        subscriber_id = normalize_uuid(subscriber_id, "subscriber_id")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    
    db = get_db_connection()
    try:
        profile = get_risk_profile(db, subscriber_id)

        if profile is None:
            raise HTTPException(
                status_code=404,
                detail=f"No risk profile found for subscriber_id={subscriber_id}",
            )

        return profile

    except HTTPException:
        raise

    except RuntimeError as exc:
        code = exc.args[0] if exc.args else None
        if code in (ErrorCode.DATABASE_ERROR, ErrorCode.REDIS_ERROR):
            raise                      
        logger.error("[PROFILE_API] get_profile failed subscriber_id=%s code=%s", subscriber_id, code)
        raise HTTPException(status_code=500, detail="Internal error") from exc

    except Exception as exc:
        logger.exception("[PROFILE_API] Unexpected error subscriber_id=%s", subscriber_id)
        raise HTTPException(status_code=500, detail="Internal error") from exc

    finally:
        release_db_connection(db)


@router.get("/services/{service}/profiles")
def get_service_profiles(
    service: str,
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=50, ge=1, le=100),
):
    """
    Service-wide risk profile roster — every subscriber_id's rolling_score,effective_score,
    event_count, last_risk_level for one service.
    """
    svc = service.upper()
    db = get_db_connection()
    try:
        return get_service_subscriber_profiles(db, svc, page=page, limit=limit)
    except RuntimeError as exc:
        code = exc.args[0] if exc.args else None
        if code == ErrorCode.INVALID_REQUEST:
            raise HTTPException(status_code=400, detail=code.value) from exc
        if code in (ErrorCode.DATABASE_ERROR, ErrorCode.REDIS_ERROR):
            raise                      # api.py runtime_error_handler -> 503 + FE code
        logger.error("[PROFILE_API] get_service_profiles failed service=%s code=%s", svc, code)
        raise HTTPException(status_code=500, detail="Internal error") from exc
    except Exception as exc:
        logger.exception("[PROFILE_API] Unexpected error service=%s", svc)
        raise HTTPException(status_code=500, detail="Internal error") from exc
    finally:
        release_db_connection(db)