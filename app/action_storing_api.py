from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator, ConfigDict
from pydantic.alias_generators import to_camel
from core.auth import require_api_key
from core.constants import VALID_TAXONOMIES
from core.errors import ErrorCode
from core.ids import normalize_event_id, normalize_uuid
from core.logger import logger
from core.responses import camelize, success_response
from storage.db import get_db_connection, release_db_connection
from storage.action_storing_repo import insert_action_outcome

router = APIRouter(
    prefix="/v2/actions",
    tags=["Service Actions"],
)


class ActionOutcomeRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        alias_generator=to_camel,
    )
    event_id: str = Field(..., min_length=1)
    subscriber_id: str | None = Field(
        default=None, alias="subjectId", min_length=1, max_length=128
    )
    service: str | None = Field(
        default=None, alias="actionTaxonomy", min_length=1
    )
    action: str = Field(..., min_length=1, max_length=32)

    @field_validator("service")
    @classmethod
    def taxonomy_valid(cls, v):
        if v is None:
            return v
        v = v.lower()
        if v not in VALID_TAXONOMIES:
            raise ValueError(f"service must be one of {sorted(VALID_TAXONOMIES)}")
        return v

    @field_validator("action")
    @classmethod
    def no_control_chars(cls, v):
        if any(ch in v for ch in ("\n", "\r", "\x00")):
            raise ValueError("must not contain control characters")
        return v

    @field_validator("subscriber_id")
    @classmethod
    def subscriber_id_valid(cls, v):
        return None if v is None else normalize_uuid(v, "subscriber_id")

    @field_validator("event_id")
    @classmethod
    def event_id_valid(cls, v):
        return normalize_event_id(v)


@router.post("", status_code=status.HTTP_200_OK)
def record_action_outcome(
    payload: ActionOutcomeRequest,
    _: str = Depends(require_api_key),
):
    """
    Record the action actually applied by the originating service for a
    previously scored fraud event.

    Only event_id and action are required. subscriber_id and service
    are taken from the stored event, never from the request. If the caller
    sends them anyway, they must match the event, otherwise 409.

    The first action recorded for an event is final:
      - same action again   -> 200 (idempotent retry, nothing written)
      - different action    -> 409 (nothing written)
      - unknown event_id    -> 404
    """

    db_connection = get_db_connection()

    try:
        result = insert_action_outcome(db_connection, payload.event_id, payload.action)
        if result is None:
            db_connection.rollback()
            raise HTTPException(status_code=404, detail="event_id not found")

        if (
            (payload.subscriber_id is not None and payload.subscriber_id != result["subscriber_id"])
            or (payload.service is not None
                and payload.service != result["service"])
        ):
            db_connection.rollback()
            raise HTTPException(
                status_code=409,
                detail="subscriber_id/service do not match the event",
            )
        
        if not result["created"] and result["action"] != payload.action:
            db_connection.rollback()
            raise HTTPException(
                status_code=409,
                detail=(
                    f"An action is already recorded for this event "
                    f"({result['action']!r}); it cannot be changed to {payload.action!r}"
                ),
            )

        db_connection.commit()
        return success_response(camelize({
            "event_id": payload.event_id,
            "subject_id": result["subscriber_id"],
            "action_taxonomy": result["service"],
            "action": result["action"],
            "recorded": True,
            "created_at": result["created_at"],
        }))

    except HTTPException:
        db_connection.rollback()
        raise

    except RuntimeError as exc:
        db_connection.rollback()
        if exc.args and exc.args[0] in (ErrorCode.DATABASE_ERROR, ErrorCode.REDIS_ERROR):
            raise
        logger.exception("record_action_outcome failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to record service action",
        )

    except Exception:
        db_connection.rollback()
        logger.exception("record_action_outcome failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to record service action",
        )

    finally:
        release_db_connection(db_connection)