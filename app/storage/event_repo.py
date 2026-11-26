from core.errors import ErrorCode
from core.logger import logger
from core.constants import EVENT_STATUS_IN_PROGRESS, STEP_IN_PROGRESS
from psycopg2.extras import Json


_STEP_COLUMNS = {"profile_update_status", "baseline_update_status"}


def mark_step_status(db_connection, event_id, column, status):
    """Set profile_update_status or baseline_update_status to UPDATED or FAILED. Does not commit."""
    if column not in _STEP_COLUMNS:
        raise ValueError(f"unknown step column: {column}")
    try:
        with db_connection.cursor() as cursor:
            cursor.execute(
                f"UPDATE subscriber_events SET {column} = %s WHERE event_id = %s",
                (status, event_id),
            )
    except Exception as exc:
        logger.exception("FE-501:DATABASE_EVENT_STEP_WRITE_FAILED event_id=%s", event_id)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

def get_event_status(db_connection, event_id):
    """Return (status, event_failure_reason) for an event, or None if it does not exist."""
    try:
        with db_connection.cursor() as cursor:
            cursor.execute(
                "SELECT status, event_failure_reason FROM subscriber_events WHERE event_id = %s",
                (event_id,),
            )
            return cursor.fetchone()
    except Exception as exc:
        logger.exception("FE-501:DATABASE_EVENT_STATUS_READ_FAILED event_id=%s", event_id)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc


def mark_event_status(db_connection, event_id, status, reason=None):
    """Set status (and event_failure_reason for FAILED). Does not commit."""
    try:
        with db_connection.cursor() as cursor:
            cursor.execute(
                "UPDATE subscriber_events SET status = %s, event_failure_reason = %s WHERE event_id = %s",
                (status, reason, event_id),
            )
    except Exception as exc:
        logger.exception("FE-501:DATABASE_EVENT_STATUS_WRITE_FAILED event_id=%s", event_id)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc

def insert_fraud_event(db_connection, context):
    """
    Persist the raw incoming fraud event into the subscriber_events table.

    The unique event_id constraint makes the database write idempotent when
    the same event arrives more than once.
    """
    sql = """
    INSERT INTO subscriber_events (
        service, service_sub_method,
        event_id, correlation_id, transaction_id,
        session_id, request_id, subscriber_id,
        subscriber_type, exception_code, event_time,
        environment,
        security_payload,
        biometric_payload,
        document_payload,
        wallet_payload,
        biometric_method,
        success,
        status,
        profile_update_status,
        baseline_update_status
    )
    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
    ON CONFLICT (event_id) DO NOTHING
    """

    try:
        logger.info(
            "Inserting fraud event event_id=%s",
            context.event_id,
        )

        with db_connection.cursor() as cursor:
            cursor.execute(
                sql,
                (
                    context.service,
                    context.service_sub_method,
                    context.event_id,
                    context.correlation_id,
                    context.transaction_id,
                    context.session_id,
                    context.request_id,
                    context.subscriber_id,
                    context.subscriber_type,
                    context.exception_code,
                    context.event_time,
                    context.environment,
                    Json(context.security_payload.model_dump()),
                    (
                        Json(context.biometric_payload.model_dump())
                        if context.biometric_payload
                        else None
                    ),
                    (
                        Json(context.document_payload.model_dump())
                        if context.document_payload
                        else None
                    ),
                    (
                        Json(context.wallet_payload.model_dump())
                        if context.wallet_payload
                        else None
                    ),
                    context.biometric_method,
                    context.success,
                    EVENT_STATUS_IN_PROGRESS,
                    STEP_IN_PROGRESS,
                    STEP_IN_PROGRESS,
                ),
            )
            inserted = cursor.rowcount == 1
        # False means this event_id already exists in subscriber_events
        # (ON CONFLICT DO NOTHING skipped the insert).
        return inserted

    except Exception as exc:
        logger.exception(
            "FE-501:DATABASE_EVENT_INSERT_FAILED event_id=%s",
            context.event_id,
        )
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc