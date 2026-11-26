"""
Repository functions for persisting applied fraud actions.

Stores the action actually applied by the originating service for an
existing fraud event, in fraud_action_outcomes.

subscriber_id and service are never supplied by the caller. They are
copied from the stored subscriber_events row, so an outcome can't be attributed
to the wrong subscriber or service (the composite FK enforces this too).

The table is insert-only: the first action recorded for an event is final.
The write is INSERT ... ON CONFLICT (event_id) DO NOTHING. If a row already
exists it is read back and returned with created=False, and the API decides
whether that is an idempotent retry (same action) or a 409 (different action).

If the event_id does not exist in subscriber_events, nothing is written and
insert_action_outcome() returns None; the caller turns that into a 404.
The caller also owns commit/rollback.
"""

from __future__ import annotations
from core.errors import ErrorCode
from core.logger import logger

def insert_action_outcome(db_connection, event_id, action: str):
    """
    Record the applied action for an event (first action wins, never updated).

    Returns None if the event does not exist. Otherwise a dict with
    subscriber_id, service, action (the STORED action), created_at
    and created (True if this call inserted the row). The caller
    decides what to do when created is False and the stored action differs.
    Does not commit.
    """
    insert_sql = """
        INSERT INTO fraud_action_outcomes (event_id, subscriber_id, service, action)
        SELECT e.event_id, e.subscriber_id, e.service, %s
        FROM subscriber_events e
        WHERE e.event_id = %s
        ON CONFLICT (event_id) DO NOTHING
        RETURNING subscriber_id, service, action, created_at
    """
    select_sql = """
        SELECT subscriber_id, service, action, created_at
        FROM fraud_action_outcomes
        WHERE event_id = %s
    """
    try:
        with db_connection.cursor() as cursor:
            cursor.execute(insert_sql, (action, event_id))
            row = cursor.fetchone()
            created = row is not None
            if row is None:
                # Either an outcome already exists, or the event does not.
                cursor.execute(select_sql, (event_id,))
                row = cursor.fetchone()

        if row is None:
            return None  # event_id does not exist

        return {
            "subscriber_id": str(row[0]),
            "service": row[1],
            "action": row[2],
            "created_at": row[3],
            "created": created,
        }
    except Exception as exc:
        logger.exception("FE-501:DATABASE_ACTION_OUTCOME_INSERT_FAILED event_id=%s", event_id)
        raise RuntimeError(ErrorCode.DATABASE_ERROR) from exc