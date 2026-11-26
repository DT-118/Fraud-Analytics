"""
fraud_service.py
Service layer responsible for executing end-to-end fraud processing.

Event status (subscriber_events.status):
    IN_PROGRESS  saved, still being processed
    SCORED       decision saved; profile_update_status and baseline_update_status track the background updates
    FAILED       something failed; event_failure_reason says what
"""

from concurrent.futures import ThreadPoolExecutor
import time
from core.constants import (
    TAXONOMY_TO_SERVICE,
    BASELINE_RULE_ID,
    SHADOW_BASELINE_SCORING,
    SHADOW_PROFILE_AMPLIFIER,
    EVENT_STATUS_FAILED,
    EVENT_STATUS_SCORED,
    REASON_DATABASE,
    REASON_DECISION,
    REASON_REDIS,
    REASON_RULES,
    REASON_UNEXPECTED,
    STEP_DONE,
    STEP_FAILED,
)
from core.context import Context
from core.errors import ErrorCode
from core.idempotency import is_duplicate, release_idempotency
from core.logger import logger
from features.auth_features import build_auth_features
from features.baseline_features import build_baseline_features
from features.device_features import build_device_shared_features, build_device_switch_features, build_device_switch_velocity_feature
from features.login_features import build_login_features
from features.geo_features import build_geo_features, resolve_geo_loc
from features.biometric_features import build_biometric_features
from features.wallet_features import build_wallet_features
from features.ip_features import build_ip_reputation_features
from features.odd_hour_activity_feature import build_odd_hours_feature
from rules.engine import SERVICE_RULE_PATHS, apply_chains, run_rules, fetch_rule_overrides, load_rules
from storage.baseline_repo import fetch_baselines, fetch_service_tolerance, upsert_baselines_for_event
from scoring.engine import apply_session_amplifier, compute_event_score, classify_risk, get_effective_risk_bands
from scoring.profile_amplifier import get_profile_amplifier
from service.profile_service import update_risk_profile
from service.session_service import get_session_amplifier, persist_session_summary, update_session_state
from storage.db import get_db_connection, release_db_connection
from storage.decision_repo import fetch_decision_for_event, insert_event_decision
from storage.event_repo import get_event_status, insert_fraud_event, mark_event_status, mark_step_status
from storage.profile_repo import fetch_identity_profile
from storage.redis_client import redis_client
from service.liveness_suggestion import get_active_liveness_suggestion

# Bounded pool for the background profile/baseline job.
_async_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="fraud-async")

def shutdown_async_executor(wait: bool = True) -> None:
    """
    Drain the background job pool. Call from api.py's lifespan shutdown
    BEFORE storage.db.close_pool().
    """
    logger.info("[SERVICE] Draining async executor before shutdown...")
    _async_executor.shutdown(wait=wait)
    logger.info("[SERVICE] Async executor drained")

# ---------------------------------------------------------------------------
# Status helpers
# ---------------------------------------------------------------------------

def _failure_reason(exc: Exception, step: str) -> str:
    """Map an error to one of the short, user-friendly reasons."""
    code = exc.args[0] if isinstance(exc, RuntimeError) and exc.args else None
    if code == ErrorCode.REDIS_ERROR:
        return REASON_REDIS
    if code == ErrorCode.RULE_ENGINE_ERROR:
        return REASON_RULES
    if code == ErrorCode.DATABASE_ERROR:
        return REASON_DECISION if step == "decision" else REASON_DATABASE
    return REASON_UNEXPECTED


def _mark_failed(db_connection, event_id: str, reason: str) -> None:
    """Mark the event FAILED. If this write fails, the event just stays IN_PROGRESS."""
    try:
        db_connection.rollback()
        mark_event_status(db_connection, event_id, EVENT_STATUS_FAILED, reason)
        db_connection.commit()
    except Exception:
        logger.warning("[SERVICE] Could not mark event_id=%s FAILED; it stays IN_PROGRESS", event_id)

# ---------------------------------------------------------------------------
# Background job: profile update, then baseline update.
# Success sets DONE in the same transaction as the update.
# Failure sets FAILED on its own connection. If even that fails, the step
# stays IN_PROGRESS. A failure here does not change the event status.
# ---------------------------------------------------------------------------

def _mark_step_failed(event_id: str, column: str) -> None:
    """Write FAILED for one step. Never raises."""
    db = None
    try:
        db = get_db_connection()
        mark_step_status(db, event_id, column, STEP_FAILED)
        db.commit()
    except Exception:
        if db:
            db.rollback()
        logger.warning("[SERVICE] Could not mark %s FAILED event_id=%s; it stays IN_PROGRESS",
                       column, event_id)
    finally:
        if db:
            release_db_connection(db)


def _update_profile(subscriber_id, service, final_score, event_id, event_time, risk_level) -> None:
    for attempt in (1, 2):
        db = None
        try:
            db = get_db_connection()
            update_risk_profile(
                db, subscriber_id=subscriber_id, service=service,
                final_score=final_score, event_id=event_id,
                event_time=event_time, risk_level=risk_level,
            )
            mark_step_status(db, event_id, "profile_update_status", STEP_DONE)
            db.commit()
            logger.info("[SERVICE] Profile updated subscriber_id=%s service=%s score=%d risk=%s",
                        subscriber_id, service, final_score, risk_level)
            return
        except Exception as exc:
            if db:
                db.rollback()
            is_redis = isinstance(exc, RuntimeError) and exc.args and exc.args[0] == ErrorCode.REDIS_ERROR
            if is_redis and attempt == 1:
                logger.warning("[SERVICE] Profile update hit Redis error, retrying subscriber_id=%s", subscriber_id)
                time.sleep(1.0)
                continue
            logger.warning("[SERVICE] Profile update failed event_id=%s: %s", event_id, exc)
            break
        finally:
            if db:
                release_db_connection(db)
    _mark_step_failed(event_id, "profile_update_status")


def _update_baseline(subscriber_id, service, feature_values, event_id) -> None:
    db = None
    try:
        db = get_db_connection()
        upsert_baselines_for_event(db, subscriber_id, service, feature_values)
        mark_step_status(db, event_id, "baseline_update_status", STEP_DONE)
        db.commit()
        return
    except Exception as exc:
        if db:
            db.rollback()
        logger.warning("[SERVICE] Baseline update failed event_id=%s: %s", event_id, exc)
    finally:
        if db:
            release_db_connection(db)
    _mark_step_failed(event_id, "baseline_update_status")


def _finish_event(subscriber_id, service, score, event_id, event_time, risk_level, feature_values) -> None:
    """Run both updates. They are independent: one failing does not skip the other."""
    _update_profile(subscriber_id, service, score, event_id, event_time, risk_level)
    _update_baseline(subscriber_id, service, feature_values, event_id)

# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

def handle_fraud_event(
    event_context: Context,
    *,
    db_connection,
    config_version: str,
) -> dict:
    """
    1. Save the event (IN_PROGRESS) and commit.
    2. Features, rules, score, save the decision, commit.
    3. Background job: profile + baseline updates (each sets its own status).

    Any error in step 2 marks the event FAILED with a reason and is re-raised
    so the caller gets the same 503/500 as before.
    """
    event_id = event_context.event_id
    logger.info("[SERVICE] Processing event_id=%s service=%s subscriber_type=%s",
                event_id, event_context.service, event_context.subscriber_type)

    # geo is resolved before saving, so the stored payload has it
    resolve_geo_loc(event_context.security_payload)

    # ---------------- Step 1: duplicate check, then save the event ----------------
    # Redis is the fast check. The database primary key is the real guard.
    if is_duplicate(event_id, event_context.service):
        stored = fetch_decision_for_event(db_connection, event_id)
        if stored is not None:
            logger.warning("[SERVICE] Duplicate event_id=%s, returning stored decision", event_id)
            stored["duplicate"] = True
            stored["status"] = EVENT_STATUS_SCORED
            return stored
        # No decision yet: the event failed or is in progress, or the Redis key is
        # stale (nothing was saved). The insert below decides which.

    try:
        inserted = insert_fraud_event(db_connection, event_context)
        db_connection.commit()
    except Exception:
        db_connection.rollback()
        release_idempotency(event_id)   # nothing was saved, so let a retry through
        raise

    if not inserted:
        # The event_id is already in the database: always a duplicate.
        logger.warning("[SERVICE] Duplicate event_id=%s", event_id)
        status, reason = get_event_status(db_connection, event_id) or (None, None)
        return {"duplicate": True, "event_id": event_id,
                "subject_id": event_context.subscriber_id,
                "status": status, "event_failure_reason": reason}

    # ---------------- Step 2: score and save the decision ----------------
    step = "scoring"
    try:
        # Redis is needed for every feature, so stop early if it is down.
        if redis_client.circuit_open:
            raise RuntimeError(ErrorCode.REDIS_ERROR)

        rule_overrides = fetch_rule_overrides()
        service_key = TAXONOMY_TO_SERVICE.get(event_context.service, "AUTH")

        # ---- 1. Everything that can fail WITHOUT writing to Redis goes first ----

        rules_config = load_rules(SERVICE_RULE_PATHS[service_key])
        risk_bands = get_effective_risk_bands()
        identity_profile = fetch_identity_profile(db_connection, event_context.subscriber_id)
        session_amplifier = get_session_amplifier(event_context.session_id)

        # ---- 2. Features (these write to Redis) ----
        feature_values: dict = {}
        feature_values.update(
            build_ip_reputation_features(event_context.security_payload.src_ip)
        )
        feature_values.update(build_device_shared_features(event_context, rule_overrides))
        device_switch_result = build_device_switch_features(event_context, rule_overrides)
        feature_values.update(device_switch_result)
        feature_values.update(
            build_device_switch_velocity_feature(event_context, rule_overrides, device_switch_result)
        )
        feature_values.update(
            build_geo_features(event_context, rule_overrides, service=service_key)
        )
        feature_values.update(
            build_odd_hours_feature(event_context, rule_overrides, service=service_key)
        )

        if event_context.service == "auth":
            feature_values.update(build_auth_features(event_context, rule_overrides))
        elif event_context.service == "login":
            feature_values.update(build_login_features(event_context, rule_overrides))
        elif event_context.service == "wallet":
            feature_values.update(build_wallet_features(event_context, rule_overrides))

        # ---- Biometric features ----
        if event_context.biometric_method or event_context.biometric_payload:
            feature_values.update(build_biometric_features(event_context, rule_overrides))

        # ---- Personal baseline deviation (best effort, read only) ----
        try:
            baselines = fetch_baselines(
                db_connection, event_context.subscriber_id, event_context.service
            )
            tolerance_config = fetch_service_tolerance(db_connection, event_context.service)
            feature_values.update(
                build_baseline_features(feature_values, baselines, tolerance_config)
            )
        except Exception as _bl_err:
            logger.warning("[SERVICE] Baseline features skipped (fail-open): %s", _bl_err)

        # ---- Rules, chains, score ----
        triggered_rules = run_rules(rules_config, feature_values, service_key, rule_overrides)
        if SHADOW_BASELINE_SCORING:
            triggered_rules = [r for r in triggered_rules if r["rule_id"] != BASELINE_RULE_ID]
        triggered_rules = apply_chains(rules_config, triggered_rules)

        scoring_output = compute_event_score(
            triggered_rules=triggered_rules,
            subscriber_type=event_context.subscriber_type,
            exception_code=event_context.exception_code,
        )

        # ---- Session + profile amplifiers ----
        pre_profile_score = apply_session_amplifier(scoring_output["final_score"], session_amplifier)
        pre_profile_risk = classify_risk(pre_profile_score, risk_bands)

        profile_amplifier = get_profile_amplifier(identity_profile)
        applied_amplifier = 1.0 if SHADOW_PROFILE_AMPLIFIER else profile_amplifier
        final_score = min(100, int(pre_profile_score * applied_amplifier))
        risk_level = classify_risk(final_score, risk_bands)

        active_liveness = get_active_liveness_suggestion(
            risk_level=risk_level,
            identity_profile=None if SHADOW_PROFILE_AMPLIFIER else identity_profile,
        )

        decision = {
            "subject_id":          event_context.subscriber_id,
            "event_id":            event_id,
            "correlation_id":      event_context.correlation_id,
            "transaction_id":      event_context.transaction_id,
            "biometric_method":    event_context.biometric_method,
            "features":            feature_values,
            "triggered_rules":     [{"rule_id": r["rule_id"], "reason": r["reason"]} for r in triggered_rules],
            "rule_weights":        scoring_output["subscriber_type_adjusted_weights"],
            "score":               final_score,
            "exception_score":     scoring_output["exception_score"],
            "session_amplifier":   session_amplifier,
            "pre_profile_score":   pre_profile_score,
            "profile_amplifier":   profile_amplifier,
            "risk_level":          risk_level,
        }
        if active_liveness is not None:
            decision["active_liveness_suggestion"] = active_liveness

        # ---- Save the decision ----
        step = "decision"
        insert_event_decision(db_connection, event_context, decision, config_version=config_version)

        update_session_state(
            event_context.session_id,
            score=pre_profile_score,
            risk_level=pre_profile_risk,
            event_time=event_context.event_time,
            service=event_context.service,
        )
        try:
            persist_session_summary(
                db_connection,
                session_id=event_context.session_id,
                subscriber_id=event_context.subscriber_id,
            )
        except Exception:
            logger.warning(
                "[SERVICE] Session summary not persisted event_id=%s", event_id
            )

        # SCORED means the decision is saved. It commits together with the decision.
        mark_event_status(db_connection, event_id, EVENT_STATUS_SCORED)
        db_connection.commit()

    except Exception as exc:
        _mark_failed(db_connection, event_id, _failure_reason(exc, step))
        if isinstance(exc, RuntimeError):
            raise
        logger.exception("%s: Fraud service failure event_id=%s",
                         ErrorCode.INTERNAL_ERROR, event_id)
        raise RuntimeError(ErrorCode.INTERNAL_ERROR) from exc

    # ---------------- Step 3: background job ----------------
    try:
        _async_executor.submit(
            _finish_event,
            event_context.subscriber_id,
            event_context.service,
            pre_profile_score,
            event_id,
            event_context.event_time,
            pre_profile_risk,
            feature_values,
        )
    except Exception:
        logger.warning("[SERVICE] Could not start background job event_id=%s; it stays IN_PROGRESS", event_id)

    logger.info("[SERVICE] Decision saved event_id=%s score=%d risk=%s",
                event_id, final_score, risk_level)
    return decision