"""
profile_service.py

Service layer for dynamic risk profile management.

Responsibilities:
  1. Map service → canonical service key
  2. Upsert the per-service rolling risk score (time-decayed EWMA) AND its
     independent escalation penalty for severe individual events
  3. Detect cross-service fraud patterns and set flag + reason
  4. Recompute and persist the composite identity risk profile
  5. Serve the profile GET endpoint by assembling the full response

"""

from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional
from core.config_loader import HotConfig
from core.constants import TAXONOMY_TO_SERVICE, SERVICE_TO_TAXONOMY, VALID_SERVICES
from core.errors import ErrorCode
from core.logger import logger
from storage.profile_repo import (
    fetch_identity_profile,
    fetch_service_profiles,
    fetch_service_subscriber_profiles,
    upsert_identity_profile,
    upsert_service_profile,
)

_patterns_config = HotConfig(Path(__file__).parent.parent / "config/cross_service_patterns.yaml")


def _load_patterns() -> list[tuple]:
    """Parse cross_service_patterns.yaml into the internal tuple format."""
    cfg = _patterns_config.get()
    result = []
    for p in cfg.get("patterns", []):
        result.append((
            p["trigger_service"],
            set(p["trigger_risk_levels"]),
            p["target_service"],
            int(p["window_minutes"]),
            p["reason"],
        ))
    return result


def _detect_cross_service_flag(
    service_profiles: list[dict],
    current_service: str,
    current_risk_level: str,
    reference_time : datetime,
) -> tuple[bool, Optional[str]]:
    """
    Scan the service profiles for cross-service fraud patterns.

    Returns (flag: bool, reason: str | None).
    Checks both directions:
      - Is the current event the *target* (i.e., the trigger service fired earlier)?
      - Is the current event the *trigger* (i.e., has the target service fired recently)?

    Uses last_risk_level (the per-EVENT band, unaffected by EWMA dilution)
    for the trigger check — not rolling/effective score — so this detector
    was never actually subject to the "diluted by fast bursts" problem that
    motivated escalation policy
    """
    profile_map: dict[str, dict] = {p["service"]: p for p in service_profiles}
    now = reference_time
    patterns = _load_patterns()

    for trigger_svc, trigger_levels, target_svc, window_min, reason in patterns:
        # Pattern fires when current event is the TARGET and the trigger fired recently
        if current_service == target_svc:
            trigger_profile = profile_map.get(trigger_svc)
            if trigger_profile and trigger_profile["last_risk_level"] in trigger_levels:
                last_time_raw = trigger_profile.get("last_event_time")
                if last_time_raw:
                    last_time = (
                        datetime.fromisoformat(last_time_raw)
                        if isinstance(last_time_raw, str)
                        else last_time_raw
                    )
                    if last_time.tzinfo is None:
                        last_time = last_time.replace(tzinfo=timezone.utc)
                    if timedelta(0) <= (now - last_time) <= timedelta(minutes=window_min):
                        return True, reason

        # Pattern also fires when current event is the TRIGGER and target fired recently
        if current_service == trigger_svc and current_risk_level in trigger_levels:
            target_profile = profile_map.get(target_svc)
            if target_profile and target_profile.get("last_event_time"):
                last_time_raw = target_profile["last_event_time"]
                last_time = (
                    datetime.fromisoformat(last_time_raw)
                    if isinstance(last_time_raw, str)
                    else last_time_raw
                )
                if last_time.tzinfo is None:
                    last_time = last_time.replace(tzinfo=timezone.utc)
                if timedelta(0) <= (last_time - now) <= timedelta(minutes=window_min):
                    return True, reason

    return False, None


def update_risk_profile(
    db_connection,
    subscriber_id: str,
    service: str,
    final_score: int,
    event_id: str,
    event_time: datetime,
    risk_level: str,
) -> None:
    """
    Update both the per-service and composite identity risk profiles.

    `service` is the lower-case value stored in the DB (auth / login / wallet).
    All DB writes happen within the caller's transaction scope.
    """
    try:
        service_key = TAXONOMY_TO_SERVICE.get(service)
        if not service_key:
            logger.warning("[PROFILE] Unknown service=%s — skipping profile update",
                           service)
            return

        # Step 1: Update per-service profile (rolling + escalation) and get
        # the new EFFECTIVE score (rolling + escalation, capped at 100).
        service_update = upsert_service_profile(
            db_connection,
            subscriber_id=subscriber_id,
            service_key=service_key,
            service=service,
            new_score=final_score,
            event_id=event_id,
            event_time=event_time,
            risk_level=risk_level,
        )
        new_service_effective = service_update["effective_score"]

        if service_update["escalation_score"] > 0:
            logger.info(
                "[PROFILE] Escalation active subscriber_id=%s service=%s "
                "rolling=%.2f escalation=%.2f effective=%.2f",
                subscriber_id, service_key,
                service_update["rolling_score"],
                service_update["escalation_score"],
                new_service_effective,
            )

        # Step 2: Fetch current state of all service profiles for cross-service check
        service_profiles = fetch_service_profiles(db_connection, subscriber_id)

        # Step 3: Detect cross-service fraud pattern
        cross_flag, cross_reason = _detect_cross_service_flag(
            service_profiles, service_key, risk_level, reference_time=event_time
        )

        if cross_flag:
            logger.warning(
                "[PROFILE] Cross-service flag raised subscriber_id=%s reason=%s",
                subscriber_id, cross_reason,
            )

        # Step 4: Build the latest EFFECTIVE score map for composite calculation.
        # effective_score (rolling + escalation), not rolling_score alone —
        # otherwise a severe event diluted by the EWMA in a fast burst would
        # also fail to move the composite score.
        score_map: dict[str, float] = {
            p["service"]: p["effective_score"] for p in service_profiles
        }
        score_map[service_key] = new_service_effective  # ensure we use the freshest value

        # Step 5: Upsert composite identity profile
        composite = upsert_identity_profile(
            db_connection,
            subscriber_id=subscriber_id,
            event_time=event_time,
            service_scores=score_map,
            cross_service_flag=cross_flag,
            cross_service_flag_reason=cross_reason,
        )

        logger.info(
            "[PROFILE] Updated subscriber_id=%s service=%s service_effective=%.2f composite=%.2f cross_flag=%s",
            subscriber_id, service_key, new_service_effective, composite, cross_flag,
        )

    except RuntimeError:
        raise

    except Exception as exc:
        logger.exception("%s: update_risk_profile failed subscriber_id=%s",
                         ErrorCode.INTERNAL_ERROR, subscriber_id)
        raise RuntimeError(ErrorCode.INTERNAL_ERROR) from exc


def get_risk_profile(db_connection, subscriber_id: str) -> Optional[dict]:
    """
    Retrieve the full risk profile for a subscriber_id.

    Returns None if no profile exists yet (subscriber has not been scored).
    Response shape:
      {
        "subscriber_id": ...,
        "identity_profile": { composite_score, service_scores, cross_service_flag, ... },
        "service_profiles": [ { service, rolling_score, escalation_score,
                                 effective_score, event_count, ... }, ... ],
      }
    """
    try:
        identity = fetch_identity_profile(db_connection, subscriber_id)
        services = fetch_service_profiles(db_connection, subscriber_id)

        if identity is None and not services:
            return None

        return {
            "subscriber_id":       subscriber_id,
            "identity_profile": identity,
            "service_profiles": services,
        }

    except RuntimeError:
        raise

    except Exception as exc:
        logger.exception("%s: get_risk_profile failed subscriber_id=%s",
                         ErrorCode.INTERNAL_ERROR, subscriber_id)
        raise RuntimeError(ErrorCode.INTERNAL_ERROR) from exc



def get_service_subscriber_profiles(db_connection, service_key: str, page: int = 1, limit: int = 50) -> dict:
    if service_key not in VALID_SERVICES:
        raise RuntimeError(ErrorCode.INVALID_REQUEST)

    try:
        result = fetch_service_subscriber_profiles(
            db_connection,
            service=SERVICE_TO_TAXONOMY[service_key],
            page=page, limit=limit,
        )
        result["service"] = service_key     # keep the response shape for the frontend
        return result
    except RuntimeError:
        raise
    except Exception as exc:
        logger.exception("%s: get_service_subscriber_profiles failed service=%s",
                         ErrorCode.INTERNAL_ERROR, service_key)
        raise RuntimeError(ErrorCode.INTERNAL_ERROR) from exc