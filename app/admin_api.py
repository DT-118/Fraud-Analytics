"""
admin_api.py

Internal operations endpoints for the Fraud Scoring Engine.
Authentication: Bearer JWT from POST /auth/login; roles SUPERADMIN and ADMIN only.

Endpoints:
  Rule toggle (dynamic, instant — no cache/TTL delay):
    POST   /v2/admin/rules/{rule_id}/disable
    POST   /v2/admin/rules/{rule_id}/enable
    DELETE /v2/admin/rules/{rule_id}/override   — remove override, revert to YAML

  Rule inspection:
    GET    /v2/admin/rules                      — list every rule + its effective state + description
    GET    /v2/admin/rules?service=AUTH          — filtered to one service
    GET    /v2/admin/scoring/risk-bands         — list score bands + its effective state

  Per-service threshold overrides (instant, no cache/TTL delay):
    PUT    /v2/admin/rules/{service}/{rule_id}/thresholds
    DELETE /v2/admin/rules/{service}/{rule_id}/thresholds

  Risk-band overrides (instant, global — not per-service):
    PUT    /v2/admin/scoring/risk-bands
    DELETE /v2/admin/scoring/risk-bands

  Exception score overrides (instant, additive to raw_score):
    GET    /v2/admin/scoring/exception-score
    PUT    /v2/admin/scoring/exception-score/{code}
    DELETE /v2/admin/scoring/exception-score/{code}

  Subscriber type modifier overrides (instant, multiplicative dampener on rule weight):
    GET    /v2/admin/scoring/subscriber-type-modifiers
    PUT    /v2/admin/scoring/subscriber-type-modifiers/{subscriber_type}/{rule_id}
    DELETE /v2/admin/scoring/subscriber-type-modifiers/{subscriber_type}/{rule_id}

  Rate limit overrides (instant):
    GET    /v2/admin/scoring/rate-limits
    PUT    /v2/admin/scoring/rate-limits/{service_or_global}
    DELETE /v2/admin/scoring/rate-limits/{service_or_global}

  IP management (Redis blocklist and Postgres, all-or-nothing):
    GET    /v2/admin/ip/flagged                 — list both sources + drift between them
    POST   /v2/admin/ip/flag
    DELETE /v2/admin/ip/{ip}

  DB pool usage (this worker only, read-only):
    GET    /v2/admin/db/pool-stats

  Config hot-reload (forces every HotConfig instance, plus rule/score
  caches, to reload from disk immediately instead of waiting out their TTL):
    POST   /v2/admin/config/reload

Redis failure handling (consistent for every endpoint in this file):
  Every Redis read or write that fails goes through redis_failure(), which
  logs once and raises RuntimeError(REDIS_ERROR). api.py turns that into
  HTTP 503 (envelope code FE-502). Reads never fall back to an
  empty result, so the UI never shows "no overrides" during an outage.
  Only a CORRUPT stored value is tolerated: it is skipped with a warning,
  the same way the scoring path falls back to YAML.
  The one deliberate exception is POST /config/reload, where the epoch
  broadcast to other workers is best-effort.

Audit:
  Every successful change writes exactly one line:
    [ADMIN-AUDIT] actor=<email> role=<role> action=<action> key=value ...
  A failed change is never audited. Reads are not audited.

NOTE on scope: the rule-listing / threshold / risk-band endpoints below are
correctly namespaced per-service. The enable/disable endpoints key off a
single global `rule:overrides` hash by rule_id only, so a rule_id shared
across services (e.g. DEVICE_SHARED_ACCOUNTS in AUTH/LOGIN/WALLET) toggles
everywhere at once. That collision is called out explicitly in
GET /v2/admin/rules via "shared_across_services": true — this is a
deliberate design decision.
"""
import json
import os
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from core.config_loader import bump_reload_epoch
from core.constants import ROLE_ADMIN, ROLE_SUPERADMIN, VALID_SUBSCRIBER_TYPES
from core.idempotency import _IDEMPOTENCY_CONFIG
from core.ip import normalize_ip
from core.logger import logger
from core.rate_limiter import _RATE_LIMITS_CONFIG, normalize_rate_limit_key
from features.geo_features import _GEO_POLICY_CONFIG
from portal_auth_api import rate_limit_portal_user, require_roles
from rules.engine import (
    SERVICE_RULE_PATHS,
    load_rules,
    _is_rule_enabled,
    validate_threshold_payload,
    invalidate_all_rules,
    rule_services,
    _rule_reasons_config,
)
from scoring.engine import (
    _exception_scores_config,
    _subscriber_type_modifiers_config,
    invalidate_scores,
    load_scores,
    validate_risk_bands,
    validate_subscriber_type_modifier_value,
)
from scoring.profile_amplifier import _profile_amp_config
from service.ip_reputation import flag_ip, unflag_ip, list_flagged_ips
from service.profile_service import _patterns_config
from service.session_service import _session_config
from storage.db import get_db_connection, pool_stats, release_db_connection
from storage.profile_repo import _weights_config
from storage.redis_client import redis_client
from storage.redis_utils import redis_failure

_REDIS_OVERRIDES_KEY = "rule:overrides"
_REDIS_THRESHOLD_OVERRIDES_KEY = "rule:threshold_overrides"
_REDIS_BAND_OVERRIDES_KEY = "score:band_overrides"

# Subscriber types known to the engine. Sourced directly from core.constants.VALID_SUBSCRIBER_TYPES
# — the SAME set that Context's field_validator enforces on incoming events
# — rather than a second hardcoded copy here, so this can never drift out of
# sync with what the engine actually accepts. Used so GET /scoring/subscriber-type-modifiers
# can show every subscriber type (including ones with no overrides/YAML entries yet) and
# so PUT rejects a subscriber type that could never appear on a real event anyway.


# ExceptionScoreOverrideRequest below uses these constants.
_MIN_EXCEPTION_ADDER = 0
_MAX_EXCEPTION_ADDER = 100

_require_admin = require_roles(ROLE_SUPERADMIN, ROLE_ADMIN)
router = APIRouter(
    prefix="/v2/admin",
    tags=["admin"],
    dependencies=[
        Depends(_require_admin),
        Depends(rate_limit_portal_user),
    ],
)

# ---------------------------------------------------------------------------
# Helpers: audit, Redis failure, corrupt-value parsing
# ---------------------------------------------------------------------------
def _audit_value(value):
    """Quote free-text values (spaces / newlines) so one change is always one log line."""
    if isinstance(value, str) and (" " in value or not value.isprintable()):
        return repr(value)
    return value


def _audit(actor: dict, action: str, **details) -> None:
    """One greppable line per admin change: who, what, on which target."""
    logger.warning(
        "[ADMIN-AUDIT] actor=%s role=%s action=%s %s",
        actor["email"], actor["role"], action,
        " ".join(f"{k}={_audit_value(v)}" for k, v in details.items()),
    )


def _redis_fail(what: str, exc: Exception) -> RuntimeError:
    """
    The only way this file reports a Redis failure. Delegates to
    redis_failure(), which logs once and returns RuntimeError(REDIS_ERROR)
    for genuine Redis errors (-> 503), or INTERNAL_ERROR (-> 500) for
    anything that is not a Redis error.
    """
    return redis_failure(f"admin: {what}", exc)


def _num_or_none(value, cast, what: str, key: str):
    """Parse a stored override; a corrupt value is skipped with a warning (matches scoring)."""
    try:
        return cast(value)
    except (TypeError, ValueError):
        logger.warning("[ADMIN] Corrupt %s override for %r skipped: %r", what, key, value)
        return None


# ---------------------------------------------------------------------------
# Rule toggle
# ---------------------------------------------------------------------------

@router.post("/rules/{rule_id}/disable", status_code=status.HTTP_200_OK)
def disable_rule(rule_id: str, actor: dict = Depends(_require_admin)):
    """
    Force a rule OFF regardless of its YAML `enabled` flag.
    Writes "disabled" to the rule:overrides Redis hash — read fresh on
    every event (no cache/TTL), so this takes effect on the very next
    /v2/score call. 
    """
    services = rule_services(rule_id)
    if not services:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown rule_id '{rule_id}' — not defined in any service rules YAML",
        )
    try:
        redis_client.hset(_REDIS_OVERRIDES_KEY, rule_id, "disabled")
    except Exception as exc:
        raise _redis_fail("rule disable", exc) from exc
    _audit(actor, "rule_disable", rule_id=rule_id, services=services)
    return {"rule_id": rule_id, "status": "disabled", "services": services}


@router.post("/rules/{rule_id}/enable", status_code=status.HTTP_200_OK)
def enable_rule(rule_id: str, actor: dict = Depends(_require_admin)):
    """
    Force a rule ON regardless of its YAML `enabled` flag (useful for
    testing a rule that's normally disabled). Same instant-effect,
    same shared-rule-id caveat as disable_rule() above.
    """
    services = rule_services(rule_id)
    if not services:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown rule_id '{rule_id}' — not defined in any service rules YAML",
        )
    try:
        redis_client.hset(_REDIS_OVERRIDES_KEY, rule_id, "enabled")
    except Exception as exc:
        raise _redis_fail("rule enable", exc) from exc
    _audit(actor, "rule_enable", rule_id=rule_id, services=services)
    return {"rule_id": rule_id, "status": "enabled", "services": services}


@router.delete("/rules/{rule_id}/override", status_code=status.HTTP_200_OK)
def clear_rule_override(rule_id: str, actor: dict = Depends(_require_admin)):
    """
    Remove any enable/disable override for this rule — reverts to
    whatever the YAML `enabled` flag says. 404 if no override was active.
    """
    try:
        removed = redis_client.hdel(_REDIS_OVERRIDES_KEY, rule_id)
    except Exception as exc:
        raise _redis_fail("rule override clear", exc) from exc
    if removed == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No override found for rule {rule_id}",
        )
    _audit(actor, "rule_override_clear", rule_id=rule_id)
    return {"rule_id": rule_id, "status": "override_cleared"}


# ---------------------------------------------------------------------------
# Rule inspection
# ---------------------------------------------------------------------------

@router.get("/rules", status_code=status.HTTP_200_OK)
def list_rules(service: Optional[str] = None):
    """
    List every rule (optionally filtered to one service via ?service=),
    with its human-readable description, YAML default, any active
    Redis override, and the resulting effective enabled/disabled state
    and threshold bands.

    This is the single source of truth a frontend rule-management screen
    should build its table from — every field a "view/edit rule" UI needs
    (name, description, current on/off state, current thresholds, whether
    toggling it is a global/shared action) is returned per rule here.

    Redis failure returns 503 (never an empty overrides list). A corrupt
    stored threshold override is treated as "no override" with a warning.
    """
    if service is not None:
        service = service.upper()
        if service not in SERVICE_RULE_PATHS:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown service '{service}'. Must be one of {sorted(SERVICE_RULE_PATHS)}",
            )
        services_to_load = [service]
    else:
        services_to_load = list(SERVICE_RULE_PATHS.keys())

    try:
        # One round trip gets every enable/disable override at once.
        overrides = dict(redis_client.hgetall(_REDIS_OVERRIDES_KEY) or {})
    except Exception as exc:
        raise _redis_fail("rule overrides", exc) from exc

    try:
        # One round trip gets every threshold override at once (hash keyed "SERVICE:RULE_ID").
        raw_threshold_overrides = dict(redis_client.hgetall(_REDIS_THRESHOLD_OVERRIDES_KEY) or {})
    except Exception as exc:
        raise _redis_fail("threshold overrides", exc) from exc

    rules_out = []
    for svc in services_to_load:
        rules_config = load_rules(SERVICE_RULE_PATHS[svc])
        for rule_id, rule_def in rules_config.get("rules", {}).items():
            yaml_enabled = rule_def.get("enabled", False)
            override_val = overrides.get(rule_id)

            yaml_thresholds = rule_def.get("thresholds", [])
            threshold_override_raw = raw_threshold_overrides.get(f"{svc}:{rule_id}")
            threshold_override = None
            if threshold_override_raw:
                try:
                    parsed = json.loads(threshold_override_raw)
                    threshold_override = parsed if isinstance(parsed, list) else None
                except ValueError as exc:
                    logger.warning(
                        "[ADMIN] Corrupt threshold override for %s:%s skipped", svc, rule_id
                    )
                    raise HTTPException(status_code=400, detail="Invalid threshold override format") from exc

            rules_out.append({
                "rule_id": rule_id,
                "service": svc,
                "description": rule_def.get("description", ""),   # human-readable, from rules.yaml
                "yaml_enabled": yaml_enabled,
                "override": override_val,
                "effective_enabled": _is_rule_enabled(rule_id, yaml_enabled, overrides),
                "shared_across_services": len(rule_services(rule_id)) > 1,
                # Threshold state — this is what a "modify thresholds" UI should pre-fill from.
                "yaml_thresholds": yaml_thresholds,
                "threshold_override": threshold_override,
                "effective_thresholds": threshold_override if threshold_override is not None else yaml_thresholds,
            })

    return {"rules": rules_out}


@router.get("/scoring/risk-bands", status_code=status.HTTP_200_OK)
def get_risk_bands():
    """
    Return the current risk-band state: YAML default (scores.yaml),
    any active Redis override, and the effective bands actually being
    used to classify scores right now. Pre-fills a "modify risk bands" UI.
    """
    yaml_bands = load_scores()["risk_bands"]

    try:
        raw_override = redis_client.get(_REDIS_BAND_OVERRIDES_KEY)
    except Exception as exc:
        raise _redis_fail("risk-band override", exc) from exc

    override = None
    if raw_override:
        try:
            override = json.loads(raw_override)
        except ValueError:
            logger.warning("[ADMIN] Corrupt risk-band override skipped")

    return {
        "yaml_risk_bands": yaml_bands,
        "override": override,                                   # null if none active
        "effective_risk_bands": override if override is not None else yaml_bands,
    }


# ---------------------------------------------------------------------------
# Per-service threshold overrides
# ---------------------------------------------------------------------------

class ThresholdBand(BaseModel):
    """One [min, max?, weight] band. max omitted = open-ended (>= min)."""
    min: float
    max: Optional[float] = None
    weight: int


class ThresholdOverrideRequest(BaseModel):
    """Full replacement band list for one (service, rule_id) threshold override."""
    thresholds: list[ThresholdBand]


@router.put("/rules/{service}/{rule_id}/thresholds", status_code=status.HTTP_200_OK)
def set_threshold_override(service: str, rule_id: str, body: ThresholdOverrideRequest, actor: dict = Depends(_require_admin)):
    """
    Replace a rule's threshold bands for one service. Validated for
    ordering/overlap before writing (validate_threshold_payload). Takes
    effect on the very next /v2/score event evaluating this rule — no
    cache, no reload needed.
    """
    service = service.upper()
    if service not in SERVICE_RULE_PATHS:
        raise HTTPException(status_code=400, detail=f"Unknown service '{service}'")

    rules_config = load_rules(SERVICE_RULE_PATHS[service])
    if rule_id not in rules_config.get("rules", {}):
        raise HTTPException(
            status_code=404, detail=f"No rule '{rule_id}' defined for service '{service}'"
        )

    thresholds_raw = [b.model_dump(exclude_none=True) for b in body.thresholds]
    error = validate_threshold_payload(thresholds_raw)
    if error:
        raise HTTPException(status_code=422, detail=error)

    try:
        redis_client.hset(
            _REDIS_THRESHOLD_OVERRIDES_KEY,
            f"{service}:{rule_id}",
            json.dumps(thresholds_raw),
        )
    except Exception as exc:
        raise _redis_fail("threshold set", exc) from exc
    _audit(actor, "threshold_set", service=service, rule_id=rule_id, thresholds=thresholds_raw)
    return {
        "service": service,
        "rule_id": rule_id,
        "thresholds": thresholds_raw,
        "status": "override_set",
    }


@router.delete("/rules/{service}/{rule_id}/thresholds", status_code=status.HTTP_200_OK)
def clear_threshold_override(service: str, rule_id: str, actor: dict = Depends(_require_admin)):
    """
    Remove a threshold override — reverts to YAML-defined bands immediately.
    """
    service = service.upper()
    if service not in SERVICE_RULE_PATHS:
        raise HTTPException(status_code=400, detail=f"Unknown service '{service}'")

    try:
        removed = redis_client.hdel(_REDIS_THRESHOLD_OVERRIDES_KEY, f"{service}:{rule_id}")
    except Exception as exc:
        raise _redis_fail("threshold clear", exc) from exc
    if removed == 0:
        raise HTTPException(
            status_code=404,
            detail=f"No threshold override set for {service}:{rule_id}",
        )
    _audit(actor, "threshold_clear", service=service, rule_id=rule_id)
    return {"service": service, "rule_id": rule_id, "status": "override_cleared"}


# ---------------------------------------------------------------------------
# Risk-band overrides
# ---------------------------------------------------------------------------

class RiskBandsRequest(BaseModel):
    """
    Full risk-band set — [min, max] per band. Must cover 0-100 with no
    gaps/overlaps (validated by validate_risk_bands). This is atomic:
    unlike thresholds, you cannot update one band alone — every PUT must
    supply the complete set.
    """
    NORISK: list[float]
    LOW: list[float]
    MEDIUM: list[float]
    HIGH: list[float]
    CRITICAL: list[float]


@router.put("/scoring/risk-bands", status_code=status.HTTP_200_OK)
def set_risk_bands(body: RiskBandsRequest, actor: dict = Depends(_require_admin)):
    """
    Overwrite the entire risk-band set. Global (not per-service) — every
    /v2/score call across every service uses these bands the moment this
    write succeeds. Highest-blast-radius endpoint in this file; consider
    a confirmation step in the frontend before calling this.
    """
    bands = body.model_dump()
    error = validate_risk_bands(bands)
    if error:
        raise HTTPException(status_code=422, detail=error)

    try:
        redis_client.set(_REDIS_BAND_OVERRIDES_KEY, json.dumps(bands))
    except Exception as exc:
        raise _redis_fail("risk bands set", exc) from exc
    _audit(actor, "risk_bands_set", bands=bands)
    return {"risk_bands": bands, "status": "override_set"}


@router.delete("/scoring/risk-bands", status_code=status.HTTP_200_OK)
def clear_risk_bands(actor: dict = Depends(_require_admin)):
    """Remove the risk-band override — reverts to scores.yaml immediately."""
    try:
        removed = redis_client.delete(_REDIS_BAND_OVERRIDES_KEY)
    except Exception as exc:
        raise _redis_fail("risk bands clear", exc) from exc
    if removed == 0:
        raise HTTPException(
            status_code=404, detail="No risk-band override is currently active"
        )
    _audit(actor, "risk_bands_clear")
    return {"status": "override_cleared"}


# ---------------------------------------------------------------------------
# IP management
#
# flag_ip() / unflag_ip() change Postgres AND Redis or neither, and commit
# the DB themselves. These routes therefore never commit or roll back; a
# DATABASE_ERROR / REDIS_ERROR propagates to api.py and becomes a 503.
# ---------------------------------------------------------------------------

class IPFlagRequest(BaseModel):
    """IP to add to the blocklist, with an optional operator-supplied reason."""
    ip: str
    reason: str = Field("manual_admin_flag", min_length=1, max_length=100)

    @field_validator("ip")
    @classmethod
    def ip_valid(cls, v):
        v = v.strip()
        try:
            return normalize_ip(v)
        except ValueError:
            raise ValueError(f"invalid IP address: {v!r}")


@router.get("/ip/flagged", status_code=status.HTTP_200_OK)
def get_flagged_ips():
    """
    List currently flagged IPs from both sources, plus drift between them:
      db    — active Postgres rows (src_ip, flag_reason, flagged_by, flagged_at)
      redis — members of the ip:flagged set, which is what IP_BLOCKLIST_MATCH
              actually reads at scoring time
      drift — in_db_not_redis: recorded but NOT enforced (usually a Redis
              flush/restart without a re-seed); in_redis_not_db: enforced
              but has no audit record

    Either source failing returns 503; a partial result is never returned.
    """
    db = get_db_connection()
    try:
        return list_flagged_ips(db_connection=db)
    except RuntimeError:
        raise      # DATABASE_ERROR / REDIS_ERROR -> api.py handler -> 503
    except Exception as exc:
        logger.exception("[ADMIN] Failed to list flagged IPs: %s", exc)
        raise HTTPException(status_code=500, detail="Failed to read blocklist state") from exc
    finally:
        release_db_connection(db)


@router.post("/ip/flag", status_code=status.HTTP_200_OK)
def flag_ip_route(body: IPFlagRequest, actor: dict = Depends(_require_admin)):
    """
    Add an IP to Postgres (durable audit record) AND Redis (hot-path lookup
    used by IP scoring), or to neither. If Redis or the DB is unavailable the
    call returns 503 and nothing is recorded, so the admin can simply retry.
    Records which admin performed the flag (from the verified session).
    """
    db = get_db_connection()
    try:
        flag_ip(body.ip, reason=body.reason, db_connection=db, flagged_by=actor["sub"])
    finally:
        release_db_connection(db)
    _audit(actor, "ip_flag", ip=body.ip, reason=body.reason)
    return {"ip": body.ip, "status": "blocked", "flagged_by": actor["email"]}


@router.delete("/ip/{ip}", status_code=status.HTTP_200_OK)
def unflag_ip_route(ip: str, actor: dict = Depends(_require_admin)):
    """
    Remove an IP from Postgres AND Redis, or from neither. 404 if it is not
    an active flag in the DB. Redis or DB unavailable returns 503 with
    nothing changed.
    """
    try:
        ip = normalize_ip(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"invalid IP address: {ip!r}")
    db = get_db_connection()
    try:
        found = unflag_ip(ip, db_connection=db, unflagged_by=actor["sub"])
    finally:
        release_db_connection(db)
    if not found:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"IP {ip} not found in blocklist",
        )
    _audit(actor, "ip_unflag", ip=ip)
    return {"ip": ip, "status": "unblocked", "unflagged_by": actor["email"]}


@router.get("/db/pool-stats", status_code=status.HTTP_200_OK)
def get_db_pool_stats():
    """DB pool usage for the worker that handled this request (not all workers)."""
    return {"pid": os.getpid(), "pool": pool_stats()}


# ---------------------------------------------------------------------------
# Config hot-reload
# ---------------------------------------------------------------------------

def _invalidate_all_hotconfigs() -> list[str]:
    """
    Force every HotConfig instance in the engine — plus the separate
    rules.yaml/scores.yaml caches, which have their own invalidate
    functions rather than being plain HotConfig instances — to reload
    from disk on their next .get() call, instead of waiting out their
    normal 5-minute TTL. Returns the list of config names successfully
    invalidated (a partial failure on one config does not block the rest).
    """

    configs = {
        "exception_scores":       _exception_scores_config,
        "subscriber_type_modifiers": _subscriber_type_modifiers_config,
        "session_config":         _session_config,
        "cross_service_patterns": _patterns_config,
        "service_weights":        _weights_config,
        "geo_policy":             _GEO_POLICY_CONFIG,
        "rate_limits":            _RATE_LIMITS_CONFIG,
        "idempotency_config":     _IDEMPOTENCY_CONFIG,
        "profile_amplifier":      _profile_amp_config,
        "rule_reasons":           _rule_reasons_config,
    }

    reloaded = []
    for name, cfg in configs.items():
        try:
            cfg.invalidate()
            reloaded.append(name)
        except Exception as exc:
            logger.warning("[ADMIN] Failed to invalidate config %s: %s", name, exc)

    try:
        invalidate_all_rules()
        reloaded.append("rules")
    except Exception as exc:
        logger.warning("[ADMIN] Failed to invalidate rules: %s", exc)

    try:
        invalidate_scores()
        reloaded.append("scores")
    except Exception as exc:
        logger.warning("[ADMIN] Failed to invalidate scores: %s", exc)

    return reloaded


@router.post("/config/reload", status_code=status.HTTP_200_OK)
def reload_config(actor: dict = Depends(_require_admin)):
    """
    Emergency "reload everything now" button. Normal YAML edits are picked up
    automatically by each worker within ~2 seconds (file mtime check); this
    forces every HotConfig in every worker to reload regardless.

    The local reload always happens. The Redis epoch bump that tells OTHER
    workers is best-effort: if Redis is down, broadcast_to_other_workers is
    false and the other workers rely on the file-change check / TTL.
    """
    try:
        reloaded = _invalidate_all_hotconfigs()
    except Exception as exc:
        logger.error("[ADMIN] Config reload failed: %s", exc)
        raise HTTPException(status_code=500, detail="Config reload failed") from exc

    try:
        bump_reload_epoch()
        broadcast = True
    except Exception as exc:
        logger.warning("[ADMIN] Reload epoch bump failed; other workers rely on file-change check/TTL: %s", exc)
        broadcast = False

    _audit(actor, "config_reload", configs=reloaded, broadcast=broadcast)
    return {
        "status": "reloaded",
        "configs": reloaded,
        "broadcast_to_other_workers": broadcast,
    }


# ---------------------------------------------------------------------------
# Exception score overrides
#
# exception_score is ADDITIVE to raw_score (see scoring/engine.py
# compute_event_score): final = min(100, raw_score + exception_score).
# The YAML/override default for an unmapped code is 0 (the additive
# identity — "no effect"), NOT 1.0.
# ---------------------------------------------------------------------------

# NOTE: this key MUST match _REDIS_SCORING_OVERRIDES_KEY in scoring/engine.py
# exactly — a mismatch here means overrides are written but never read
# during actual scoring.
_REDIS_EXCEPTION_SCORE_OVERRIDES_KEY = "score:exception_score_overrides"


class ExceptionScoreOverrideRequest(BaseModel):
    """Flat point value ADDED to raw_score when this exception_code is present on an event."""
    adder: int = Field(
        ...,
        ge=_MIN_EXCEPTION_ADDER,
        le=_MAX_EXCEPTION_ADDER,
        description="Points added to raw_score when this exception_code is present. Must be 0-100.",
    )


@router.get("/scoring/exception-score", status_code=status.HTTP_200_OK)
def get_exception_scores():
    """
    List every known exception code with its description, YAML default
    value, any active Redis override, and the effective adder in use.
    """
    yaml_scores = _exception_scores_config.get()

    try:
        raw_overrides = redis_client.hgetall(_REDIS_EXCEPTION_SCORE_OVERRIDES_KEY) or {}
    except Exception as exc:
        raise _redis_fail("exception score overrides", exc) from exc

    overrides = {}
    for k, v in raw_overrides.items():
        parsed = _num_or_none(v, float, "exception score", k)
        if parsed is not None:
            overrides[k] = parsed

    all_codes = set(yaml_scores.keys()) | set(overrides.keys())

    codes_out = []
    for code in sorted(all_codes):
        code_cfg = yaml_scores.get(code)
        defined_in_yaml = code_cfg is not None
        yaml_value = code_cfg.get("value", 0.0) if code_cfg else None
        override_val = overrides.get(code)

        codes_out.append({
            "code": code,
            "description": (
                code_cfg.get("description", "") if code_cfg
                else "(override only — not defined in exception_scores.yaml)"
            ),
            "defined_in_yaml": defined_in_yaml,
            "yaml_score": yaml_value,
            "override": override_val,
            "effective_score": override_val if override_val is not None else (yaml_value or 0.0),
        })

    return {"exception_scores": codes_out}


@router.put("/scoring/exception-score/{code}", status_code=status.HTTP_200_OK)
def set_exception_score_override(
    code: str, body: ExceptionScoreOverrideRequest, actor: dict = Depends(_require_admin)
):
    """
    Set (or replace) the point-adder for one exception code. Bounded to
    keep a single misconfigured code from being able to push an otherwise
    clean event straight to CRITICAL on its own. Takes
    effect on the very next /v2/score event carrying this exception_code.
    """
    try:
        redis_client.hset(_REDIS_EXCEPTION_SCORE_OVERRIDES_KEY, code, body.adder)
    except Exception as exc:
        raise _redis_fail("exception score set", exc) from exc
    _audit(actor, "exception_score_set", code=code, adder=body.adder)
    return {"code": code, "adder": body.adder, "status": "override_set"}


@router.delete("/scoring/exception-score/{code}", status_code=status.HTTP_200_OK)
def clear_score_override(code: str, actor: dict = Depends(_require_admin)):
    """Remove a code's override — reverts to its YAML-defined value (or 0 if unmapped)."""
    try:
        removed = redis_client.hdel(_REDIS_EXCEPTION_SCORE_OVERRIDES_KEY, code)
    except Exception as exc:
        raise _redis_fail("exception score clear", exc) from exc
    if removed == 0:
        raise HTTPException(status_code=404, detail=f"No score override set for {code}")
    _audit(actor, "exception_score_clear", code=code)
    return {"code": code, "status": "override_cleared"}


# ---------------------------------------------------------------------------
# Subscriber-type modifier overrides
#
# MULTIPLICATIVE against a triggered rule's weight (scoring/engine.py
# compute_event_score): adjusted = int(weight * modifier), bounded [0.0, 1.0]
# (dampening only). Redis hash field is "SUBSCRIBER_TYPE:RULE_ID", or
# "SUBSCRIBER_TYPE:__all__" to silence every rule for that type.
# ---------------------------------------------------------------------------
_ALL_RULES_ALIASES = {"all", "__all__", "*"}

_REDIS_SUBSCRIBER_TYPE_MODIFIER_OVERRIDES_KEY = "score:subscriber_type_modifier_overrides"

def _normalize_rule_id(rule_id: str) -> str:
    if rule_id.strip().lower() in _ALL_RULES_ALIASES:
        return "__all__"
    return rule_id


class SubscriberTypeModifierOverrideRequest(BaseModel):
    """Multiplier (0.0-1.0) applied to a rule's weight for this subscriber type."""
    value: float


@router.get("/scoring/subscriber-type-modifiers", status_code=status.HTTP_200_OK)
def get_subscriber_type_modifiers():
    """
    Every subscriber type, each rule_id with a YAML default or active override,
    and the effective modifier.
    """
    yaml_cfg = _subscriber_type_modifiers_config.get() or {}

    try:
        raw_overrides = redis_client.hgetall(_REDIS_SUBSCRIBER_TYPE_MODIFIER_OVERRIDES_KEY) or {}
    except Exception as exc:
        raise _redis_fail("subscriber type modifier overrides", exc) from exc

    overrides_by_type: dict[str, dict[str, float]] = {}
    for combined_key, val in raw_overrides.items():
        if ":" not in combined_key:
            continue
        parsed = _num_or_none(val, float, "subscriber type modifier", combined_key)
        if parsed is None:
            continue
        type_part, rule_part = combined_key.split(":", 1)
        overrides_by_type.setdefault(type_part, {})[rule_part] = parsed

    all_types = VALID_SUBSCRIBER_TYPES | set(yaml_cfg.keys()) | set(overrides_by_type.keys())

    types_out = []
    for subscriber_type in sorted(all_types):
        yaml_rules = yaml_cfg.get(subscriber_type, {}) or {}
        type_overrides = overrides_by_type.get(subscriber_type, {})

        rules_out = []
        for rule_id in sorted(set(yaml_rules.keys()) | set(type_overrides.keys())):
            yaml_rule_cfg = yaml_rules.get(rule_id, {})
            yaml_value = yaml_rule_cfg.get("value") if yaml_rule_cfg else None
            override_val = type_overrides.get(rule_id)

            if override_val is not None:
                effective = override_val
            elif type_overrides.get("__all__") is not None and rule_id != "__all__":
                effective = type_overrides["__all__"]
            elif "__all__" in yaml_rules and rule_id != "__all__":
                effective = float(yaml_rules["__all__"].get("value", 0.0))
            elif yaml_value is not None:
                effective = yaml_value
            else:
                effective = 1.0

            rules_out.append({
                "rule_id": rule_id,
                "description": yaml_rule_cfg.get("description", "") if yaml_rule_cfg else "",
                "yaml_value": yaml_value,
                "override": override_val,
                "effective_value": effective,
            })

        types_out.append({"subscriber_type": subscriber_type, "rules": rules_out})

    return {"subscriber_type_modifiers": types_out}


@router.put("/scoring/subscriber-type-modifiers/{subscriber_type}/{rule_id}",
            status_code=status.HTTP_200_OK)
def set_subscriber_type_modifier_override(
    subscriber_type: str, rule_id: str, body: SubscriberTypeModifierOverrideRequest,
    actor: dict = Depends(_require_admin),
):
    """Set (or replace) the weight multiplier for one (subscriber_type, rule_id) pair."""
    subscriber_type = subscriber_type.upper()
    if subscriber_type not in VALID_SUBSCRIBER_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown subscriber_type '{subscriber_type}'. "
                   f"Must be one of {sorted(VALID_SUBSCRIBER_TYPES)}",
        )
    rule_id = _normalize_rule_id(rule_id)
    if rule_id != "__all__" and not rule_services(rule_id):
        raise HTTPException(
            status_code=404,
            detail=f"Unknown rule_id '{rule_id}' — not defined in any service rules YAML",
        )
    error = validate_subscriber_type_modifier_value(body.value)
    if error:
        raise HTTPException(status_code=422, detail=error)

    try:
        redis_client.hset(_REDIS_SUBSCRIBER_TYPE_MODIFIER_OVERRIDES_KEY,
                          f"{subscriber_type}:{rule_id}", body.value)
    except Exception as exc:
        raise _redis_fail("subscriber type modifier set", exc) from exc
    _audit(actor, "subscriber_type_modifier_set",
           subscriber_type=subscriber_type, rule_id=rule_id, value=body.value)
    return {"subscriber_type": subscriber_type, "rule_id": rule_id,
            "value": body.value, "status": "override_set"}


@router.delete("/scoring/subscriber-type-modifiers/{subscriber_type}/{rule_id}",
               status_code=status.HTTP_200_OK)
def clear_subscriber_type_modifier_override(
    subscriber_type: str, rule_id: str, actor: dict = Depends(_require_admin)
):
    subscriber_type = subscriber_type.upper()
    if subscriber_type not in VALID_SUBSCRIBER_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown subscriber_type '{subscriber_type}'. "
                   f"Must be one of {sorted(VALID_SUBSCRIBER_TYPES)}",
        )
    rule_id = _normalize_rule_id(rule_id)
    try:
        removed = redis_client.hdel(_REDIS_SUBSCRIBER_TYPE_MODIFIER_OVERRIDES_KEY,
                                    f"{subscriber_type}:{rule_id}")
    except Exception as exc:
        raise _redis_fail("subscriber type modifier clear", exc) from exc
    if removed == 0:
        raise HTTPException(
            status_code=404,
            detail=f"No subscriber type modifier override set for {subscriber_type}:{rule_id}",
        )
    _audit(actor, "subscriber_type_modifier_clear",
           subscriber_type=subscriber_type, rule_id=rule_id)
    return {"subscriber_type": subscriber_type, "rule_id": rule_id, "status": "override_cleared"}


# ---------------------------------------------------------------------------
# Rate limit overrides
# ---------------------------------------------------------------------------

_REDIS_RATE_LIMIT_OVERRIDES_KEY = "rate:overrides"


class RateLimitOverrideRequest(BaseModel):
    """Requests-per-minute ceiling to apply, for one service or "global"."""
    rpm: int


@router.get("/scoring/rate-limits", status_code=status.HTTP_200_OK)
def get_rate_limits():
    """
    List YAML defaults, active Redis overrides, and effective global +
    per-service RPM ceilings currently enforced by check_rate_limit /
    check_service_rate_limit.
    """
    yaml_limits = _RATE_LIMITS_CONFIG.get()
    try:
        raw_overrides = redis_client.hgetall(_REDIS_RATE_LIMIT_OVERRIDES_KEY) or {}
    except Exception as exc:
        raise _redis_fail("rate limit overrides", exc) from exc

    overrides = {}
    for k, v in raw_overrides.items():
        parsed = _num_or_none(v, int, "rate limit", k)
        if parsed is not None:
            overrides[normalize_rate_limit_key(k)] = parsed

    effective_per_service = {
        **yaml_limits.get("per_service", {}),
        **{k: v for k, v in overrides.items() if k != "global"},
    }
    return {
        "yaml_limits": yaml_limits,
        "overrides": overrides,
        "effective_global": overrides.get("global", yaml_limits.get("global", 2000)),
        "effective_per_service": effective_per_service,
    }


@router.put("/scoring/rate-limits/{service_or_global}", status_code=status.HTTP_200_OK)
def set_rate_limit_override(
    service_or_global: str, body: RateLimitOverrideRequest,
    actor: dict = Depends(_require_admin),
):
    """
    Set an RPM ceiling override — service_or_global is either "global"
    (hard ceiling across all requests from one API key), "default" (the
    fallback bucket for unrecognized services), or a service name
    (AUTH/LOGIN/WALLET). Useful during an active incident to
    quickly throttle a service being hammered, without a deploy.
    """
    if body.rpm <= 0:
        raise HTTPException(status_code=422, detail="rpm must be a positive integer")

    key = normalize_rate_limit_key(service_or_global)
    try:
        redis_client.hset(_REDIS_RATE_LIMIT_OVERRIDES_KEY, key, body.rpm)
    except Exception as exc:
        raise _redis_fail("rate limit set", exc) from exc
    _audit(actor, "rate_limit_set", key=key, rpm=body.rpm)
    return {"key": key, "rpm": body.rpm, "status": "override_set"}


@router.delete("/scoring/rate-limits/{service_or_global}", status_code=status.HTTP_200_OK)
def clear_rate_limit_override(service_or_global: str, actor: dict = Depends(_require_admin)):
    """Remove a rate limit override — reverts to the YAML-defined ceiling."""
    key = normalize_rate_limit_key(service_or_global)
    try:
        removed = redis_client.hdel(_REDIS_RATE_LIMIT_OVERRIDES_KEY, key)
    except Exception as exc:
        raise _redis_fail("rate limit clear", exc) from exc
    if removed == 0:
        raise HTTPException(status_code=404, detail=f"No rate limit override set for {key}")
    _audit(actor, "rate_limit_clear", key=key)
    return {"key": key, "status": "override_cleared"}