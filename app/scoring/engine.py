"""
Fraud score calculation and risk classification engine.

Responsibilities:
    - Load baseline scoring configuration through HotConfig.
    - Apply administrator-managed risk-band overrides from Redis.
    - Apply subscriber_type-based rule-weight modifiers.
    - Apply exception-code scoring.
    - Calculate the final event score.
    - Classify the final score into a configured risk band.

Configuration:
    scoring/scores.yaml
        Baseline final-score risk bands.

    config/subscriber_type_modifiers_config.yaml
        Baseline subscriber_type-based rule modifiers.

    config/exception_scores.yaml
        Baseline exception-code scores.

Runtime administrator overrides are read directly from Redis so changes apply
to the next scoring request without waiting for a local cache.

"""

import json
from pathlib import Path
from typing import Optional
import math
from core.config_loader import HotConfig
from core.constants import VALID_SUBSCRIBER_TYPES
from core.errors import ErrorCode
from core.logger import logger
from storage.redis_client import redis_client
from storage.redis_utils import redis_failure

_APP_DIR = Path(__file__).resolve().parent.parent
_scores_config: HotConfig | None = None



# Risk-band override, written by PUT /v2/admin/scoring/risk-bands.
# No local caching: it is read directly from Redis by get_effective_risk_bands()
# (once per scored event), so admin changes apply on the very next /v2/score
# call. Global (not per-service), since risk bands classify a single 0-100
# score space shared by every service.
_REDIS_BAND_OVERRIDES_KEY = "score:band_overrides"
_REQUIRED_RISK_BANDS = {"NORISK", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
SCORES_CONFIG_PATH = str(_APP_DIR / "scoring/scores.yaml")

def load_scores(scores_file_path: str = SCORES_CONFIG_PATH) -> dict:
    global _scores_config
    if _scores_config is None:
        _scores_config = HotConfig(Path(scores_file_path))

    try:
        score_config = _scores_config.get()
    except RuntimeError as exc:
        logger.exception(f"{ErrorCode.INTERNAL_ERROR}: Failed to load scoring config")
        raise RuntimeError(ErrorCode.INTERNAL_ERROR) from exc

    if not score_config or "risk_bands" not in score_config:
        logger.error(f"{ErrorCode.INTERNAL_ERROR}: Invalid scoring configuration structure")
        raise RuntimeError(ErrorCode.INTERNAL_ERROR)

    return score_config


def invalidate_scores() -> None:
    """Invalidate the cached score configuration.called in admin_api"""
    if _scores_config is not None:
        _scores_config.invalidate()


def validate_risk_bands(bands: dict) -> Optional[str]:
    """
    Strict validation for admin-supplied risk-band override payloads
    (PUT /v2/admin/scoring/risk-bands).

    Unlike thresholds (per-rule, independent), risk bands are one
    interlocking whole — every call must supply the complete set, covering
    0-100 with no gaps or overlaps, since classify_risk() needs every
    possible score to land in exactly one band.

    Rules enforced:
      - exactly the 5 required band names, no more, no less
      - each value is a [min, max] pair
      - lowest band starts at 0, highest band ends at 100
      - bands are contiguous when sorted by min (prev_max + 1 == next_min)
      - no band has min > max

    Returns None if valid, otherwise a human-readable error message.called in admin_api.
    """
    if set(bands.keys()) != _REQUIRED_RISK_BANDS:
        missing = _REQUIRED_RISK_BANDS - set(bands.keys())
        extra = set(bands.keys()) - _REQUIRED_RISK_BANDS
        parts = []
        if missing:
            parts.append(f"missing: {sorted(missing)}")
        if extra:
            parts.append(f"unexpected: {sorted(extra)}")
        return f"risk bands must be exactly {sorted(_REQUIRED_RISK_BANDS)} — " + "; ".join(parts)

    try:
        entries = sorted(
            ((float(v[0]), float(v[1]), k) for k, v in bands.items()),
            key=lambda x: x[0],
        )
    except (TypeError, IndexError, ValueError, KeyError):
        return "each band must be a [min, max] pair of numbers"

    for lo, hi, name in entries:
        if lo > hi:
            return f"{name}: min ({lo}) is greater than max ({hi})"

    if entries[0][0] != 0:
        return f"lowest band ({entries[0][2]}) must start at 0, got {entries[0][0]}"
    if entries[-1][1] != 100:
        return f"highest band ({entries[-1][2]}) must end at 100, got {entries[-1][1]}"

    for i in range(1, len(entries)):
        prev_max = entries[i - 1][1]
        curr_min = entries[i][0]
        if curr_min != prev_max + 1:
            return (
                f"gap or overlap between {entries[i - 1][2]} (max={prev_max}) "
                f"and {entries[i][2]} (min={curr_min}) — bands must be contiguous"
            )

    return None

def _fetch_band_override() -> Optional[dict]:
    """
    Fetch the global risk-band override, if one is set.

    No local caching: a direct Redis read on every call, so an admin
    PUT/DELETE is reflected on the very next /v2/score call.
    Redis error raises REDIS_ERROR; a missing or corrupt value returns None (use YAML).
    """
    try:
        raw = redis_client.get(_REDIS_BAND_OVERRIDES_KEY)
    except Exception as exc:
        raise redis_failure("risk-band override", exc) from exc
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        logger.warning("[SCORING] Corrupt risk-band override, using YAML")
        return None


# ---------------------------------------------------------------------------
# Subscriber-type-based weight modifiers
# ---------------------------------------------------------------------------
# Baseline modifiers are loaded from YAML through HotConfig. Runtime
# administrator overrides are stored in Redis and read directly for each
# scoring request.
# ---------------------------------------------------------------------------

_subscriber_type_modifiers_config = HotConfig(_APP_DIR / "config/subscriber_type_modifiers_config.yaml")
_REDIS_SUBSCRIBER_TYPE_MODIFIER_OVERRIDES_KEY = "score:subscriber_type_modifier_overrides"


def validate_subscriber_type_modifier_value(value) -> Optional[str]:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return "value must be numeric"
    if not (0.0 <= v <= 1.0):
        return f"value ({v}) must be between 0.0 and 1.0"
    return None


def _fetch_subscriber_type_modifier_override(subscriber_type: str, rule_id: str) -> Optional[float]:
    try:
        raw = redis_client.hget(
            _REDIS_SUBSCRIBER_TYPE_MODIFIER_OVERRIDES_KEY, f"{subscriber_type}:{rule_id}"
        )
    except Exception as exc:
        raise redis_failure(
            f"subscriber type modifier override {subscriber_type}:{rule_id}", exc
        ) from exc
    try:
        return float(raw) if raw is not None else None
    except (TypeError, ValueError):
        logger.warning("[SCORING] Corrupt subscriber type modifier override %s:%s, using YAML",
                       subscriber_type, rule_id)
        return None


def _get_subscriber_type_modifier(rule_id: str, subscriber_type: Optional[str]) -> float:
    """
    Priority: Redis (type, rule) > Redis (type, __all__) > YAML __all__ >
    YAML (type, rule) > 1.0.
    """
    if not subscriber_type:
        return 1.0
    key = subscriber_type.upper()
    if key not in VALID_SUBSCRIBER_TYPES:
        return 1.0

    override = _fetch_subscriber_type_modifier_override(key, rule_id)
    if override is not None:
        return override
    override_all = _fetch_subscriber_type_modifier_override(key, "__all__")
    if override_all is not None:
        return override_all

    yaml_modifiers = _subscriber_type_modifiers_config.get().get(key, {}) or {}
    if "__all__" in yaml_modifiers:
        return float(yaml_modifiers["__all__"].get("value", 0.0))
    rule_cfg = yaml_modifiers.get(rule_id)
    if rule_cfg is not None:
        return float(rule_cfg.get("value", 1.0))
    return 1.0


# ---------------------------------------------------------------------------
# Exception-code scoring
# ---------------------------------------------------------------------------
_exception_scores_config = HotConfig(_APP_DIR / "config/exception_scores.yaml")


_REDIS_SCORING_OVERRIDES_KEY = "score:exception_score_overrides"

def _fetch_scoring_override(exception_code: str) -> Optional[float]:
    """No local cache — fresh Redis read every call, matches band/threshold pattern."""
    try:
        raw = redis_client.hget(_REDIS_SCORING_OVERRIDES_KEY, exception_code)
    except Exception as exc:
        raise redis_failure(f"exception score override {exception_code}", exc) from exc
    try:
        return float(raw) if raw is not None else None
    except (TypeError, ValueError):
        logger.warning("[SCORING] Corrupt score override %s, using YAML", exception_code)
        return None


def _get_exception_scoring(exception_code: Optional[str]) -> float:
    """Resolve an exception score from Redis override or YAML baseline."""
    if not exception_code:
        return 0.0
    override = _fetch_scoring_override(exception_code)
    if override is not None:
        return override
    scorings = _exception_scores_config.get()
    code_cfg = scorings.get(exception_code)
    if not code_cfg:
        return 0.0
    return float(code_cfg.get("value", 0.0))



# ---------------------------------------------------------------------------
# Event score calculation
# ---------------------------------------------------------------------------
def compute_event_score(
    triggered_rules: list,
    subscriber_type: Optional[str] = None,
    exception_code: Optional[str] = None,
) -> dict:
    """
    Compute the final fraud score for a single event.

    Steps:
    1. Apply subscriber_type modifiers to each triggered rule's weight
    2. Sum subscriber_type-adjusted weights (raw_score)
    3. Apply exception scorer (caller-reported anomaly, from YAML)
    4. Cap at 100

    Returns a dict with final_score, raw_score, and adjustments.
    """
    try:
        exception_score = _get_exception_scoring(exception_code)

        subscriber_type_adjusted_weights: dict[str, dict] = {}
        raw_score = 0

        for rule in triggered_rules:
            rule_id  = rule["rule_id"]
            modifier = _get_subscriber_type_modifier(rule_id, subscriber_type)
            adjusted = int(rule["weight"] * modifier)
            subscriber_type_adjusted_weights[rule_id] = {
                "weight":        adjusted,
                "base_weight":   rule.get("base_weight", rule["weight"]),
                "chain_multiplier": rule.get("chain_multiplier"),
                "chain_reason":  rule.get("chain_reason"),
                "subscriber_type_modifier": modifier,
            }
            raw_score += adjusted

        amplified_score = int(raw_score + exception_score)
        final_score     = max(0, min(100, amplified_score))

        return {
            "final_score":           final_score,
            "raw_score":             raw_score,
            "exception_score":   exception_score,
            "subscriber_type_adjusted_weights": subscriber_type_adjusted_weights,
        }

    except RuntimeError:
        raise

    except Exception as exc:
        logger.exception(f"{ErrorCode.INTERNAL_ERROR}: Score computation failed")
        raise RuntimeError(ErrorCode.INTERNAL_ERROR) from exc


def apply_session_amplifier(score: int, session_amplifier: float) -> int:
    """Apply the session-level multiplier and cap the result at 100."""
    return min(100, int(score * session_amplifier))

def get_effective_risk_bands() -> dict:
    override = _fetch_band_override()          # raises on Redis failure
    return override if override is not None else load_scores()["risk_bands"]


def classify_risk(score: float, risk_bands: dict | None = None) -> str:
    """Band name for an integer score. Pass risk_bands to avoid a Redis read."""
    bands = risk_bands if risk_bands is not None else get_effective_risk_bands()
    for level, (low, high) in bands.items():
        if low <= score <= high:
            return level
    return "UNKNOWN"


def classify_score_band(score: float) -> str:
    rounded = math.floor(max(0.0, min(100.0, float(score))) + 0.5)
    return classify_risk(rounded)