"""
Canonical domain constants for the fraud analytics engine.

Keep this module limited to values that are stable across deployments.
Operational settings such as TTLs, thresholds, weights, rate limits, and
rule definitions belong in config/*.yaml.
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# Service taxonomy
# ---------------------------------------------------------------------------
# Incoming service values map to the canonical service name used by
# rules, scoring, profiles, persistence, and configuration.
TAXONOMY_TO_SERVICE: dict[str, str] = {
    "auth": "AUTH",
    "login": "LOGIN",
    "wallet": "WALLET",
}

SERVICE_TO_TAXONOMY: dict[str, str] = {
    service: taxonomy
    for taxonomy, service in TAXONOMY_TO_SERVICE.items()
}

VALID_TAXONOMIES = frozenset(TAXONOMY_TO_SERVICE)
VALID_SERVICES = frozenset(TAXONOMY_TO_SERVICE.values())

# Allowed sub-methods per taxonomy. A taxonomy not listed here accepts none.
VALID_SUB_METHODS: dict[str, frozenset[str]] = {
    "auth": frozenset({"pin", "wallet","face"}),
}

# ---------------------------------------------------------------------------
# Risk levels
# ---------------------------------------------------------------------------
# Keep this order stable. Numeric comparisons elsewhere in the engine use
# the position of a risk level to determine which level is more severe.
RISK_LEVELS = ("NORISK", "LOW", "MEDIUM", "HIGH", "CRITICAL")
RISK_LEVELS_SET = frozenset(RISK_LEVELS)


# ---------------------------------------------------------------------------
# Actor and execution context vocabulary
# ---------------------------------------------------------------------------

VALID_ACTOR_TYPES = frozenset(
    {"citizen", "resident", "visitor", "agent", "admin", "system"}
)

# actor_type is stored and used as the subscriber type, upper-cased.
VALID_SUBSCRIBER_TYPES = frozenset(a.upper() for a in VALID_ACTOR_TYPES)

VALID_ENVIRONMENTS = frozenset({"prod", "staging", "sandbox"})


# ---------------------------------------------------------------------------
# Application metadata
# ---------------------------------------------------------------------------
SERVICE_NAME = "fraud-analytics"

# ---------------------------------------------------------------------------
# Portal (dashboard login) roles and registration status.
# ---------------------------------------------------------------------------
ROLE_SUPERADMIN = "SUPERADMIN"
ROLE_ADMIN      = "ADMIN"
ROLE_REVIEWER   = "REVIEWER"

PORTAL_ROLES      = frozenset({ROLE_SUPERADMIN, ROLE_ADMIN, ROLE_REVIEWER})
ASSIGNABLE_ROLES  = frozenset({ROLE_ADMIN, ROLE_REVIEWER})   # superadmin can grant only these

STATUS_PENDING  = "PENDING"
STATUS_APPROVED = "APPROVED"
STATUS_REJECTED = "REJECTED"


# ---------------------------------------------------------------------------
# Account e-mail delivery (portal_users.email_kind / portal_users.email_status).
# ---------------------------------------------------------------------------
EMAIL_KIND_REGISTRATION_ALERT = "REGISTRATION_ALERT"
EMAIL_KIND_APPROVED           = "APPROVED"
EMAIL_KIND_REJECTED           = "REJECTED"
EMAIL_KINDS = frozenset({
    EMAIL_KIND_REGISTRATION_ALERT, EMAIL_KIND_APPROVED, EMAIL_KIND_REJECTED,
})

EMAIL_STATUS_PENDING = "PENDING"
EMAIL_STATUS_SENT    = "SENT"
EMAIL_STATUS_FAILED  = "FAILED"
EMAIL_STATUS_SKIPPED = "SKIPPED"   # registration alert that became moot before sending
EMAIL_STATUSES = frozenset({
    EMAIL_STATUS_PENDING, EMAIL_STATUS_SENT, EMAIL_STATUS_FAILED, EMAIL_STATUS_SKIPPED,
})

# ---------------------------------------------------------------------------
# Event processing status (subscriber_events.status / event_failure_reason)
# ---------------------------------------------------------------------------
EVENT_STATUS_IN_PROGRESS = "IN_PROGRESS"
EVENT_STATUS_SCORED      = "SCORED"
EVENT_STATUS_FAILED      = "FAILED"

# Background steps (subscriber_events.profile_update_status / baseline_update_status)
STEP_IN_PROGRESS = "IN_PROGRESS"
STEP_DONE        = "UPDATED"
STEP_FAILED      = "FAILED"

# Short, user-friendly reasons. Max 30 chars (column is VARCHAR(30)).
REASON_REDIS      = "Redis was unavailable"
REASON_DATABASE   = "Database was unavailable"
REASON_RULES      = "Scoring rules failed"
REASON_DECISION   = "Decision could not be saved"
REASON_UNEXPECTED = "Unexpected error"

FAILURE_REASONS = frozenset({
    REASON_REDIS, REASON_DATABASE, REASON_RULES,
    REASON_DECISION, REASON_UNEXPECTED,
})

# ---------------------------------------------------------------------------
# Shadow scoring and baseline behavior anomaly detection
# ---------------------------------------------------------------------------
SHADOW_BASELINE_SCORING = True
SHADOW_PROFILE_AMPLIFIER = True
BASELINE_RULE_ID = "BASELINE_BEHAVIOR_ANOMALY"