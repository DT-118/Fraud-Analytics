"""
Canonical fraud-event context and payload validation.

Context is the validated event boundary shared by API ingestion,
feature extraction, rule evaluation, and persistence.

Configuration:
    Validation limits are read from environment variables at process startup.
    The application entry point is responsible for loading .env files; this
    module must not call load_dotenv() as an import-time side effect.
"""

from __future__ import annotations
from core.ids import normalize_event_id, normalize_uuid
from core.ip import normalize_ip
import os
from datetime import datetime, timedelta, timezone
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator, model_validator
from pydantic.alias_generators import to_camel
from core.constants import (
    VALID_ACTOR_TYPES, VALID_ENVIRONMENTS,
    VALID_SUB_METHODS, VALID_TAXONOMIES,
)
_CAMEL = dict(alias_generator=to_camel, populate_by_name=True)
# Old public field names, kept in validation messages so error text does not change.
_LEGACY_FIELD_NAMES = {"subscriber_id": "subject_id"}
# ---------------------------------------------------------------------------
# Validation limits
# ---------------------------------------------------------------------------
# These protect the API boundary from malformed or unexpectedly large
# identifiers. They are environment-configurable because deployments may have
# different database/schema constraints.
def _get_positive_int_env(name: str, default: int) -> int:
    """
    Read a positive integer from the environment.

    Raises:
        RuntimeError: If the configured value is not a positive integer.
    """
    raw_value = os.getenv(name, str(default))

    try:
        value = int(raw_value)
    except ValueError as exc:
        raise RuntimeError(
            f"{name} must be a positive integer; got {raw_value!r}"
        ) from exc

    if value <= 0:
        raise RuntimeError(
            f"{name} must be greater than zero; got {value}"
        )

    return value

_MAX_FUTURE_SECONDS = _get_positive_int_env(
    "MAX_FUTURE_SECONDS_TOLERANCE",
    300,
)

_MAX_AGE_SECONDS = _get_positive_int_env(
    "MAX_EVENT_AGE_SECONDS",
    3600,
)

_EXCEPTION_CODE_MAX_LEN = _get_positive_int_env(
    "EXCEPTION_CODE_MAX_LEN",
    64,
)

class SecurityPayload(BaseModel):
    """Security and device attributes used by fraud features."""

    model_config = ConfigDict(extra="ignore", **_CAMEL)

    src_ip: str
    device_id: str | None = None
    geo_loc: str | None = None
    latitude: float | None = Field(default=None, ge=-90.0, le=90.0, allow_inf_nan=False)
    longitude: float | None = Field(default=None, ge=-180.0, le=180.0, allow_inf_nan=False)
    geo_source: str | None = None         # set by us: PROVIDED | REVERSE_GEOCODED
    timezone: str | None = None
    user_agent: str | None = None
    browser_name: str | None = None
    browser_version: str | None = None
    os_version: str | None = None
    screen_resolution: str | None = None
    language: str | None = None

    @field_validator("src_ip")
    @classmethod
    def validate_src_ip(cls, value: str) -> str:
        """Require a syntactically valid IPv4 or IPv6 address."""
        try:
            return normalize_ip(value)
        except ValueError as exc:
            raise ValueError(f"src_ip must be a valid IP address, got: {value!r}") from exc

    @field_validator("geo_loc")
    @classmethod
    def normalize_geo_loc(cls, value: str | None) -> str | None:
        """Blank counts as 'not sent', so lat/long can be used instead."""
        if value is None:
            return None
        return value.strip() or None

    @model_validator(mode="after")
    def check_lat_lon_pair(self):
        # `is None` because 0.0 is a valid coordinate
        if (self.latitude is None) != (self.longitude is None):
            raise ValueError("latitude and longitude must be sent together")
        return self

class BiometricPayload(BaseModel):
    """Optional biometric verification and liveness attributes."""

    model_config = ConfigDict(extra="ignore", **_CAMEL)

    modality: str | None = None  # FACE | FINGER | IRIS
    match_score: float | None = None  # 0.0–1.0
    liveness_result: str | None = None  # LIVE | SPOOF
    liveness_required: bool = False
    face_udb_matched : bool | None = None

    @field_validator("match_score")
    @classmethod
    def validate_match_score(cls, value: float | None) -> float | None:
        """Require biometric match scores to remain within 0.0–1.0."""
        if value is not None and not 0.0 <= value <= 1.0:
            raise ValueError("match_score must be between 0.0 and 1.0")
        return value


class DocumentPayload(BaseModel):
    """Optional document verification attributes used during login."""

    model_config = ConfigDict(extra="ignore", **_CAMEL)

    doc_type: str | None = None  # PASSPORT | ID | DL
    document_udb_matched: bool | None = None


class WalletPayload(BaseModel):
    """Wallet operation details."""

    model_config = ConfigDict(extra="ignore", **_CAMEL)

    wallet_id: str
    credential_id: str
    wallet_action: str  # provision | share


class Context(BaseModel):
    """
    Canonical fraud event.

    Extra fields are ignored intentionally so producers can evolve without
    breaking this consumer contract. Required engine/persistence fields are
    explicitly validated at the event boundary.
    """

    model_config = ConfigDict(extra="ignore", **_CAMEL)

    # -----------------------------------------------------------------------
    # Identifiers
    # -----------------------------------------------------------------------
    correlation_id: str
    transaction_id: str
    event_id: str
    subscriber_id: str = Field(
        alias="subjectId",
        validation_alias=AliasChoices("subjectId", "subject_id"),
    )
    session_id: str 
    request_id: str | None = None

    # -----------------------------------------------------------------------
    # Identity: exception_code is a legacy field that is still used in the 
    # scoring engine and persisted to the DB
    # -----------------------------------------------------------------------
    exception_code: str | None = None

    # -----------------------------------------------------------------------
    # Actor
    # -----------------------------------------------------------------------
    actor_type: str

    # -----------------------------------------------------------------------
    # Action
    # -----------------------------------------------------------------------
    service: str = Field(
        alias="actionTaxonomy",
        validation_alias=AliasChoices("actionTaxonomy", "action_taxonomy"),
    )
    service_sub_method: str | None = Field(
        default=None,
        alias="actionTaxonomySubMethod",
        validation_alias=AliasChoices("actionTaxonomySubMethod", "action_taxonomy_sub_method"),
    )   # e.g. pin, wallet (auth only)
    event_time: datetime
    environment: str
    # Caller asserts biometric authentication was used for this event.
    # Not taxonomy-restricted — AUTH, WALLET can all send it.
    biometric_method: bool = False

    # -----------------------------------------------------------------------
    # Payloads
    # -----------------------------------------------------------------------
    security_payload: SecurityPayload
    biometric_payload: BiometricPayload | None = None
    document_payload: DocumentPayload | None = None
    wallet_payload: WalletPayload | None = None

    # -----------------------------------------------------------------------
    # Event result
    # -----------------------------------------------------------------------
    success: bool

    @field_validator("event_id")
    @classmethod
    def validate_event_id(cls, value: str) -> str:
        """
        Require canonical UUID form and normalize to lowercase so the Redis
        idempotency key, Postgres row and API response all agree.
        """
        return normalize_event_id(value)

    @field_validator("subscriber_id", "session_id", "correlation_id", "transaction_id")
    @classmethod
    def validate_required_uuids(cls, value: str, info) -> str:
        name = _LEGACY_FIELD_NAMES.get(info.field_name, info.field_name)
        return normalize_uuid(value, name)

    @field_validator("request_id")
    @classmethod
    def validate_request_id(cls, value: str | None) -> str | None:
        return None if value is None else normalize_uuid(value, "request_id")

    @field_validator("exception_code")
    @classmethod
    def validate_exception_code(cls, value: str | None) -> str | None:
        if value is not None and len(value) > _EXCEPTION_CODE_MAX_LEN:
            raise ValueError(f"must not exceed {_EXCEPTION_CODE_MAX_LEN} characters")
        return value

    @field_validator("actor_type")
    @classmethod
    def validate_actor_type(cls, value: str) -> str:
        """Require the canonical actor-type vocabulary (case-insensitive)."""
        value = value.strip().lower()
        if value not in VALID_ACTOR_TYPES:
            raise ValueError(
                f"actor_type must be one of {sorted(VALID_ACTOR_TYPES)}"
            )
        return value

    @property
    def subscriber_type(self) -> str:
        """Stored/scored type: the validated actor_type, upper-cased."""
        return self.actor_type.upper()

    @field_validator("service")
    @classmethod
    def validate_taxonomy(cls, value: str) -> str:
        """Require the canonical incoming service taxonomy."""
        if value not in VALID_TAXONOMIES:
            raise ValueError(
                f"action_taxonomy must be one of {sorted(VALID_TAXONOMIES)}"
            )
        return value

    @field_validator("service_sub_method")
    @classmethod
    def normalize_sub_method(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().lower()
        return value or None

    @model_validator(mode="after")
    def validate_sub_method(self):
        method = self.service_sub_method
        if method is None:
            return self
        allowed = VALID_SUB_METHODS.get(self.service)
        if allowed is None:
            raise ValueError(
                f"action_taxonomy_sub_method is not supported for "
                f"action_taxonomy {self.service!r}"
            )
        if method not in allowed:
            raise ValueError(
                f"action_taxonomy_sub_method must be one of {sorted(allowed)}, got {method!r}"
            )
        return self

    @field_validator("environment")
    @classmethod
    def validate_environment(cls, value: str) -> str:
        """Require a supported execution environment."""
        if value not in VALID_ENVIRONMENTS:
            raise ValueError(
                f"environment must be one of {sorted(VALID_ENVIRONMENTS)}"
            )
        return value

    @field_validator("event_time")
    @classmethod
    def validate_event_time(cls, value: datetime) -> datetime:
        """
        Reject events outside the accepted time window.

        event_time must carry an explicit UTC offset. Naive timestamps are
        rejected rather than silently assumed to be UTC, since a caller sending
        local time without an offset would otherwise be misinterpreted.
        """
        if value.tzinfo is None:
            raise ValueError(
                "event_time must include an explicit UTC offset "
                "(e.g. '+00:00', '+05:30', or 'Z') — naive timestamps are "
                "rejected, not assumed to be UTC"
            )

        now = datetime.now(timezone.utc)
        value_utc = value.astimezone(timezone.utc)

        if value_utc > now + timedelta(seconds=_MAX_FUTURE_SECONDS):
            raise ValueError(
                f"event_time cannot be more than {_MAX_FUTURE_SECONDS} seconds in the future"
            )
        if value_utc < now - timedelta(seconds=_MAX_AGE_SECONDS):
            raise ValueError(
                f"event_time cannot be more than {_MAX_AGE_SECONDS} seconds in the past"
            )

        return value_utc