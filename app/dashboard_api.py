"""
dashboard_api.py

FastAPI router for the fraud dashboard.

All routes are under /fraud prefix.

Sections:
  Event Intelligence            GET /fraud/events/kpis
  Actions & Decisions           GET /fraud/actions/stats
  Score Distribution            GET /fraud/scores/distribution
  Service Volume                GET /fraud/services/transaction-counts
  Risk Bands                    GET /fraud/risk/bands
  Rules & Chains                GET /fraud/rules/stats
  IP & Device                   GET /fraud/threats/summary
  Sessions                      GET /fraud/sessions
  Cross-Service Flags           GET /fraud/cross-service/flags
  Actions Recieved              GET /fraud/actions
  Transactions                  GET /fraud/transactions
  Transaction Detail            GET /fraud/transactions/{event_id}
  Subscriber Type Analytics     GET /fraud/subscriber-types/stats

  Legacy chart routes kept for backward compatibility:
  GET /fraud/kpis
  GET /fraud/charts/risk-trend
  GET /fraud/charts/service
  GET /fraud/charts/risk-classification
"""
import re
from fastapi import APIRouter, Depends, HTTPException, Query
from typing import Optional
from psycopg2 import errors as pg_errors
from core.logger import logger
from core.constants import VALID_SERVICES, RISK_LEVELS_SET
from core.errors import ErrorCode
from core.ids import normalize_event_id, normalize_uuid
from datetime import datetime
from portal_auth_api import require_portal_user
from storage.db import get_db_connection, release_db_connection
from storage.dashboard_repo import (
    fetch_event_kpis,
    fetch_action_stats,
    fetch_score_distribution,
    fetch_transaction_counts_by_service,
    fetch_risk_band_stats,
    fetch_rules_stats,
    fetch_ip_threat_stats,
    fetch_sessions,
    fetch_cross_service_flag_stats,
    fetch_actions,
    fetch_transactions,
    fetch_transaction_detail,
    fetch_subscriber_type_stats,
    # legacy aliases
    fetch_kpis,
    risk_trend_over_time,
    service_stats,
    risk_classification_stats,
)

router = APIRouter(
    prefix="/fraud",
    tags=["Fraud Dashboard"],
    dependencies=[Depends(require_portal_user)],
)


# ---------------------------------------------------------------------------
# helper — removes boilerplate try/finally on every route
# ---------------------------------------------------------------------------

def _with_db(fn):
    """Open a DB connection, call fn(db), close it, return result."""
    db = get_db_connection()
    try:
        return fn(db)
    except (pg_errors.QueryCanceled, pg_errors.LockNotAvailable) as exc:
        # DB_STATEMENT_TIMEOUT_MS / DB_LOCK_TIMEOUT_MS hit
        logger.exception("[DASHBOARD] database timeout (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Database query timed out") from exc
    except RuntimeError as exc:
        code = exc.args[0] if exc.args else None
        if code in (ErrorCode.DATABASE_ERROR, ErrorCode.REDIS_ERROR):
            raise  # api.py runtime_error_handler -> 503 + FE code
        logger.exception("[DASHBOARD] runtime failure code=%s", code)
        raise HTTPException(status_code=500, detail="Internal server error") from exc
    except Exception as exc:
        logger.exception("[DASHBOARD] unexpected error")
        raise HTTPException(status_code=500, detail="Internal server error") from exc
    finally:
        release_db_connection(db)



# =============================================================================
# SECTION 1 — EVENT INTELLIGENCE
# =============================================================================

@router.get(
    "/events/kpis",
    summary="Event intelligence KPIs",
    description=(
        "Total events received, duplicates blocked, throughput, "
        "unique users, breakdown by service / environment , "
        "exception code stats, session presence counts."
    ),
)
def get_event_kpis():
    return _with_db(fetch_event_kpis)


# =============================================================================
# SECTION 2 — ACTIONS & DECISIONS
# =============================================================================

@router.get(
    "/actions/stats",
    summary="Action counts",
    description=(
        "Count per action received (overall and per service)."
    ),
)
def get_action_stats():
    return _with_db(fetch_action_stats)


# =============================================================================
# SECTION 3 — SCORE DISTRIBUTION
# =============================================================================

@router.get(
    "/scores/distribution",
    summary="Score histogram and averages",
    description=(
        "overall average score"
        "average score per service"
    ),
)
def get_score_distribution():
    return _with_db(fetch_score_distribution)

# =============================================================================
# SECTION 3b — TRANSACTION COUNTS BY SERVICE
# =============================================================================
@router.get(
    "/services/transaction-counts",
    summary="Transaction counts per service over time: 7 days, 6 months, 1 year",
    description=(
        "Time series of scored transactions per service (AUTH/LOGIN/WALLET) plus total. "
        "last_7_days: one point per day; last_6_months: one point per calendar month; "
        "last_1_year: 12 monthly points. Buckets use REPORT_TIMEZONE and are zero-filled. "
        "The current day/month is partial."
    ),
)
def get_transaction_counts_by_service():
    return _with_db(fetch_transaction_counts_by_service)


# =============================================================================
# SECTION 4 — RISK BAND ANALYTICS
# =============================================================================

@router.get(
    "/risk/bands",
    summary="Risk band counts, breakdown per service and 24h trend",
    description=(
        "Count per band (NORISK/LOW/MEDIUM/HIGH/CRITICAL), "
        "cross-tab of risk band × service for heatmap display, "
        "and hourly risk trend for the last 24 hours."
    ),
)
def get_risk_band_stats():
    return _with_db(fetch_risk_band_stats)


# =============================================================================
# SECTION 5 — RULES & CHAINS
# =============================================================================

@router.get(
    "/rules/stats",
    summary="Top triggered rules and chain activation counts",
    description=(
        "Top 15 most triggered rules by frequency, "
        "count of each named chain that fired (from the chain_reason stored with each decision), "
        "total chain applications ever."
    ),
)
def get_rules_stats():
    return _with_db(fetch_rules_stats)


# =============================================================================
# SECTION 6 — IP THREATS
# =============================================================================

@router.get(
    "/threats/summary",
    summary="Flagged IPs",
    description=(
        "Total active flagged IPs, events from flagged IPs, full IP list."
    ),
)
def get_threat_summary():
    return _with_db(fetch_ip_threat_stats)


# =============================================================================
# SECTION 7 — SESSIONS PANEL
# =============================================================================

@router.get(
    "/sessions",
    summary="Paginated session list with aggregate summary",
    description=(
        "Summary: total sessions, sessions with critical events, sessions where "
        "amplifier was applied, avg events per session. "
        "Paginated table: session_id, subscriber_id, event_count, high_event_count, "
        "has_critical, max_score, session_risk_level, first/last event timestamps."
    ),
)
def get_sessions(
    page:  int = Query(default=1,  ge=1,  description="Page number"),
    limit: int = Query(default=20, ge=1, le=100, description="Rows per page"),
):
    return _with_db(lambda db: fetch_sessions(db, page=page, limit=limit))


# =============================================================================
# SECTION 8 — CROSS-SERVICE FLAGS (global)
# =============================================================================

@router.get(
    "/cross-service/flags",
    summary="Global cross-service fraud flag stats",
    description=(
        "Total users with cross_service_flag=true, breakdown by reason "
        "(HIGH_AUTH_BEFORE_WALLET_30MIN etc.), list of flagged users "
        "sorted by composite score desc."
    ),
)
def get_cross_service_flags():
    return _with_db(fetch_cross_service_flag_stats)


# =============================================================================
# SECTION 9 — PER-USER ACTIONS TAKEN
# =============================================================================
# =============================================================================
# SECTION 9 — ACTION OUTCOMES
# =============================================================================
@router.get(
    "/actions",
    summary="Paginated + filterable list of all action outcomes",
    description=(
        "Newest-first list of every action actually applied by an originating "
        "service: event_id, subscriber_id, service, action, created_at. "
        "Filters: subscriber_id (UUID, exact match), event_id (UUID, exact match), "
        "action (exact match, as stored), service (AUTH|LOGIN|WALLET). "
        "Filters can be combined; total and total_pages follow the filters."
    ),
)
def get_action_outcomes(
    page:  int = Query(default=1,  ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    subscriber_id: Optional[str] = Query(default=None, description="Exact match, UUID (case-insensitive, normalized to lowercase)"),
    event_id: Optional[str] = Query(default=None, description="Exact match, UUID (case-insensitive, normalized to lowercase)"),
    action:  Optional[str] = Query(default=None, max_length=32, description="Exact match on the action as stored"),
    service: Optional[str] = Query(default=None, description="AUTH|LOGIN|WALLET"),
):
    if subscriber_id:
        try:
            subscriber_id = normalize_uuid(subscriber_id, "subscriber_id")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    if event_id:
        try:
            event_id = normalize_event_id(event_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    if action:
        action = action.strip() or None

    if service and service.upper() not in VALID_SERVICES:
        raise HTTPException(status_code=400, detail=f"Invalid service. Must be one of {sorted(VALID_SERVICES)}")

    return _with_db(lambda db: fetch_actions(
        db, page=page, limit=limit,
        subscriber_id=subscriber_id, event_id=event_id,
        action=action, service=service,
    ))

# =============================================================================
# SECTION 10 — TRANSACTION LIST
# =============================================================================

_TZ_SPACE_RE = re.compile(
    r"^(.*[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?) (\d{2}:\d{2})$"
)

def _parse_tz_aware_dt(value: Optional[str], name: str) -> Optional[datetime]:
    """Parse an ISO-8601 datetime that must carry a UTC offset."""
    if value is None:
        return None
    v = value.strip()

    # An unencoded '+' in a query string arrives as a space: "...00:00:00 05:30"
    m = _TZ_SPACE_RE.match(v)
    if m:
        v = f"{m.group(1)}+{m.group(2)}"

    if v.endswith(("Z", "z")):
        v = v[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(v)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"{name} must be ISO 8601 with a timezone offset, "
                   "e.g. 2026-09-20T00:00:00+05:30 or 2026-09-20T00:00:00Z",
        ) from exc
    if dt.tzinfo is None:
        raise HTTPException(
            status_code=400,
            detail=f"{name} must include a timezone offset, "
                   "e.g. 2026-09-20T00:00:00+05:30 or 2026-09-20T00:00:00Z",
        )
    return dt

_TXN_STATUSES = frozenset({"SCORED", "IN_PROGRESS", "FAILED"})


@router.get(
    "/transactions",
    summary="Paginated + filterable list of all events (scored, in progress, failed)",
    description=(
        "Newest-first list of every event: event_id, subscriber_id, service, "
        "score, risk_level, event_failure_reason, action, created_at. "
        "score and risk_level are filled only for SCORED events; event_failure_reason only "
        "for FAILED events. Filters: status (SCORED|IN_PROGRESS|FAILED, omit for all), "
        "risk_level (SCORED only), service, subscriber_id (UUID, exact match), "
        "event_id (UUID, exact match), and "
        "date range (ISO 8601 with timezone offset). "
        "The summary block (total_events_received, "
        "events_scored, events_failed, events_in_progress) covers all events and ignores filters; total and total_pages follow the filters."
    ),
)
def get_transactions(
    page:  int = Query(default=1,  ge=1),
    limit: int = Query(default=20, ge=1, le=100),
    status:     Optional[str] = Query(default=None, description="SCORED | IN_PROGRESS | FAILED. Omit to return all."),
    risk_level: Optional[str] = Query(default=None, description="SCORED only: NORISK|LOW|MEDIUM|HIGH|CRITICAL"),
    service:    Optional[str] = Query(default=None, description="AUTH|LOGIN|WALLET"),
    subscriber_id: Optional[str] = Query(default=None, description="Exact match, UUID (case-insensitive, normalized to lowercase)"),
    event_id: Optional[str] = Query(default=None, description="Exact match, UUID (case-insensitive, normalized to lowercase)"),
    date_from:  Optional[str] = Query(default=None, description="ISO 8601 with timezone offset, e.g. 2026-09-20T00:00:00+05:30"),
    date_to:    Optional[str] = Query(default=None, description="ISO 8601 with timezone offset, e.g. 2026-09-22T23:59:59+05:30"),
):
    if status:
        status = status.upper()
        if status not in _TXN_STATUSES:
            raise HTTPException(status_code=400, detail=f"Invalid status. Must be one of {sorted(_TXN_STATUSES)}")

    if risk_level:
        if risk_level.upper() not in RISK_LEVELS_SET:
            raise HTTPException(status_code=400, detail=f"Invalid risk_level. Must be one of {sorted(RISK_LEVELS_SET)}")
        if status in ("FAILED", "IN_PROGRESS"):
            raise HTTPException(status_code=400, detail="risk_level applies only to status=SCORED")

    if service and service.upper() not in VALID_SERVICES:
        raise HTTPException(status_code=400, detail=f"Invalid service. Must be one of {sorted(VALID_SERVICES)}")

    if subscriber_id:
        try:
            subscriber_id = normalize_uuid(subscriber_id, "subscriber_id")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    if event_id:
        try:
            event_id = normalize_event_id(event_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    date_from_dt = _parse_tz_aware_dt(date_from, "date_from")
    date_to_dt   = _parse_tz_aware_dt(date_to, "date_to")
    if date_from_dt and date_to_dt and date_from_dt > date_to_dt:
        raise HTTPException(status_code=400, detail="date_from cannot be after date_to")

    return _with_db(lambda db: fetch_transactions(
        db, page=page, limit=limit, status=status,
        risk_level=risk_level, service=service,
        subscriber_id=subscriber_id, event_id=event_id,
        date_from=date_from_dt, date_to=date_to_dt,
    ))


# =============================================================================
# SECTION 11 — TRANSACTION DRILL-DOWN
# =============================================================================
@router.get(
    "/transactions/{event_id}",
    summary="Full scoring journey for a single event",
    description=(
        "event_context: identifiers, subscriber_type, exception code, session_id, "
        "config version, and the raw security / biometric / document / "
        "wallet payloads. "
        "features_extracted: every computed feature and a count. "
        "rules_triggered: per rule, base weight -> chain boost (with reason) "
        "-> subscriber_type modifier -> final weight. "
        "scoring_breakdown: raw score -> exception score -> session amplifier "
        "-> final score and risk level. "
        "active_liveness_suggestion: only when applicable. "
        "action_outcome: the action applied by the originating service, if recorded. "
        "Returns status DECISION_NOT_YET_AVAILABLE with event_context only if the "
        "event is stored but still being scored, or EVENT_FAILED with event_context "
        "only if it failed before a decision was saved (the reason is in "
        "event_context.event_failure_reason)."
    ),
)
def get_transaction_detail(event_id: str):
    try:
        event_id = normalize_event_id(event_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="event_id must be a valid UUID") from exc
    result = _with_db(lambda db: fetch_transaction_detail(db, event_id))
    if result.get("status") == "EVENT_NOT_FOUND":
        raise HTTPException(status_code=404, detail=f"Event not found: {event_id}")
    return result

# =============================================================================
# SECTION 12 — SUBSCRIBER TYPE ANALYTICS
# =============================================================================

@router.get(
    "/subscriber-types/stats",
    summary="Subscriber-type event and risk analytics",
    description="Event counts, avg scores, risk breakdown, action breakdown per subscriber type.",
)
def get_subscriber_type_stats():
    return _with_db(fetch_subscriber_type_stats)


# =============================================================================
# LEGACY ROUTES — kept so existing frontend doesn't break
# =============================================================================

@router.get("/kpis", include_in_schema=False)
def get_kpis_legacy():
    return _with_db(fetch_kpis)


@router.get("/charts/risk-trend", include_in_schema=False)
def risk_trend_legacy():
    return _with_db(risk_trend_over_time)


@router.get("/charts/service", include_in_schema=False)
def service_legacy():
    return _with_db(service_stats)


@router.get("/charts/risk-classification", include_in_schema=False)
def risk_classification_legacy():
    return _with_db(risk_classification_stats)
