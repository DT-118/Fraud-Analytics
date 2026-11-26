"""
Database query repository for the fraud dashboard.

Dashboard API return areas:
    1. Event Intelligence KPIs
       fetch_event_kpis()

    2. Actions & Decisions
       fetch_action_stats()

    3. Score Distribution
       fetch_score_distribution()
    
    3b. Transaction Counts by Service
       fetch_transaction_counts_by_service()

    4. Risk Band Analytics
       fetch_risk_band_stats()

    5. Rules & Chains Analytics
       fetch_rules_stats()

    6. IP Flags
       fetch_ip_threat_stats()

    7. Sessions Panel
       fetch_sessions()

    8. Cross-Service Flags
       fetch_cross_service_flag_stats()

    9. Actions Received (paginated)
        fetch_user_actions()

    10. Transaction List
        fetch_transactions()

    11. Transaction Drill-Down
        fetch_transaction_detail()

    12. Subscriber Type Analytics
        fetch_subscriber_type_stats()

Backward-compatible route aliases:
    fetch_kpis()
    risk_trend_over_time()
    service_stats()
    risk_classification_stats()
"""

from __future__ import annotations
import os
from typing import Optional
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from core.constants import VALID_SERVICES

def _load_report_tz() -> str:
    name = (os.environ.get("REPORT_TIMEZONE") or "UTC").strip() or "UTC"
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError) as exc:
        raise RuntimeError(
            f"REPORT_TIMEZONE={name!r} is not a valid IANA timezone "
            "(e.g. 'UTC', 'Asia/Dubai', 'Asia/Kolkata')"
        ) from exc
    return name

_REPORT_TZ = _load_report_tz()

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _isoformat(val) -> Optional[str]:
    """Convert a nullable datetime value to ISO-8601 text."""
    return val.isoformat() if val else None


def _int(val, default=0) -> int:
    """Convert a nullable database value to int."""
    return int(val) if val is not None else default


def _float(val, default=0.0) -> float:
    """Convert a nullable database value to float."""
    return float(val) if val is not None else default


# =============================================================================
# 1. EVENT INTELLIGENCE KPIs and Failed events stats 
# =============================================================================

def fetch_event_kpis(db) -> dict:
    """
    Returns:
      total_events_received      — all rows in subscriber_events (every stored event)
      events_scored              — status SCORED (decision saved)
      events_failed              — status FAILED (failed before the decision)
      events_in_progress         — status IN_PROGRESS
      failed_by_reason           — [{reason, count}] for FAILED events
      events_scored_per_second   — decisions per second, averaged over the last 60s
      events_by_service          — {AUTH, LOGIN, WALLET: count}
      auth_events_by_method      — {pin, wallet, unspecified: count} (auth events only)
      events_with_exception_code — count where exception_code IS NOT NULL
      exception_code_breakdown   — [{code, count}]
      profile_update_status      — {updated, failed, in_progress} among SCORED events
      baseline_update_status     — {updated, failed, in_progress} among SCORED events
    """
    cur = db.cursor()

    # total events received
    cur.execute("SELECT COUNT(*) FROM subscriber_events")
    total_received = _int(cur.fetchone()[0])

    # processing status for events_scored, events_failed, events_in_progress
    cur.execute("SELECT status, COUNT(*) FROM subscriber_events GROUP BY status")
    by_status = {row[0]: _int(row[1]) for row in cur.fetchall()}

    # failed_by_reason — breakdown of failed events by reason
    cur.execute("""
        SELECT event_failure_reason, COUNT(*)
        FROM subscriber_events
        WHERE event_failure_reason IS NOT NULL
        GROUP BY event_failure_reason
        ORDER BY COUNT(*) DESC
    """)
    failed_by_reason = [{"reason": row[0], "count": _int(row[1])} for row in cur.fetchall()]

    # Average throughput (events scored per second over the last 60 seconds)
    cur.execute("""
        SELECT COUNT(*)
        FROM event_decisions
        WHERE created_at > NOW() - INTERVAL '60 seconds'
    """)

    recent = _int(cur.fetchone()[0])
    events_scored_per_second = round(recent / 60, 2)

    # by service (service is the service name)
    cur.execute("""
        SELECT UPPER(service), COUNT(*)
        FROM subscriber_events
        GROUP BY service
    """)
    events_by_service = {row[0]: _int(row[1]) for row in cur.fetchall()}

    # authentication events by method 
    cur.execute("""
        SELECT COALESCE(service_sub_method, 'unspecified'), COUNT(*)
        FROM subscriber_events
        WHERE service = 'auth'
        GROUP BY 1
    """)
    auth_events_by_method = {row[0]: _int(row[1]) for row in cur.fetchall()}

    # events with exception codes
    cur.execute("""
        SELECT COUNT(*) FROM subscriber_events
        WHERE exception_code IS NOT NULL
    """)
    events_with_exception_code = _int(cur.fetchone()[0])

    # exception code breakdown
    cur.execute("""
        SELECT exception_code, COUNT(*) AS cnt
        FROM subscriber_events
        WHERE exception_code IS NOT NULL
        GROUP BY exception_code
        ORDER BY cnt DESC
    """)
    exception_code_breakdown = [
        {"code": row[0], "count": _int(row[1])}
        for row in cur.fetchall()
    ]

    cur.execute("""
        SELECT
            COUNT(*) FILTER (WHERE profile_update_status  = 'UPDATED'),
            COUNT(*) FILTER (WHERE profile_update_status  = 'FAILED'),
            COUNT(*) FILTER (WHERE profile_update_status  = 'IN_PROGRESS'),
            COUNT(*) FILTER (WHERE baseline_update_status = 'UPDATED'),
            COUNT(*) FILTER (WHERE baseline_update_status = 'FAILED'),
            COUNT(*) FILTER (WHERE baseline_update_status = 'IN_PROGRESS')
        FROM subscriber_events
        WHERE status = 'SCORED'
    """)
    row = cur.fetchone()
    profile_update_status = {
        "updated":     _int(row[0]),
        "failed":      _int(row[1]),
        "in_progress": _int(row[2]),
    }
    baseline_update_status = {
        "updated":     _int(row[3]),
        "failed":      _int(row[4]),
        "in_progress": _int(row[5]),
    }

    return {
        "total_events_received":      total_received,
        "events_scored":              by_status.get("SCORED", 0),
        "events_failed":              by_status.get("FAILED", 0),
        "events_in_progress":         by_status.get("IN_PROGRESS", 0),
        "failed_by_reason":           failed_by_reason,
        "events_scored_per_second":   events_scored_per_second,
        "events_by_service":          events_by_service,
        "auth_events_by_method":      auth_events_by_method,
        "events_with_exception_code": events_with_exception_code,
        "exception_code_breakdown":   exception_code_breakdown,
        "profile_update_status":      profile_update_status,
        "baseline_update_status":     baseline_update_status,
    }

# =============================================================================
# 2. ACTIONS & DECISIONS
# =============================================================================

def fetch_action_stats(db) -> dict:
    """
    Returns:
      total_action_outcomes_received, action_counts, action_counts_by_service  — count
    """
    cur = db.cursor()

    cur.execute("SELECT COUNT(*) FROM fraud_action_outcomes")
    total_action_outcomes_received = _int(cur.fetchone()[0])

    # Every distinct action received, with its count. Dynamic: a new service
    # sending a new action name appears here with no code change.
    cur.execute("""
        SELECT action, COUNT(*)
        FROM fraud_action_outcomes
        GROUP BY action
        ORDER BY COUNT(*) DESC, action
    """)
    action_counts = [{"action": r[0], "count": _int(r[1])} for r in cur.fetchall()]

    # Same, split by service, since each service may use its own vocabulary.
    cur.execute("""
        SELECT UPPER(service), action, COUNT(*)
        FROM fraud_action_outcomes
        GROUP BY service, action
        ORDER BY service, COUNT(*) DESC, action
    """)
    action_counts_by_service = [
        {"service": r[0], "action": r[1], "count": _int(r[2])} for r in cur.fetchall()
    ]

    return {
        "total_action_outcomes_received": total_action_outcomes_received,
        "action_counts":                  action_counts,
        "action_counts_by_service":       action_counts_by_service,
    }


# =============================================================================
# 3. SCORE DISTRIBUTION
# =============================================================================

def fetch_score_distribution(db) -> dict:
    """
    Returns:
      avg_score        — overall average final score
      avg_score_by_service — {AUTH, LOGIN, WALLET: avg_score}
    """
    cur = db.cursor()

    # overall avg
    cur.execute("SELECT AVG(score) FROM event_decisions")
    avg_score = round(_float(cur.fetchone()[0]), 2)

    # avg by service
    cur.execute("""
        SELECT UPPER(service), AVG(score)
        FROM event_decisions
        GROUP BY service
    """)
    avg_score_by_service = {row[0]: round(_float(row[1]), 2) for row in cur.fetchall()}

    return {
        "avg_score":            avg_score,
        "avg_score_by_service": avg_score_by_service,
    }

# =============================================================================
# 3b. TRANSACTION COUNTS BY SERVICE (7 days / 6 months / 1 year)
# =============================================================================

def _month_start(today: date, months_back: int) -> date:
    """First day of the month that is `months_back` months before today's month."""
    idx = today.year * 12 + (today.month - 1) - months_back
    return date(idx // 12, idx % 12 + 1, 1)


def fetch_transaction_counts_by_service(db) -> dict:
    """
    Scored transactions (event_decisions) per service as time series,
    bucketed in REPORT_TIMEZONE. Empty buckets are zero-filled.

    Returns:
      last_7_days    — 7 daily points (today and the 6 days before)
      last_6_months  — 6 monthly points (current month + previous 5)
      last_1_year    — 12 monthly points (current month + previous 11)
    Each point: {label, date, AUTH, LOGIN, WALLET, total}.
    The current day / month is partial (counts so far).
    """
    tz = ZoneInfo(_REPORT_TZ)
    today = datetime.now(tz).date()
    services = sorted(VALID_SERVICES)

    days = [today - timedelta(days=i) for i in range(6, -1, -1)]
    months = [_month_start(today, i) for i in range(11, -1, -1)]   # oldest -> newest

    daily_start = datetime.combine(days[0], time.min, tzinfo=tz)
    monthly_start = datetime.combine(months[0], time.min, tzinfo=tz)

    cur = db.cursor()

    cur.execute("""
        SELECT (created_at AT TIME ZONE %s)::date AS bucket, UPPER(service), COUNT(*)
        FROM event_decisions
        WHERE created_at >= %s
        GROUP BY 1, 2
    """, (_REPORT_TZ, daily_start))
    daily = {(r[0], r[1]): _int(r[2]) for r in cur.fetchall()}

    cur.execute("""
        SELECT DATE_TRUNC('month', created_at AT TIME ZONE %s)::date AS bucket,
               UPPER(service), COUNT(*)
        FROM event_decisions
        WHERE created_at >= %s
        GROUP BY 1, 2
    """, (_REPORT_TZ, monthly_start))
    monthly = {(r[0], r[1]): _int(r[2]) for r in cur.fetchall()}

    def _series(buckets, lookup, label_fmt):
        points = []
        for b in buckets:
            counts = {s: lookup.get((b, s), 0) for s in services}
            points.append({
                "label": b.strftime(label_fmt),
                "date":  b.isoformat(),
                **counts,
                "total": sum(counts.values()),
            })
        return points

    def _period(granularity, points):
        totals = {s: sum(p[s] for p in points) for s in services}
        totals["total"] = sum(totals.values())
        return {"granularity": granularity, "data": points, "totals": totals}

    return {
        "timezone": _REPORT_TZ,
        "services": services,
        "last_7_days":   _period("day",   _series(days, daily, "%d %b")),
        "last_6_months": _period("month", _series(months[-6:], monthly, "%b %Y")),
        "last_1_year":   _period("month", _series(months, monthly, "%b %Y")),
    }

# =============================================================================
# 4. RISK BAND ANALYTICS
# =============================================================================


def fetch_risk_band_stats(db) -> dict:
    """
    Returns:
      risk_counts           — {NORISK, LOW, MEDIUM, HIGH, CRITICAL: count}
      risk_by_service       — [{service, NORISK, LOW, MEDIUM, HIGH, CRITICAL}]
      risk_trend            — [{hour, NORISK, LOW, MEDIUM, HIGH, CRITICAL}] last 24h,
                              all services combined; only hours that had events
      risk_trend_by_service — [{service, trend: [{hour, NORISK, LOW, MEDIUM, HIGH, CRITICAL}]}]
                              last 24h per service; only hours that had events
    """
    cur = db.cursor()

    cur.execute("""
        SELECT risk_level, COUNT(*)
        FROM event_decisions
        GROUP BY risk_level
    """)
    risk_counts = {row[0]: _int(row[1]) for row in cur.fetchall()}

    cur.execute("""
        SELECT
            UPPER(service),
            SUM(CASE WHEN risk_level = 'NORISK'   THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'LOW'      THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'MEDIUM'   THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'HIGH'     THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'CRITICAL' THEN 1 ELSE 0 END)
        FROM event_decisions
        GROUP BY service
    """)
    risk_by_service = [
        {
            "service":  row[0],
            "NORISK":   _int(row[1]),
            "LOW":      _int(row[2]),
            "MEDIUM":   _int(row[3]),
            "HIGH":     _int(row[4]),
            "CRITICAL": _int(row[5]),
        }
        for row in cur.fetchall()
    ]

    # risk trend last 24h (hourly). One query grouped by (service, hour);
    # the all-services trend is summed from it. Only hours that had events.
    cur.execute("""
        SELECT
            UPPER(service),
            DATE_TRUNC('hour', created_at AT TIME ZONE %s) AT TIME ZONE %s AS hour,
            SUM(CASE WHEN risk_level = 'NORISK'   THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'LOW'      THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'MEDIUM'   THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'HIGH'     THEN 1 ELSE 0 END),
            SUM(CASE WHEN risk_level = 'CRITICAL' THEN 1 ELSE 0 END)
        FROM event_decisions
        WHERE created_at > NOW() - INTERVAL '24 hours'
        GROUP BY 1, 2
        ORDER BY 1, 2
    """, (_REPORT_TZ, _REPORT_TZ))

    bands = ("NORISK", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    trend_by_service: dict[str, list] = {}
    overall_by_hour: dict = {}

    for row in cur.fetchall():
        svc, hour = row[0], row[1]
        counts = [_int(v) for v in row[2:7]]

        trend_by_service.setdefault(svc, []).append(
            {"hour": _isoformat(hour), **dict(zip(bands, counts))}
        )

        acc = overall_by_hour.setdefault(hour, [0] * len(bands))
        for i, c in enumerate(counts):
            acc[i] += c

    risk_trend = [
        {"hour": _isoformat(hour), **dict(zip(bands, counts))}
        for hour, counts in sorted(overall_by_hour.items())
    ]

    risk_trend_by_service = [
        {"service": svc, "trend": points}
        for svc, points in trend_by_service.items()
    ]

    return {
        "risk_counts":           risk_counts,
        "risk_by_service":       risk_by_service,
        "risk_trend":            risk_trend,
        "risk_trend_by_service": risk_trend_by_service,
    }

# =============================================================================
# 5. RULES & CHAINS ANALYTICS
# =============================================================================

def fetch_rules_stats(db) -> dict:
    """
    Returns:
      top_rules                — [{rule_id, trigger_count}] top 15, descending
      chain_activations        — [{chain, count}] distinct events per chain_reason,
                                 read from rule_weights->RULE_ID->>'chain_reason'
                                 (only the last chain_reason per rule is stored)
      total_chain_applications — sum of all chain_activations counts
    """
    cur = db.cursor()

    # top triggered rules — unnest the text[] array
    cur.execute("""
        SELECT rule_id, COUNT(*) AS cnt
        FROM (
            SELECT UNNEST(triggered_rules) AS rule_id
            FROM event_decisions
        ) t
        GROUP BY rule_id
        ORDER BY cnt DESC
        LIMIT 15
    """)
    top_rules = [
        {"rule_id": row[0], "trigger_count": _int(row[1])}
        for row in cur.fetchall()
    ]

    # Chain reasons are stored per rule inside rule_weights JSONB
    # ({RULE_ID: {weight, chain_multiplier, chain_reason, ...}}).
    # Count distinct events per chain_reason.
    cur.execute("""
        SELECT w.value->>'chain_reason' AS chain,
               COUNT(DISTINCT d.event_id) AS cnt
        FROM event_decisions d
        CROSS JOIN LATERAL jsonb_each(d.rule_weights) AS w
        WHERE jsonb_typeof(w.value) = 'object'
          AND w.value->>'chain_reason' IS NOT NULL
        GROUP BY 1
        ORDER BY cnt DESC
    """)
    chain_activations = [
        {"chain": row[0], "count": _int(row[1])} for row in cur.fetchall()
    ]
    total_chain_applications = sum(c["count"] for c in chain_activations)

    return {
        "top_rules":                top_rules,
        "chain_activations":        chain_activations,
        "total_chain_applications": total_chain_applications,
    }


# =============================================================================
# 6. IP FLAGS
# =============================================================================

def fetch_ip_threat_stats(db) -> dict:
    """
    Returns:
      total_flagged_ips          — active rows in ip_reputation
      events_from_flagged_ips    — decisions where features->ip_is_flagged = '1'
      flagged_ip_list            — [{src_ip, flag_reason, flagged_at, flagged_by}]
    """
    cur = db.cursor()

    cur.execute("SELECT COUNT(*) FROM ip_reputation WHERE is_active = TRUE")
    total_flagged_ips = _int(cur.fetchone()[0])

    cur.execute("""
        SELECT COUNT(*) FROM event_decisions
        WHERE features->>'ip_is_flagged' = '1'
    """)
    events_from_flagged_ips = _int(cur.fetchone()[0])

    cur.execute("""
        SELECT i.src_ip, i.flag_reason, i.flagged_at, u.email
        FROM ip_reputation i
        JOIN portal_users u ON u.id = i.flagged_by
        WHERE i.is_active = TRUE
        ORDER BY i.flagged_at DESC
    """)
    flagged_ip_list = [
        {
            "src_ip":      row[0],
            "flag_reason": row[1],
            "flagged_at":  _isoformat(row[2]),
            "flagged_by":  row[3],
        }
        for row in cur.fetchall()
    ]

    return {
        "total_flagged_ips":       total_flagged_ips,
        "events_from_flagged_ips": events_from_flagged_ips,
        "flagged_ip_list":         flagged_ip_list,
    }

# =============================================================================
# 7. SESSIONS PANEL
# =============================================================================

def fetch_sessions(db, page: int = 1, limit: int = 20) -> dict:
    """
    Paginated list of fraud_sessions rows plus aggregate summary.

    Returns:
      summary:
        total_sessions
        sessions_with_critical   — has_critical = true
        sessions_amplified       — high_event_count >= 2 OR has_critical
        avg_events_per_session
      data: [{session_id, subscriber_id, event_count, high_event_count,
               has_critical, max_score, session_risk_level,
               first_event_at, last_event_at}]
      page / limit / total / total_pages
    """
    cur = db.cursor()
    offset = (page - 1) * limit

    cur.execute("SELECT COUNT(*) FROM fraud_sessions")
    total = _int(cur.fetchone()[0])

    cur.execute("SELECT COUNT(*) FROM fraud_sessions WHERE has_critical = TRUE")
    sessions_with_critical = _int(cur.fetchone()[0])

    cur.execute("""
        SELECT COUNT(*) FROM fraud_sessions
        WHERE high_event_count >= 2 OR has_critical = TRUE
    """)
    sessions_amplified = _int(cur.fetchone()[0])

    cur.execute("SELECT AVG(event_count) FROM fraud_sessions")
    avg_events = round(_float(cur.fetchone()[0]), 2)

    cur.execute("""
        SELECT
            session_id, subscriber_id, event_count, high_event_count,
            has_critical, max_score, session_risk_level,
            first_event_at, last_event_at
        FROM fraud_sessions
        ORDER BY last_event_at DESC NULLS LAST
        LIMIT %s OFFSET %s
    """, (limit, offset))

    data = [
        {
            "session_id":        row[0],
            "subscriber_id":        row[1],
            "event_count":       _int(row[2]),
            "high_event_count":  _int(row[3]),
            "has_critical":      bool(row[4]),
            "max_score":         _int(row[5]),
            "session_risk_level": row[6],
            "first_event_at":    _isoformat(row[7]),
            "last_event_at":     _isoformat(row[8]),
        }
        for row in cur.fetchall()
    ]

    return {
        "summary": {
            "total_sessions":        total,
            "sessions_with_critical": sessions_with_critical,
            "sessions_amplified":    sessions_amplified,
            "avg_events_per_session": avg_events,
        },
        "data":        data,
        "page":        page,
        "limit":       limit,
        "total":       total,
        "total_pages": (total + limit - 1) // limit,
    }


# =============================================================================
# 8. CROSS-SERVICE FLAGS (global)
# =============================================================================

def fetch_cross_service_flag_stats(db) -> dict:
    """
    Returns:
      total_flagged_users      — users with cross_service_flag = true
      reason_breakdown         — [{reason, count}]
      flagged_users            — [{subscriber_id, composite_score, reason, flagged_at}]
    """
    cur = db.cursor()

    cur.execute("""
        SELECT COUNT(*) FROM subscriber_identity_risk_profile
        WHERE cross_service_flag = TRUE
    """)
    total_flagged_users = _int(cur.fetchone()[0])

    cur.execute("""
        SELECT cross_service_flag_reason, COUNT(*) AS cnt
        FROM subscriber_identity_risk_profile
        WHERE cross_service_flag = TRUE
        GROUP BY cross_service_flag_reason
        ORDER BY cnt DESC
    """)
    reason_breakdown = [
        {"reason": row[0], "count": _int(row[1])}
        for row in cur.fetchall()
    ]

    cur.execute("""
        SELECT subscriber_id, composite_score,
               cross_service_flag_reason, cross_service_flag_at
        FROM subscriber_identity_risk_profile
        WHERE cross_service_flag = TRUE
        ORDER BY composite_score DESC
    """)
    flagged_users = [
        {
            "subscriber_id":      row[0],
            "composite_score": _float(row[1]),
            "reason":          row[2],
            "flagged_at":      _isoformat(row[3]),
        }
        for row in cur.fetchall()
    ]

    return {
        "total_flagged_users": total_flagged_users,
        "reason_breakdown":    reason_breakdown,
        "flagged_users":       flagged_users,
    }



# =============================================================================
# 9. ACTIONS RECEIVED (paginated)
# =============================================================================

def fetch_actions(
    db,
    page: int = 1,
    limit: int = 20,
    subscriber_id: Optional[str] = None,   # exact match
    event_id: Optional[str] = None,        # exact match
    action: Optional[str] = None,          # exact match, as stored
    service: Optional[str] = None,
) -> dict:
    """
    One paginated, filterable list of every action actually applied by an
    originating service, newest first. Queries fraud_action_outcomes directly;
    subscriber_id and service are stored on the row itself, so no join is needed.

    Returns:
      data — [{event_id, subscriber_id, service, action, created_at}]
      page / limit / total / total_pages
      filters_applied
    total / total_pages are the filtered row count and drive pagination.
    """
    cur = db.cursor()
    offset = (page - 1) * limit

    where: list[str] = []
    params: list = []

    if subscriber_id:
        where.append("subscriber_id = %s")
        params.append(subscriber_id)
    if event_id:
        where.append("event_id = %s")
        params.append(event_id)
    if action:
        where.append("action = %s")
        params.append(action)
    if service:
        where.append("service = %s")
        params.append(service.lower())

    where_sql = f"WHERE {' AND '.join(where)}" if where else ""

    cur.execute(f"SELECT COUNT(*) FROM fraud_action_outcomes {where_sql}", params)
    total = _int(cur.fetchone()[0])

    cur.execute(f"""
        SELECT event_id, subscriber_id, UPPER(service), action, created_at
        FROM fraud_action_outcomes
        {where_sql}
        ORDER BY created_at DESC, event_id
        LIMIT %s OFFSET %s
    """, params + [limit, offset])

    data = [
        {
            "event_id":      str(row[0]),
            "subscriber_id": str(row[1]),
            "service":       row[2],
            "action":        row[3],
            "created_at":    _isoformat(row[4]),
        }
        for row in cur.fetchall()
    ]

    return {
        "data":        data,
        "page":        page,
        "limit":       limit,
        "total":       total,
        "total_pages": (total + limit - 1) // limit,
        "filters_applied": {
            "subscriber_id": subscriber_id,
            "event_id":      event_id,
            "action":        action,
            "service":       service,
        },
    }

# =============================================================================
# 10. TRANSACTION LIST (paginated)
# =============================================================================

def fetch_transactions(
    db,
    page: int = 1,
    limit: int = 20,
    status: Optional[str] = None,          # SCORED | IN_PROGRESS | FAILED | None = all
    risk_level: Optional[str] = None,      # SCORED only
    service: Optional[str] = None,
    subscriber_id: Optional[str] = None,   # exact match
    event_id: Optional[str] = None,        # exact match
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
) -> dict:
    """
    One paginated, filterable list of every event, newest first.

    response contains :
        summary — total_events_received, events_scored, events_failed,
                    events_in_progress
        data — [{event_id, subscriber_id, service, event_failure_reason, score,
                 risk_level, created_at}]

    Base table is subscriber_events. event_decisions is LEFT JOINed, so
    score / risk_level are only filled for SCORED events and event_failure_reason
    is only filled for FAILED events.

    summary is global (all events, same keys as fetch_event_kpis()) and does
    not change with filters. total / total_pages are the filtered row count
    and drive pagination.
    """
    cur = db.cursor()
    offset = (page - 1) * limit

    # ---- WHERE clause, built once and reused by summary + page query ----
    where: list[str] = []
    params: list = []

    if status:
        where.append("e.status = %s")
        params.append(status)
        if status == "FAILED":
            # lets the planner use the partial index idx_subscriber_events_failed
            where.append("e.event_failure_reason IS NOT NULL")
    if risk_level:
        where.append("d.risk_level = %s")
        params.append(risk_level.upper())
    if service:
        where.append("e.service = %s")
        params.append(service.lower())
    if subscriber_id:
        where.append("e.subscriber_id = %s")
        params.append(subscriber_id)
    if event_id:
        where.append("e.event_id = %s")
        params.append(event_id)
    if date_from:
        where.append("e.created_at >= %s")
        params.append(date_from)
    if date_to:
        where.append("e.created_at <= %s")
        params.append(date_to)

    where_sql = f"WHERE {' AND '.join(where)}" if where else ""

    # The decisions join is only needed for counting when filtering by risk_level.
    count_from = "FROM subscriber_events e"
    if risk_level:
        count_from += " LEFT JOIN event_decisions d ON d.event_id = e.event_id"

    # ---- Summary: global status counts, NOT affected by filters ----
    cur.execute("SELECT status, COUNT(*) FROM subscriber_events GROUP BY status")
    by_status = {row[0]: _int(row[1]) for row in cur.fetchall()}

    summary = {
        "total_events_received": sum(by_status.values()),
        "events_scored":         by_status.get("SCORED", 0),
        "events_failed":         by_status.get("FAILED", 0),
        "events_in_progress":    by_status.get("IN_PROGRESS", 0),
    }

    # ---- Filtered row count: drives pagination (total / total_pages) ----
    cur.execute(f"SELECT COUNT(*) {count_from} {where_sql}", params)
    total = _int(cur.fetchone()[0])
    # ---- Page rows ----
    cur.execute(f"""
        SELECT e.event_id, e.subscriber_id, UPPER(e.service),
               e.event_failure_reason, d.score, d.risk_level, e.created_at
        FROM subscriber_events e
        LEFT JOIN event_decisions d ON d.event_id = e.event_id
        {where_sql}
        ORDER BY e.created_at DESC
        LIMIT %s OFFSET %s
    """, params + [limit, offset])

    data = [
        {
            "event_id":       str(row[0]),
            "subscriber_id":  str(row[1]),
            "service":        row[2],
            "event_failure_reason": row[3],                                        # FAILED only
            "score":          _int(row[4]) if row[4] is not None else None,  # SCORED only
            "risk_level":     row[5],                                        # SCORED only
            "created_at":     row[6],
        }
        for row in cur.fetchall()
    ]

    return {
        "summary":     summary,
        "data":        data,
        "page":        page,
        "limit":       limit,
        "total":       total,
        "total_pages": (total + limit - 1) // limit,
        "filters_applied": {
            "risk_level":    risk_level,
            "status":        status,
            "service":       service,
            "subscriber_id": subscriber_id,
            "event_id":      event_id,
            "date_from":     date_from,
            "date_to":       date_to,
        },
    }
# =============================================================================
# 11. TRANSACTION DRILL-DOWN (full journey for one event_id)
# =============================================================================

def fetch_transaction_detail(db, event_id: str) -> dict:
    """
    Full scoring pipeline for a single event:
      1. event_context      — everything received for this event
      2. features_extracted — every feature computed, and how many
      3. rules_triggered    — base_weight -> chain -> subscriber_type_modifier -> final
      4. scoring_breakdown  — raw -> exception -> session amp -> profile amp -> final
      5. active_liveness_suggestion — only when applicable
      6. action_outcome     — action actually applied, if recorded
    """
    cur = db.cursor()

    cur.execute("""
        SELECT
            d.event_id,                      -- 0
            e.subscriber_id,                 -- 1
            d.score,                         -- 2
            d.risk_level,                    -- 3
            d.triggered_rules,               -- 4
            d.rule_weights,                  -- 5
            d.features,                      -- 6
            d.exception_score,               -- 7
            d.session_amplifier,             -- 8
            d.active_liveness_suggestion,    -- 9
            d.config_version,                -- 10
            d.created_at,                    -- 11
            e.subscriber_type,               -- 12
            e.exception_code,                -- 13
            e.correlation_id,                -- 14
            e.transaction_id,                -- 15
            e.request_id,                    -- 16
            e.service,                       -- 17
            e.event_time,                    -- 18
            e.session_id,                    -- 19
            e.environment,                   -- 20
            e.security_payload,              -- 21
            e.biometric_payload,             -- 22
            e.document_payload,              -- 23
            e.wallet_payload,                -- 24
            a.action,                        -- 25
            a.created_at,                    -- 26
            e.biometric_method,              -- 27
            d.pre_profile_score,             -- 28
            d.profile_amplifier,             -- 29
            e.service_sub_method,            -- 30
            e.success,                       -- 31
            e.status,                        -- 32
            e.event_failure_reason,          -- 33
            e.profile_update_status,                -- 34
            e.baseline_update_status                -- 35
        FROM subscriber_events e
        LEFT JOIN event_decisions d ON d.event_id = e.event_id
        LEFT JOIN fraud_action_outcomes a ON a.event_id = e.event_id
        WHERE e.event_id = %s
    """, (event_id,))

    row = cur.fetchone()
    if not row:
        return {"status": "EVENT_NOT_FOUND"}

    decision_exists = row[0] is not None
    subscriber_id    = row[1]
    service          = row[17]
    triggered        = row[4] or []
    rule_weights     = row[5] or {}
    features         = row[6] or {}
    security         = row[21] or {}

    event_context = {
        "event_id":          str(row[0]) if row[0] else event_id,
        "correlation_id":    row[14],
        "transaction_id":    row[15],
        "request_id":        row[16],
        "subscriber_id":     subscriber_id,
        "subscriber_type":   row[12],
        "exception_code":    row[13],
        "service":           service,
        "service_sub_method": row[30],
        "event_time":        _isoformat(row[18]),
        "session_id":        row[19],
        "environment":       row[20],
        "config_version":    row[10],
        "security_payload":  security,
        "biometric_payload": row[22],
        "document_payload":  row[23],
        "wallet_payload":    row[24],
        "biometric_method":  row[27],
        "success":           row[31],
        "status":            row[32],
        "event_failure_reason":    row[33],
        "profile_update_status":    row[34],
        "baseline_update_status":   row[35],
    }

    if not decision_exists:
        status = "EVENT_FAILED" if row[32] == "FAILED" else "DECISION_NOT_YET_AVAILABLE"
        return {"status": status, "event_context": event_context}

    # ---- 2. Features extracted ----
    features_extracted = {"count": len(features), "values": features}

    # ---- 3. Rules triggered: base -> chain -> subscriber_type_modifier -> final ----
    rules_triggered = []
    for rule_id in triggered:
        w = rule_weights.get(rule_id, {})
        base_weight      = w.get("base_weight", w.get("weight", 0))
        chain_multiplier = w.get("chain_multiplier")
        chain_reason     = w.get("chain_reason")
        subscriber_type_modifier = w.get("subscriber_type_modifier", 1.0)
        final_weight     = w.get("weight", 0)
        chain_applied    = chain_multiplier is not None
        weight_after_chain = (
            int(base_weight * chain_multiplier) if chain_applied else base_weight
        )

        rules_triggered.append({
            "rule_id":     rule_id,
            "base_weight": base_weight,
            "chain": (
                {
                    "applied":            True,
                    "multiplier":         chain_multiplier,
                    "reason":             chain_reason,
                    "weight_after_chain": weight_after_chain,
                } if chain_applied else {"applied": False}
            ),
            "subscriber_type_modifier": {
                "subscriber_type":            row[12],
                "modifier":                   subscriber_type_modifier,
                "weight_after_subscriber_type_modifier": final_weight,
            },
            "final_weight_contribution": final_weight,
        })

    # ---- 4. Scoring breakdown, in pipeline order ----
    raw_score          = sum(w.get("weight", 0) for w in rule_weights.values())
    exception_score    = _float(row[7]) if row[7] is not None else None
    session_amplifier  = _float(row[8]) if row[8] is not None else None
    final_score        = _int(row[2])
    score_after_exception = (
        max(0, min(100, int(raw_score + exception_score)))
        if exception_score is not None else None
    )
    pre_profile_score = row[28]
    profile_amp       = _float(row[29]) if row[29] is not None else None

    scoring_breakdown = {
        "sum_of_rule_weights_raw_score": raw_score,
        "exception_code":                row[13],
        "exception_score_added":         exception_score,
        "score_after_exception":         score_after_exception,
        "session_amplifier":             session_amplifier,
        "score_before_profile":          pre_profile_score,
        "profile_amplifier":             profile_amp,
        "final_score":                   final_score,
        "risk_level":                    row[3],
    }

    if exception_score is None or session_amplifier is None:
        scoring_breakdown["note"] = (
            "exception_score and/or session_amplifier were not recorded for "
            "this event (scored before this field was tracked) — "
            "sum_of_rule_weights_raw_score and final_score remain exact."
        )

    result = {
        "status":             "OK",
        "event_context":      event_context,
        "features_extracted": features_extracted,
        "rules_triggered":    rules_triggered,
        "scoring_breakdown":  scoring_breakdown,
    }

    # ---- 5. Active liveness suggestion — only when present ----
    if row[9]:
        result["active_liveness_suggestion"] = row[9]

    # ---- 6. Action outcome — attached if recorded ----
    result["action_outcome"] = (
        {"action": row[25], "recorded_at": _isoformat(row[26])}
        if row[25] else None
    )

    return result

# =============================================================================
# 12. SUBSCRIBER TYPE ANALYTICS
# =============================================================================

def fetch_subscriber_type_stats(db) -> dict:
    """
    Returns:
      subscriber_type_event_counts     — {CITIZEN, RESIDENT, VISITOR, AGENT, ADMIN, SYSTEM: count}
      subscriber_type_score_averages   — {subscriber_type: avg_score}
      subscriber_type_risk_breakdown   — [{subscriber_type, NORISK, LOW, MEDIUM, HIGH, CRITICAL}]
      subscriber_type_action_breakdown — [{subscriber_type, total, actions, action_pct}]
    """
    cur = db.cursor()

    cur.execute("""
        SELECT e.subscriber_type, COUNT(*) AS cnt
        FROM event_decisions d
        JOIN subscriber_events e ON e.event_id = d.event_id
        GROUP BY e.subscriber_type
        ORDER BY cnt DESC
    """)
    event_counts = {row[0]: _int(row[1]) for row in cur.fetchall()}

    cur.execute("""
        SELECT e.subscriber_type, ROUND(AVG(d.score)::numeric, 2)
        FROM event_decisions d
        JOIN subscriber_events e ON e.event_id = d.event_id
        GROUP BY e.subscriber_type
    """)
    score_averages = {row[0]: _float(row[1]) for row in cur.fetchall()}

    cur.execute("""
        SELECT
            e.subscriber_type,
            SUM(CASE WHEN d.risk_level = 'NORISK'   THEN 1 ELSE 0 END),
            SUM(CASE WHEN d.risk_level = 'LOW'      THEN 1 ELSE 0 END),
            SUM(CASE WHEN d.risk_level = 'MEDIUM'   THEN 1 ELSE 0 END),
            SUM(CASE WHEN d.risk_level = 'HIGH'     THEN 1 ELSE 0 END),
            SUM(CASE WHEN d.risk_level = 'CRITICAL' THEN 1 ELSE 0 END)
        FROM event_decisions d
        JOIN subscriber_events e ON e.event_id = d.event_id
        GROUP BY e.subscriber_type
        ORDER BY e.subscriber_type
    """)
    risk_breakdown = [
        {
            "subscriber_type": row[0],
            "NORISK":   _int(row[1]),
            "LOW":      _int(row[2]),
            "MEDIUM":   _int(row[3]),
            "HIGH":     _int(row[4]),
            "CRITICAL": _int(row[5]),
        }
        for row in cur.fetchall()
    ]

    cur.execute("""
        SELECT e.subscriber_type, COALESCE(a.action, 'NO_ACTION'), COUNT(*)
        FROM event_decisions d
        JOIN subscriber_events e ON e.event_id = d.event_id
        LEFT JOIN fraud_action_outcomes a ON a.event_id = d.event_id
        GROUP BY 1, 2
    """)
    by_type: dict[str, dict[str, int]] = {}
    for subscriber_type, action, cnt in cur.fetchall():
        by_type.setdefault(subscriber_type, {})[action] = _int(cnt)

    action_breakdown = []
    for subscriber_type in sorted(by_type):
        actions = by_type[subscriber_type]
        total = sum(actions.values())
        action_breakdown.append({
            "subscriber_type": subscriber_type,
            "total": total,
            "actions": actions,
            "action_pct": {a: round(c / max(total, 1) * 100, 2) for a, c in actions.items()},
        })

    return {
        "subscriber_type_event_counts":     event_counts,
        "subscriber_type_score_averages":   score_averages,
        "subscriber_type_risk_breakdown":   risk_breakdown,
        "subscriber_type_action_breakdown": action_breakdown,
    }


# =============================================================================
# legacy aliases kept for backward compatibility with existing router
# =============================================================================

def fetch_kpis(db) -> dict:
    """Alias — returns the event KPI block (used by existing /fraud/kpis route)."""
    return fetch_event_kpis(db)


def risk_trend_over_time(db) -> list:
    return fetch_risk_band_stats(db)["risk_trend_by_service"]


def service_stats(db) -> list:
    cur = db.cursor()
    cur.execute("SELECT UPPER(service), COUNT(*) FROM event_decisions GROUP BY service")
    return [{"name": row[0], "value": _int(row[1])} for row in cur.fetchall()]


def risk_classification_stats(db) -> list:
    cur = db.cursor()
    cur.execute("SELECT risk_level, COUNT(*) FROM event_decisions GROUP BY risk_level")
    return [{"name": row[0], "value": _int(row[1])} for row in cur.fetchall()]
