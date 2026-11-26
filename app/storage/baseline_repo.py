"""
baseline_repo.py

Persistence layer for per-user per-feature behavioral baselines.

Each (subscriber_id, service, feature_name) triple accumulates a rolling mean
and variance using Welford's online algorithm, which allows incremental updates
without storing all historical values.

Welford update after observing value x:
    n_new  = n + 1
    delta  = x - old_mean
    mean   = old_mean + delta / n_new
    delta2 = x - new_mean
    M2     = old_M2 + delta * delta2
    std_dev = sqrt(M2 / (n-1))   for n >= 2

The upsert is performed atomically in a single SQL expression to avoid
the SELECT → compute → INSERT race condition under concurrent updates.
"""

import math
from core.logger import logger
from storage.db_pool import savepoint
# Derived features must never be fed back into their own baselines.
# Otherwise the baseline can amplify its own z-score/deviation output.
_DERIVED_FEATURE_SUFFIXES = ("_zscore",)
_DERIVED_FEATURE_NAMES = {"max_zscore", "deviation_score"}


def _is_derived_feature(name: str) -> bool:
    """Return True when a feature is derived from an existing baseline."""
    if name in _DERIVED_FEATURE_NAMES:
        return True
    return any(name.endswith(suffix) for suffix in _DERIVED_FEATURE_SUFFIXES)


def fetch_baselines(
    db_connection,
    subscriber_id: str,
    service: str,
) -> dict[str, dict]:
    """
    Return all mature baselines for a (subscriber_id, service) pair.

    Returns:
        {feature_name: {"mean": float, "std_dev": float, "sample_count": int}}
        Empty dict on DB failure — fail-open so scoring is never blocked.
    """
    sql = """
        SELECT feature_name, mean, m2, sample_count
        FROM   subscriber_feature_baseline
        WHERE  subscriber_id = %s AND service = %s
    """
    try:
        with savepoint(db_connection, "sp_baselines"):
            with db_connection.cursor() as cur:
                cur.execute(sql, (subscriber_id, service))
                rows = cur.fetchall()

        result: dict[str, dict] = {}
        for feature_name, mean, m2, sample_count in rows:
            std_dev = math.sqrt(float(m2) / (sample_count - 1)) if sample_count >= 2 else 0.0
            result[feature_name] = {
                "mean": float(mean),
                "std_dev": std_dev,
                "sample_count": sample_count,
            }
        return result

    except Exception as exc:
        logger.warning(
            "[BASELINE] fetch_baselines failed subscriber_id=%s service=%s: %s",
            subscriber_id,
            service,
            exc,
        )
        return {}


# Used only when the table has no usable '*' row (or the read fails).
# Keep in sync with the seed rows in final_schema.sql.
_DEFAULT_TOLERANCE = {"auth": 2.5, "login": 2.0, "wallet": 2.0}


def fetch_service_tolerance(
    db_connection,
    service: str,
) -> dict[str, float]:
    """
    Return the deviation tolerance config for this service.

    Keys are feature_name ('*' is the catch-all default and is always present).
    Falls back to the built-in default on DB failure.
    """
    fallback = _DEFAULT_TOLERANCE.get(service, 2.5)
    sql = """
        SELECT feature_name, tolerance_sigma
        FROM   service_deviation_config
        WHERE  service = %s AND enabled = TRUE
    """
    try:
        with savepoint(db_connection, "sp_tolerance"):
            with db_connection.cursor() as cur:
                cur.execute(sql, (service,))
                rows = cur.fetchall()
        tolerance = {row[0]: float(row[1]) for row in rows}
        tolerance.setdefault("*", fallback)
        return tolerance

    except Exception as exc:
        logger.warning(
            "[BASELINE] fetch_service_tolerance failed service=%s: %s",
            service,
            exc,
        )
        return {"*": fallback}


def upsert_baseline(
    db_connection,
    subscriber_id: str,
    service: str,
    feature_name: str,
    new_value: float,
) -> None:
    """
    Apply one atomic Welford update to a single feature baseline.

    The update is expressed as a single SQL statement so concurrent workers
    do not have a SELECT-then-write race.
    """
    sql = """
        INSERT INTO subscriber_feature_baseline
            (subscriber_id, service, feature_name, mean, m2, sample_count, updated_at)
        VALUES (%s, %s, %s, %s, 0.0, 1, NOW())
        ON CONFLICT (subscriber_id, service, feature_name) DO UPDATE SET
            sample_count = subscriber_feature_baseline.sample_count + 1,
            mean = subscriber_feature_baseline.mean
                   + (%s - subscriber_feature_baseline.mean)
                   / (subscriber_feature_baseline.sample_count + 1),
            m2   = subscriber_feature_baseline.m2
                   + (%s - subscriber_feature_baseline.mean)
                   * (%s - (
                         subscriber_feature_baseline.mean
                         + (%s - subscriber_feature_baseline.mean)
                         / (subscriber_feature_baseline.sample_count + 1)
                      )),
            updated_at = NOW()
    """
    try:
        with savepoint(db_connection, "sp_baseline_upsert"), db_connection.cursor() as cur:
            cur.execute(sql, (
                subscriber_id, service, feature_name, new_value,  # INSERT values first 4 %s in sql
                new_value,   # delta = x - old_mean   (first %s in mean expr)
                new_value,   # delta term 1 in m2 expr (x - old_mean)
                new_value,   # delta2 term in m2 expr  (x - new_mean, numerator)
                new_value,   # delta inside new_mean subexpression
            ))

    except Exception as exc:
        logger.warning(
            "[BASELINE] upsert_baseline failed %s/%s/%s: %s",
            subscriber_id, service, feature_name, exc,
        )
        raise


def upsert_baselines_for_event(
    db_connection,
    subscriber_id: str,
    service: str,
    feature_values: dict,
) -> None:
    """
    Update baselines for all raw numeric features in a scored event.

    Derived features are excluded to prevent circular amplification.
    This function is safe to call from the background baseline-update path.
    """
    for feature_name, value in feature_values.items():
        if _is_derived_feature(feature_name):
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        if not math.isfinite(value):
            continue

        upsert_baseline(
            db_connection,
            subscriber_id,
            service,
            feature_name,
            float(value),
        )