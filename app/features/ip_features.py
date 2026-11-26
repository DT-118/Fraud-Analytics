"""
IP reputation feature builder.

This feature checks the Redis IP blocklist maintained by the IP reputation
service and returns whether the event source IP is currently flagged.

Rule mapping:
    IP_BLOCKLIST_MATCH -> ip_is_flagged

Redis state:
    The ``ip:flagged`` set is maintained by the IP reputation service.
    This module performs a read-only membership check.

Fail-closed: a Redis error raises RuntimeError(REDIS_ERROR) and the API returns 503.

"""

from __future__ import annotations
from service.ip_reputation import REDIS_FLAGGED_KEY
from storage.redis_client import redis_client
from storage.redis_utils import redis_failure


# IP_BLOCKLIST_MATCH
def build_ip_reputation_features(src_ip: str | None) -> dict:
    """Return whether the supplied source IP is present in the blocklist."""
    if not src_ip:
        return {"ip_is_flagged": 0}

    try:
        flagged = redis_client.sismember(
            REDIS_FLAGGED_KEY,
            src_ip,
        )

        return {"ip_is_flagged": int(bool(flagged))}

    except Exception as exc:
        raise redis_failure("IP_BLOCKLIST_MATCH", exc) from exc
