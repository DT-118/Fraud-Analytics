"""
Small Redis utility helpers shared by the fraud engine.
"""

from __future__ import annotations
import redis
from core.errors import ErrorCode
from core.logger import logger
from storage.redis_client import redis_client


def touch(redis_key: str, ttl_seconds: int) -> None:
    """
    Set the TTL on a key. A missing key is left alone (EXPIRE is a no-op).

    Fails closed: a Redis error propagates, because a counter that was just
    incremented but never given a TTL would never expire. Callers wrap this in
    redis_failure(), so it becomes REDIS_ERROR (503).
    """
    redis_client.expire(redis_key, ttl_seconds)

def redis_failure(where: str, exc: Exception) -> RuntimeError:
    """Fail closed. Only genuine Redis errors become REDIS_ERROR (503)."""
    if isinstance(exc, RuntimeError) and exc.args and isinstance(exc.args[0], ErrorCode):
        return RuntimeError(exc.args[0])        # already coded: breaker open, RULE_ENGINE_ERROR...
    if isinstance(exc, redis.RedisError):
        logger.error("%s: %s: Redis error, failing closed: %s",
                     ErrorCode.REDIS_ERROR.value, where, exc)
        return RuntimeError(ErrorCode.REDIS_ERROR)
    logger.exception("%s: %s: unexpected error", ErrorCode.INTERNAL_ERROR.value, where)
    return RuntimeError(ErrorCode.INTERNAL_ERROR)
