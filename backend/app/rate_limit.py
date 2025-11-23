# backend/app/rate_limit.py

import time
import redis
from fastapi import HTTPException

from .logger import log_event
from . import metrics


# ---------------------------------------------------------
# Redis client (local dev only – in production this will be
#   a managed Redis with TLS enabled)
# ---------------------------------------------------------
r = redis.Redis(host="127.0.0.1", port=6379, db=0)


# =========================================================
#   INTERNAL GENERIC RATE LIMITER USING ATOMIC LUA SCRIPT
# =========================================================

def _rate_limit(
    key: str,
    limit: int,
    window: int,
    burst: int,
    request_id: str,
    block_counter,
):
    """
    Atomic sliding-window + burst limiter.

    * Uses ZSET for timestamp-based rate limiting
    * Removes expired timestamps
    * Ensures no race conditions (Lua)
    * All blocked requests logged + counted
    """

    lua_script = """
    local key     = KEYS[1]
    local now     = tonumber(ARGV[1])
    local window  = tonumber(ARGV[2])
    local limit   = tonumber(ARGV[3])
    local burst   = tonumber(ARGV[4])

    -- drop entries older than the window
    redis.call("ZREMRANGEBYSCORE", key, "-inf", now - window)

    -- count in-window entries
    local count = redis.call("ZCARD", key)

    -- if we exceed limit + burst → BLOCK
    if count >= (limit + burst) then
        return -1
    end

    -- otherwise, record the request
    redis.call("ZADD", key, now, now)
    redis.call("EXPIRE", key, window)

    return count
    """

    script = r.register_script(lua_script)
    now = int(time.time())

    result = script(
        keys=[key],
        args=[now, window, limit, burst]
    )

    if result == -1:
        # metrics
        metrics.rate_limit_trigger_total.inc()
        block_counter.inc()

        # structured logging
        log_event(
            "rate_limit_block",
            key=key,
            request_id=request_id,
        )

        raise HTTPException(status_code=429, detail="Rate limit exceeded")


# =========================================================
#              PUBLIC RATE LIMITING WRAPPERS
# =========================================================

def rate_limit_ip(
    ip: str,
    request_id: str,
    limit: int = 20,
    window: int = 60,
    burst: int = 5,
):
    """
    Per-IP sliding-window rate limit.
    Prevents IP-based brute force or abuse.
    """
    key = f"rl:ip:{ip}"
    _rate_limit(
        key,
        limit,
        window,
        burst,
        request_id,
        block_counter=metrics.rate_limit_ip_blocked_total,
    )


def rate_limit_token(
    token: str,
    request_id: str,
    limit: int = 10,
    window: int = 60,
    burst: int = 3,
):
    """
    Per-token enumeration / replay protection.
    Prevents probing of unknown tokens.
    """
    key = f"rl:token:{token}"
    _rate_limit(
        key,
        limit,
        window,
        burst,
        request_id,
        block_counter=metrics.rate_limit_token_blocked_total,
    )
