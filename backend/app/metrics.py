# backend/app/metrics.py

from prometheus_client import Counter, Histogram

# =====================================================================
# ADMIN METRICS (NEW)
# =====================================================================

admin_actions_total = Counter(
    "securelink_admin_actions_total",
    "Total admin actions performed (login, create link)"
)

# =====================================================================
# KMS METRICS (OLD + NEW MERGED)
# =====================================================================

# Existing unwrap latency histogram (kept)
kms_unwrap_latency = Histogram(
    "kms_unwrap_latency_seconds",
    "Time spent unwrapping DEK via Google KMS",
    buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5]
)

# New: KMS WRAP latency
kms_wrap_latency = Histogram(
    "kms_wrap_latency_seconds",
    "Time spent wrapping DEK via Google KMS",
    buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5]
)

# Existing failures counter (kept)
kms_failures_total = Counter(
    "kms_failures_total",
    "Total number of KMS unwrap failures"
)

# =====================================================================
# RESOLVER METRICS (old + upgraded)
# =====================================================================

resolver_latency = Histogram(
    "resolver_latency_seconds",
    "End-to-end token resolution latency",
    buckets=[0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5]
)

resolver_requests_total = Counter(
    "resolver_requests_total",
    "Total number of resolve_token requests"
)

token_not_found_total = Counter(
    "token_not_found_total",
    "Total number of token-not-found lookups"
)

decrypt_failures_total = Counter(
    "decrypt_failures_total",
    "AES-GCM decrypt or payload-parse failures"
)

# New: general resolver failure counter
resolver_failures = Counter(
    "resolver_failures_total",
    "Total failures during resolver execution"
)

# =====================================================================
# PROXY METRICS (OLD + NEW MERGED)
# =====================================================================

proxy_latency = Histogram(
    "proxy_latency_seconds",
    "Latency of upstream proxy fetch",
    buckets=[0.05, 0.1, 0.25, 0.5, 1, 2, 5]
)

proxy_failures_total = Counter(
    "proxy_failures_total",
    "Total number of upstream proxy fetch failures"
)

# New: success counter
proxy_success_total = Counter(
    "proxy_success_total",
    "Successful proxy fetch operations"
)

# =====================================================================
# RATE LIMIT METRICS (OLD + NEW MERGED)
# =====================================================================

rate_limit_trigger_total = Counter(
    "rate_limit_trigger_total",
    "Rate limit exceeded events"
)

# New: IP-specific & token-specific blocking
rate_limit_ip_blocked = Counter(
    "rate_limit_ip_blocked_total",
    "Blocked requests due to IP rate limiting"
)

rate_limit_token_blocked = Counter(
    "rate_limit_token_blocked_total",
    "Blocked requests due to token enumeration limiting"
)
