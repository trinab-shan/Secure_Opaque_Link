import os
import re
import json
import secrets
import inspect
import requests
import psycopg2
from google.cloud import kms_v1
from prometheus_client.parser import text_string_to_metric_families

# -------------------------------------------------------
# CONFIG — EDIT THESE
# -------------------------------------------------------
DATABASE_URL = "postgresql://postgres:abcd@127.0.0.1:5432/securelinks"
KMS_KEY_BASE = "projects/python-project-454309/locations/global/keyRings/secure-link-kr/cryptoKeys/links-master-key"
METRICS_URL = "http://127.0.0.1:8000/metrics"
ADMIN_LOGIN_URL = "http://127.0.0.1:8000/admin/login"


# -------------------------------------------------------
# 1. TOKEN ENTROPY CHECK
# -------------------------------------------------------
def check_token_entropy():
    from backend.app.crypto_utils import generate_token
    token = generate_token()
    bitlen = len(token) * 6  # base62 ≈ 6 bits per char
    return bitlen >= 128, f"Token: {token}, estimated entropy ≈ {bitlen} bits"


# -------------------------------------------------------
# 2. REAL KMS WRAP/UNWRAP
# -------------------------------------------------------
def check_kms():
    client = kms_v1.KeyManagementServiceClient()
    plaintext = b"diagnostic-test-1234"
    enc = client.encrypt(request={"name": KMS_KEY_BASE, "plaintext": plaintext}).ciphertext
    dec = client.decrypt(request={"name": KMS_KEY_BASE, "ciphertext": enc}).plaintext
    return dec == plaintext, f"KMS unwrap result: {dec}"


# -------------------------------------------------------
# 3. DEK STORAGE FORMAT IS BYTEA
# -------------------------------------------------------
def check_dek_storage_format():
    conn = psycopg2.connect(DATABASE_URL)
    cur = conn.cursor()
    cur.execute("""
        SELECT data_type
        FROM information_schema.columns
        WHERE table_name='links' AND column_name='dek_wrapped';
    """)
    dtype = cur.fetchone()[0]
    return dtype == "bytea", f"DEK column type: {dtype}"


# -------------------------------------------------------
# 4. ADMIN ENDPOINT REQUIRES AUTH
# -------------------------------------------------------
def check_admin_auth():
    r = requests.post(
        ADMIN_LOGIN_URL,
        json={"username": "admin", "password": "wrongpass"}
    )
    return r.status_code == 401, f"Status code: {r.status_code}"


# -------------------------------------------------------
# 5. IAM POLICY (least privilege)
# -------------------------------------------------------
def check_iam():
    os.system("gcloud kms keys get-iam-policy {} --location=global --keyring=secure-link-kr --format=json > iam.json".format(KMS_KEY_BASE.split("/")[-1]))
    with open("iam.json") as f:
        policy = json.load(f)

    bad_roles = []
    for b in policy.get("bindings", []):
        role = b["role"]
        if role not in ["roles/cloudkms.cryptoKeyEncrypterDecrypter", "roles/cloudkms.viewer"]:
            bad_roles.append(role)

    return len(bad_roles) == 0, f"Unexpected IAM roles: {bad_roles}"


# -------------------------------------------------------
# 6. VERIFY 'kid' ALWAYS STORES VERSIONED KEY
# -------------------------------------------------------
def check_kid_format():
    conn = psycopg2.connect(DATABASE_URL)
    cur = conn.cursor()
    cur.execute("SELECT DISTINCT kid FROM links;")
    rows = cur.fetchall()
    invalid = [k for (k,) in rows if "/cryptoKeyVersions/" not in k]
    return len(invalid) == 0, f"Invalid KIDs: {invalid}"


# -------------------------------------------------------
# 7. LOGGING DISCIPLINE
# -------------------------------------------------------
def check_logging_for_plaintext_destination():
    with open("backend/app/logger.py", "r", encoding="utf8") as f:
        content = f.read()
    bad = re.findall(r"destination\": \"http", content)
    return len(bad) == 0, f"Found plaintext destinations in logs: {bad}"


# -------------------------------------------------------
# 8. METRICS / OBSERVABILITY
# -------------------------------------------------------
def check_metrics():
    r = requests.get(METRICS_URL)
    if r.status_code != 200:
        return False, "Cannot access /metrics"

    text = r.text
    needed = [
        "kms_unwrap_latency_seconds",
        "resolver_latency_seconds",
        "proxy_latency_seconds",
        "securelink_admin_actions_total",
        "rate_limit_trigger_total"
    ]

    missing = [m for m in needed if m not in text]
    return len(missing) == 0, f"Missing metrics: {missing}"


# -------------------------------------------------------
# 9. RATE LIMIT HARDENING (Lua script detection)
# -------------------------------------------------------
def check_rate_limit_hardening():
    import backend.app.rate_limit as rl
    src = inspect.getsource(rl)
    has_lua = "ZREMRANGEBYSCORE" in src and "ZADD" in src
    return has_lua, "Lua script present" if has_lua else "Lua script missing"


# -------------------------------------------------------
# 10. KMS CLIENT WRAPPED IN EXECUTOR
# -------------------------------------------------------
def check_async_kms_safety():
    import backend.app.kms_client as kc
    src = inspect.getsource(kc.kms_unwrap)
    return "run_in_executor" in src, "run_in_executor used" if "run_in_executor" in src else "NOT using executor"


# -------------------------------------------------------
# RUN ALL CHECKS
# -------------------------------------------------------
checks = [
    ("Token entropy", check_token_entropy),
    ("Real KMS wrap/unwrap", check_kms),
    ("DEK storage format", check_dek_storage_format),
    ("Admin auth", check_admin_auth),
    ("IAM least privilege", check_iam),
    ("KID format", check_kid_format),
    ("Logging discipline", check_logging_for_plaintext_destination),
    ("Metrics present", check_metrics),
    ("Rate-limit hardening", check_rate_limit_hardening),
    ("KMS async safety", check_async_kms_safety),
]

print("\n=== BLUEPRINT COMPLIANCE REPORT ===\n")
for name, func in checks:
    try:
        ok, info = func()
        status = "PASS" if ok else "FAIL"
        print(f"{name:<30} {status} — {info}")
    except Exception as e:
        print(f"{name:<30} ERROR — {e}")

print("\n===================================\n")
