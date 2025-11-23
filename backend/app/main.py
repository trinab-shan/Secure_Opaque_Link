import os
import json
import uuid
from fastapi import FastAPI, HTTPException, Path, Request, Depends
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware

# Prometheus metrics
from prometheus_client import make_asgi_app
from . import metrics as metrics_mod

# Core modules
from .crypto_utils import generate_dek, encrypt_payload, generate_token
from .kms_client import kms_wrap
from .db import AsyncSessionLocal
from .models import Link
from .resolver import resolve_token
from .rate_limit import rate_limit_ip, rate_limit_token
from .auth import verify_password, create_jwt, admin_required
from .logger import log_event

# NEW — to fetch the current primary version dynamically
from google.cloud import kms_v1


# =====================================================================
# FASTAPI APP
# =====================================================================

app = FastAPI()


# =====================================================================
# MOUNT /metrics FOR PROMETHEUS
# =====================================================================

app.mount("/metrics", make_asgi_app())


# =====================================================================
# CONSTANTS
# =====================================================================

KMS_KEY_BASE = (
    "projects/python-project-454309/locations/global/"
    "keyRings/secure-link-kr/cryptoKeys/links-master-key"
)


# =====================================================================
# REQUEST LOGGING MIDDLEWARE
# =====================================================================

class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):

        request_id = str(uuid.uuid4())
        path = request.url.path
        method = request.method
        client_ip = request.client.host

        # -------- START LOG --------
        log_event(
            "request_start",
            request_id=request_id,
            path=path,
            method=method,
            ip=client_ip,
        )

        # make request_id + ip available to endpoints
        request.state.request_id = request_id
        request.state.client_ip = client_ip

        # continue
        response = await call_next(request)

        # -------- END LOG --------
        log_event(
            "request_end",
            request_id=request_id,
            path=path,
            method=method,
            ip=client_ip,
            status_code=response.status_code,
        )

        return response


app.add_middleware(RequestLoggingMiddleware)


# =====================================================================
# Pydantic MODELS
# =====================================================================

class CreateLinkRequest(BaseModel):
    destination: str
    mime: str
    proxy: bool = True
    expires_at: str | None = None
    extra_metadata: dict | None = None


class AdminLoginRequest(BaseModel):
    username: str
    password: str


# =====================================================================
# ADMIN AUTH CONFIG
# =====================================================================

ADMIN_USERNAME = "admin"
# sha256("password")
ADMIN_PASSWORD_HASH = (
    "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
)


# =====================================================================
# ADMIN LOGIN ROUTE
# =====================================================================

@app.post("/admin/login")
async def admin_login(req: AdminLoginRequest):

    # username check
    if req.username != ADMIN_USERNAME:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # password verify
    if not verify_password(req.password, ADMIN_PASSWORD_HASH):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_jwt(admin_username=req.username)

    # structured audit log
    log_event(
        "admin_login",
        username=req.username,
        request_id=str(uuid.uuid4())
    )

    metrics_mod.admin_actions_total.inc()

    return {"access_token": token, "token_type": "bearer"}


# =====================================================================
# ADMIN CREATE LINK
# =====================================================================

@app.post("/admin/links")
async def create_link(
    req: CreateLinkRequest,
    admin=Depends(admin_required),
):
    request_id = uuid.uuid4().hex

    # 1. Generate token (128-bit base62)
    token = generate_token()

    # 2. Generate DEK
    dek = generate_dek()

    # 3. Build payload
    payload = {
        "destination": req.destination,
        "mime": req.mime,
        "proxy": req.proxy,
        "expires_at": req.expires_at,
        "extra_metadata": req.extra_metadata,
    }
    payload_bytes = json.dumps(payload).encode()

    # 4. Encrypt payload (AES-GCM)
    nonce, ciphertext = encrypt_payload(dek, payload_bytes)
    full_ciphertext = nonce + ciphertext

    # 5. Wrap DEK (real Google KMS)
    wrapped = await kms_wrap(dek, KMS_KEY_BASE)

    # ===============================================================
    # 6. GET THE REAL PRIMARY KMS VERSION
    # ===============================================================
    kms_client = kms_v1.KeyManagementServiceClient()
    key = kms_client.get_crypto_key(name=KMS_KEY_BASE)
    kid = key.primary.name       # ← FIXED (dynamic primary version)
    # ===============================================================

    # 7. Store encrypted record
    async with AsyncSessionLocal() as session:
        link = Link(
            token=token,
            ciphertext=full_ciphertext,
            dek_wrapped=wrapped,
            kid=kid,
            proxy=req.proxy,
            active=True,
            extra_metadata=req.extra_metadata,
        )
        session.add(link)
        await session.commit()

    # admin audit log
    log_event(
        "admin_created_link",
        admin_user="admin",
        token_generated=token,
        request_id=request_id,
    )

    # metrics
    metrics_mod.admin_actions_total.inc()

    return {"token": token}


# =====================================================================
# PUBLIC RESOLVE ENDPOINT
# =====================================================================

@app.get("/r/{token}")
async def public_resolve(token: str = Path(...), request: Request = None):

    client_ip = request.state.client_ip
    request_id = request.state.request_id

    # hardened rate-limit with request_id
    rate_limit_ip(client_ip, request_id)
    rate_limit_token(token, request_id)

    # hand off to resolver
    return await resolve_token(token, client_ip=client_ip)


# =====================================================================
# HEALTH CHECK
# =====================================================================

@app.get("/health")
async def health():
    return {"status": "ok"}
