# backend/app/resolver.py

import json
import hashlib
import uuid
import time
import httpx
from fastapi import HTTPException
from fastapi.responses import RedirectResponse, StreamingResponse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.future import select

from .kms_client import kms_unwrap
from .models import Link
from .db import AsyncSessionLocal
from .logger import log_event
from . import metrics


async def resolve_token(token: str, client_ip: str | None = None):
    """
    Fully instrumented resolver:
        • Metrics: latency histograms, failure counters
        • Correct KMS unwrap path logic
        • Secure logging (hashed destinations)
        • Safe proxying
    """

    request_id = str(uuid.uuid4())
    resolver_start = time.perf_counter()

    metrics.resolver_requests_total.inc()

    log_event(
        "token_lookup_attempt",
        request_id=request_id,
        token=token,
        ip=client_ip or "unknown",
    )

    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Link).where(Link.token == token, Link.active == True)
        )
        link = result.scalar_one_or_none()

        if link is None:
            metrics.token_not_found_total.inc()
            metrics.resolver_failures_total.inc()

            log_event(
                "token_lookup_not_found",
                request_id=request_id,
                token=token,
                ip=client_ip or "unknown",
            )
            raise HTTPException(status_code=404, detail="Token not found")

        # ---------------------------------------------------
        # KMS unwrap with correct base key path
        # ---------------------------------------------------
        kms_start = time.perf_counter()
        try:
            # kms_unwrap() already normalizes correct decrypt path
            dek = await kms_unwrap(link.dek_wrapped, link.kid)

        except Exception as e:
            metrics.kms_failures_total.inc()
            metrics.resolver_failures_total.inc()

            log_event(
                "kms_unwrap_failed",
                request_id=request_id,
                token=token,
                ip=client_ip or "unknown",
                kid=link.kid,
                error=str(e),
            )
            raise HTTPException(status_code=500, detail="KMS unwrap failed")

        finally:
            metrics.kms_unwrap_latency.observe(time.perf_counter() - kms_start)

        # ---------------------------------------------------
        # AES-GCM decrypt
        # ---------------------------------------------------
        nonce = link.ciphertext[:12]
        ciphertext = link.ciphertext[12:]

        aesgcm = AESGCM(dek)

        try:
            payload_bytes = aesgcm.decrypt(nonce, ciphertext, None)

        except Exception as e:
            metrics.decrypt_failures_total.inc()
            metrics.resolver_failures_total.inc()

            log_event(
                "decrypt_failed",
                request_id=request_id,
                token=token,
                ip=client_ip or "unknown",
                error=str(e),
            )
            raise HTTPException(status_code=500, detail="Decryption failed")

        # ---------------------------------------------------
        # JSON parsing
        # ---------------------------------------------------
        try:
            payload = json.loads(payload_bytes)

        except Exception as e:
            metrics.decrypt_failures_total.inc()
            metrics.resolver_failures_total.inc()

            log_event(
                "payload_parse_failed",
                request_id=request_id,
                token=token,
                ip=client_ip or "unknown",
                error=str(e),
            )
            raise HTTPException(status_code=500, detail="Invalid payload")

        destination = payload.get("destination")
        proxy = payload.get("proxy", False)

        destination_hash = hashlib.sha256(destination.encode()).hexdigest()

        # ---------------------------------------------------
        # Update link access counters
        # ---------------------------------------------------
        link.access_count = (link.access_count or 0) + 1
        session.add(link)
        await session.commit()

        # ---------------------------------------------------
        # Successful resolve
        # ---------------------------------------------------
        metrics.resolver_latency.observe(time.perf_counter() - resolver_start)

        log_event(
            "token_resolved",
            request_id=request_id,
            token=token,
            ip=client_ip or "unknown",
            proxy=bool(proxy),
            destination_hash=destination_hash,
        )

        # ---------------------------------------------------
        # PROXY MODE
        # ---------------------------------------------------
        if proxy:
            return await proxy_fetch(
                destination,
                request_id=request_id,
                token=token,
                client_ip=client_ip,
            )

        # ---------------------------------------------------
        # REDIRECT MODE
        # ---------------------------------------------------
        return RedirectResponse(url=destination)


async def proxy_fetch(url: str, request_id: str, token: str, client_ip: str | None):
    proxy_start = time.perf_counter()

    async with httpx.AsyncClient(follow_redirects=True, timeout=30.0) as client:
        try:
            resp = await client.get(url)

        except Exception as e:
            metrics.proxy_failures_total.inc()
            metrics.resolver_failures_total.inc()

            log_event(
                "proxy_fetch_error",
                request_id=request_id,
                token=token,
                ip=client_ip or "unknown",
                error=str(e),
            )
            raise HTTPException(status_code=502, detail="Upstream fetch failed")

        # proxy success metric
        metrics.proxy_latency.observe(time.perf_counter() - proxy_start)
        metrics.proxy_success_total.inc()

        log_event(
            "proxy_fetch_success",
            request_id=request_id,
            token=token,
            ip=client_ip or "unknown",
            status_code=resp.status_code,
            content_type=resp.headers.get("content-type"),
        )

        headers = {
            "Cache-Control": "no-store",
            "X-Robots-Tag": "noindex, nofollow",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        }

        return StreamingResponse(
            resp.aiter_bytes(),
            status_code=resp.status_code,
            headers=headers,
            media_type=resp.headers.get("content-type"),
        )
