import json
import httpx
from fastapi import HTTPException

from backend.app.kms_client import kms_unwrap  # async unwrap (run_in_executor)
from backend.app.crypto_utils import AESGCM
from backend.app.models import Link
from backend.app.db import AsyncSessionLocal
from backend.app.logger import log_event
from sqlalchemy.future import select


async def resolve_token(token: str, client_ip: str, request_id: str):
    """
    Resolve token:
    1. Look up DB row
    2. KMS unwrap DEK (using key, not version)
    3. AES-GCM decrypt payload
    4. Proxy or redirect
    """

    # ------------------------
    # DB lookup (logged)
    # ------------------------
    log_event(
        "token_lookup_attempt",
        request_id=request_id,
        token=token,
        ip=client_ip,
    )

    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(Link).where(Link.token == token, Link.active == True)
        )
        link = result.scalar_one_or_none()

        if link is None:
            log_event(
                "token_not_found",
                request_id=request_id,
                token=token,
                ip=client_ip,
            )
            raise HTTPException(status_code=404, detail="Token not found")

        # ---------------------------------------------------
        # UNWRAP DEK WITH KMS — using KEY path (not version)
        # ---------------------------------------------------
        old_kid = link.kid

        # Get correct name for decrypt()
        if "/cryptoKeyVersions/" in old_kid:
            decrypt_name = old_kid.split("/cryptoKeyVersions/")[0]
        else:
            decrypt_name = old_kid

        log_event(
            "kms_unwrap_start",
            request_id=request_id,
            token=token,
            ip=client_ip,
            kid_used=decrypt_name,
        )

        try:
            dek = await kms_unwrap(link.dek_wrapped, decrypt_name)
            log_event(
                "kms_unwrap_success",
                request_id=request_id,
                token=token,
                ip=client_ip,
            )
        except Exception as e:
            log_event(
                "kms_unwrap_error",
                request_id=request_id,
                token=token,
                ip=client_ip,
                error=str(e),
            )
            raise HTTPException(status_code=500, detail="KMS unwrap failed")

        # ---------------------------------------------------
        # AES-GCM decrypt payload
        # ---------------------------------------------------
        nonce = link.ciphertext[:12]
        ciphertext = link.ciphertext[12:]

        try:
            payload_bytes = AESGCM(dek).decrypt(nonce, ciphertext, None)
        except Exception:
            log_event(
                "decrypt_error",
                request_id=request_id,
                token=token,
                ip=client_ip,
            )
            raise HTTPException(status_code=500, detail="Decryption failed")

        payload = json.loads(payload_bytes)
        destination = payload["destination"]
        proxy = payload["proxy"]

        # ---------------------------------------------------
        # Update DB access_count (no plaintext logging)
        # ---------------------------------------------------
        link.access_count = (link.access_count or 0) + 1
        session.add(link)
        await session.commit()

        # ---------------------------------------------------
        # Proxy or redirect
        # ---------------------------------------------------
        destination_hash = __import__("hashlib").sha256(
            destination.encode()
        ).hexdigest()

        log_event(
            "token_resolved",
            request_id=request_id,
            token=token,
            ip=client_ip,
            proxy=proxy,
            destination_hash=destination_hash,
        )

        if proxy:
            return await proxy_fetch(
                destination,
                request_id=request_id,
                token=token,
                client_ip=client_ip,
                destination_hash=destination_hash,
            )
        else:
            from fastapi.responses import RedirectResponse
            return RedirectResponse(url=destination)


async def proxy_fetch(url: str, request_id: str, token: str, client_ip: str, destination_hash: str):
    log_event(
        "proxy_fetch_start",
        request_id=request_id,
        token=token,
        ip=client_ip,
        destination_hash=destination_hash,
    )

    async with httpx.AsyncClient(follow_redirects=True) as client:
        resp = await client.get(url)

        log_event(
            "proxy_fetch_success",
            request_id=request_id,
            token=token,
            ip=client_ip,
            status_code=resp.status_code,
            content_type=resp.headers.get("content-type"),
        )

        headers = {
            "Cache-Control": "no-store",
            "X-Robots-Tag": "noindex, nofollow",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
        }

        from fastapi.responses import StreamingResponse
        return StreamingResponse(
            resp.aiter_bytes(),
            status_code=resp.status_code,
            headers=headers,
            media_type=resp.headers.get("content-type"),
        )
