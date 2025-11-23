# backend/app/kms_client.py

import asyncio
import time
from functools import partial
from google.cloud import kms_v1

from . import metrics


# ------------------------------------------------------
# HELPER — create client lazily (ADC-friendly)
# ------------------------------------------------------
def get_kms_client():
    return kms_v1.KeyManagementServiceClient()


# ------------------------------------------------------
# NORMALIZE KID → BASE KEY PATH
# Google KMS decrypt() MUST use the cryptoKey path,
# not the cryptoKeyVersion path.
# ------------------------------------------------------
def normalize_decrypt_name(kid: str) -> str:
    """
    Convert:
      projects/.../cryptoKeys/KEY/cryptoKeyVersions/1
    Into:
      projects/.../cryptoKeys/KEY
    """
    if "/cryptoKeyVersions/" in kid:
        return kid.split("/cryptoKeyVersions/")[0]
    return kid


# ======================================================
#                    WRAP (ENCRYPT)
# ======================================================

def _kms_wrap_sync(dek: bytes, key_name: str) -> bytes:
    client = get_kms_client()
    response = client.encrypt(
        request={"name": key_name, "plaintext": dek}
    )
    return response.ciphertext


async def kms_wrap(dek: bytes, key_name: str) -> bytes:
    """
    Async-friendly Google KMS encrypt() wrapper.
    Metrics: wrap latency + failures.
    """
    start = time.perf_counter()

    try:
        loop = asyncio.get_running_loop()
        wrapped = await loop.run_in_executor(
            None,
            partial(_kms_wrap_sync, dek, key_name),
        )
        return wrapped

    except Exception:
        metrics.kms_failures_total.inc()
        raise

    finally:
        metrics.kms_wrap_latency.observe(time.perf_counter() - start)


# ======================================================
#                    UNWRAP (DECRYPT)
# ======================================================

def _kms_unwrap_sync(ciphertext: bytes, decrypt_name: str) -> bytes:
    client = get_kms_client()
    response = client.decrypt(
        request={"name": decrypt_name, "ciphertext": ciphertext}
    )
    return response.plaintext


async def kms_unwrap(ciphertext: bytes, kid: str) -> bytes:
    """
    Async-friendly Google KMS decrypt() wrapper.
    Automatically normalizes kid to correct decrypt path.
    Metrics: unwrap latency + failures.
    """
    # derive correct base key path
    decrypt_name = normalize_decrypt_name(kid)

    start = time.perf_counter()

    try:
        loop = asyncio.get_running_loop()
        plaintext = await loop.run_in_executor(
            None,
            partial(_kms_unwrap_sync, ciphertext, decrypt_name),
        )
        return plaintext

    except Exception:
        metrics.kms_failures_total.inc()
        raise

    finally:
        metrics.kms_unwrap_latency.observe(time.perf_counter() - start)
