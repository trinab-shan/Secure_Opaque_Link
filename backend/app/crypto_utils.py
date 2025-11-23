import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------- TOKEN GENERATION (128-bit, base62) ----------

_BASE62_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

def _base62_encode(data: bytes) -> str:
    """Encode bytes to a base62 string."""
    if not data:
        return ""
    num = int.from_bytes(data, "big")
    base = len(_BASE62_ALPHABET)
    chars = []
    while num > 0:
        num, rem = divmod(num, base)
        chars.append(_BASE62_ALPHABET[rem])
    return "".join(reversed(chars))

def generate_token() -> str:
    """
    Generate >=128-bit token, URL-safe, alphanumeric only.
    """
    raw = secrets.token_bytes(16)  # 16 bytes = 128 bits
    return _base62_encode(raw)

# ---------- DEK / AES-GCM UTILS ----------

def generate_dek():
    """Generate a 256-bit Data Encryption Key."""
    return secrets.token_bytes(32)  # 32 bytes = 256 bits

def encrypt_payload(dek: bytes, payload_json: bytes):
    """
    Encrypt using AES-256-GCM.
    Returns nonce + ciphertext+tag (raw bytes).
    """
    aesgcm = AESGCM(dek)
    nonce = secrets.token_bytes(12)  # required nonce size for AES-GCM
    ciphertext = aesgcm.encrypt(nonce, payload_json, None)
    return nonce, ciphertext
