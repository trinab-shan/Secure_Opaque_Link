import time
import hashlib
import jwt
from fastapi import HTTPException, Depends, Header

# SECRET for signing JWTs (replace with env var later)
JWT_SECRET = "CHANGE_THIS_SECRET_KEY"
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_SECONDS = 3600  # 1 hour


# Very simple hashed password check
def verify_password(raw_password: str, stored_hash: str) -> bool:
    return hashlib.sha256(raw_password.encode()).hexdigest() == stored_hash


def create_jwt(admin_username: str):
    payload = {
        "sub": admin_username,
        "exp": int(time.time()) + JWT_EXPIRE_SECONDS,
        "role": "admin"
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_jwt(token: str):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# FastAPI dependency: validates Authorization header
def admin_required(authorization: str = Header(None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing Authorization header")

    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid Authorization format")

    token = authorization.split("Bearer ")[1]
    decoded = decode_jwt(token)

    if decoded.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")

    return decoded
