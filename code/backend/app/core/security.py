from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any
import uuid

import bcrypt
import jwt

from app.core.config import settings


class TokenError(ValueError):
    """Raised when a JWT access token is invalid, expired, or revoked."""


# In-memory revoked token store mapping jti -> expiration unix timestamp.
_revoked_tokens: dict[str, float] = {}
_revoked_lock = Lock()


def hash_password(password: str) -> str:
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except ValueError:
        return False


def _prune_revoked_tokens(now_ts: float) -> None:
    expired = [jti for jti, exp_ts in _revoked_tokens.items() if exp_ts <= now_ts]
    for jti in expired:
        _revoked_tokens.pop(jti, None)


def revoke_token(jti: str, exp: int | float | None = None) -> None:
    now_ts = datetime.now(timezone.utc).timestamp()
    fallback_exp = now_ts + settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    exp_ts = float(exp) if exp is not None else fallback_exp
    with _revoked_lock:
        _prune_revoked_tokens(now_ts)
        _revoked_tokens[jti] = exp_ts


def is_token_revoked(jti: str) -> bool:
    now_ts = datetime.now(timezone.utc).timestamp()
    with _revoked_lock:
        _prune_revoked_tokens(now_ts)
        return jti in _revoked_tokens


def create_access_token(
    user_id: int,
    role: str,
    expires_delta: timedelta | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    payload = {
        "sub": str(user_id),
        "role": role,
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except jwt.InvalidTokenError as exc:
        raise TokenError("Invalid or expired token") from exc

    jti = payload.get("jti")
    if not jti or is_token_revoked(jti):
        raise TokenError("Token has been revoked")

    if not payload.get("sub"):
        raise TokenError("Token missing subject")

    return payload
