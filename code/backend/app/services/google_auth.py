from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
import uuid

import httpx
import jwt

from app.core.config import settings

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
GOOGLE_VALID_ISSUERS = {"accounts.google.com", "https://accounts.google.com"}
OAUTH_STATE_EXPIRE_MINUTES = 10


class GoogleConfigError(RuntimeError):
    """Raised when Google OAuth settings are not configured."""


class GoogleAuthError(ValueError):
    """Raised when Google token verification or code exchange fails."""


@dataclass
class GoogleUserInfo:
    sub: str
    email: str
    email_verified: bool
    name: str | None = None
    picture: str | None = None


def _require_client_id() -> str:
    client_id = (settings.GOOGLE_CLIENT_ID or "").strip()
    if not client_id:
        raise GoogleConfigError("GOOGLE_CLIENT_ID is not configured")
    return client_id


def _require_client_credentials() -> tuple[str, str]:
    client_id = _require_client_id()
    client_secret = (settings.GOOGLE_CLIENT_SECRET or "").strip()
    if not client_secret:
        raise GoogleConfigError("GOOGLE_CLIENT_SECRET is not configured")
    return client_id, client_secret


def create_oauth_state() -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "purpose": "google_oauth_state",
        "nonce": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=OAUTH_STATE_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def verify_oauth_state(state: str) -> None:
    try:
        payload = jwt.decode(
            state,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except jwt.InvalidTokenError as exc:
        raise GoogleAuthError("Invalid or expired OAuth state") from exc

    if payload.get("purpose") != "google_oauth_state":
        raise GoogleAuthError("Invalid OAuth state purpose")


def build_google_authorize_url() -> str:
    client_id = _require_client_id()
    params = {
        "client_id": client_id,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": "openid email profile",
        "state": create_oauth_state(),
        "prompt": "select_account",
    }
    return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"


def exchange_code_for_id_token(code: str) -> str:
    client_id, client_secret = _require_client_credentials()
    try:
        response = httpx.post(
            GOOGLE_TOKEN_URL,
            data={
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": settings.GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code",
            },
            timeout=10.0,
        )
    except httpx.HTTPError as exc:
        raise GoogleAuthError("Failed to contact Google token endpoint") from exc

    if response.status_code != 200:
        raise GoogleAuthError("Failed to exchange Google authorization code")

    data = response.json()
    id_token = data.get("id_token")
    if not id_token:
        raise GoogleAuthError("Google token response did not include an id_token")
    return id_token


def verify_google_id_token(id_token: str) -> GoogleUserInfo:
    client_id = _require_client_id()
    try:
        response = httpx.get(
            GOOGLE_TOKENINFO_URL,
            params={"id_token": id_token},
            timeout=10.0,
        )
    except httpx.HTTPError as exc:
        raise GoogleAuthError("Failed to contact Google token verification endpoint") from exc

    if response.status_code != 200:
        raise GoogleAuthError("Invalid Google ID token")

    data = response.json()
    if data.get("aud") != client_id:
        raise GoogleAuthError("Google ID token audience mismatch")

    if data.get("iss") not in GOOGLE_VALID_ISSUERS:
        raise GoogleAuthError("Google ID token issuer is invalid")

    try:
        exp = int(data["exp"])
    except (KeyError, TypeError, ValueError):
        raise GoogleAuthError("Google ID token missing expiration") from None

    if exp <= int(datetime.now(timezone.utc).timestamp()):
        raise GoogleAuthError("Google ID token has expired")

    email_verified = str(data.get("email_verified", "")).lower() == "true"
    if not email_verified:
        raise GoogleAuthError("Google account email is not verified")

    sub = (data.get("sub") or "").strip()
    email = (data.get("email") or "").strip().lower()
    if not sub or not email:
        raise GoogleAuthError("Google ID token missing required account claims")

    return GoogleUserInfo(
        sub=sub,
        email=email,
        email_verified=True,
        name=data.get("name"),
        picture=data.get("picture"),
    )
