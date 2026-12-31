from typing import Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from app.core.config import settings
from app.core.deps import get_current_user, get_token_payload
from app.core.security import create_access_token, hash_password, revoke_token, verify_password
from app.database import get_session
from app.models.user import User
from app.schemas.auth import (
    GoogleAuthRequest,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    TokenResponse,
    UserRead,
)
from app.services.google_auth import (
    GoogleAuthError,
    GoogleConfigError,
    GoogleUserInfo,
    build_google_authorize_url,
    exchange_code_for_id_token,
    verify_google_id_token,
    verify_oauth_state,
)

router = APIRouter(prefix="/auth", tags=["auth"])


def _issue_token_response(user: User) -> TokenResponse:
    token = create_access_token(user_id=user.id, role=user.role)
    return TokenResponse(
        access_token=token,
        user=UserRead.model_validate(user),
    )


def _get_or_create_google_user(google_user: GoogleUserInfo, session: Session) -> User:
    user = session.exec(select(User).where(User.google_sub == google_user.sub)).first()
    if user is not None:
        return user

    user = session.exec(select(User).where(User.email == google_user.email)).first()
    if user is not None:
        if user.google_sub and user.google_sub != google_user.sub:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="This email is already linked to a different Google account",
            )
        user.google_sub = google_user.sub
        session.add(user)
        session.commit()
        session.refresh(user)
        return user

    user = User(
        email=google_user.email,
        password_hash=None,
        google_sub=google_user.sub,
        auth_provider="google",
        role="user",
    )
    session.add(user)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        existing = session.exec(select(User).where(User.email == google_user.email)).first()
        if existing is not None:
            return existing
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Account could not be created due to a conflict",
        ) from None
    session.refresh(user)
    return user


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, session: Session = Depends(get_session)) -> TokenResponse:
    email = payload.email.strip().lower()
    existing = session.exec(select(User).where(User.email == email)).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        )

    user = User(
        email=email,
        password_hash=hash_password(payload.password),
        auth_provider="local",
        role="user",
    )
    session.add(user)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        ) from None
    session.refresh(user)
    return _issue_token_response(user)


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, session: Session = Depends(get_session)) -> TokenResponse:
    email = payload.email.strip().lower()
    user = session.exec(select(User).where(User.email == email)).first()
    if user is None or not user.password_hash or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return _issue_token_response(user)


@router.post("/google", response_model=TokenResponse)
def continue_with_google(
    payload: GoogleAuthRequest,
    session: Session = Depends(get_session),
) -> TokenResponse:
    """Register or sign in using a Google Identity Services ID token."""
    try:
        google_user = verify_google_id_token(payload.id_token)
    except GoogleConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    except GoogleAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    user = _get_or_create_google_user(google_user, session)
    return _issue_token_response(user)


@router.get("/google/login")
def google_oauth_login() -> RedirectResponse:
    """Redirect the browser to Google's OAuth 2.0 consent screen."""
    try:
        url = build_google_authorize_url()
    except GoogleConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    return RedirectResponse(url=url, status_code=status.HTTP_302_FOUND)


@router.get("/google/callback")
def google_oauth_callback(
    code: str = Query(min_length=1),
    state: str = Query(min_length=1),
    format: str = Query(default="redirect", pattern="^(redirect|json)$"),
    session: Session = Depends(get_session),
):
    """Handle Google's OAuth 2.0 callback, create/find the user, and issue a JWT."""
    try:
        verify_oauth_state(state)
        id_token = exchange_code_for_id_token(code)
        google_user = verify_google_id_token(id_token)
    except GoogleConfigError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from None
    except GoogleAuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    user = _get_or_create_google_user(google_user, session)
    token_response = _issue_token_response(user)

    if format == "json":
        return token_response

    frontend_base = settings.FRONTEND_URL.rstrip("/")
    fragment = urlencode(
        {
            "access_token": token_response.access_token,
            "token_type": token_response.token_type,
        }
    )
    return RedirectResponse(
        url=f"{frontend_base}/auth/callback#{fragment}",
        status_code=status.HTTP_302_FOUND,
    )


@router.post("/logout", response_model=MessageResponse)
def logout(payload: dict[str, Any] = Depends(get_token_payload)) -> MessageResponse:
    revoke_token(payload["jti"], payload.get("exp"))
    return MessageResponse(message="Logged out successfully")


@router.get("/me", response_model=UserRead)
def me(current_user: User = Depends(get_current_user)) -> User:
    return current_user
