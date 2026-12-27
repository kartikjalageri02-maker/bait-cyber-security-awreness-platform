"""Shared FastAPI dependencies for authentication, API key checks, token revocation, and rate limiting."""

from __future__ import annotations

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import RevokedToken, User
from app.utils.security import (
    SlidingWindowRateLimiter,
    decode_access_token,
    get_settings,
    verify_constant_time_api_key,
)

bearer_scheme = HTTPBearer(auto_error=False)

_settings = get_settings()
analysis_rate_limiter = SlidingWindowRateLimiter(
    max_requests=_settings.analysis_rate_limit_requests,
    window_seconds=_settings.analysis_rate_limit_window_seconds,
)
caller_rate_limiter = SlidingWindowRateLimiter(
    max_requests=_settings.caller_rate_limit_requests,
    window_seconds=_settings.caller_rate_limit_window_seconds,
)
assistant_rate_limiter = SlidingWindowRateLimiter(
    max_requests=_settings.assistant_rate_limit_requests,
    window_seconds=_settings.assistant_rate_limit_window_seconds,
)


def verify_client_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Enforce X-API-Key header for mobile/external API clients when REQUIRE_API_KEY is enabled."""
    settings = get_settings()
    if not settings.require_api_key:
        return
    if not x_api_key or not verify_constant_time_api_key(
        x_api_key, settings.client_api_key_list
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Missing or invalid client API key.",
        )


def get_current_token_payload(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> dict:
    """Validate Bearer JWT token and verify it has not been revoked."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(credentials.credentials)
    jti = payload.get("jti")
    if jti and db.query(RevokedToken.id).filter(RevokedToken.jti == jti).first():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has been revoked. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


def get_current_user(
    payload: dict = Depends(get_current_token_payload),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the currently authenticated User from a validated JWT payload."""
    sub = payload.get("sub")
    try:
        user_id = int(sub)
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication subject.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user account no longer exists or is inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def _rate_limit_key(request: Request, current_user: User) -> str:
    client_host = request.client.host if request.client else "unknown"
    return f"user:{current_user.id}:{client_host}"


def enforce_analysis_rate_limit(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """Rate-limit message/URL/screenshot analysis endpoints."""
    analysis_rate_limiter.check(_rate_limit_key(request, current_user))
    return current_user


def enforce_caller_rate_limit(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """Rate-limit caller intelligence checks."""
    caller_rate_limiter.check(_rate_limit_key(request, current_user))
    return current_user


def enforce_assistant_rate_limit(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> User:
    """Rate-limit AI assistant chat requests."""
    assistant_rate_limiter.check(_rate_limit_key(request, current_user))
    return current_user
