"""Authentication endpoints: registration, login, current user, and logout."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_token_payload, get_current_user
from app.models import RevokedToken, User
from app.schemas import (
    AuthTokenResponse,
    MessageResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.services.scoring_engine import get_or_create_user_progress
from app.utils.security import (
    create_access_token,
    get_settings,
    hash_password,
    utc_now,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new BAIT user account",
)
def register_user(
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    user = User(
        name=payload.name,
        email=payload.email,
        password_hash=hash_password(payload.password),
        preferred_language=payload.preferred_language,
        digital_literacy_level=payload.digital_literacy_level,
        created_at=utc_now(),
    )
    db.add(user)
    db.flush()
    get_or_create_user_progress(db, user.id)
    db.commit()
    db.refresh(user)

    settings = get_settings()
    access_token, _, _ = create_access_token(subject=user.id)
    return AuthTokenResponse(
        access_token=access_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/login",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate user and issue a JWT access token",
)
def login_user(
    payload: UserLoginRequest,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    user = db.query(User).filter(User.email == payload.email).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()
    access_token, _, _ = create_access_token(subject=user.id)
    return AuthTokenResponse(
        access_token=access_token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=UserResponse.model_validate(user),
    )


@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Get the currently authenticated user",
)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.post(
    "/logout",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke the current JWT access token",
)
def logout_user(
    token_payload: dict = Depends(get_current_token_payload),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MessageResponse:
    jti = token_payload.get("jti")
    exp_ts = token_payload.get("exp")
    if jti and not db.query(RevokedToken.id).filter(RevokedToken.jti == jti).first():
        expires_at = (
            datetime.fromtimestamp(int(exp_ts), tz=timezone.utc)
            if exp_ts
            else utc_now()
        )
        db.add(
            RevokedToken(
                jti=jti,
                user_id=current_user.id,
                expires_at=expires_at,
                revoked_at=utc_now(),
            )
        )
        db.commit()

    return MessageResponse(message="Successfully logged out and invalidated access token.")
