"""User profile retrieval and update endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import User
from app.schemas import UserProfileUpdateRequest, UserResponse

router = APIRouter(prefix="/users", tags=["Users"])


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Retrieve authenticated user profile",
)
@router.get(
    "/profile",
    response_model=UserResponse,
    summary="Retrieve authenticated user profile (legacy alias)",
)
def get_user_profile(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.put(
    "/me",
    response_model=UserResponse,
    summary="Update authenticated user profile preferences",
)
@router.put(
    "/profile",
    response_model=UserResponse,
    summary="Update authenticated user profile preferences (legacy alias)",
)
def update_user_profile(
    payload: UserProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    if payload.name is not None:
        current_user.name = payload.name
    if payload.preferred_language is not None:
        current_user.preferred_language = payload.preferred_language
    if payload.digital_literacy_level is not None:
        current_user.digital_literacy_level = payload.digital_literacy_level

    db.commit()
    db.refresh(current_user)
    return UserResponse.model_validate(current_user)
