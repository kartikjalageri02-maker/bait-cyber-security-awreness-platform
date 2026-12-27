"""User-scoped analysis history endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import AnalysisHistory, User
from app.schemas import AnalysisHistoryItem, AnalysisHistoryListResponse
from app.services.recommendation_engine import get_safety_recommendations
from app.services.risk_engine import (
    normalize_indicator_for_client,
    risk_level_from_category,
)

router = APIRouter(prefix="/history", tags=["History"])


def serialize_history_item(record: AnalysisHistory) -> AnalysisHistoryItem:
    """Convert an AnalysisHistory ORM row into the unified API/frontend history item schema."""
    indicators = [
        normalize_indicator_for_client(ind)
        for ind in (record.detected_indicators or [])
    ]
    recommendations = (
        list(record.recommendations)
        if record.recommendations
        else get_safety_recommendations(indicators, record.risk_category)
    )
    preview = record.summary or record.submitted_content_reference
    return AnalysisHistoryItem(
        id=record.id,
        type=record.analysis_type,
        kind=record.analysis_type,
        analysis_type=record.analysis_type,
        summary=preview,
        input=preview,
        submitted_content_reference=record.submitted_content_reference,
        risk_score=record.risk_score,
        risk_level=risk_level_from_category(record.risk_category),
        risk_category=record.risk_category,
        detected_indicators=indicators,
        signals=indicators,
        explanation=record.explanation,
        recommendations=recommendations,
        recommended_actions=recommendations,
        url_info=record.url_info,
        created_at=record.created_at,
    )


@router.get(
    "",
    response_model=AnalysisHistoryListResponse,
    summary="List the authenticated user's analysis history",
)
def list_analysis_history(
    analysis_type: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisHistoryListResponse:
    query = db.query(AnalysisHistory).filter(AnalysisHistory.user_id == current_user.id)
    if analysis_type:
        query = query.filter(AnalysisHistory.analysis_type == analysis_type.strip().lower())

    total = query.count()
    items = (
        query.order_by(AnalysisHistory.created_at.desc(), AnalysisHistory.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return AnalysisHistoryListResponse(
        total=total,
        items=[serialize_history_item(item) for item in items],
    )


@router.get(
    "/{history_id}",
    response_model=AnalysisHistoryItem,
    summary="Get a specific analysis history record owned by the authenticated user",
)
def get_analysis_history_detail(
    history_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisHistoryItem:
    record = (
        db.query(AnalysisHistory)
        .filter(
            AnalysisHistory.id == history_id,
            AnalysisHistory.user_id == current_user.id,
        )
        .first()
    )
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Analysis history record not found.",
        )
    return serialize_history_item(record)
