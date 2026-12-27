"""User cyber-safety progress and personalized recommendation endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import Lesson, User
from app.schemas import (
    CategoryPerformance,
    LessonSummary,
    ProgressCategoryItem,
    ProgressResponse,
    TrendPoint,
)
from app.services.recommendation_engine import (
    build_awareness_trend,
    build_progress_categories,
    compute_category_performance,
    recommend_lessons,
)
from app.services.scoring_engine import get_or_create_user_progress, get_user_points

router = APIRouter(prefix="/progress", tags=["Progress"])


@router.get(
    "",
    response_model=ProgressResponse,
    summary="Retrieve user awareness score, category performance, and lesson recommendations",
)
def get_user_progress(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProgressResponse:
    progress = get_or_create_user_progress(db, current_user.id)
    db.commit()
    db.refresh(progress)

    total_lessons = int(db.query(func.count(Lesson.id)).scalar() or 0)
    accuracy_percent = (
        round((progress.correct_answers / progress.total_simulations) * 100.0, 2)
        if progress.total_simulations > 0
        else 0.0
    )
    lesson_completion_percent = (
        round((progress.completed_lessons / total_lessons) * 100.0, 2)
        if total_lessons > 0
        else 0.0
    )

    cat_perf_raw = compute_category_performance(db, current_user.id)
    weak_categories = [item["category"] for item in cat_perf_raw if item["is_weak"]]
    recommended = recommend_lessons(db, current_user, limit=4)
    categories_raw = build_progress_categories(db, current_user.id)
    trend_raw = build_awareness_trend(db, current_user.id, progress.awareness_score)
    points = get_user_points(db, current_user.id)

    return ProgressResponse(
        awareness_score=progress.awareness_score,
        simulations_completed=progress.total_simulations,
        simulation_accuracy=accuracy_percent,
        total_simulations=progress.total_simulations,
        correct_answers=progress.correct_answers,
        accuracy_percent=accuracy_percent,
        lessons_completed=progress.completed_lessons,
        lessons_total=total_lessons,
        completed_lessons=progress.completed_lessons,
        total_lessons=total_lessons,
        lesson_completion_percent=lesson_completion_percent,
        points=points,
        trend=[TrendPoint(**item) for item in trend_raw],
        categories=[ProgressCategoryItem(**item) for item in categories_raw],
        weak_categories=weak_categories,
        category_performance=[CategoryPerformance(**item) for item in cat_perf_raw],
        recommended_lessons=[LessonSummary(**item) for item in recommended],
        updated_at=progress.updated_at,
    )
