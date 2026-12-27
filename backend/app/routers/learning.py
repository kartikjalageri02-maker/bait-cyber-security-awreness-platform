"""Learning module endpoints: browse lessons, read content, and mark completion."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import Lesson, LessonProgress, User
from app.schemas import (
    LessonCompleteResponse,
    LessonDetail,
    LessonListResponse,
    LessonSummary,
)
from app.services.recommendation_engine import recommend_lessons
from app.services.scoring_engine import recalculate_user_progress
from app.utils.security import utc_now

router = APIRouter(prefix="/lessons", tags=["Learning"])


def _resolve_lesson(db: Session, lesson_ref: str) -> Lesson:
    """Resolve a lesson by slug (e.g. 'upi-safety') or numeric database ID."""
    cleaned = lesson_ref.strip()
    lesson = db.query(Lesson).filter(Lesson.slug == cleaned).first()
    if lesson is None and cleaned.isdigit():
        lesson = db.query(Lesson).filter(Lesson.id == int(cleaned)).first()
    if lesson is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Lesson not found.",
        )
    return lesson


@router.get(
    "",
    response_model=LessonListResponse,
    summary="List cyber-safety lessons with user completion and recommendation flags",
)
def list_lessons(
    category: str | None = Query(default=None, max_length=64),
    difficulty: str | None = Query(default=None, max_length=32),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LessonListResponse:
    query = db.query(Lesson)
    if category:
        query = query.filter(Lesson.category == category.strip().lower())
    if difficulty:
        query = query.filter(Lesson.difficulty == difficulty.strip().lower())

    lessons = query.order_by(Lesson.id.asc()).all()
    progress_rows = (
        db.query(LessonProgress)
        .filter(LessonProgress.user_id == current_user.id)
        .all()
    )
    progress_map = {row.lesson_id: row for row in progress_rows}

    recommended_slugs = {
        item["id"] for item in recommend_lessons(db, current_user, limit=4)
    }

    results: list[LessonSummary] = []
    for lesson in lessons:
        prog = progress_map.get(lesson.id)
        is_done = bool(prog and prog.completion_status == "completed")
        results.append(
            LessonSummary(
                id=lesson.slug,
                numeric_id=lesson.id,
                slug=lesson.slug,
                title=lesson.title,
                category=lesson.category,
                description=lesson.description,
                difficulty=lesson.difficulty,
                completed=is_done,
                completion_status=prog.completion_status if prog else "not_started",
                completed_at=prog.completed_at if prog else None,
                is_recommended=lesson.slug in recommended_slugs,
            )
        )
    return LessonListResponse(lessons=results)


@router.get(
    "/{lesson_id}",
    response_model=LessonDetail,
    summary="Get full lesson content by slug or ID",
)
def get_lesson(
    lesson_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LessonDetail:
    lesson = _resolve_lesson(db, lesson_id)

    prog = (
        db.query(LessonProgress)
        .filter(
            LessonProgress.user_id == current_user.id,
            LessonProgress.lesson_id == lesson.id,
        )
        .first()
    )
    recommended_slugs = {
        item["id"] for item in recommend_lessons(db, current_user, limit=4)
    }
    is_done = bool(prog and prog.completion_status == "completed")

    return LessonDetail(
        id=lesson.slug,
        numeric_id=lesson.id,
        slug=lesson.slug,
        title=lesson.title,
        category=lesson.category,
        description=lesson.description,
        content=lesson.content,
        difficulty=lesson.difficulty,
        completed=is_done,
        completion_status=prog.completion_status if prog else "not_started",
        completed_at=prog.completed_at if prog else None,
        is_recommended=lesson.slug in recommended_slugs,
    )


@router.post(
    "/{lesson_id}/complete",
    response_model=LessonCompleteResponse,
    summary="Mark a lesson as completed and update awareness progress",
)
def complete_lesson(
    lesson_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> LessonCompleteResponse:
    lesson = _resolve_lesson(db, lesson_id)

    prog = (
        db.query(LessonProgress)
        .filter(
            LessonProgress.user_id == current_user.id,
            LessonProgress.lesson_id == lesson.id,
        )
        .first()
    )
    now = utc_now()
    if prog is None:
        prog = LessonProgress(
            user_id=current_user.id,
            lesson_id=lesson.id,
            completion_status="completed",
            completed_at=now,
        )
        db.add(prog)
    elif prog.completion_status != "completed":
        prog.completion_status = "completed"
        prog.completed_at = now

    db.flush()
    user_progress = recalculate_user_progress(db, current_user.id)
    db.commit()
    db.refresh(prog)
    db.refresh(user_progress)

    return LessonCompleteResponse(
        id=lesson.slug,
        lesson_id=lesson.slug,
        completed=True,
        completion_status=prog.completion_status,
        completed_at=prog.completed_at or now,
        completed_lessons=user_progress.completed_lessons,
        awareness_score=user_progress.awareness_score,
    )
