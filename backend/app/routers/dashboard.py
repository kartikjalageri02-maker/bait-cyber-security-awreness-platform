"""Aggregated user dashboard endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import (
    AnalysisHistory,
    Lesson,
    LessonProgress,
    Simulation,
    SimulationAttempt,
    User,
)
from app.routers.history import serialize_history_item
from app.schemas import (
    ActivityItem,
    CategoryPerformance,
    DashboardPerformanceStats,
    DashboardResponse,
    LearningProgressSummary,
    LessonSummary,
    SimulationAttemptSummary,
    UserResponse,
)
from app.services.recommendation_engine import (
    CATEGORY_NAMES,
    compute_category_performance,
    recommend_lessons,
)
from app.services.risk_engine import risk_level_from_category
from app.services.scoring_engine import get_or_create_user_progress, get_user_points

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])

_ANALYSIS_TITLES = {
    "message": "Analysed a message",
    "url": "Analysed a link",
    "screenshot": "Analysed a screenshot",
}


@router.get(
    "",
    response_model=DashboardResponse,
    summary="Retrieve user dashboard metrics, recent activity, and personalized recommendations",
)
def get_dashboard(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardResponse:
    progress = get_or_create_user_progress(db, current_user.id)
    db.commit()
    db.refresh(progress)

    recent_analyses = (
        db.query(AnalysisHistory)
        .filter(AnalysisHistory.user_id == current_user.id)
        .order_by(AnalysisHistory.created_at.desc(), AnalysisHistory.id.desc())
        .limit(6)
        .all()
    )

    recent_attempt_rows = (
        db.query(SimulationAttempt, Simulation.title, Simulation.category, Simulation.channel)
        .join(Simulation, SimulationAttempt.simulation_id == Simulation.id)
        .filter(SimulationAttempt.user_id == current_user.id)
        .order_by(SimulationAttempt.completed_at.desc(), SimulationAttempt.id.desc())
        .limit(6)
        .all()
    )
    recent_attempts = [
        SimulationAttemptSummary(
            id=attempt.id,
            simulation_id=attempt.simulation_id,
            simulation_title=sim_title,
            category=sim_category,
            selected_answer=attempt.selected_answer,
            is_correct=attempt.is_correct,
            score=attempt.score,
            completed_at=attempt.completed_at,
        )
        for attempt, sim_title, sim_category, _sim_channel in recent_attempt_rows
    ]

    recent_lesson_rows = (
        db.query(LessonProgress, Lesson.title)
        .join(Lesson, LessonProgress.lesson_id == Lesson.id)
        .filter(
            LessonProgress.user_id == current_user.id,
            LessonProgress.completion_status == "completed",
            LessonProgress.completed_at.isnot(None),
        )
        .order_by(LessonProgress.completed_at.desc(), LessonProgress.id.desc())
        .limit(6)
        .all()
    )

    activity: list[ActivityItem] = []
    for rec in recent_analyses:
        activity.append(
            ActivityItem(
                type="analysis",
                title=_ANALYSIS_TITLES.get(rec.analysis_type, "Analysed content"),
                detail=rec.summary or rec.submitted_content_reference,
                risk_level=risk_level_from_category(rec.risk_category),
                created_at=rec.created_at,
            )
        )
    for attempt, _sim_title, sim_category, sim_channel in recent_attempt_rows:
        cat_label = CATEGORY_NAMES.get(sim_category, sim_category)
        activity.append(
            ActivityItem(
                type="simulation",
                title=("Correct: " if attempt.is_correct else "Missed: ") + cat_label,
                detail=f"{sim_channel} scenario",
                risk_level="low" if attempt.is_correct else "high",
                created_at=attempt.completed_at,
            )
        )
    for prog, lesson_title in recent_lesson_rows:
        activity.append(
            ActivityItem(
                type="lesson",
                title="Completed lesson",
                detail=lesson_title,
                risk_level=None,
                created_at=prog.completed_at,
            )
        )
    activity.sort(key=lambda item: item.created_at, reverse=True)
    recent_activity = activity[:6]

    analysis_counts = dict(
        db.query(AnalysisHistory.risk_category, func.count(AnalysisHistory.id))
        .filter(AnalysisHistory.user_id == current_user.id)
        .group_by(AnalysisHistory.risk_category)
        .all()
    )
    total_analyses = int(sum(analysis_counts.values()))
    total_lessons = int(db.query(func.count(Lesson.id)).scalar() or 0)
    points = get_user_points(db, current_user.id)

    cat_perf_raw = compute_category_performance(db, current_user.id)
    weak_categories = [item["category"] for item in cat_perf_raw if item["is_weak"]]
    recommended_lessons = recommend_lessons(db, current_user, limit=4)

    sim_accuracy = (
        round((progress.correct_answers / progress.total_simulations) * 100.0, 2)
        if progress.total_simulations > 0
        else 0.0
    )

    return DashboardResponse(
        user=UserResponse.model_validate(current_user),
        awareness_score=progress.awareness_score,
        simulations_completed=progress.total_simulations,
        total_simulations=progress.total_simulations,
        correct_answers=progress.correct_answers,
        content_analyzed=total_analyses,
        points=points,
        completed_lessons=progress.completed_lessons,
        learning_progress=LearningProgressSummary(
            completed=progress.completed_lessons,
            total=total_lessons,
        ),
        recent_activity=recent_activity,
        recent_analyses=[serialize_history_item(item) for item in recent_analyses[:5]],
        recent_simulation_attempts=recent_attempts[:5],
        recommended_lessons=[LessonSummary(**item) for item in recommended_lessons],
        performance_statistics=DashboardPerformanceStats(
            simulation_accuracy_percent=sim_accuracy,
            total_analyses=total_analyses,
            high_risk_analyses=int(analysis_counts.get("High Risk", 0)),
            suspicious_analyses=int(analysis_counts.get("Suspicious", 0)),
            low_risk_analyses=int(analysis_counts.get("Low Risk", 0)),
            weak_categories=weak_categories,
            category_performance=[CategoryPerformance(**item) for item in cat_perf_raw],
        ),
    )
