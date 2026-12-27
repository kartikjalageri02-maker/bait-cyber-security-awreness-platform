"""Simulation answer evaluation and user awareness score calculation engine."""

from __future__ import annotations

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.models import (
    Lesson,
    LessonProgress,
    QuizAttempt,
    QuizQuestion,
    Simulation,
    SimulationAttempt,
    UserProgress,
)
from app.utils.security import utc_now

DIFFICULTY_POINTS: dict[str, int] = {
    "beginner": 10,
    "easy": 10,
    "intermediate": 15,
    "medium": 15,
    "advanced": 20,
    "hard": 20,
}


def get_or_create_user_progress(db: Session, user_id: int) -> UserProgress:
    """Fetch or initialize a UserProgress row for a user."""
    progress = db.query(UserProgress).filter(UserProgress.user_id == user_id).first()
    if progress is None:
        progress = UserProgress(
            user_id=user_id,
            awareness_score=0.0,
            total_simulations=0,
            correct_answers=0,
            completed_lessons=0,
            updated_at=utc_now(),
        )
        db.add(progress)
        db.flush()
    return progress


def get_user_points(db: Session, user_id: int) -> int:
    """Return total points earned by a user from simulation and quiz attempts."""
    sim_total = (
        db.query(func.coalesce(func.sum(SimulationAttempt.score), 0))
        .filter(SimulationAttempt.user_id == user_id)
        .scalar()
    )
    quiz_total = (
        db.query(func.coalesce(func.sum(QuizAttempt.score), 0))
        .filter(QuizAttempt.user_id == user_id)
        .scalar()
    )
    return int(sim_total or 0) + int(quiz_total or 0)


def recalculate_user_progress(db: Session, user_id: int) -> UserProgress:
    """
    Recalculate user progress metrics and awareness score (0-100):
    - Accuracy component (up to 40 pts): overall simulation accuracy
    - Simulation coverage component (up to 25 pts): distinct correctly solved simulations
      relative to a 10-scenario mastery target (or total available if fewer)
    - Learning component (up to 35 pts): completed lessons / total lessons
    """
    progress = get_or_create_user_progress(db, user_id)

    total_attempts = (
        db.query(func.count(SimulationAttempt.id))
        .filter(SimulationAttempt.user_id == user_id)
        .scalar()
        or 0
    )
    correct_attempts = (
        db.query(func.count(SimulationAttempt.id))
        .filter(
            SimulationAttempt.user_id == user_id,
            SimulationAttempt.is_correct.is_(True),
        )
        .scalar()
        or 0
    )
    unique_correct_sims = (
        db.query(func.count(func.distinct(SimulationAttempt.simulation_id)))
        .filter(
            SimulationAttempt.user_id == user_id,
            SimulationAttempt.is_correct.is_(True),
        )
        .scalar()
        or 0
    )
    completed_lessons = (
        db.query(func.count(LessonProgress.id))
        .filter(
            LessonProgress.user_id == user_id,
            LessonProgress.completion_status == "completed",
        )
        .scalar()
        or 0
    )

    total_lessons = db.query(func.count(Lesson.id)).scalar() or 0
    total_sims_available = db.query(func.count(Simulation.id)).scalar() or 0

    accuracy_points = (
        (correct_attempts / total_attempts) * 40.0 if total_attempts > 0 else 0.0
    )
    mastery_target = max(1, min(total_sims_available, 10))
    coverage_points = min(1.0, unique_correct_sims / mastery_target) * 25.0
    lesson_points = (
        min(1.0, completed_lessons / total_lessons) * 35.0 if total_lessons > 0 else 0.0
    )

    awareness_score = round(
        max(0.0, min(100.0, accuracy_points + coverage_points + lesson_points)),
        1,
    )

    progress.total_simulations = int(total_attempts)
    progress.correct_answers = int(correct_attempts)
    progress.completed_lessons = int(completed_lessons)
    progress.awareness_score = awareness_score
    progress.updated_at = utc_now()
    db.flush()
    return progress


def evaluate_simulation_attempt(
    db: Session,
    user_id: int,
    simulation: Simulation,
    selected_answer: str,
) -> tuple[SimulationAttempt, UserProgress, bool, int, bool]:
    """
    Validate selected option, grade attempt, record first-time attempts, and update progress.
    Returns (attempt, progress, already_answered, points_awarded, is_correct).
    """
    valid_option_ids = {str(opt["id"]).upper() for opt in simulation.options}
    normalized_choice = selected_answer.strip().upper()
    if normalized_choice not in valid_option_ids:
        raise ValueError(
            f"Invalid option '{selected_answer}'. Allowed options: {', '.join(sorted(valid_option_ids))}."
        )

    is_correct = normalized_choice == simulation.correct_answer.strip().upper()

    prior = (
        db.query(SimulationAttempt)
        .filter(
            SimulationAttempt.user_id == user_id,
            SimulationAttempt.simulation_id == simulation.id,
        )
        .first()
    )
    if prior is not None:
        progress = get_or_create_user_progress(db, user_id)
        db.commit()
        db.refresh(progress)
        return prior, progress, True, 0, is_correct

    points = (
        (simulation.points or DIFFICULTY_POINTS.get(simulation.difficulty, 10))
        if is_correct
        else 0
    )

    attempt = SimulationAttempt(
        user_id=user_id,
        simulation_id=simulation.id,
        selected_answer=normalized_choice,
        is_correct=is_correct,
        score=points,
        completed_at=utc_now(),
    )
    db.add(attempt)
    db.flush()

    progress = recalculate_user_progress(db, user_id)
    db.commit()
    db.refresh(attempt)
    db.refresh(progress)
    return attempt, progress, False, points, is_correct


def evaluate_quiz_answers(
    db: Session,
    user_id: int,
    answers: list[tuple[int, str]],
) -> tuple[list[dict], UserProgress]:
    """
    Grade one or more quiz answers, record first-time QuizAttempt entries,
    and return (graded_items, updated_progress).
    """
    question_ids = [qid for qid, _ in answers]
    questions = {
        q.id: q
        for q in db.query(QuizQuestion).filter(QuizQuestion.id.in_(question_ids)).all()
    }

    graded: list[dict] = []
    now = utc_now()

    for qid, raw_choice in answers:
        question = questions.get(qid)
        if question is None:
            raise LookupError(f"Quiz question {qid} not found.")

        valid_option_ids = {str(opt["id"]).upper() for opt in question.options}
        normalized_choice = raw_choice.strip().upper()
        if normalized_choice not in valid_option_ids:
            raise ValueError(
                f"Invalid option '{raw_choice}' for question {qid}. "
                f"Allowed options: {', '.join(sorted(valid_option_ids))}."
            )

        is_correct = normalized_choice == question.correct_answer.strip().upper()
        prior = (
            db.query(QuizAttempt)
            .filter(
                QuizAttempt.user_id == user_id,
                QuizAttempt.question_id == question.id,
            )
            .first()
        )
        already_answered = prior is not None
        points_awarded = (question.points if is_correct else 0) if not already_answered else 0

        if not already_answered:
            db.add(
                QuizAttempt(
                    user_id=user_id,
                    question_id=question.id,
                    selected_answer=normalized_choice,
                    is_correct=is_correct,
                    score=points_awarded,
                    completed_at=now,
                )
            )
            db.flush()

        graded.append(
            {
                "question_id": question.id,
                "category": question.category,
                "selected_answer": normalized_choice,
                "correct_answer": question.correct_answer,
                "is_correct": is_correct,
                "points_awarded": points_awarded,
                "already_answered": already_answered,
                "explanation": question.explanation,
                "completed_at": prior.completed_at if prior else now,
            }
        )

    progress = recalculate_user_progress(db, user_id)
    db.commit()
    db.refresh(progress)
    return graded, progress
