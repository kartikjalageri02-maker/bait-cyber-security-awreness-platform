"""Scam simulation endpoints: list, detail (without answer), and answer submission."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models import Simulation, SimulationAttempt, User
from app.schemas import (
    SimulationListResponse,
    SimulationStats,
    SimulationSubmitRequest,
    SimulationSubmitResponse,
    SimulationSummary,
)
from app.services.scoring_engine import evaluate_simulation_attempt

router = APIRouter(prefix="/simulations", tags=["Simulations"])


def _serialize_simulation(
    sim: Simulation,
    attempt: SimulationAttempt | None = None,
) -> SimulationSummary:
    return SimulationSummary(
        id=sim.id,
        title=sim.title,
        category=sim.category,
        channel=sim.channel,
        sender=sim.sender,
        scenario=sim.scenario,
        body=sim.scenario,
        link=sim.link,
        note=sim.note,
        question=sim.question,
        options=sim.options,
        difficulty=sim.difficulty,
        points=sim.points,
        answered=attempt is not None,
        correct=attempt.is_correct if attempt is not None else None,
    )


@router.get(
    "",
    response_model=SimulationListResponse,
    summary="List scam simulations with user attempt status and aggregate stats",
)
def list_simulations(
    category: str | None = Query(default=None, max_length=64),
    difficulty: str | None = Query(default=None, max_length=32),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SimulationListResponse:
    query = db.query(Simulation)
    if category:
        query = query.filter(Simulation.category == category.strip().lower())
    if difficulty:
        query = query.filter(Simulation.difficulty == difficulty.strip().lower())

    simulations = query.order_by(Simulation.id.asc()).all()
    user_attempts = (
        db.query(SimulationAttempt)
        .filter(SimulationAttempt.user_id == current_user.id)
        .all()
    )
    attempt_map = {att.simulation_id: att for att in user_attempts}

    total_points = sum(att.score for att in user_attempts)
    answered_count = len(attempt_map)
    correct_count = sum(1 for att in attempt_map.values() if att.is_correct)

    return SimulationListResponse(
        scenarios=[
            _serialize_simulation(sim, attempt_map.get(sim.id))
            for sim in simulations
        ],
        stats=SimulationStats(
            points=total_points,
            answered=answered_count,
            correct=correct_count,
        ),
    )


@router.get(
    "/{simulation_id}",
    response_model=SimulationSummary,
    summary="Retrieve a single simulation scenario without revealing the answer",
)
def get_simulation(
    simulation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SimulationSummary:
    simulation = db.query(Simulation).filter(Simulation.id == simulation_id).first()
    if simulation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Simulation scenario not found.",
        )
    attempt = (
        db.query(SimulationAttempt)
        .filter(
            SimulationAttempt.user_id == current_user.id,
            SimulationAttempt.simulation_id == simulation.id,
        )
        .first()
    )
    return _serialize_simulation(simulation, attempt)


@router.post(
    "/{simulation_id}/answer",
    response_model=SimulationSubmitResponse,
    summary="Submit an answer for a simulation and receive explanation and score",
)
@router.post(
    "/{simulation_id}/submit",
    response_model=SimulationSubmitResponse,
    summary="Submit an answer for a simulation (legacy alias)",
)
def submit_simulation_answer(
    simulation_id: int,
    payload: SimulationSubmitRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SimulationSubmitResponse:
    simulation = db.query(Simulation).filter(Simulation.id == simulation_id).first()
    if simulation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Simulation scenario not found.",
        )

    try:
        attempt, progress, already_answered, points_awarded, is_correct = (
            evaluate_simulation_attempt(
                db=db,
                user_id=current_user.id,
                simulation=simulation,
                selected_answer=payload.selected_answer,
            )
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=str(exc),
        ) from exc

    return SimulationSubmitResponse(
        attempt_id=attempt.id,
        simulation_id=simulation.id,
        selected_answer=payload.selected_answer.strip().upper(),
        correct_answer=simulation.correct_answer,
        correct_option_id=simulation.correct_answer,
        correct=is_correct,
        is_correct=is_correct,
        score=points_awarded,
        points_awarded=points_awarded,
        already_answered=already_answered,
        explanation=simulation.explanation,
        awareness_score=progress.awareness_score,
        total_simulations=progress.total_simulations,
        correct_answers=progress.correct_answers,
        completed_at=attempt.completed_at,
    )
