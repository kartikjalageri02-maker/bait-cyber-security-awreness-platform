"""Version 1 API router (/api/v1) for the native Kotlin Android client and external integrations."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import (
    enforce_assistant_rate_limit,
    enforce_caller_rate_limit,
    get_current_token_payload,
    get_current_user,
    verify_client_api_key,
)
from app.models import (
    AnalysisHistory,
    AssistantSession,
    CallerCheckLog,
    LessonProgress,
    QuizAttempt,
    QuizQuestion,
    RevokedToken,
    SimulationAttempt,
    User,
    UserConsent,
)
from app.routers import analyzer, auth, dashboard, history, learning, progress, simulations, users
from app.schemas import (
    AssistantChatRequest,
    AssistantChatResponse,
    CallerCheckRequest,
    CallerCheckResponse,
    ConsentRecordResponse,
    ConsentUpdateRequest,
    DataDeletionRequest,
    DataDeletionResponse,
    LessonSummary,
    MessageResponse,
    QuizListResponse,
    QuizQuestionSummary,
    QuizResultItem,
    QuizSubmitRequest,
    QuizSubmitResponse,
)
from app.services.assistant_engine import generate_assistant_response
from app.services.caller_intelligence import check_caller_reputation
from app.services.recommendation_engine import recommend_lessons
from app.services.scoring_engine import evaluate_quiz_answers, recalculate_user_progress
from app.utils.security import utc_now

v1_router = APIRouter(
    prefix="/api/v1",
    dependencies=[Depends(verify_client_api_key)],
)

# Reuse core auth, users, dashboard, history, and existing analyzer/learning/simulation handlers
v1_router.include_router(auth.router)
v1_router.include_router(users.router)
v1_router.include_router(dashboard.router)
v1_router.include_router(history.router)

# Primary v1 endpoints specified by the BAIT Android API contract
v1_router.add_api_route(
    "/message/analyze",
    analyzer.analyze_message_endpoint,
    methods=["POST"],
    response_model=analyzer.AnalysisResponse,
    tags=["v1 Analyzer"],
    summary="Analyze an SMS or chat message for phishing, OTP theft, fraud, and suspicious URLs",
)
v1_router.add_api_route(
    "/url/analyze",
    analyzer.analyze_url_endpoint,
    methods=["POST"],
    response_model=analyzer.AnalysisResponse,
    tags=["v1 Analyzer"],
    summary="Statically analyze a URL without visiting or querying it",
)
v1_router.add_api_route(
    "/screenshot/analyze",
    analyzer.analyze_screenshot_endpoint,
    methods=["POST"],
    response_model=analyzer.ScreenshotAnalysisResponse,
    tags=["v1 Analyzer"],
    summary="Analyze an uploaded screenshot via OCR",
)

v1_router.add_api_route(
    "/learning/lessons",
    learning.list_lessons,
    methods=["GET"],
    response_model=learning.LessonListResponse,
    tags=["v1 Learning"],
    summary="List cyber-safety lessons with completion and recommendation flags",
)
v1_router.add_api_route(
    "/learning/lessons/{lesson_id}",
    learning.get_lesson,
    methods=["GET"],
    response_model=learning.LessonDetail,
    tags=["v1 Learning"],
    summary="Retrieve full lesson content",
)
v1_router.add_api_route(
    "/learning/lessons/{lesson_id}/complete",
    learning.complete_lesson,
    methods=["POST"],
    response_model=learning.LessonCompleteResponse,
    tags=["v1 Learning"],
    summary="Mark a lesson as completed",
)
v1_router.add_api_route(
    "/learning/simulations",
    simulations.list_simulations,
    methods=["GET"],
    response_model=simulations.SimulationListResponse,
    tags=["v1 Learning"],
    summary="List scam simulations with user completion status",
)
v1_router.add_api_route(
    "/learning/simulations/{simulation_id}/answer",
    simulations.submit_simulation_answer,
    methods=["POST"],
    response_model=simulations.SimulationSubmitResponse,
    tags=["v1 Learning"],
    summary="Submit an answer for a simulation scenario",
)

v1_router.add_api_route(
    "/user/progress",
    progress.get_user_progress,
    methods=["GET"],
    response_model=progress.ProgressResponse,
    tags=["v1 Learning"],
    summary="Retrieve user awareness score, accuracy, and personalized lesson recommendations",
)
v1_router.add_api_route(
    "/user/profile",
    users.get_user_profile,
    methods=["GET"],
    response_model=users.UserResponse,
    tags=["v1 User & Privacy"],
    summary="Retrieve authenticated user profile",
)
v1_router.add_api_route(
    "/user/profile",
    users.update_user_profile,
    methods=["PUT"],
    response_model=users.UserResponse,
    tags=["v1 User & Privacy"],
    summary="Update authenticated user profile preferences",
)


# ---------------------------------------------------------------------------
# Caller Intelligence
# ---------------------------------------------------------------------------


@v1_router.post(
    "/caller/check",
    response_model=CallerCheckResponse,
    tags=["v1 Caller Intelligence"],
    summary="Check caller reputation using lawful, authorized sources (never fabricates data)",
)
async def check_caller_endpoint(
    payload: CallerCheckRequest,
    current_user: User = Depends(enforce_caller_rate_limit),
    db: Session = Depends(get_db),
) -> CallerCheckResponse:
    try:
        result = await check_caller_reputation(
            db=db,
            user_id=current_user.id,
            raw_phone=payload.phone_number,
            default_country_dial=payload.country_code,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=str(exc),
        ) from exc
    return CallerCheckResponse(**result)


# ---------------------------------------------------------------------------
# Multilingual AI Assistant
# ---------------------------------------------------------------------------


@v1_router.post(
    "/assistant/chat",
    response_model=AssistantChatResponse,
    tags=["v1 AI Assistant"],
    summary="Chat with the multilingual BAIT AI cyber-safety assistant (includes TTS-ready spoken response)",
)
async def assistant_chat_endpoint(
    payload: AssistantChatRequest,
    current_user: User = Depends(enforce_assistant_rate_limit),
    db: Session = Depends(get_db),
) -> AssistantChatResponse:
    result = await generate_assistant_response(
        db=db,
        user=current_user,
        message=payload.message,
        language=payload.language,
        session_id=payload.session_id,
        context_message=payload.context_message,
        analysis_id=payload.analysis_id,
    )
    return AssistantChatResponse(**result)


# ---------------------------------------------------------------------------
# Learning Quiz Endpoints
# ---------------------------------------------------------------------------


@v1_router.get(
    "/learning/quiz",
    response_model=QuizListResponse,
    tags=["v1 Learning"],
    summary="List learning quiz questions (without revealing answers)",
)
def list_quiz_questions(
    category: str | None = Query(default=None, max_length=64),
    lesson_id: int | None = Query(default=None, ge=1),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> QuizListResponse:
    query = db.query(QuizQuestion)
    if category:
        query = query.filter(QuizQuestion.category == category.strip().lower())
    if lesson_id is not None:
        query = query.filter(QuizQuestion.lesson_id == lesson_id)

    questions = query.order_by(QuizQuestion.id.asc()).all()
    attempts = {
        att.question_id: att
        for att in db.query(QuizAttempt)
        .filter(QuizAttempt.user_id == current_user.id)
        .all()
    }

    return QuizListResponse(
        questions=[
            QuizQuestionSummary(
                id=q.id,
                lesson_id=q.lesson_id,
                category=q.category,
                difficulty=q.difficulty,
                question=q.question,
                options=q.options,
                points=q.points,
                answered=q.id in attempts,
                is_correct=attempts[q.id].is_correct if q.id in attempts else None,
            )
            for q in questions
        ]
    )


@v1_router.post(
    "/learning/quiz",
    response_model=QuizSubmitResponse,
    tags=["v1 Learning"],
    summary="Submit single or batch quiz answers and receive explanations and personalized recommendations",
)
def submit_quiz_answers(
    payload: QuizSubmitRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> QuizSubmitResponse:
    pairs: list[tuple[int, str]] = []
    if payload.answers:
        pairs.extend((item.question_id, item.selected_answer) for item in payload.answers)
    elif payload.question_id is not None and payload.selected_answer:
        pairs.append((payload.question_id, payload.selected_answer))

    if not pairs:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="Provide either 'question_id' + 'selected_answer' or a non-empty 'answers' list.",
        )

    try:
        graded, progress_row = evaluate_quiz_answers(db, current_user.id, pairs)
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=str(exc),
        ) from exc

    recs = recommend_lessons(db, current_user, limit=4)
    return QuizSubmitResponse(
        results=[QuizResultItem(**item) for item in graded],
        total_answered=len(graded),
        correct_count=sum(1 for item in graded if item["is_correct"]),
        total_points_awarded=sum(int(item["points_awarded"]) for item in graded),
        awareness_score=progress_row.awareness_score,
        recommended_lessons=[LessonSummary(**r) for r in recs],
    )


# ---------------------------------------------------------------------------
# Privacy Consent & Data Deletion
# ---------------------------------------------------------------------------


@v1_router.get(
    "/user/consent",
    response_model=ConsentRecordResponse,
    tags=["v1 User & Privacy"],
    summary="Retrieve user privacy consent status and recent consent audit entries",
)
def get_user_consent(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ConsentRecordResponse:
    rows = (
        db.query(UserConsent)
        .filter(UserConsent.user_id == current_user.id)
        .order_by(UserConsent.recorded_at.desc(), UserConsent.id.desc())
        .limit(10)
        .all()
    )
    return ConsentRecordResponse(
        consent_given=current_user.consent_given,
        consent_version=current_user.consent_version,
        consent_updated_at=current_user.consent_updated_at,
        recent_consents=[
            {
                "consent_type": r.consent_type,
                "granted": r.granted,
                "policy_version": r.policy_version,
                "recorded_at": r.recorded_at.isoformat(),
            }
            for r in rows
        ],
    )


@v1_router.post(
    "/user/consent",
    response_model=ConsentRecordResponse,
    tags=["v1 User & Privacy"],
    summary="Record or update explicit user consent for privacy-minimized processing",
)
def update_user_consent(
    payload: ConsentUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ConsentRecordResponse:
    now = utc_now()
    current_user.consent_given = payload.granted
    current_user.consent_version = payload.policy_version
    current_user.consent_updated_at = now
    current_user.updated_at = now

    db.add(
        UserConsent(
            user_id=current_user.id,
            consent_type=payload.consent_type.strip().lower(),
            granted=payload.granted,
            policy_version=payload.policy_version,
            recorded_at=now,
        )
    )
    db.commit()
    db.refresh(current_user)
    return get_user_consent(current_user=current_user, db=db)


@v1_router.delete(
    "/user/data",
    response_model=DataDeletionResponse,
    tags=["v1 User & Privacy"],
    summary="Delete user-owned analysis history, caller logs, assistant chats, or all activity data",
)
def delete_user_data(
    payload: DataDeletionRequest | None = None,
    scope: str | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DataDeletionResponse:
    chosen_scope = scope or (payload.scope if payload else "all_activity")
    if chosen_scope not in {"history", "caller_logs", "assistant", "all_activity"}:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="Invalid deletion scope. Use history, caller_logs, assistant, or all_activity.",
        )

    deleted: dict[str, int] = {}
    if chosen_scope in {"history", "all_activity"}:
        deleted["analysis_history"] = (
            db.query(AnalysisHistory)
            .filter(AnalysisHistory.user_id == current_user.id)
            .delete(synchronize_session=False)
        )
    if chosen_scope in {"caller_logs", "all_activity"}:
        deleted["caller_check_logs"] = (
            db.query(CallerCheckLog)
            .filter(CallerCheckLog.user_id == current_user.id)
            .delete(synchronize_session=False)
        )
    if chosen_scope in {"assistant", "all_activity"}:
        session_ids = [
            row[0]
            for row in db.query(AssistantSession.id)
            .filter(AssistantSession.user_id == current_user.id)
            .all()
        ]
        deleted["assistant_sessions"] = len(session_ids)
        if session_ids:
            for s in (
                db.query(AssistantSession)
                .filter(AssistantSession.user_id == current_user.id)
                .all()
            ):
                db.delete(s)
    if chosen_scope == "all_activity":
        deleted["simulation_attempts"] = (
            db.query(SimulationAttempt)
            .filter(SimulationAttempt.user_id == current_user.id)
            .delete(synchronize_session=False)
        )
        deleted["quiz_attempts"] = (
            db.query(QuizAttempt)
            .filter(QuizAttempt.user_id == current_user.id)
            .delete(synchronize_session=False)
        )
        deleted["lesson_progress"] = (
            db.query(LessonProgress)
            .filter(LessonProgress.user_id == current_user.id)
            .delete(synchronize_session=False)
        )
        recalculate_user_progress(db, current_user.id)

    db.commit()
    return DataDeletionResponse(
        scope=chosen_scope,
        deleted_records=deleted,
        message=f"Deleted requested user data for scope '{chosen_scope}'.",
    )


@v1_router.delete(
    "/user/account",
    response_model=MessageResponse,
    tags=["v1 User & Privacy"],
    summary="Permanently delete the authenticated user account and all associated records",
)
def delete_user_account(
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
        db.flush()

    db.delete(current_user)
    db.commit()
    return MessageResponse(message="Account and all associated user data permanently deleted.")
