"""Endpoints matching the BAIT native Kotlin Android app's Remote.kt contract."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import assistant_rate_limiter, caller_rate_limiter
from app.services.assistant_engine import answer_stateless_question
from app.services.caller_intelligence import check_caller_reputation
from app.services.message_analyzer import analyze_message

router = APIRouter(tags=["Android Compatibility"])


class ReputationDto(BaseModel):
    status: str | None = None
    businessName: str | None = None
    category: str | None = None
    source: str | None = None
    updatedAtMillis: int | None = None


class QuestionDto(BaseModel):
    question: str = Field(..., min_length=1, max_length=4_000)
    language: str = Field(default="en-IN", max_length=24)
    context_message: str | None = Field(default=None, max_length=10_000)

    @field_validator("question")
    @classmethod
    def clean_question(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Question cannot be empty.")
        return cleaned


class AnswerDto(BaseModel):
    answer: str | None = None
    reply: str | None = None
    spoken_response: str | None = None
    language: str | None = None
    provider: str | None = None


@router.get(
    "/reputation/{number}",
    response_model=ReputationDto,
    summary="Android Remote.kt caller reputation lookup (never fabricates identities or reports)",
)
async def android_reputation_lookup(
    number: str,
    request: Request,
    db: Session = Depends(get_db),
) -> ReputationDto:
    client_host = request.client.host if request.client else "unknown"
    caller_rate_limiter.check(f"anon_caller:{client_host}")

    try:
        res = await check_caller_reputation(
            db=db,
            user_id=None,
            raw_phone=number,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=str(exc),
        ) from exc

    rep_status = res["reputation_status"]
    if rep_status in {"high_risk_spam", "suspicious"}:
        android_status = "spam"
    elif rep_status == "verified_safe" and res["identity_verified"]:
        android_status = "verified_business"
    else:
        android_status = "unknown"

    # When no authorized external source verified the number, keep source=None so Android
    # treats it as unknown rather than presenting unverified claims as a named source.
    has_verified_source = android_status != "unknown" or res["spam_reports"] is not None
    updated_ms = (
        int(res["last_updated"].timestamp() * 1000)
        if res["last_updated"] is not None
        else None
    )

    return ReputationDto(
        status=android_status,
        businessName=res["caller_identity"] if res["identity_verified"] else None,
        category=res["scam_category"],
        source=res["data_source"] if has_verified_source else None,
        updatedAtMillis=updated_ms,
    )


@router.post(
    "/assistant",
    response_model=AnswerDto,
    summary="Android Remote.kt & Mobile UI multilingual assistant endpoint returning spoken-ready answer",
)
async def android_assistant_ask(
    payload: QuestionDto,
    request: Request,
) -> AnswerDto:
    client_host = request.client.host if request.client else "unknown"
    assistant_rate_limiter.check(f"anon_assistant:{client_host}")

    context_result = None
    context_summary = None
    if payload.context_message and payload.context_message.strip():
        context_result = analyze_message(payload.context_message.strip())
        context_summary = (
            f"Risk: {context_result['risk_category']} ({context_result['risk_score']}/100). "
            f"Summary: {context_result['simple_explanation']}"
        )

    result = await answer_stateless_question(
        question=payload.question,
        language=payload.language,
        context_message=payload.context_message,
        context_result=context_result,
        context_summary=context_summary,
    )
    return AnswerDto(
        answer=result["spoken_response"],
        reply=result["reply"],
        spoken_response=result["spoken_response"],
        language=result["language"],
        provider=result["provider"],
    )
