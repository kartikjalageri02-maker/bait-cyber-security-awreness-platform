"""Scam analysis endpoints for text messages, URLs, and OCR screenshots."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, UploadFile, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import enforce_analysis_rate_limit
from app.models import AnalysisHistory, User
from app.schemas import (
    AnalysisResponse,
    MessageAnalyzeRequest,
    ScreenshotAnalysisResponse,
    UrlAnalyzeRequest,
)
from app.services.message_analyzer import analyze_message
from app.services.risk_engine import UNCERTAINTY_WARNING
from app.services.screenshot_analyzer import analyze_screenshot_bytes
from app.services.url_analyzer import analyze_url
from app.utils.security import build_privacy_reference, get_settings, utc_now
from app.utils.validators import validate_and_read_image_upload

router = APIRouter(prefix="/analyze", tags=["Analyzer"])


def _build_safe_summary(raw_text: str, prefix: str = "", max_len: int = 140) -> str:
    """Create a compact, privacy-redacted summary masking 6+ digit numbers such as OTPs or card numbers."""
    collapsed = re.sub(r"\s+", " ", raw_text).strip()
    redacted = re.sub(r"\b\d{6,}\b", "[REDACTED]", collapsed)
    text = f"{prefix}{redacted}" if prefix else redacted
    if len(text) <= max_len:
        return text
    return text[: max_len - 1].rstrip() + "…"


def _save_analysis_record(
    *,
    db: Session,
    user_id: int,
    analysis_type: str,
    submitted_reference: str,
    summary: str,
    result: dict,
) -> AnalysisHistory:
    record = AnalysisHistory(
        user_id=user_id,
        analysis_type=analysis_type,
        submitted_content_reference=submitted_reference,
        summary=summary,
        risk_score=result["risk_score"],
        risk_category=result["risk_category"],
        detected_indicators=result["indicators"],
        explanation=result["explanation"],
        recommendations=result["recommendations"],
        url_info=result.get("url_info"),
        created_at=utc_now(),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


@router.post(
    "/message",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze suspicious SMS, WhatsApp, or email message text",
)
def analyze_message_endpoint(
    payload: MessageAnalyzeRequest,
    current_user: User = Depends(enforce_analysis_rate_limit),
    db: Session = Depends(get_db),
) -> AnalysisResponse:
    result = analyze_message(
        payload.message,
        sender=payload.sender,
        channel=payload.channel,
    )
    reference = build_privacy_reference(
        "msg",
        payload.message,
        metadata=f"{len(payload.message)} chars",
    )
    summary = _build_safe_summary(payload.message)
    record = _save_analysis_record(
        db=db,
        user_id=current_user.id,
        analysis_type="message",
        submitted_reference=reference,
        summary=summary,
        result=result,
    )
    return AnalysisResponse(
        id=record.id,
        analysis_id=record.id,
        type="message",
        kind="message",
        analysis_type="message",
        uncertainty_warning=UNCERTAINTY_WARNING,
        created_at=record.created_at,
        **result,
    )


@router.post(
    "/url",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Safely analyze a URL without visiting or querying it",
)
def analyze_url_endpoint(
    payload: UrlAnalyzeRequest,
    current_user: User = Depends(enforce_analysis_rate_limit),
    db: Session = Depends(get_db),
) -> AnalysisResponse:
    result = analyze_url(payload.url)
    candidate = payload.url if "://" in payload.url else f"http://{payload.url}"
    parsed = urlparse(candidate)
    host_summary = (parsed.hostname or parsed.scheme or "unknown")[:64]
    reference = build_privacy_reference(
        "url",
        payload.url,
        metadata=f"host={host_summary}",
    )
    summary = _build_safe_summary(payload.url)
    record = _save_analysis_record(
        db=db,
        user_id=current_user.id,
        analysis_type="url",
        submitted_reference=reference,
        summary=summary,
        result=result,
    )
    return AnalysisResponse(
        id=record.id,
        analysis_id=record.id,
        type="url",
        kind="url",
        analysis_type="url",
        uncertainty_warning=UNCERTAINTY_WARNING,
        created_at=record.created_at,
        **result,
    )


@router.post(
    "/screenshot",
    response_model=ScreenshotAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Upload a PNG/JPG/JPEG/WEBP screenshot for OCR extraction and scam analysis",
)
async def analyze_screenshot_endpoint(
    file: UploadFile = File(...),
    current_user: User = Depends(enforce_analysis_rate_limit),
    db: Session = Depends(get_db),
) -> ScreenshotAnalysisResponse:
    settings = get_settings()
    raw_bytes, ext, (width, height) = await validate_and_read_image_upload(
        file=file,
        max_size_bytes=settings.max_upload_size_bytes,
    )
    ocr_and_analysis = analyze_screenshot_bytes(raw_bytes, ext)
    extracted_text = ocr_and_analysis.pop("extracted_text")

    reference = build_privacy_reference(
        "screenshot",
        extracted_text,
        metadata=f"{ext.lstrip('.')} {width}x{height}",
    )
    summary = _build_safe_summary(extracted_text, prefix="Screenshot: ")
    record = _save_analysis_record(
        db=db,
        user_id=current_user.id,
        analysis_type="screenshot",
        submitted_reference=reference,
        summary=summary,
        result=ocr_and_analysis,
    )
    return ScreenshotAnalysisResponse(
        id=record.id,
        analysis_id=record.id,
        type="screenshot",
        kind="screenshot",
        analysis_type="screenshot",
        uncertainty_warning=UNCERTAINTY_WARNING,
        created_at=record.created_at,
        extracted_text=extracted_text,
        **ocr_and_analysis,
    )
