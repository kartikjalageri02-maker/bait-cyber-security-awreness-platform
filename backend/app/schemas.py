"""Pydantic v2 request and response schemas for the BAIT API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    computed_field,
    field_validator,
)

from app.utils.validators import (
    validate_language,
    validate_literacy_level,
    validate_message_text,
    validate_password_strength,
    validate_url_input,
)


# ---------------------------------------------------------------------------
# Auth & User Schemas
# ---------------------------------------------------------------------------


class UserRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=120)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=72)
    preferred_language: str = Field(
        default="en",
        max_length=16,
        validation_alias=AliasChoices("preferred_language", "language"),
    )
    digital_literacy_level: str = Field(
        default="beginner",
        max_length=32,
        validation_alias=AliasChoices("digital_literacy_level", "literacy_level"),
    )

    @field_validator("name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Name must contain at least 2 non-whitespace characters.")
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: EmailStr) -> str:
        return str(v).strip().lower()

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)

    @field_validator("preferred_language")
    @classmethod
    def check_language(cls, v: str) -> str:
        return validate_language(v)

    @field_validator("digital_literacy_level")
    @classmethod
    def check_literacy(cls, v: str) -> str:
        return validate_literacy_level(v)


class UserLoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=72)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: EmailStr) -> str:
        return str(v).strip().lower()


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    email: EmailStr
    preferred_language: str
    digital_literacy_level: str
    created_at: datetime

    @computed_field
    @property
    def language(self) -> str:
        return self.preferred_language

    @computed_field
    @property
    def literacy_level(self) -> str:
        return self.digital_literacy_level


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class UserProfileUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    preferred_language: str | None = Field(
        default=None,
        max_length=16,
        validation_alias=AliasChoices("preferred_language", "language"),
    )
    digital_literacy_level: str | None = Field(
        default=None,
        max_length=32,
        validation_alias=AliasChoices("digital_literacy_level", "literacy_level"),
    )

    @field_validator("name")
    @classmethod
    def clean_name(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Name must contain at least 2 non-whitespace characters.")
        return cleaned

    @field_validator("preferred_language")
    @classmethod
    def check_language(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return validate_language(v)

    @field_validator("digital_literacy_level")
    @classmethod
    def check_literacy(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return validate_literacy_level(v)


class MessageResponse(BaseModel):
    message: str


# ---------------------------------------------------------------------------
# Analyzer & Risk Engine Schemas
# ---------------------------------------------------------------------------


class RiskIndicator(BaseModel):
    code: str
    label: str
    title: str | None = None
    severity: Literal["low", "medium", "high"]
    weight: int
    description: str
    detail: str | None = None
    evidence: str | None = None


class RiskAssessmentResult(BaseModel):
    """Common risk result format shared across all analyzers."""

    risk_score: int = Field(..., ge=0, le=100)
    risk_category: Literal["Low Risk", "Suspicious", "High Risk"]
    risk_level: Literal["low", "suspicious", "high"]
    confidence: Literal["low", "medium", "high"] = "low"
    confidence_score: float = Field(default=0.35, ge=0.0, le=1.0)
    indicators: list[RiskIndicator] = Field(default_factory=list)
    signals: list[RiskIndicator] = Field(default_factory=list)
    suspicious_indicators: list[RiskIndicator] = Field(default_factory=list)
    explanation: str
    simple_explanation: str = ""
    recommendations: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    recommended_action: str = ""
    detected_categories: list[str] = Field(default_factory=list)
    source_information: dict = Field(default_factory=dict)


class MessageAnalyzeRequest(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        max_length=10_000,
        validation_alias=AliasChoices("text", "message"),
    )
    sender: str | None = Field(default=None, max_length=120)
    channel: str | None = Field(default=None, max_length=32)

    @field_validator("message")
    @classmethod
    def check_message(cls, v: str) -> str:
        return validate_message_text(v)


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2_048)

    @field_validator("url")
    @classmethod
    def check_url(cls, v: str) -> str:
        return validate_url_input(v)


class AnalysisResponse(RiskAssessmentResult):
    id: int
    analysis_id: int
    type: Literal["message", "url", "screenshot"]
    kind: Literal["message", "url", "screenshot"]
    analysis_type: Literal["message", "url", "screenshot"]
    url_info: dict | None = None
    uncertainty_warning: str
    created_at: datetime


class ScreenshotAnalysisResponse(AnalysisResponse):
    extracted_text: str


# ---------------------------------------------------------------------------
# History Schemas
# ---------------------------------------------------------------------------


class AnalysisHistoryItem(BaseModel):
    id: int
    type: str
    kind: str
    analysis_type: str
    summary: str
    input: str
    submitted_content_reference: str
    risk_score: int
    risk_level: str
    risk_category: str
    detected_indicators: list[dict]
    signals: list[dict]
    explanation: str
    recommendations: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    url_info: dict | None = None
    created_at: datetime


class AnalysisHistoryListResponse(BaseModel):
    total: int
    items: list[AnalysisHistoryItem]


# ---------------------------------------------------------------------------
# Simulation Schemas
# ---------------------------------------------------------------------------


class SimulationOption(BaseModel):
    id: str
    text: str


class SimulationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    category: str
    channel: str
    sender: str
    scenario: str
    body: str
    link: str | None = None
    note: str | None = None
    question: str
    options: list[SimulationOption]
    difficulty: str
    points: int
    answered: bool = False
    correct: bool | None = None


class SimulationStats(BaseModel):
    points: int
    answered: int
    correct: int


class SimulationListResponse(BaseModel):
    scenarios: list[SimulationSummary]
    stats: SimulationStats


class SimulationSubmitRequest(BaseModel):
    selected_answer: str = Field(
        ...,
        min_length=1,
        max_length=32,
        validation_alias=AliasChoices("option_id", "selected_answer"),
    )

    @field_validator("selected_answer")
    @classmethod
    def clean_answer(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("selected_answer cannot be empty.")
        return cleaned


class SimulationSubmitResponse(BaseModel):
    attempt_id: int
    simulation_id: int
    selected_answer: str
    correct_answer: str
    correct_option_id: str
    correct: bool
    is_correct: bool
    score: int
    points_awarded: int
    already_answered: bool = False
    explanation: str
    awareness_score: float
    total_simulations: int
    correct_answers: int
    completed_at: datetime


class SimulationAttemptSummary(BaseModel):
    id: int
    simulation_id: int
    simulation_title: str
    category: str
    selected_answer: str
    is_correct: bool
    score: int
    completed_at: datetime


# ---------------------------------------------------------------------------
# Learning & Progress Schemas
# ---------------------------------------------------------------------------


class LessonSummary(BaseModel):
    id: str
    numeric_id: int
    slug: str
    title: str
    category: str
    description: str
    difficulty: str
    completed: bool = False
    completion_status: str = "not_started"
    completed_at: datetime | None = None
    is_recommended: bool = False
    reason: str = ""


class LessonListResponse(BaseModel):
    lessons: list[LessonSummary]


class LessonDetail(LessonSummary):
    content: str


class LessonCompleteResponse(BaseModel):
    id: str
    lesson_id: str
    completed: bool = True
    completion_status: str
    completed_at: datetime
    completed_lessons: int
    awareness_score: float


class CategoryPerformance(BaseModel):
    category: str
    attempts: int
    correct_attempts: int
    accuracy_percent: float
    is_weak: bool


class ProgressCategoryItem(BaseModel):
    id: str
    name: str
    answered: int
    total: int
    accuracy: float | None = None


class TrendPoint(BaseModel):
    label: str
    score: float


class ProgressResponse(BaseModel):
    awareness_score: float
    simulations_completed: int
    simulation_accuracy: float
    total_simulations: int
    correct_answers: int
    accuracy_percent: float
    lessons_completed: int
    lessons_total: int
    completed_lessons: int
    total_lessons: int
    lesson_completion_percent: float
    points: int
    trend: list[TrendPoint] = Field(default_factory=list)
    categories: list[ProgressCategoryItem] = Field(default_factory=list)
    weak_categories: list[str]
    category_performance: list[CategoryPerformance]
    recommended_lessons: list[LessonSummary]
    updated_at: datetime


class LearningProgressSummary(BaseModel):
    completed: int
    total: int


class ActivityItem(BaseModel):
    type: Literal["analysis", "simulation", "lesson"]
    title: str
    detail: str
    risk_level: str | None = None
    created_at: datetime


class DashboardPerformanceStats(BaseModel):
    simulation_accuracy_percent: float
    total_analyses: int
    high_risk_analyses: int
    suspicious_analyses: int
    low_risk_analyses: int
    weak_categories: list[str]
    category_performance: list[CategoryPerformance]


class DashboardResponse(BaseModel):
    user: UserResponse
    awareness_score: float
    simulations_completed: int
    total_simulations: int
    correct_answers: int
    content_analyzed: int
    points: int
    completed_lessons: int
    learning_progress: LearningProgressSummary
    recent_activity: list[ActivityItem]
    recent_analyses: list[AnalysisHistoryItem]
    recent_simulation_attempts: list[SimulationAttemptSummary]
    recommended_lessons: list[LessonSummary]
    performance_statistics: DashboardPerformanceStats


# ---------------------------------------------------------------------------
# Caller Intelligence, Assistant, Quiz, Consent & Deletion Schemas (v1)
# ---------------------------------------------------------------------------


class CallerCheckRequest(BaseModel):
    phone_number: str = Field(..., min_length=7, max_length=24)
    country_code: str = Field(default="+91", max_length=6)


class CallerCheckResponse(BaseModel):
    masked_number: str
    country_code: str
    caller_identity: str | None = None
    identity_verified: bool = False
    spam_reports: int | None = None
    reputation_status: Literal["verified_safe", "suspicious", "high_risk_spam", "unknown"]
    scam_category: str | None = None
    data_source: str
    last_updated: datetime | None = None
    recommended_action: str
    note: str


class AssistantChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4_000)
    language: str | None = Field(default=None, max_length=16)
    session_id: str | None = Field(default=None, max_length=64)
    context_message: str | None = Field(default=None, max_length=10_000)
    analysis_id: int | None = Field(default=None, ge=1)

    @field_validator("message")
    @classmethod
    def clean_msg(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Assistant message cannot be empty.")
        return cleaned

    @field_validator("language")
    @classmethod
    def check_lang(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        return validate_language(v)


class AssistantChatResponse(BaseModel):
    session_id: str
    language: str
    reply: str
    spoken_response: str
    safety_tips: list[str] = Field(default_factory=list)
    never_share_reminder: str
    sensitive_info_detected: bool = False
    detected_context: dict | None = None
    provider: str
    created_at: datetime


class QuizQuestionSummary(BaseModel):
    id: int
    lesson_id: int
    category: str
    difficulty: str
    question: str
    options: list[SimulationOption]
    points: int
    answered: bool = False
    is_correct: bool | None = None


class QuizListResponse(BaseModel):
    questions: list[QuizQuestionSummary]


class QuizAnswerItem(BaseModel):
    question_id: int = Field(..., ge=1)
    selected_answer: str = Field(
        ...,
        min_length=1,
        max_length=32,
        validation_alias=AliasChoices("option_id", "selected_answer"),
    )


class QuizSubmitRequest(BaseModel):
    question_id: int | None = Field(default=None, ge=1)
    selected_answer: str | None = Field(
        default=None,
        max_length=32,
        validation_alias=AliasChoices("option_id", "selected_answer"),
    )
    answers: list[QuizAnswerItem] | None = None


class QuizResultItem(BaseModel):
    question_id: int
    category: str
    selected_answer: str
    correct_answer: str
    is_correct: bool
    points_awarded: int
    already_answered: bool
    explanation: str
    completed_at: datetime


class QuizSubmitResponse(BaseModel):
    results: list[QuizResultItem]
    total_answered: int
    correct_count: int
    total_points_awarded: int
    awareness_score: float
    recommended_lessons: list[LessonSummary]


class ConsentUpdateRequest(BaseModel):
    consent_type: str = Field(default="platform_privacy", min_length=2, max_length=64)
    granted: bool
    policy_version: str = Field(default="1.0", min_length=1, max_length=32)


class ConsentRecordResponse(BaseModel):
    consent_given: bool
    consent_version: str
    consent_updated_at: datetime | None = None
    recent_consents: list[dict] = Field(default_factory=list)


class DataDeletionRequest(BaseModel):
    scope: Literal["history", "caller_logs", "assistant", "all_activity"] = "all_activity"


class DataDeletionResponse(BaseModel):
    scope: str
    deleted_records: dict[str, int]
    message: str
