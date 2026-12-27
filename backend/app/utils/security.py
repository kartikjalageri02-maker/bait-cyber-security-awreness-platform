"""Security utilities, configuration settings, JWT handling, hashing, rate limiting, and secure logging."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import HTTPException, status
from pydantic_settings import BaseSettings, SettingsConfigDict

load_dotenv()

_SENSITIVE_LOG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+", re.I), r"\1[JWT_REDACTED]"),
    (re.compile(r"((?:api[_-]?key|secret|password|token)\s*[=:]\s*)[^\s,;]+", re.I), r"\1[SECRET_REDACTED]"),
    (re.compile(r"\b\d{6,}\b"), "[NUM_REDACTED]"),
)


def redact_sensitive_text(text: str) -> str:
    """Redact potential OTPs, phone/card numbers, JWTs, and secret values from text."""
    cleaned = text
    for pattern, replacement in _SENSITIVE_LOG_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


class SensitiveDataFilter(logging.Filter):
    """Logging filter that strips sensitive credentials, OTPs, and tokens from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_sensitive_text(arg) if isinstance(arg, str) else arg
                    for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: redact_sensitive_text(v) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
        return True


def configure_secure_logging() -> logging.Logger:
    """Configure application logger with sensitive-data redaction."""
    logger = logging.getLogger("bait")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
        )
        handler.addFilter(SensitiveDataFilter())
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    return logger


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    app_name: str = "BAIT Cyber Safety API"
    app_version: str = "2.0.0"
    environment: str = "development"

    secret_key: str = os.getenv(
        "SECRET_KEY",
        "bait-dev-only-secret-key-change-before-production-32chars",
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    enforce_https: bool = False

    require_api_key: bool = False
    client_api_keys: str = ""

    database_url: str = "sqlite:///./bait.db"
    cors_origins: str = (
        "http://localhost:8000,http://127.0.0.1:8000,"
        "http://localhost:3000,http://127.0.0.1:3000,"
        "http://localhost:5500,http://127.0.0.1:5500,"
        "http://localhost:5173,http://127.0.0.1:5173,"
        "http://localhost:8080,http://127.0.0.1:8080"
    )

    upload_dir: str = "uploads"
    max_upload_size_mb: int = 8
    tesseract_cmd: str = ""

    analysis_rate_limit_requests: int = 30
    analysis_rate_limit_window_seconds: int = 60
    assistant_rate_limit_requests: int = 20
    assistant_rate_limit_window_seconds: int = 60
    caller_rate_limit_requests: int = 20
    caller_rate_limit_window_seconds: int = 60

    history_retention_days: int = 30

    caller_intel_provider: str = "none"
    caller_intel_api_url: str = ""
    caller_intel_api_key: str = ""
    caller_intel_timeout_seconds: float = 5.0
    caller_cache_ttl_hours: int = 24

    llm_api_url: str = ""
    llm_api_key: str = ""
    llm_model: str = ""
    llm_timeout_seconds: float = 15.0
    enable_free_ai: bool = True
    free_ai_api_url: str = "https://text.pollinations.ai/openai"
    free_ai_model: str = "openai"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        """Parse comma-separated CORS origins into a clean list."""
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def client_api_key_list(self) -> list[str]:
        """Parse comma-separated authorized Android/client API keys."""
        return [k.strip() for k in self.client_api_keys.split(",") if k.strip()]

    @property
    def max_upload_size_bytes(self) -> int:
        """Maximum allowed upload file size in bytes."""
        return self.max_upload_size_mb * 1024 * 1024


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def hash_password(plain_password: str) -> str:
    """Hash a plain-text password using bcrypt."""
    password_bytes = plain_password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("Password exceeds maximum 72-byte bcrypt limit.")
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plain-text password against a bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except ValueError:
        return False


def verify_constant_time_api_key(provided_key: str, allowed_keys: list[str]) -> bool:
    """Compare an API key against configured keys in constant time."""
    if not provided_key or not allowed_keys:
        return False
    matched = False
    for expected in allowed_keys:
        if secrets.compare_digest(provided_key.encode("utf-8"), expected.encode("utf-8")):
            matched = True
    return matched


def hash_identifier(value: str) -> str:
    """Return full SHA-256 hex digest for privacy-minimized indexing (e.g. phone numbers)."""
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def mask_phone_number(normalized_phone: str) -> str:
    """Mask middle digits of a phone number for privacy-conscious audit logs."""
    if len(normalized_phone) <= 4:
        return "****"
    prefix = normalized_phone[:3] if normalized_phone.startswith("+") else ""
    tail = normalized_phone[-4:]
    hidden_len = max(2, len(normalized_phone) - len(prefix) - 4)
    return f"{prefix}{'*' * hidden_len}{tail}"


def create_access_token(
    subject: str | int,
    expires_delta: timedelta | None = None,
    extra_claims: dict[str, Any] | None = None,
) -> tuple[str, str, datetime]:
    """Create a signed JWT access token and return (token, jti, expires_at)."""
    settings = get_settings()
    now = utc_now()
    expire = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.access_token_expire_minutes)
    )
    jti = uuid.uuid4().hex
    payload: dict[str, Any] = {
        "sub": str(subject),
        "jti": jti,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    if extra_claims:
        payload.update(extra_claims)

    token = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return token, jti, expire


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "exp", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if payload.get("type") != "access":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


def build_privacy_reference(prefix: str, content: str, metadata: str = "") -> str:
    """Create a privacy-conscious content reference without storing raw sensitive content."""
    digest = hashlib.sha256(content.encode("utf-8", errors="ignore")).hexdigest()[:16]
    meta_part = f" | {metadata}" if metadata else ""
    return f"{prefix}:sha256:{digest}{meta_part}"


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self, max_requests: int = 30, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        """Record a request for key or raise HTTP 429 if the window limit is exceeded."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded. Please wait before trying again.",
                    headers={"Retry-After": str(retry_after)},
                )
            bucket.append(now)

    def reset(self) -> None:
        """Clear all tracked request timestamps (useful in automated tests)."""
        with self._lock:
            self._buckets.clear()
