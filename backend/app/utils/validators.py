"""Input validation helpers for authentication, profiles, analyzers, and uploads."""

from __future__ import annotations

import io
import re
from pathlib import Path
from urllib.parse import urlparse

from fastapi import HTTPException, UploadFile, status
from PIL import Image, UnidentifiedImageError

ALLOWED_LITERACY_LEVELS = {"beginner", "intermediate", "advanced"}
ALLOWED_LANGUAGES = {
    "en", "hi", "kn", "ta", "te", "bn", "mr", "gu", "pa", "ml", "or", "ur",
    "es", "fr", "de", "pt", "ar", "zh", "ja", "ko", "ru", "id",
}
ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_IMAGE_MIME_TYPES = {"image/png", "image/jpeg", "image/jpg", "image/webp"}
ALLOWED_PILLOW_FORMATS = {"PNG", "JPEG", "WEBP"}

DANGEROUS_URL_SCHEMES = {"javascript", "data", "vbscript", "file"}

MAX_MESSAGE_LENGTH = 10_000
MAX_URL_LENGTH = 2_048


def validate_password_strength(password: str) -> str:
    """Ensure passwords meet minimum length and complexity requirements."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must not exceed 72 bytes.")
    if not re.search(r"[A-Za-z]", password):
        raise ValueError("Password must include at least one letter.")
    if not re.search(r"\d", password):
        raise ValueError("Password must include at least one digit.")
    return password


def validate_language(language: str) -> str:
    """Validate preferred language code (accepts two-letter ISO or BCP-47 tags like 'kn-IN')."""
    raw = language.strip().lower()
    normalized = raw.split("-")[0].split("_")[0]
    if normalized not in ALLOWED_LANGUAGES:
        allowed = ", ".join(sorted(ALLOWED_LANGUAGES))
        raise ValueError(f"Unsupported language '{language}'. Allowed values: {allowed}.")
    return normalized


def validate_literacy_level(level: str) -> str:
    """Validate digital literacy level."""
    normalized = level.strip().lower()
    if normalized not in ALLOWED_LITERACY_LEVELS:
        allowed = ", ".join(sorted(ALLOWED_LITERACY_LEVELS))
        raise ValueError(f"Invalid digital literacy level '{level}'. Allowed values: {allowed}.")
    return normalized


def validate_message_text(message: str) -> str:
    """Validate and normalize text submitted for scam analysis."""
    cleaned = message.strip()
    if not cleaned:
        raise ValueError("Message text cannot be empty.")
    if len(cleaned) > MAX_MESSAGE_LENGTH:
        raise ValueError(f"Message text exceeds maximum length of {MAX_MESSAGE_LENGTH} characters.")
    return cleaned


def validate_url_input(raw_url: str) -> str:
    """Validate submitted URL syntax without making any network or DNS requests."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if len(cleaned) > MAX_URL_LENGTH:
        raise ValueError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL cannot contain whitespace characters.")

    # Support scheme-less domain inputs like "evil-login.xyz/kyc" by checking scheme explicitly
    candidate = cleaned if "://" in cleaned or ":" in cleaned.split("/")[0] else f"http://{cleaned}"
    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()

    if scheme in DANGEROUS_URL_SCHEMES:
        return cleaned

    if scheme not in {"http", "https"}:
        raise ValueError("URL must use http:// or https:// (or be a valid web address).")

    if not parsed.netloc:
        raise ValueError("URL must include a valid host or domain name.")

    return cleaned


def validate_phone_number(raw_phone: str, default_country_dial: str = "+91") -> tuple[str, str]:
    """
    Validate and normalize a phone number into E.164-like format (+<digits>).
    Returns (normalized_e164, country_dial_hint).
    """
    cleaned = re.sub(r"[\s\-().]+", "", raw_phone.strip())
    if not cleaned:
        raise ValueError("Phone number cannot be empty.")

    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]

    if cleaned.startswith("+"):
        digits = cleaned[1:]
        if not digits.isdigit() or not (7 <= len(digits) <= 15):
            raise ValueError("Enter a valid international phone number (7 to 15 digits).")
        country_hint = f"+{digits[:2]}" if len(digits) > 10 else "+"
        return f"+{digits}", country_hint

    if not cleaned.isdigit():
        raise ValueError("Phone number must contain only digits and optional leading '+'.")

    # Strip single leading trunk zero for local 10-digit numbers (e.g., 09876543210)
    if len(cleaned) == 11 and cleaned.startswith("0"):
        cleaned = cleaned[1:]

    if not (7 <= len(cleaned) <= 15):
        raise ValueError("Phone number must be between 7 and 15 digits.")

    dial = default_country_dial if default_country_dial.startswith("+") else f"+{default_country_dial}"
    if len(cleaned) == 10 and dial:
        return f"{dial}{cleaned}", dial

    return f"+{cleaned}", "+"


async def validate_and_read_image_upload(
    file: UploadFile,
    max_size_bytes: int,
) -> tuple[bytes, str, tuple[int, int]]:
    """
    Validate uploaded screenshot extension, MIME type, size, and actual image bytes via Pillow.
    Returns (raw_bytes, normalized_extension, (width, height)).
    """
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must have a valid filename.",
        )

    ext = Path(file.filename).suffix.lower()
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file extension. Only PNG, JPG, JPEG, and WEBP images are accepted.",
        )

    content_type = (file.content_type or "").lower().split(";")[0].strip()
    if content_type and content_type not in ALLOWED_IMAGE_MIME_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported media type. Only PNG, JPEG, and WEBP images are accepted.",
        )

    raw_bytes = await file.read(max_size_bytes + 1)
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded image file is empty.",
        )
    if len(raw_bytes) > max_size_bytes:
        max_mb = max_size_bytes // (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Uploaded image exceeds the maximum allowed size of {max_mb} MB.",
        )

    # Verify image integrity using Pillow before writing to disk or invoking OCR
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img.verify()
        with Image.open(io.BytesIO(raw_bytes)) as img:
            if img.format not in ALLOWED_PILLOW_FORMATS:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid image format. File content must be a valid PNG, JPEG, or WEBP image.",
                )
            dimensions = img.size
    except HTTPException:
        raise
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is corrupted or not a valid PNG/JPEG/WEBP image.",
        ) from exc

    return raw_bytes, ext, dimensions
