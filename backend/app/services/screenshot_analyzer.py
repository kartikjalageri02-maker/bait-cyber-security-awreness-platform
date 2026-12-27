"""Screenshot upload OCR extraction and scam analysis service."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytesseract
from fastapi import HTTPException, status
from PIL import Image, ImageOps, UnidentifiedImageError
from pytesseract import TesseractError, TesseractNotFoundError

from app.services.message_analyzer import analyze_message
from app.utils.security import get_settings


def _configure_tesseract() -> None:
    """Configure explicit Tesseract binary path if provided in environment settings."""
    settings = get_settings()
    if settings.tesseract_cmd:
        pytesseract.pytesseract.tesseract_cmd = settings.tesseract_cmd


def _preprocess_for_ocr(image: Image.Image) -> Image.Image:
    """Normalize color mode and contrast to improve OCR readability safely."""
    rgb_image = image.convert("RGB")
    grayscale = ImageOps.grayscale(rgb_image)
    enhanced = ImageOps.autocontrast(grayscale)
    return enhanced


def extract_text_from_image_bytes(
    image_bytes: bytes,
    extension: str,
) -> str:
    """
    Save validated image bytes to a temporary file inside uploads/, run Pillow + Pytesseract OCR,
    and always remove the temporary file afterwards.
    """
    settings = get_settings()
    upload_dir = Path(settings.upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)

    temp_filename = f"{uuid.uuid4().hex}{extension}"
    temp_path = (upload_dir / temp_filename).resolve()

    # Defense-in-depth: ensure temp_path remains strictly inside upload_dir
    if upload_dir.resolve() not in temp_path.parents:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid upload destination path.",
        )

    _configure_tesseract()

    try:
        temp_path.write_bytes(image_bytes)
        with Image.open(temp_path) as img:
            processed = _preprocess_for_ocr(img)
            extracted = pytesseract.image_to_string(processed)
    except TesseractNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "OCR engine (Tesseract) is not installed or not configured on the server. "
                "Install Tesseract OCR and set TESSERACT_CMD if needed."
            ),
        ) from exc
    except (TesseractError, UnidentifiedImageError, OSError) as exc:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="OCR processing failed for the uploaded screenshot. Please try a clearer PNG/JPG image.",
        ) from exc
    finally:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass

    cleaned_text = extracted.strip()
    if not cleaned_text:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail=(
                "No readable text could be extracted from the uploaded screenshot. "
                "Please upload a sharper or cropped screenshot containing visible message text."
            ),
        )
    return cleaned_text


def analyze_screenshot_bytes(image_bytes: bytes, extension: str) -> dict:
    """Run OCR on a validated screenshot and pass extracted text to the message analyzer."""
    extracted_text = extract_text_from_image_bytes(image_bytes, extension)
    analysis = analyze_message(extracted_text)
    return {
        **analysis,
        "extracted_text": extracted_text,
    }
