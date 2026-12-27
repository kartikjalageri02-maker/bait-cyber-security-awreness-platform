"""Public rate-limited endpoints powering the clean installable BAIT mobile PWA UI."""

from __future__ import annotations

import base64
import io
from typing import Literal

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from fastapi.responses import Response
from PIL import ExifTags, Image
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import analysis_rate_limiter
from app.models import Lesson, Simulation
from app.services.message_analyzer import analyze_message
from app.services.risk_engine import UNCERTAINTY_WARNING
from app.services.screenshot_analyzer import analyze_screenshot_bytes
from app.utils.security import get_settings
from app.utils.validators import validate_and_read_image_upload, validate_message_text

router = APIRouter(prefix="/mobile", tags=["Mobile PWA"])


class MobileMessageRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=10_000)
    alert_level: Literal["balanced", "strict"] = "balanced"
    language: str = Field(default="en", max_length=24)

    @field_validator("text")
    @classmethod
    def check_text(cls, v: str) -> str:
        return validate_message_text(v)


class MobileLearnCheckRequest(BaseModel):
    simulation_id: int = Field(..., ge=1)
    option_id: str = Field(..., min_length=1, max_length=16)


@router.post(
    "/message/analyze",
    summary="Analyze an SMS/chat message for the BAIT mobile PWA (rate-limited, no login required)",
)
def mobile_analyze_message(
    payload: MobileMessageRequest,
    request: Request,
) -> dict:
    client_host = request.client.host if request.client else "unknown"
    analysis_rate_limiter.check(f"mobile_msg:{client_host}")

    result = analyze_message(payload.text)
    if payload.alert_level == "strict" and result["risk_level"] == "low" and result["indicators"]:
        result = {
            **result,
            "risk_level": "suspicious",
            "risk_category": "Suspicious",
            "simple_explanation": (
                "Strict mode flagged caution because this message contains at least one heuristic signal."
            ),
        }

    return {
        **result,
        "uncertainty_warning": UNCERTAINTY_WARNING,
    }


@router.get(
    "/learn",
    summary="Fetch cyber-safety lessons and interactive practice scenarios for the mobile PWA",
)
def mobile_list_learning(db: Session = Depends(get_db)) -> dict:
    lessons = db.query(Lesson).order_by(Lesson.id.asc()).all()
    sims = db.query(Simulation).order_by(Simulation.id.asc()).limit(6).all()
    return {
        "lessons": [
            {
                "id": l.slug,
                "title": l.title,
                "category": l.category,
                "description": l.description,
                "difficulty": l.difficulty,
            }
            for l in lessons
        ],
        "scenarios": [
            {
                "id": s.id,
                "title": s.title,
                "category": s.category,
                "channel": s.channel,
                "body": s.scenario,
                "link": s.link,
                "question": s.question,
                "options": s.options,
            }
            for s in sims
        ],
        "video_links": [
            {
                "id": "E1ta9IVBG9A",
                "video_id": "E1ta9IVBG9A",
                "title": "Fake Electricity Bill SMS Scam Alert — Verify Before Trusting",
                "title_kn": "ನಕಲಿ ವಿದ್ಯುತ್ ಬಿಲ್ SMS ವಂಚನೆ ಎಚ್ಚರಿಕೆ — ಮೊದಲು ಪರಿಶೀಲಿಸಿ",
                "title_hi": "फर्जी बिजली बिल SMS के जाल में न फंसें — पहले जांचें",
                "topic": "Official CyberDost I4C guide on stopping SMS payment and APK threats.",
                "topic_kn": "ನಕಲಿ SMS ಪಾವತಿ ಮತ್ತು APK ಬೆದರಿಕೆಗಳನ್ನು ತಡೆಯುವ CyberDost I4C ಮಾರ್ಗದರ್ಶಿ.",
                "topic_hi": "फर्जी SMS भुगतान और APK धमकी से बचने का CyberDost I4C आधिकारिक वीडियो।",
                "url": "https://www.youtube.com/watch?v=E1ta9IVBG9A",
                "thumbnail": "https://i.ytimg.com/vi/E1ta9IVBG9A/hqdefault.jpg",
                "source": "CyberDost I4C",
            },
            {
                "id": "gW8shhBxj80",
                "video_id": "gW8shhBxj80",
                "title": "How to Spot & Stop Impersonation and Digital Arrest Scams",
                "title_kn": "ನಕಲಿ ಅಧಿಕಾರಿ ಮತ್ತು ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ವಂಚನೆ ತಡೆಯುವುದು ಹೇಗೆ",
                "title_hi": "नकली अधिकारी और डिजिटल अरेस्ट घोटालों को कैसे पहचानें और रोकें",
                "topic": "Delhi Police IFSO & CyberDost I4C live session on fake police & customs calls.",
                "topic_kn": "ನಕಲಿ ಪೊಲೀಸ್ ಮತ್ತು ಕಸ್ಟಮ್ಸ್ ಕರೆಗಳ ಬಗ್ಗೆ ದೆಹಲಿ ಪೊಲೀಸ್ IFSO ಮತ್ತು CyberDost ಮಾರ್ಗದರ್ಶನ.",
                "topic_hi": "नकली पुलिस व कस्टम कॉल से बचने के लिए Delhi Police IFSO और CyberDost वीडियो।",
                "url": "https://www.youtube.com/watch?v=gW8shhBxj80",
                "thumbnail": "https://i.ytimg.com/vi/gW8shhBxj80/hqdefault.jpg",
                "source": "CyberDost I4C",
            },
            {
                "id": "3sjvZQIz4Xo",
                "video_id": "3sjvZQIz4Xo",
                "title": "UPI Safety Shield — 4 Rules Before Making Any UPI Payment",
                "title_kn": "UPI ಸುರಕ್ಷತಾ ಕವಚ — ಯಾವುದೇ UPI ಪಾವತಿಗೆ ಮುನ್ನ 4 ನಿಯಮಗಳು",
                "title_hi": "UPI सेफ्टी शील्ड — कोई भी UPI पेमेंट करने से पहले 4 ज़रूरी नियम",
                "topic": "Official NPCI UPI Chalega safety video on PIN, collect scams & verification.",
                "topic_kn": "UPI PIN ಮತ್ತು ಕಲೆಕ್ಟ್ ವಂಚನೆ ತಡೆಯಲು ಅಧಿಕೃತ NPCI UPI Chalega ಮಾರ್ಗದರ್ಶಿ.",
                "topic_hi": "UPI PIN और कलेक्ट रिक्वेस्ट धोखाधड़ी से बचने का आधिकारिक NPCI वीडियो।",
                "url": "https://www.youtube.com/watch?v=3sjvZQIz4Xo",
                "thumbnail": "https://i.ytimg.com/vi/3sjvZQIz4Xo/hqdefault.jpg",
                "source": "UPI Chalega (NPCI)",
            },
            {
                "id": "ad6olqWBZpc",
                "video_id": "ad6olqWBZpc",
                "title": "Financial Fraud? Know How Banks & 1930 Help You Recover",
                "title_kn": "ಆರ್ಥಿಕ ವಂಚನೆ ಆದರೆ ಬ್ಯಾಂಕ್ ಮತ್ತು 1930 ಹೇಗೆ ಸಹಾಯ ಮಾಡುತ್ತವೆ",
                "title_hi": "वित्तीय धोखाधड़ी के बाद बैंक और 1930 हेल्पलाइन आपकी मदद कैसे करते हैं",
                "topic": "CyberDost I4C & banking fraud team walkthrough on post-fraud steps.",
                "topic_kn": "ವಂಚನೆ ನಂತರ ಬ್ಯಾಂಕ್ ಮತ್ತು CyberDost ತಕ್ಷಣದ ಕ್ರಮಗಳ ವಿವರಣೆ.",
                "topic_hi": "फ्रॉड के बाद तुरंत रिपोर्टिंग और बैंक प्रक्रिया पर CyberDost लाइव सत्र।",
                "url": "https://www.youtube.com/watch?v=ad6olqWBZpc",
                "thumbnail": "https://i.ytimg.com/vi/ad6olqWBZpc/hqdefault.jpg",
                "source": "CyberDost I4C",
            },
            {
                "id": "KRHkgPZ9kTE",
                "video_id": "KRHkgPZ9kTE",
                "title": "Financial Fraud Risk Indicator & Mule Account Warning",
                "title_kn": "ಮ್ಯೂಲ್ ಬ್ಯಾಂಕ್ ಖಾತೆ ಮತ್ತು ಸೈಬರ್ ವಂಚನೆ ಅಪಾಯದ ಎಚ್ಚರಿಕೆ",
                "title_hi": "म्यूल बैंक अकाउंट और साइबर फ्रॉड रिस्क इंडिकेटर चेतावनी",
                "topic": "CyberDost I4C on DD News: never rent your bank account and report on 1930.",
                "topic_kn": "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಯನ್ನು ಬೇರೆಯವರಿಗೆ ಬಳಸಲು ಕೊಡಬೇಡಿ — CyberDost I4C.",
                "topic_hi": "अपना बैंक खाता किसी को किराये पर न दें और तुरंत 1930 पर रिपोर्ट करें।",
                "url": "https://www.youtube.com/watch?v=KRHkgPZ9kTE",
                "thumbnail": "https://i.ytimg.com/vi/KRHkgPZ9kTE/hqdefault.jpg",
                "source": "DD News / CyberDost I4C",
            },
            {
                "id": "ynUWsS79sfw",
                "video_id": "ynUWsS79sfw",
                "title": "Golden Hour SOP: How to Freeze & Get a Refund After Fraud",
                "title_kn": "ಗೋಲ್ಡನ್ ಅವರ್ SOP: ಆನ್‌ಲೈನ್ ವಂಚನೆ ನಂತರ ಹಣ ಮರಳಿ ಪಡೆಯುವ ವಿಧಾನ",
                "title_hi": "गोल्डन आवर SOP: ऑनलाइन धोखाधड़ी के बाद पैसे होल्ड और रिफंड कैसे पाएं",
                "topic": "Step-by-step 1930 & cybercrime.gov.in complaint and fund-freeze process.",
                "topic_kn": "1930 ಮತ್ತು cybercrime.gov.in ನಲ್ಲಿ ಹಣ ತಡೆಹಿಡಿಯುವ ಹಂತ-ಹಂತದ ವಿಧಾನ.",
                "topic_hi": "1930 और cybercrime.gov.in पर शिकायत दर्ज कर पैसे फ्रीज़ करने की पूरी प्रक्रिया।",
                "url": "https://www.youtube.com/watch?v=ynUWsS79sfw",
                "thumbnail": "https://i.ytimg.com/vi/ynUWsS79sfw/hqdefault.jpg",
                "source": "DD News / CyberDost I4C",
            },
        ],
    }


@router.post(
    "/learn/check",
    summary="Grade an interactive practice scenario for the mobile PWA",
)
def mobile_check_learning(
    payload: MobileLearnCheckRequest,
    db: Session = Depends(get_db),
) -> dict:
    sim = db.query(Simulation).filter(Simulation.id == payload.simulation_id).first()
    if sim is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Simulation scenario not found.",
        )

    valid_ids = {str(opt["id"]).upper() for opt in sim.options}
    choice = payload.option_id.strip().upper()
    if choice not in valid_ids:
        raise HTTPException(
            status_code=getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422),
            detail="Invalid option selected.",
        )

    is_correct = choice == sim.correct_answer.strip().upper()
    return {
        "simulation_id": sim.id,
        "correct": is_correct,
        "correct_option_id": sim.correct_answer,
        "explanation": sim.explanation,
    }


def _rational_to_float(val) -> float:
    if isinstance(val, tuple) and len(val) == 2 and val[1]:
        return float(val[0]) / float(val[1])
    return float(val)


def _dms_to_decimal(coords, ref: str) -> float | None:
    try:
        d = _rational_to_float(coords[0])
        m = _rational_to_float(coords[1])
        s = _rational_to_float(coords[2])
        decimal = d + (m / 60.0) + (s / 3600.0)
        if str(ref).upper() in {"S", "W"}:
            decimal = -decimal
        return round(decimal, 6)
    except Exception:
        return None


def _extract_image_metadata(raw_bytes: bytes) -> dict:
    with Image.open(io.BytesIO(raw_bytes)) as img:
        width, height = img.size
        img_format = img.format or "UNKNOWN"
        exif_raw = img.getexif()
        tags: dict[str, str] = {}
        gps_lat = None
        gps_lon = None

        for tag_id, value in exif_raw.items():
            tag_name = str(ExifTags.TAGS.get(tag_id, tag_id))
            if tag_name == "GPSInfo":
                try:
                    gps_ifd = exif_raw.get_ifd(tag_id)
                except Exception:
                    gps_ifd = value if isinstance(value, dict) else {}
                gps_named = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
                if "GPSLatitude" in gps_named and "GPSLatitudeRef" in gps_named:
                    gps_lat = _dms_to_decimal(gps_named["GPSLatitude"], gps_named["GPSLatitudeRef"])
                if "GPSLongitude" in gps_named and "GPSLongitudeRef" in gps_named:
                    gps_lon = _dms_to_decimal(gps_named["GPSLongitude"], gps_named["GPSLongitudeRef"])
            elif tag_name in {
                "Make",
                "Model",
                "DateTime",
                "DateTimeOriginal",
                "Software",
                "LensModel",
                "HostComputer",
            }:
                cleaned_val = str(value).strip("\x00 ").strip()
                if cleaned_val:
                    tags[tag_name] = cleaned_val[:120]

        sensitive_fields: list[str] = []
        if gps_lat is not None and gps_lon is not None:
            sensitive_fields.append(f"Exact GPS Location ({gps_lat}, {gps_lon})")
        if tags.get("DateTimeOriginal") or tags.get("DateTime"):
            sensitive_fields.append(f"Capture Timestamp ({tags.get('DateTimeOriginal') or tags.get('DateTime')})")
        if tags.get("Make") or tags.get("Model"):
            device = " ".join(part for part in [tags.get("Make", ""), tags.get("Model", "")] if part).strip()
            sensitive_fields.append(f"Device Identity ({device})")
        if tags.get("Software"):
            sensitive_fields.append(f"Software/OS ({tags['Software']})")

        risk_level = "high" if gps_lat is not None else ("suspicious" if sensitive_fields else "low")
        warning = (
            "Warning: This photo contains sensitive EXIF metadata that can reveal your location, capture time, or device before you share it."
            if sensitive_fields
            else "No sensitive GPS or device EXIF metadata was found in this image."
        )

        return {
            "format": img_format,
            "width": width,
            "height": height,
            "has_gps": gps_lat is not None and gps_lon is not None,
            "gps": {"latitude": gps_lat, "longitude": gps_lon} if gps_lat is not None and gps_lon is not None else None,
            "capture_time": tags.get("DateTimeOriginal") or tags.get("DateTime"),
            "device": " ".join(p for p in [tags.get("Make", ""), tags.get("Model", "")] if p).strip() or None,
            "software": tags.get("Software"),
            "tags_found": tags,
            "sensitive_fields": sensitive_fields,
            "privacy_risk": risk_level,
            "privacy_warning": warning,
        }


@router.post(
    "/screenshot/analyze",
    summary="Analyze an uploaded chat/SMS screenshot using OCR and scam heuristics",
)
async def mobile_analyze_screenshot(
    request: Request,
    file: UploadFile = File(...),
) -> dict:
    client_host = request.client.host if request.client else "unknown"
    analysis_rate_limiter.check(f"mobile_shot:{client_host}")

    settings = get_settings()
    raw_bytes, ext, _ = await validate_and_read_image_upload(
        file=file,
        max_size_bytes=settings.max_upload_size_bytes,
    )
    ocr_result = analyze_screenshot_bytes(raw_bytes, ext)
    return {
        **ocr_result,
        "uncertainty_warning": UNCERTAINTY_WARNING,
    }


@router.post(
    "/image/metadata",
    summary="Inspect EXIF, GPS, device, and timestamp metadata in an uploaded image",
)
async def mobile_inspect_image_metadata(
    request: Request,
    file: UploadFile = File(...),
) -> dict:
    client_host = request.client.host if request.client else "unknown"
    analysis_rate_limiter.check(f"mobile_exif:{client_host}")

    settings = get_settings()
    raw_bytes, _ext, _ = await validate_and_read_image_upload(
        file=file,
        max_size_bytes=settings.max_upload_size_bytes,
    )
    return _extract_image_metadata(raw_bytes)


@router.post(
    "/image/strip-metadata",
    summary="Strip EXIF, GPS, and device metadata from an uploaded image and return a clean image",
)
async def mobile_strip_image_metadata(
    request: Request,
    file: UploadFile = File(...),
) -> dict:
    client_host = request.client.host if request.client else "unknown"
    analysis_rate_limiter.check(f"mobile_strip:{client_host}")

    settings = get_settings()
    raw_bytes, _ext, _ = await validate_and_read_image_upload(
        file=file,
        max_size_bytes=settings.max_upload_size_bytes,
    )
    before = _extract_image_metadata(raw_bytes)

    with Image.open(io.BytesIO(raw_bytes)) as img:
        clean_mode = "RGBA" if img.mode in {"RGBA", "LA", "P"} else "RGB"
        clean_img = Image.new(clean_mode, img.size)
        clean_img.paste(img.convert(clean_mode))
        out_buf = io.BytesIO()
        out_format = "PNG" if clean_mode == "RGBA" else "JPEG"
        clean_img.save(out_buf, format=out_format, quality=92)
        cleaned_bytes = out_buf.getvalue()

    mime = "image/png" if out_format == "PNG" else "image/jpeg"
    b64 = base64.b64encode(cleaned_bytes).decode("ascii")
    return {
        "cleaned": True,
        "format": out_format,
        "removed_sensitive_count": len(before["sensitive_fields"]),
        "cleaned_data_url": f"data:{mime};base64,{b64}",
        "metadata_after": _extract_image_metadata(cleaned_bytes),
    }


_TTS_VOICES: dict[str, str] = {
    "en": "en-IN-NeerjaNeural",
    "kn": "kn-IN-SapnaNeural",
    "hi": "hi-IN-SwaraNeural",
    "ta": "ta-IN-PallaviNeural",
    "te": "te-IN-ShrutiNeural",
    "bn": "bn-IN-TanishaaNeural",
    "mr": "mr-IN-AarohiNeural",
    "gu": "gu-IN-DhwaniNeural",
    "pa": "hi-IN-SwaraNeural",
    "ml": "ml-IN-SobhanaNeural",
    "ur": "ur-IN-GulNeural",
    "es": "es-ES-ElviraNeural",
    "fr": "fr-FR-DeniseNeural",
    "ar": "ar-SA-ZariyahNeural",
}


class MobileTtsRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=1500)
    language: str = Field(default="en", max_length=24)


@router.post(
    "/tts",
    summary="Generate neural speech MP3 audio for English, Kannada, Hindi, and other supported languages",
)
async def mobile_text_to_speech(payload: MobileTtsRequest) -> Response:
    base_lang = payload.language.strip().lower().split("-")[0].split("_")[0]
    voice = _TTS_VOICES.get(base_lang, _TTS_VOICES["en"])
    try:
        import edge_tts

        communicate = edge_tts.Communicate(payload.text.strip(), voice)
        audio_chunks = bytearray()
        async for chunk in communicate.stream():
            if chunk.get("type") == "audio" and chunk.get("data"):
                audio_chunks.extend(chunk["data"])
        if not audio_chunks:
            raise RuntimeError("Empty TTS stream")
        return Response(content=bytes(audio_chunks), media_type="audio/mpeg")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Neural TTS unavailable: {type(exc).__name__}",
        ) from exc
