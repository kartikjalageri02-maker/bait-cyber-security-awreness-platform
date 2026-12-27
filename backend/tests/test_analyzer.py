"""Tests for message, URL, and screenshot OCR analyzers, validation, and rate limiting."""

from __future__ import annotations

import io
from pathlib import Path

import pytesseract
from fastapi.testclient import TestClient
from PIL import Image
from pytesseract import TesseractNotFoundError

from app.dependencies import analysis_rate_limiter
from tests.conftest import make_png_bytes, register_and_get_headers


def test_message_analysis_high_risk_and_low_risk_disclaimer(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="msg@example.com")

    scam_msg = (
        "URGENT: Your SBI bank account will be suspended today! "
        "Update your KYC immediately at https://bit.ly/sbi-kyc-99 and share your OTP 482910."
    )
    resp = client.post(
        "/analyze/message",
        headers=headers,
        json={"text": scam_msg},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["type"] == "message"
    assert data["kind"] == "message"
    assert data["analysis_type"] == "message"
    assert 70 <= data["risk_score"] <= 100
    assert data["risk_level"] == "high"
    assert data["risk_category"] == "High Risk"
    codes = {ind["code"] for ind in data["signals"]}
    assert "OTP_REQUEST" in codes
    assert "KYC_UPDATE" in codes
    assert "SHORTENED_URL" in codes
    assert all(ind["title"] and ind["detail"] for ind in data["signals"])
    assert len(data["recommended_actions"]) > 0
    assert "not a guarantee" in data["uncertainty_warning"].lower()

    # Low-risk neutral text must still NOT be labeled guaranteed safe
    benign_resp = client.post(
        "/analyze/message",
        headers=headers,
        json={"text": "Hi, are we still meeting at the library at 5 PM?"},
    )
    assert benign_resp.status_code == 200
    benign = benign_resp.json()
    assert benign["risk_score"] < 30
    assert benign["risk_level"] == "low"
    assert benign["risk_category"] == "Low Risk"
    assert "not mean the content is safe" in benign["explanation"].lower()


def test_url_analysis_flags_phishing_indicators_statically(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="url@example.com")

    suspicious_url = "http://hdfc.com.verify-kyc-login.top/update?otp=1&token=abc&a=1&b=2&c=3"
    resp = client.post(
        "/analyze/url",
        headers=headers,
        json={"url": suspicious_url},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["type"] == "url"
    assert data["risk_score"] >= 70
    assert data["risk_level"] == "high"
    assert data["risk_category"] == "High Risk"
    assert data["url_info"]["registered_domain"] == "verify-kyc-login.top"
    assert data["url_info"]["uses_https"] is False
    codes = {ind["code"] for ind in data["signals"]}
    assert "NO_HTTPS" in codes
    assert "MISLEADING_SUBDOMAIN" in codes
    assert "SUSPICIOUS_TLD" in codes
    assert "SUSPICIOUS_URL_KEYWORDS" in codes

    # Raw IP address URL
    ip_resp = client.post(
        "/analyze/url",
        headers=headers,
        json={"url": "http://192.168.10.25/login.apk"},
    )
    assert ip_resp.status_code == 200
    assert ip_resp.json()["url_info"]["is_ip_address"] is True
    ip_codes = {ind["code"] for ind in ip_resp.json()["signals"]}
    assert "IP_HOSTNAME" in ip_codes
    assert "SUSPICIOUS_PAYLOAD_EXTENSION" in ip_codes

    # Clean official HTTPS domain
    clean_resp = client.post(
        "/analyze/url",
        headers=headers,
        json={"url": "https://www.sbi.co.in/web/personal-banking"},
    )
    assert clean_resp.status_code == 200
    assert clean_resp.json()["risk_level"] == "low"
    assert clean_resp.json()["risk_category"] == "Low Risk"


def test_analyzer_invalid_inputs_rejected(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="invalid@example.com")

    assert (
        client.post("/analyze/message", headers=headers, json={"text": "   "}).status_code
        == 422
    )
    assert (
        client.post(
            "/analyze/url", headers=headers, json={"url": "not a valid url with spaces"}
        ).status_code
        == 422
    )
    assert (
        client.post("/analyze/url", headers=headers, json={"url": ""}).status_code
        == 422
    )


def test_screenshot_ocr_success_webp_and_cleanup(
    client: TestClient, monkeypatch
) -> None:
    headers, _ = register_and_get_headers(client, email="ocr@example.com")

    extracted_scam = (
        "Congratulations! You have won Rs 50000 lottery prize. "
        "Pay registration fee immediately via http://bit.ly/claim-now"
    )
    monkeypatch.setattr(pytesseract, "image_to_string", lambda _img: extracted_scam)

    png_bytes = make_png_bytes()
    resp = client.post(
        "/analyze/screenshot",
        headers=headers,
        files={"file": ("scam_chat.png", png_bytes, "image/png")},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["type"] == "screenshot"
    assert data["extracted_text"] == extracted_scam
    assert data["risk_score"] >= 70
    assert data["risk_level"] == "high"

    # WEBP upload is also supported to match frontend config
    webp_buf = io.BytesIO()
    Image.new("RGB", (100, 50), color=(255, 255, 255)).save(webp_buf, format="WEBP")
    webp_resp = client.post(
        "/analyze/screenshot",
        headers=headers,
        files={"file": ("scam_chat.webp", webp_buf.getvalue(), "image/webp")},
    )
    assert webp_resp.status_code == 200, webp_resp.text

    # Temporary uploaded image files must be cleaned up after processing
    uploads_dir = Path("uploads")
    if uploads_dir.exists():
        leftover_images = [
            p
            for p in uploads_dir.iterdir()
            if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}
        ]
        assert leftover_images == []


def test_screenshot_ocr_validation_and_failure_handling(
    client: TestClient, monkeypatch
) -> None:
    headers, _ = register_and_get_headers(client, email="ocrerr@example.com")

    # Wrong file extension
    bad_ext = client.post(
        "/analyze/screenshot",
        headers=headers,
        files={"file": ("script.txt", b"hello", "text/plain")},
    )
    assert bad_ext.status_code == 400

    # Spoofed PNG extension with non-image bytes
    spoofed = client.post(
        "/analyze/screenshot",
        headers=headers,
        files={"file": ("fake.png", b"not-actually-an-image", "image/png")},
    )
    assert spoofed.status_code == 400

    # Empty OCR text extracted
    monkeypatch.setattr(pytesseract, "image_to_string", lambda _img: "   \n  ")
    empty_ocr = client.post(
        "/analyze/screenshot",
        headers=headers,
        files={"file": ("blank.png", make_png_bytes(), "image/png")},
    )
    assert empty_ocr.status_code == 422
    assert "no readable text" in empty_ocr.json()["detail"].lower()

    # Missing Tesseract binary error
    def _raise_missing(_img):
        raise TesseractNotFoundError()

    monkeypatch.setattr(pytesseract, "image_to_string", _raise_missing)
    missing_bin = client.post(
        "/analyze/screenshot",
        headers=headers,
        files={"file": ("chat.png", make_png_bytes(), "image/png")},
    )
    assert missing_bin.status_code == 503
    assert "tesseract" in missing_bin.json()["detail"].lower()


def test_analyzer_rate_limiting(client: TestClient, monkeypatch) -> None:
    headers, _ = register_and_get_headers(client, email="ratelimit@example.com")
    monkeypatch.setattr(analysis_rate_limiter, "max_requests", 2)

    for _ in range(2):
        ok = client.post(
            "/analyze/message",
            headers=headers,
            json={"text": "Checking message quota."},
        )
        assert ok.status_code == 200

    limited = client.post(
        "/analyze/message",
        headers=headers,
        json={"text": "Third request exceeds test limit."},
    )
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers
