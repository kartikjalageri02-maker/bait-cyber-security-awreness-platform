"""Tests for the /api/v1 Android-compatible BAIT AI Cyber Safety Engine endpoints and security controls."""

from __future__ import annotations

import logging

from fastapi.testclient import TestClient

from app.services import caller_intelligence
from app.utils.security import SensitiveDataFilter, get_settings
from tests.conftest import register_and_get_headers


def test_v1_message_and_url_analysis_explainable_fields(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="v1msg@example.com")

    sms = (
        "URGENT: Your HDFC Bank account will be suspended today! "
        "Update KYC at http://hdfc-kyc-update.top/login and share OTP 839201 immediately."
    )
    msg_resp = client.post(
        "/api/v1/message/analyze",
        headers=headers,
        json={"text": sms, "sender": "+919876500001", "channel": "SMS"},
    )
    assert msg_resp.status_code == 200, msg_resp.text
    data = msg_resp.json()
    assert data["risk_category"] == "High Risk"
    assert data["confidence"] == "high"
    assert data["confidence_score"] >= 0.7
    assert len(data["suspicious_indicators"]) >= 3
    assert data["simple_explanation"]
    assert data["recommended_action"]
    assert data["source_information"]["channel"] == "SMS"
    assert "otp_theft" in data["detected_categories"]
    assert "suspicious_url" in data["detected_categories"]
    assert msg_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert msg_resp.headers.get("Cache-Control") == "no-store"

    url_resp = client.post(
        "/api/v1/url/analyze",
        headers=headers,
        json={"url": "http://sbi.co.in.verify-login.xyz/kyc"},
    )
    assert url_resp.status_code == 200
    udata = url_resp.json()
    assert udata["risk_category"] == "High Risk"
    assert udata["url_info"]["registered_domain"] == "verify-login.xyz"
    assert udata["recommended_action"]


def test_v1_caller_intelligence_never_fabricates_and_supports_authorized_provider(
    client: TestClient, monkeypatch
) -> None:
    headers, _ = register_and_get_headers(client, email="caller@example.com")

    # 1. With no authorized provider configured, identity and spam count MUST remain null
    resp = client.post(
        "/api/v1/caller/check",
        headers=headers,
        json={"phone_number": "+91 98765 43210"},
    )
    assert resp.status_code == 200, resp.text
    unverified = resp.json()
    assert unverified["caller_identity"] is None
    assert unverified["identity_verified"] is False
    assert unverified["spam_reports"] is None
    assert unverified["reputation_status"] == "unknown"
    assert unverified["scam_category"] is None
    assert "no authorized" in unverified["data_source"].lower()
    assert unverified["last_updated"] is None

    # 2. With a mocked authorized provider returning verified reputation data
    async def _fake_provider(_normalized_phone: str) -> dict:
        from app.utils.security import utc_now

        return {
            "caller_identity": "Verified Telecom Fraud Desk",
            "is_identity_verified": True,
            "spam_reports": 42,
            "reputation_status": "high_risk_spam",
            "scam_category": "fake_banking_impersonation",
            "data_source": "Authorized National Spam Registry",
            "source_updated_at": utc_now(),
        }

    monkeypatch.setattr(caller_intelligence, "_query_authorized_provider", _fake_provider)

    resp2 = client.post(
        "/api/v1/caller/check",
        headers=headers,
        json={"phone_number": "+91 99999 11111"},
    )
    assert resp2.status_code == 200, resp2.text
    verified = resp2.json()
    assert verified["caller_identity"] == "Verified Telecom Fraud Desk"
    assert verified["identity_verified"] is True
    assert verified["spam_reports"] == 42
    assert verified["reputation_status"] == "high_risk_spam"
    assert verified["scam_category"] == "fake_banking_impersonation"
    assert verified["data_source"] == "Authorized National Spam Registry"
    assert verified["last_updated"] is not None

    # Invalid phone number rejected cleanly
    bad_phone = client.post(
        "/api/v1/caller/check",
        headers=headers,
        json={"phone_number": "abc123"},
    )
    assert bad_phone.status_code == 422


def test_v1_assistant_multilingual_spoken_context_and_sensitive_guard(
    client: TestClient,
) -> None:
    headers, _ = register_and_get_headers(client, email="assist@example.com")

    # English query with suspicious SMS context
    chat_en = client.post(
        "/api/v1/assistant/chat",
        headers=headers,
        json={
            "message": "Is this SMS real or a scam?",
            "language": "en",
            "context_message": "Your SBI account will be suspended. Update KYC at http://sbi-kyc.top",
        },
    )
    assert chat_en.status_code == 200, chat_en.text
    en_data = chat_en.json()
    assert en_data["language"] == "en"
    assert en_data["session_id"]
    assert en_data["spoken_response"]
    assert "http://" not in en_data["spoken_response"]
    assert "*" not in en_data["spoken_response"]
    assert en_data["detected_context"]["risk_category"] == "High Risk"
    assert "otp" in en_data["never_share_reminder"].lower()

    # Hindi follow-up in same session with accidental OTP value -> warns & redacts
    chat_hi = client.post(
        "/api/v1/assistant/chat",
        headers=headers,
        json={
            "message": "क्या मुझे अपना OTP 482910 बताना चाहिए?",
            "language": "hi",
            "session_id": en_data["session_id"],
        },
    )
    assert chat_hi.status_code == 200, chat_hi.text
    hi_data = chat_hi.json()
    assert hi_data["session_id"] == en_data["session_id"]
    assert hi_data["language"] == "hi"
    assert hi_data["sensitive_info_detected"] is True
    assert "OTP" in hi_data["reply"]


def test_v1_learning_lessons_quiz_and_progress(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="quiz@example.com")

    lessons = client.get("/api/v1/learning/lessons", headers=headers)
    assert lessons.status_code == 200
    assert len(lessons.json()["lessons"]) == 7

    quiz_list = client.get("/api/v1/learning/quiz", headers=headers)
    assert quiz_list.status_code == 200
    questions = quiz_list.json()["questions"]
    assert len(questions) >= 10
    for q in questions:
        assert "correct_answer" not in q
        assert "explanation" not in q

    # Submit 1 wrong answer (question 5 is UPI, correct B) and 1 right answer (question 1, correct A)
    quiz_submit = client.post(
        "/api/v1/learning/quiz",
        headers=headers,
        json={
            "answers": [
                {"question_id": 5, "selected_answer": "A"},
                {"question_id": 1, "selected_answer": "A"},
            ]
        },
    )
    assert quiz_submit.status_code == 200, quiz_submit.text
    res = quiz_submit.json()
    assert res["total_answered"] == 2
    assert res["correct_count"] == 1
    assert res["total_points_awarded"] == 10
    assert len(res["recommended_lessons"]) > 0

    progress = client.get("/api/v1/user/progress", headers=headers)
    assert progress.status_code == 200
    pdata = progress.json()
    assert pdata["points"] == 10
    assert "upi" in pdata["weak_categories"]


def test_v1_api_key_consent_secure_logging_and_data_deletion(
    client: TestClient, monkeypatch
) -> None:
    headers, _ = register_and_get_headers(client, email="privacy@example.com")

    # Consent endpoints
    consent_post = client.post(
        "/api/v1/user/consent",
        headers=headers,
        json={"consent_type": "caller_lookup", "granted": True, "policy_version": "1.1"},
    )
    assert consent_post.status_code == 200
    assert consent_post.json()["consent_given"] is True
    assert consent_post.json()["consent_version"] == "1.1"

    # Generate activity then delete history via /api/v1/user/data
    client.post(
        "/api/v1/message/analyze",
        headers=headers,
        json={"text": "Your KYC is blocked! Click http://evil-kyc.top"},
    )
    del_data = client.delete("/api/v1/user/data?scope=history", headers=headers)
    assert del_data.status_code == 200
    assert del_data.json()["deleted_records"]["analysis_history"] == 1

    # API key enforcement when REQUIRE_API_KEY=true
    settings = get_settings()
    monkeypatch.setattr(settings, "require_api_key", True)
    monkeypatch.setattr(settings, "client_api_keys", "android-secret-key-123")

    no_key = client.get("/api/v1/user/progress", headers=headers)
    assert no_key.status_code == 403

    with_key = client.get(
        "/api/v1/user/progress",
        headers={**headers, "X-API-Key": "android-secret-key-123"},
    )
    assert with_key.status_code == 200

    # Account deletion revokes token and removes account
    del_acct = client.delete(
        "/api/v1/user/account",
        headers={**headers, "X-API-Key": "android-secret-key-123"},
    )
    assert del_acct.status_code == 200
    after_del = client.get(
        "/api/v1/user/progress",
        headers={**headers, "X-API-Key": "android-secret-key-123"},
    )
    assert after_del.status_code == 401

    # SensitiveDataFilter redacts JWTs, API keys, and OTPs in log records
    log_filter = SensitiveDataFilter()
    rec = logging.LogRecord(
        name="bait",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Authorization: Bearer aaa.bbb.ccc api_key=supersecret OTP 987654",
        args=(),
        exc_info=None,
    )
    log_filter.filter(rec)
    assert "aaa.bbb.ccc" not in rec.msg
    assert "supersecret" not in rec.msg
    assert "987654" not in rec.msg


def test_android_remote_kt_compat_endpoints(client: TestClient, monkeypatch) -> None:
    # 1. GET /reputation/{number} without configured provider -> status="unknown", source=null
    rep_unknown = client.get("/reputation/9876543210")
    assert rep_unknown.status_code == 200
    body = rep_unknown.json()
    assert body["status"] == "unknown"
    assert body["businessName"] is None
    assert body["source"] is None

    # 2. GET /reputation/{number} with authorized provider -> maps to Android ReputationDto
    async def _fake_provider(_normalized_phone: str) -> dict:
        from app.utils.security import utc_now

        return {
            "caller_identity": "Verified Bank Helpline",
            "is_identity_verified": True,
            "spam_reports": 0,
            "reputation_status": "verified_safe",
            "scam_category": "Banking",
            "data_source": "Official Bank Registry",
            "source_updated_at": utc_now(),
        }

    monkeypatch.setattr(caller_intelligence, "_query_authorized_provider", _fake_provider)
    rep_verified = client.get("/reputation/+919876543211")
    assert rep_verified.status_code == 200
    vbody = rep_verified.json()
    assert vbody["status"] == "verified_business"
    assert vbody["businessName"] == "Verified Bank Helpline"
    assert vbody["source"] == "Official Bank Registry"
    assert isinstance(vbody["updatedAtMillis"], int)

    # 3. POST /assistant with Android BCP-47 tags (en-IN, hi-IN, kn-IN) and context_message
    for tag, expected_word in [("en-IN", "OTP"), ("hi-IN", "OTP"), ("kn-IN", "OTP")]:
        ask = client.post(
            "/assistant",
            json={
                "question": "What is an OTP scam?",
                "language": tag,
                "context_message": "URGENT: Share your OTP 482910 or account will be blocked.",
            },
        )
        assert ask.status_code == 200, ask.text
        ans = ask.json()["answer"]
        assert ans and expected_word in ans
        assert "*" not in ans


def test_mobile_pwa_public_endpoints(client: TestClient) -> None:
    msg_resp = client.post(
        "/mobile/message/analyze",
        json={
            "text": "Urgent! Your bank account will be blocked. Update KYC at http://sbi-kyc.top",
            "alert_level": "balanced",
            "language": "en",
        },
    )
    assert msg_resp.status_code == 200
    mdata = msg_resp.json()
    assert mdata["risk_level"] == "high"
    assert mdata["risk_score"] >= 70
    assert mdata["recommended_action"]

    strict_resp = client.post(
        "/mobile/message/analyze",
        json={
            "text": "Please visit http://example.com/info for details.",
            "alert_level": "strict",
            "language": "en",
        },
    )
    assert strict_resp.status_code == 200
    assert strict_resp.json()["risk_level"] in {"suspicious", "high"}

    learn_resp = client.get("/mobile/learn")
    assert learn_resp.status_code == 200
    ldata = learn_resp.json()
    assert len(ldata["lessons"]) == 7
    assert len(ldata["scenarios"]) >= 1
    assert "correct_answer" not in ldata["scenarios"][0]

    check_resp = client.post(
        "/mobile/learn/check",
        json={"simulation_id": 1, "option_id": "B"},
    )
    assert check_resp.status_code == 200
    assert check_resp.json()["correct"] is True
    assert check_resp.json()["explanation"]
    assert len(ldata["video_links"]) >= 4
    first_vid = ldata["video_links"][0]
    assert first_vid["url"].startswith("https://www.youtube.com/watch?v=")
    assert first_vid["thumbnail"].startswith("https://i.ytimg.com/vi/")
    assert first_vid["title_kn"] and first_vid["title_hi"]

    kn_assist = client.post(
        "/assistant",
        json={"question": "What is an OTP scam?", "language": "kn-IN"},
    )
    assert kn_assist.status_code == 200
    kdata = kn_assist.json()
    assert kdata["language"] == "kn"
    assert kdata["spoken_response"]
    assert kdata["provider"]

    import io
    from PIL import Image

    img_buf = io.BytesIO()
    img = Image.new("RGB", (120, 80), color=(30, 58, 138))
    exif = img.getexif()
    exif[0x010F] = "PixelTest"
    exif[0x0110] = "BAITPhone 9"
    exif[0x9003] = "2026:12:27 11:30:00"
    img.save(img_buf, format="JPEG", exif=exif.tobytes())
    img_buf.seek(0)

    meta_resp = client.post(
        "/mobile/image/metadata",
        files={"file": ("sample.jpg", img_buf.getvalue(), "image/jpeg")},
    )
    assert meta_resp.status_code == 200
    meta = meta_resp.json()
    assert meta["privacy_risk"] in {"suspicious", "high"}
    assert "PixelTest BAITPhone 9" == meta["device"]

    strip_resp = client.post(
        "/mobile/image/strip-metadata",
        files={"file": ("sample.jpg", img_buf.getvalue(), "image/jpeg")},
    )
    assert strip_resp.status_code == 200
    stripped = strip_resp.json()
    assert stripped["cleaned"] is True
    assert stripped["removed_sensitive_count"] >= 2
    assert stripped["metadata_after"]["sensitive_fields"] == []

