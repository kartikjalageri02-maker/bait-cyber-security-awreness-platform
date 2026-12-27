"""Tests for dashboard calculations, privacy-conscious history, and user data isolation."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import register_and_get_headers


def test_dashboard_calculations_and_privacy_history(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="dash@example.com")

    secret_otp_msg = "Urgent: Share your SBI OTP 918273 to stop account suspension."
    analyze_resp = client.post(
        "/analyze/message",
        headers=headers,
        json={"text": secret_otp_msg},
    )
    assert analyze_resp.status_code == 200
    analysis_id = analyze_resp.json()["id"]

    # Complete 1 simulation correctly and 1 lesson
    client.post("/simulations/1/answer", headers=headers, json={"option_id": "B"})
    client.post("/lessons/upi-safety/complete", headers=headers)

    dash_resp = client.get("/dashboard", headers=headers)
    assert dash_resp.status_code == 200
    dash = dash_resp.json()
    assert dash["simulations_completed"] == 1
    assert dash["total_simulations"] == 1
    assert dash["correct_answers"] == 1
    assert dash["content_analyzed"] == 1
    assert dash["completed_lessons"] == 1
    assert dash["learning_progress"]["completed"] == 1
    assert dash["learning_progress"]["total"] == 7
    assert dash["awareness_score"] > 0
    assert len(dash["recent_activity"]) == 3
    assert len(dash["recent_analyses"]) == 1
    assert len(dash["recent_simulation_attempts"]) == 1
    assert dash["performance_statistics"]["total_analyses"] == 1
    assert dash["performance_statistics"]["high_risk_analyses"] == 1
    assert dash["performance_statistics"]["simulation_accuracy_percent"] == 100.0

    # History stores privacy-conscious hash reference and masks raw 6-digit OTPs
    hist_list = client.get("/history", headers=headers)
    assert hist_list.status_code == 200
    assert hist_list.json()["total"] == 1
    assert hist_list.json()["items"][0]["type"] == "message"
    assert hist_list.json()["items"][0]["risk_level"] == "high"

    hist_detail = client.get(f"/history/{analysis_id}", headers=headers)
    assert hist_detail.status_code == 200
    detail = hist_detail.json()
    ref = detail["submitted_content_reference"]
    assert ref.startswith("msg:sha256:")
    assert "918273" not in ref
    assert "918273" not in detail["summary"]
    assert "918273" not in str(detail["detected_indicators"])
    assert len(detail["recommended_actions"]) > 0


def test_user_data_isolation_across_accounts(client: TestClient) -> None:
    headers_a, _ = register_and_get_headers(client, email="user_a@example.com")
    headers_b, _ = register_and_get_headers(client, email="user_b@example.com")

    # User A submits an analysis, simulation, and lesson completion
    a_analysis = client.post(
        "/analyze/url",
        headers=headers_a,
        json={"url": "http://paytm-kyc-update.top/login"},
    )
    assert a_analysis.status_code == 200
    a_history_id = a_analysis.json()["id"]
    client.post("/simulations/1/answer", headers=headers_a, json={"option_id": "B"})
    client.post("/lessons/upi-safety/complete", headers=headers_a)

    # User B must NOT see User A's history list or specific record
    b_list = client.get("/history", headers=headers_b)
    assert b_list.status_code == 200
    assert b_list.json()["total"] == 0
    assert b_list.json()["items"] == []

    b_detail = client.get(f"/history/{a_history_id}", headers=headers_b)
    assert b_detail.status_code == 404

    # User B's dashboard and progress remain isolated at 0
    b_dash = client.get("/dashboard", headers=headers_b).json()
    assert b_dash["simulations_completed"] == 0
    assert b_dash["completed_lessons"] == 0
    assert b_dash["awareness_score"] == 0.0
    assert b_dash["recent_analyses"] == []


def test_static_frontend_and_health_endpoints_served(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    index = client.get("/")
    assert index.status_code == 200
    assert "BAIT" in index.text

    login = client.get("/login.html")
    assert login.status_code == 200
    assert "loginForm" in login.text
