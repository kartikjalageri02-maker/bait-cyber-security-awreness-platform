"""Tests for scam simulations, scoring, personalized recommendations, and lesson completion."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import register_and_get_headers

FRONTEND_CATEGORIES = {"upi", "bank", "phishing-site", "fake-job", "qr", "impersonation", "investment"}


def test_simulations_list_filter_and_hide_answers(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="sim@example.com")

    all_sims = client.get("/simulations", headers=headers)
    assert all_sims.status_code == 200
    payload = all_sims.json()
    sims = payload["scenarios"]
    assert len(sims) >= 20
    assert payload["stats"] == {"points": 0, "answered": 0, "correct": 0}
    assert {s["category"] for s in sims} == FRONTEND_CATEGORIES

    # Answers & explanations must NOT be revealed before user submission
    for sim in sims:
        assert "correct_answer" not in sim
        assert "explanation" not in sim
        assert sim["body"]

    upi_sims = client.get("/simulations?category=upi", headers=headers)
    assert upi_sims.status_code == 200
    upi_list = upi_sims.json()["scenarios"]
    assert len(upi_list) >= 3
    assert all(s["category"] == "upi" for s in upi_list)

    detail = client.get(f"/simulations/{sims[0]['id']}", headers=headers)
    assert detail.status_code == 200
    assert "correct_answer" not in detail.json()


def test_simulation_scoring_and_personalized_recommendations(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="weak@example.com")

    # Fail a UPI simulation (ID 1 correct_answer is "B")
    wrong_submit = client.post(
        "/simulations/1/answer",
        headers=headers,
        json={"option_id": "A"},
    )
    assert wrong_submit.status_code == 200
    wrong_data = wrong_submit.json()
    assert wrong_data["correct"] is False
    assert wrong_data["is_correct"] is False
    assert wrong_data["points_awarded"] == 0
    assert wrong_data["correct_option_id"] == "B"
    assert wrong_data["already_answered"] is False
    assert len(wrong_data["explanation"]) > 10

    # Re-answering the same simulation must not award extra points
    repeat_submit = client.post(
        "/simulations/1/answer",
        headers=headers,
        json={"option_id": "B"},
    )
    assert repeat_submit.status_code == 200
    repeat_data = repeat_submit.json()
    assert repeat_data["already_answered"] is True
    assert repeat_data["points_awarded"] == 0

    # Pass a fake bank simulation (ID 4 correct_answer is "C")
    right_submit = client.post(
        "/simulations/4/answer",
        headers=headers,
        json={"option_id": "C"},
    )
    assert right_submit.status_code == 200
    right_data = right_submit.json()
    assert right_data["correct"] is True
    assert right_data["points_awarded"] == 10
    assert right_data["total_simulations"] == 2
    assert right_data["correct_answers"] == 1
    assert right_data["awareness_score"] > 0

    # Invalid option should be rejected
    bad_choice = client.post(
        "/simulations/1/answer",
        headers=headers,
        json={"option_id": "Z"},
    )
    assert bad_choice.status_code == 422

    # Progress should identify upi as weak and recommend upi-safety lesson
    progress_resp = client.get("/progress", headers=headers)
    assert progress_resp.status_code == 200
    progress = progress_resp.json()
    assert "upi" in progress["weak_categories"]
    assert progress["points"] == 10
    assert progress["simulations_completed"] == 2
    assert progress["lessons_total"] == 7
    assert len(progress["categories"]) == 7
    assert len(progress["trend"]) >= 1
    rec_ids = [lesson["id"] for lesson in progress["recommended_lessons"]]
    assert "upi-safety" in rec_ids


def test_lesson_retrieval_and_completion_updates_progress(client: TestClient) -> None:
    headers, _ = register_and_get_headers(client, email="learn@example.com")

    lessons_resp = client.get("/lessons", headers=headers)
    assert lessons_resp.status_code == 200
    lessons = lessons_resp.json()["lessons"]
    assert len(lessons) == 7
    assert {l["id"] for l in lessons} == {
        "phishing-intro",
        "fraudulent-urls",
        "upi-safety",
        "otp-banking",
        "social-engineering",
        "fake-jobs",
        "safe-browsing",
    }

    lesson_id = lessons[0]["id"]
    detail_resp = client.get(f"/lessons/{lesson_id}", headers=headers)
    assert detail_resp.status_code == 200
    assert "content" in detail_resp.json()

    complete_resp = client.post(f"/lessons/{lesson_id}/complete", headers=headers)
    assert complete_resp.status_code == 200
    completed = complete_resp.json()
    assert completed["id"] == lesson_id
    assert completed["completed"] is True
    assert completed["completion_status"] == "completed"
    assert completed["completed_lessons"] == 1
    assert completed["awareness_score"] > 0

    # Completing the same lesson twice remains idempotent
    repeat_resp = client.post(f"/lessons/{lesson_id}/complete", headers=headers)
    assert repeat_resp.status_code == 200
    assert repeat_resp.json()["completed_lessons"] == 1
