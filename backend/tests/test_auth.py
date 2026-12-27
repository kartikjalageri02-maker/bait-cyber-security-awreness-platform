"""Tests for user registration, login, JWT authentication, logout, and profile updates."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import register_and_get_headers


def test_register_login_and_me(client: TestClient) -> None:
    headers, reg_data = register_and_get_headers(
        client,
        name="Rohan Verma",
        email="rohan@example.com",
        password="StrongPassword9",
    )
    assert "access_token" in reg_data
    assert reg_data["user"]["email"] == "rohan@example.com"
    assert reg_data["user"]["language"] == "en"
    assert reg_data["user"]["literacy_level"] == "beginner"
    assert "password_hash" not in reg_data["user"]
    assert "password" not in reg_data["user"]

    # Login with valid credentials on /auth/login
    login_resp = client.post(
        "/auth/login",
        json={"email": "rohan@example.com", "password": "StrongPassword9"},
    )
    assert login_resp.status_code == 200
    login_data = login_resp.json()
    assert login_data["user"]["id"] == reg_data["user"]["id"]
    assert "password_hash" not in login_data["user"]

    # Current user endpoint
    me_resp = client.get("/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "rohan@example.com"


def test_duplicate_email_registration_rejected(client: TestClient) -> None:
    register_and_get_headers(client, email="dup@example.com")
    dup_resp = client.post(
        "/auth/register",
        json={
            "name": "Duplicate User",
            "email": "dup@example.com",
            "password": "StrongPassword9",
        },
    )
    assert dup_resp.status_code == 409


def test_invalid_authentication_and_logout_revocation(client: TestClient) -> None:
    # Unauthenticated access to protected endpoints
    assert client.get("/auth/me").status_code == 401
    assert client.get("/dashboard").status_code == 401
    assert client.get("/history").status_code == 401

    # Invalid JWT token
    bad_headers = {"Authorization": "Bearer not.a.valid.jwt"}
    assert client.get("/auth/me", headers=bad_headers).status_code == 401

    # Wrong password on login
    headers, _ = register_and_get_headers(
        client, email="authcheck@example.com", password="ValidPass123"
    )
    wrong_login = client.post(
        "/auth/login",
        json={"email": "authcheck@example.com", "password": "WrongPassword1"},
    )
    assert wrong_login.status_code == 401

    # Logout invalidates current token
    logout_resp = client.post("/auth/logout", headers=headers)
    assert logout_resp.status_code == 200
    assert client.get("/auth/me", headers=headers).status_code == 401


def test_invalid_registration_inputs_and_profile_update(client: TestClient) -> None:
    # Weak password (too short, no digit)
    weak_resp = client.post(
        "/auth/register",
        json={
            "name": "Weak Pass",
            "email": "weak@example.com",
            "password": "short",
        },
    )
    assert weak_resp.status_code == 422

    # Invalid digital literacy level
    bad_level = client.post(
        "/auth/register",
        json={
            "name": "Bad Level",
            "email": "level@example.com",
            "password": "StrongPassword1",
            "digital_literacy_level": "expert_hacker",
        },
    )
    assert bad_level.status_code == 422

    headers, _ = register_and_get_headers(client, email="profile@example.com")
    prof_resp = client.get("/users/me", headers=headers)
    assert prof_resp.status_code == 200
    assert prof_resp.json()["literacy_level"] == "beginner"
    assert prof_resp.json()["digital_literacy_level"] == "beginner"

    # Update via frontend payload shape (language & literacy_level)
    upd_resp = client.put(
        "/users/me",
        headers=headers,
        json={
            "name": "Updated Name",
            "language": "hi",
            "literacy_level": "intermediate",
        },
    )
    assert upd_resp.status_code == 200
    updated = upd_resp.json()
    assert updated["name"] == "Updated Name"
    assert updated["language"] == "hi"
    assert updated["preferred_language"] == "hi"
    assert updated["literacy_level"] == "intermediate"
    assert updated["digital_literacy_level"] == "intermediate"
