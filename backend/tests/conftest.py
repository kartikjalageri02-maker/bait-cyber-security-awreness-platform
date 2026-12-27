"""Shared Pytest fixtures using an isolated SQLite database per test."""

from __future__ import annotations

import io
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.database import get_db, init_db
from app.dependencies import (
    analysis_rate_limiter,
    assistant_rate_limiter,
    caller_rate_limiter,
)
from app.main import app


@pytest.fixture()
def db_session_factory(tmp_path) -> Generator[sessionmaker[Session], None, None]:
    """Create a fresh temporary SQLite database with seeded lessons & simulations."""
    db_file = tmp_path / "test_bait.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(test_engine, "connect")
    def _enable_fk(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    init_db(target_engine=test_engine)
    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
        future=True,
    )
    yield TestingSessionLocal
    test_engine.dispose()


@pytest.fixture()
def client(db_session_factory: sessionmaker[Session]) -> Generator[TestClient, None, None]:
    """Return a FastAPI TestClient wired to the isolated test database."""
    analysis_rate_limiter.reset()
    caller_rate_limiter.reset()
    assistant_rate_limiter.reset()

    def override_get_db() -> Generator[Session, None, None]:
        db = db_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    analysis_rate_limiter.reset()
    caller_rate_limiter.reset()
    assistant_rate_limiter.reset()


def register_and_get_headers(
    client: TestClient,
    *,
    name: str = "Asha Tester",
    email: str = "asha@example.com",
    password: str = "SecurePass123",
    preferred_language: str = "en",
    digital_literacy_level: str = "beginner",
) -> tuple[dict[str, str], dict]:
    """Helper to register a user and return (auth_headers, response_json)."""
    resp = client.post(
        "/auth/register",
        json={
            "name": name,
            "email": email,
            "password": password,
            "preferred_language": preferred_language,
            "digital_literacy_level": digital_literacy_level,
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    return headers, data


def make_png_bytes(width: int = 120, height: int = 60) -> bytes:
    """Create valid in-memory PNG image bytes via Pillow."""
    img = Image.new("RGB", (width, height), color=(255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()
