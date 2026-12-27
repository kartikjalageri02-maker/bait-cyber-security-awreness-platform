"""Database configuration (PostgreSQL / SQLite), session management, and schema initialization."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.utils.security import get_settings


class Base(DeclarativeBase):
    """Base SQLAlchemy ORM declarative class."""


settings = get_settings()

is_sqlite = settings.database_url.startswith("sqlite")
_engine_kwargs: dict = {"future": True}
if is_sqlite:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    _engine_kwargs["pool_pre_ping"] = True
    _engine_kwargs["pool_size"] = 10
    _engine_kwargs["max_overflow"] = 20

engine = create_engine(settings.database_url, **_engine_kwargs)

if is_sqlite:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db() -> Generator[Session, None, None]:
    """Yield a transactional SQLAlchemy database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _migrate_sqlite_columns(active_engine) -> None:
    """Safely add newly introduced columns to an existing SQLite database if missing."""
    if not str(active_engine.url).startswith("sqlite"):
        return

    inspector = inspect(active_engine)
    table_names = set(inspector.get_table_names())

    statements: list[str] = []
    if "users" in table_names:
        cols = {c["name"] for c in inspector.get_columns("users")}
        if "is_active" not in cols:
            statements.append("ALTER TABLE users ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT 1")
        if "consent_given" not in cols:
            statements.append("ALTER TABLE users ADD COLUMN consent_given BOOLEAN NOT NULL DEFAULT 0")
        if "consent_version" not in cols:
            statements.append("ALTER TABLE users ADD COLUMN consent_version VARCHAR(32) NOT NULL DEFAULT '1.0'")
        if "consent_updated_at" not in cols:
            statements.append("ALTER TABLE users ADD COLUMN consent_updated_at DATETIME")
        if "updated_at" not in cols:
            statements.append("ALTER TABLE users ADD COLUMN updated_at DATETIME")

    if "analysis_history" in table_names:
        cols = {c["name"] for c in inspector.get_columns("analysis_history")}
        if "summary" not in cols:
            statements.append("ALTER TABLE analysis_history ADD COLUMN summary VARCHAR(255) NOT NULL DEFAULT ''")
        if "recommendations" not in cols:
            statements.append("ALTER TABLE analysis_history ADD COLUMN recommendations JSON NOT NULL DEFAULT '[]'")
        if "url_info" not in cols:
            statements.append("ALTER TABLE analysis_history ADD COLUMN url_info JSON")

    if "simulations" in table_names:
        cols = {c["name"] for c in inspector.get_columns("simulations")}
        if "channel" not in cols:
            statements.append("ALTER TABLE simulations ADD COLUMN channel VARCHAR(64) NOT NULL DEFAULT 'Message'")
        if "sender" not in cols:
            statements.append("ALTER TABLE simulations ADD COLUMN sender VARCHAR(120) NOT NULL DEFAULT 'Unknown sender'")
        if "link" not in cols:
            statements.append("ALTER TABLE simulations ADD COLUMN link VARCHAR(512)")
        if "note" not in cols:
            statements.append("ALTER TABLE simulations ADD COLUMN note TEXT")
        if "question" not in cols:
            statements.append("ALTER TABLE simulations ADD COLUMN question VARCHAR(255) NOT NULL DEFAULT 'What should you do?'")
        if "points" not in cols:
            statements.append("ALTER TABLE simulations ADD COLUMN points INTEGER NOT NULL DEFAULT 10")

    if "lessons" in table_names:
        cols = {c["name"] for c in inspector.get_columns("lessons")}
        if "slug" not in cols:
            statements.append("ALTER TABLE lessons ADD COLUMN slug VARCHAR(64) NOT NULL DEFAULT ''")

    if statements:
        with active_engine.begin() as conn:
            for stmt in statements:
                conn.execute(text(stmt))
            if "users" in table_names:
                conn.execute(text("UPDATE users SET updated_at = created_at WHERE updated_at IS NULL"))


def seed_initial_data(db: Session) -> None:
    """Seed and synchronize lessons, simulations, and quizzes idempotently from JSON data files."""
    from app.models import Lesson, LessonProgress, QuizQuestion, Simulation, SimulationAttempt

    data_dir = Path(__file__).resolve().parent / "data"
    lessons_path = data_dir / "lessons.json"
    simulations_path = data_dir / "simulations.json"
    quizzes_path = data_dir / "quizzes.json"

    if lessons_path.exists():
        lessons_data = json.loads(lessons_path.read_text(encoding="utf-8"))
        existing_lessons = {row.id: row for row in db.query(Lesson).all()}
        seed_lesson_ids = {item["id"] for item in lessons_data}

        for row in existing_lessons.values():
            if not row.slug:
                row.slug = f"legacy-lesson-{row.id}"
        db.flush()

        for item in lessons_data:
            existing = existing_lessons.get(item["id"])
            if existing is None:
                db.add(Lesson(**item))
            else:
                for key, value in item.items():
                    if key != "id":
                        setattr(existing, key, value)

        referenced_lesson_ids = {
            row[0] for row in db.query(LessonProgress.lesson_id).distinct().all()
        }
        for old_id, old_row in existing_lessons.items():
            if old_id not in seed_lesson_ids and old_id not in referenced_lesson_ids:
                db.delete(old_row)

        db.flush()

    if simulations_path.exists():
        simulations_data = json.loads(simulations_path.read_text(encoding="utf-8"))
        existing_sims = {row.id: row for row in db.query(Simulation).all()}
        seed_sim_ids = {item["id"] for item in simulations_data}

        for item in simulations_data:
            existing = existing_sims.get(item["id"])
            if existing is None:
                db.add(Simulation(**item))
            else:
                for key, value in item.items():
                    if key != "id":
                        setattr(existing, key, value)

        referenced_sim_ids = {
            row[0] for row in db.query(SimulationAttempt.simulation_id).distinct().all()
        }
        for old_id, old_row in existing_sims.items():
            if old_id not in seed_sim_ids and old_id not in referenced_sim_ids:
                db.delete(old_row)

    if quizzes_path.exists():
        quizzes_data = json.loads(quizzes_path.read_text(encoding="utf-8"))
        existing_quizzes = {row.id: row for row in db.query(QuizQuestion).all()}
        for item in quizzes_data:
            existing = existing_quizzes.get(item["id"])
            if existing is None:
                db.add(QuizQuestion(**item))
            else:
                for key, value in item.items():
                    if key != "id":
                        setattr(existing, key, value)

    db.commit()


def init_db(target_engine=None) -> None:
    """Create database tables and populate seed content."""
    import app.models  # noqa: F401 - ensures all ORM models are registered on Base.metadata

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)
    _migrate_sqlite_columns(active_engine)

    session_factory = sessionmaker(autocommit=False, autoflush=False, bind=active_engine, future=True)
    with session_factory() as db:
        seed_initial_data(db)
