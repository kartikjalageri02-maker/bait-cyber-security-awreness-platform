"""FastAPI entrypoint for the BAIT Cyber Safety and Digital Fraud Awareness Platform."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.database import SessionLocal, init_db
from app.models import AnalysisHistory, CallerReputationCache, RevokedToken
from app.routers import (
    analyzer,
    android_compat,
    auth,
    dashboard,
    history,
    learning,
    mobile,
    progress,
    simulations,
    users,
)
from app.routers.v1 import v1_router
from app.utils.security import configure_secure_logging, get_settings, utc_now

settings = get_settings()
logger = configure_secure_logging()

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "BAIT" / "frontend"


def prune_expired_records() -> None:
    """Apply privacy-conscious history retention and clean expired tokens and caller cache."""
    cutoff = utc_now() - timedelta(days=settings.history_retention_days)
    caller_cutoff = utc_now() - timedelta(hours=settings.caller_cache_ttl_hours)
    now = utc_now()
    with SessionLocal() as db:
        db.query(AnalysisHistory).filter(AnalysisHistory.created_at < cutoff).delete(
            synchronize_session=False
        )
        db.query(RevokedToken).filter(RevokedToken.expires_at < now).delete(
            synchronize_session=False
        )
        db.query(CallerReputationCache).filter(
            CallerReputationCache.cached_at < caller_cutoff
        ).delete(synchronize_session=False)
        db.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database schema, seed data, ensure upload dir, and prune expired records."""
    Path(settings.upload_dir).mkdir(parents=True, exist_ok=True)
    init_db()
    prune_expired_records()
    logger.info("BAIT backend startup complete (env=%s)", settings.environment)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Production-oriented backend API for BAIT — Cyber Safety and Digital Fraud Awareness Platform "
        "(native Kotlin Android client & web app). Provides JWT authentication, optional X-API-Key "
        "client protection, explainable scam message/URL/screenshot analysis, lawful caller intelligence, "
        "multilingual AI safety assistant, interactive simulations, quizzes, lessons, and privacy controls."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_origin_regex=r"^(https?://(localhost|127\.0\.0\.1)(:\d+)?|null)$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)


@app.middleware("http")
async def security_and_transport_middleware(request: Request, call_next):
    """Enforce HTTPS in production when enabled and attach strict security headers."""
    if settings.enforce_https:
        proto = request.headers.get("x-forwarded-proto", request.url.scheme).lower()
        if proto != "https" and request.url.path != "/health":
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "HTTPS is required for API requests."},
            )

    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if settings.enforce_https or settings.environment.lower() == "production":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
        )
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Prevent internal stack traces or secrets from leaking to API clients."""
    logger.error("Unhandled exception type=%s", type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An unexpected internal error occurred. Please try again later."},
    )


# Native Android / External v1 REST API + Remote.kt + Mobile PWA routes
app.include_router(v1_router)
app.include_router(android_compat.router)
app.include_router(mobile.router)

# Web frontend routes (BAIT/frontend/js/api.js)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(dashboard.router)
app.include_router(analyzer.router)
app.include_router(simulations.router)
app.include_router(learning.router)
app.include_router(progress.router)
app.include_router(history.router)

# /api/* compatibility aliases
app.include_router(auth.router, prefix="/api", include_in_schema=False)
app.include_router(users.router, prefix="/api", include_in_schema=False)
app.include_router(dashboard.router, prefix="/api", include_in_schema=False)
app.include_router(analyzer.router, prefix="/api", include_in_schema=False)
app.include_router(simulations.router, prefix="/api", include_in_schema=False)
app.include_router(learning.router, prefix="/api", include_in_schema=False)
app.include_router(learning.router, prefix="/api/learning", include_in_schema=False)
app.include_router(progress.router, prefix="/api", include_in_schema=False)
app.include_router(history.router, prefix="/api", include_in_schema=False)


@app.get("/health", tags=["Health"], summary="Service health check")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name, "version": settings.app_version}


# Serve the BAIT web frontend static bundle from the same origin when present
if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
