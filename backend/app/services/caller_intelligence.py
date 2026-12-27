"""Lawful and authorized caller intelligence service.

Strictly adheres to anti-fabrication principles:
- Never invents caller names, businesses, spam report counts, or timestamps.
- Queries only configured, authorized external caller reputation providers over HTTPS.
- Caches verified provider responses keyed by SHA-256 phone hash.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy.orm import Session

from app.models import CallerCheckLog, CallerReputationCache
from app.utils.security import (
    configure_secure_logging,
    get_settings,
    hash_identifier,
    mask_phone_number,
    utc_now,
)
from app.utils.validators import validate_phone_number

logger = configure_secure_logging()


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


async def _query_authorized_provider(normalized_phone: str) -> dict | None:
    """
    Query an explicitly configured, lawful external caller reputation API.
    Returns normalized provider data or None if unconfigured/unavailable.
    """
    settings = get_settings()
    provider = settings.caller_intel_provider.strip().lower()
    if provider == "none" or not settings.caller_intel_api_url:
        return None

    headers: dict[str, str] = {"Accept": "application/json"}
    if settings.caller_intel_api_key:
        headers["Authorization"] = f"Bearer {settings.caller_intel_api_key}"
        headers["X-API-Key"] = settings.caller_intel_api_key

    try:
        async with httpx.AsyncClient(timeout=settings.caller_intel_timeout_seconds) as client:
            resp = await client.post(
                settings.caller_intel_api_url,
                json={"phone_number": normalized_phone},
                headers=headers,
            )
        if resp.status_code != 200:
            logger.warning(
                "Authorized caller provider returned non-200 status=%s", resp.status_code
            )
            return None
        payload = resp.json()
        if not isinstance(payload, dict):
            return None

        raw_identity = payload.get("caller_identity")
        is_verified = bool(payload.get("identity_verified") and raw_identity)
        raw_reports = payload.get("spam_reports")
        spam_reports = (
            int(raw_reports)
            if isinstance(raw_reports, int) and not isinstance(raw_reports, bool) and raw_reports >= 0
            else None
        )
        reputation = str(payload.get("reputation_status") or "unknown").strip().lower()
        if reputation not in {"verified_safe", "suspicious", "high_risk_spam", "unknown"}:
            reputation = "unknown"

        return {
            "caller_identity": str(raw_identity).strip()[:160] if is_verified else None,
            "is_identity_verified": is_verified,
            "spam_reports": spam_reports,
            "reputation_status": reputation,
            "scam_category": (
                str(payload["scam_category"]).strip()[:64]
                if payload.get("scam_category")
                else None
            ),
            "data_source": str(
                payload.get("data_source") or f"Authorized provider ({provider})"
            )[:120],
            "source_updated_at": _parse_iso_datetime(payload.get("last_updated")) or utc_now(),
        }
    except (httpx.HTTPError, ValueError):
        logger.warning("Caller intelligence provider request failed.")
        return None


def _recommended_caller_action(reputation_status: str, is_verified: bool) -> str:
    if reputation_status == "high_risk_spam":
        return (
            "This number has high-risk spam reports from the configured reputation source. "
            "Do not answer or share OTPs, PINs, or payment approvals; block and report the number."
        )
    if reputation_status == "suspicious":
        return (
            "Exercise caution. Verify the caller independently through an official helpline number "
            "before taking any financial or account action."
        )
    if reputation_status == "verified_safe" and is_verified:
        return (
            "Caller identity matched the configured source, but never share OTPs, PINs, or CVVs—caller ID can still be spoofed."
        )
    return (
        "Caller identity and spam report counts are unverified. Treat unexpected requests for money, "
        "OTPs, KYC updates, or remote-access apps as suspicious and verify via official numbers."
    )


async def check_caller_reputation(
    *,
    db: Session,
    user_id: int | None,
    raw_phone: str,
    default_country_dial: str = "+91",
) -> dict:
    """
    Check a phone number against cached or authorized external caller intelligence sources.
    Never fabricates caller identities or report counts when no verified source is available.
    """
    normalized_phone, country_hint = validate_phone_number(
        raw_phone, default_country_dial=default_country_dial
    )
    phone_hash = hash_identifier(normalized_phone)
    masked_number = mask_phone_number(normalized_phone)
    settings = get_settings()
    now = utc_now()

    cache_cutoff = now - timedelta(hours=settings.caller_cache_ttl_hours)
    cached = (
        db.query(CallerReputationCache)
        .filter(CallerReputationCache.phone_hash == phone_hash)
        .first()
    )

    if cached is not None and cached.cached_at >= cache_cutoff:
        result = {
            "masked_number": masked_number,
            "country_code": cached.country_code,
            "caller_identity": cached.caller_identity if cached.is_identity_verified else None,
            "identity_verified": cached.is_identity_verified,
            "spam_reports": cached.spam_reports,
            "reputation_status": cached.reputation_status,
            "scam_category": cached.scam_category,
            "data_source": cached.data_source,
            "last_updated": cached.source_updated_at,
            "recommended_action": _recommended_caller_action(
                cached.reputation_status, cached.is_identity_verified
            ),
            "note": (
                "Result served from authorized caller intelligence cache."
                if cached.is_identity_verified or cached.spam_reports is not None
                else "No verified identity or spam count available from authorized sources."
            ),
        }
    else:
        provider_data = await _query_authorized_provider(normalized_phone)
        if provider_data is not None:
            if cached is None:
                cached = CallerReputationCache(
                    phone_hash=phone_hash,
                    country_code=country_hint,
                    **provider_data,
                    cached_at=now,
                )
                db.add(cached)
            else:
                cached.country_code = country_hint
                for k, v in provider_data.items():
                    setattr(cached, k, v)
                cached.cached_at = now
            db.flush()

            result = {
                "masked_number": masked_number,
                "country_code": country_hint,
                "caller_identity": provider_data["caller_identity"],
                "identity_verified": provider_data["is_identity_verified"],
                "spam_reports": provider_data["spam_reports"],
                "reputation_status": provider_data["reputation_status"],
                "scam_category": provider_data["scam_category"],
                "data_source": provider_data["data_source"],
                "last_updated": provider_data["source_updated_at"],
                "recommended_action": _recommended_caller_action(
                    provider_data["reputation_status"],
                    provider_data["is_identity_verified"],
                ),
                "note": "Verified against configured authorized caller intelligence provider.",
            }
        else:
            provider_configured = (
                settings.caller_intel_provider.strip().lower() != "none"
                and bool(settings.caller_intel_api_url)
            )
            source_label = (
                f"Configured provider ({settings.caller_intel_provider}) unavailable"
                if provider_configured
                else "No authorized external caller reputation provider configured"
            )
            result = {
                "masked_number": masked_number,
                "country_code": country_hint,
                "caller_identity": None,
                "identity_verified": False,
                "spam_reports": None,
                "reputation_status": "unknown",
                "scam_category": None,
                "data_source": source_label,
                "last_updated": None,
                "recommended_action": _recommended_caller_action("unknown", False),
                "note": (
                    "BAIT never fabricates caller identities or spam report counts. "
                    "Configure CALLER_INTEL_PROVIDER and CALLER_INTEL_API_URL to query a lawful lookup service."
                ),
            }

    if user_id is not None:
        db.add(
            CallerCheckLog(
                user_id=user_id,
                phone_hash=phone_hash,
                masked_number=masked_number,
                reputation_status=result["reputation_status"],
                data_source=result["data_source"],
                created_at=now,
            )
        )
    db.commit()
    return result
