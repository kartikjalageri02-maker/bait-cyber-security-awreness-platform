"""Shared rule-based risk assessment engine for BAIT analyzers.

Scoring Rules (initial deterministic heuristic rules, NOT validated guarantees):
- 0–29: Low Risk (still requires caution; absence of matched rules does NOT mean safe)
- 30–69: Suspicious
- 70–100: High Risk

AI/NLP integration is intentionally optional and not active unless an evaluated
model provider is explicitly registered through `OptionalNLPAnalyzer`.
"""

from __future__ import annotations

from typing import Protocol

from app.services.recommendation_engine import get_safety_recommendations

UNCERTAINTY_WARNING = (
    "Rule-based heuristic assessment only. This score is not a guarantee of fraud detection "
    "or safety—novel, personalized, or context-dependent scams may not trigger known rules. "
    "Always verify unexpected requests through official channels."
)


class OptionalNLPAnalyzer(Protocol):
    """Modular extension hook for future evaluated NLP/ML risk signals (unused by default)."""

    def score_text(self, text: str) -> tuple[int, list[dict]]:  # pragma: no cover - interface only
        ...


def categorize_risk(score: int) -> str:
    """Map numeric score (0-100) to BAIT risk category."""
    if score >= 70:
        return "High Risk"
    if score >= 30:
        return "Suspicious"
    return "Low Risk"


def risk_level_from_category(category: str) -> str:
    """Map display risk category to frontend risk_level enum ('low' | 'suspicious' | 'high')."""
    normalized = category.strip().lower()
    if normalized in {"high", "high risk", "critical"}:
        return "high"
    if normalized in {"suspicious", "medium", "moderate"}:
        return "suspicious"
    return "low"


def normalize_indicator_for_client(ind: dict) -> dict:
    """Ensure every indicator includes both backend and frontend field names."""
    label = ind.get("label") or ind.get("title") or "Warning sign"
    description = ind.get("description") or ind.get("detail") or ""
    return {
        **ind,
        "label": label,
        "title": label,
        "description": description,
        "detail": description,
    }


def _compute_confidence(score: int, indicator_count: int) -> tuple[str, float]:
    """Compute heuristic confidence level and score without overstating safety certainty."""
    if indicator_count == 0:
        return "low", 0.35
    if score >= 70 and indicator_count >= 2:
        return "high", round(min(0.95, 0.72 + indicator_count * 0.05), 2)
    if score >= 30:
        return "medium", round(min(0.75, 0.50 + indicator_count * 0.06), 2)
    return "low", round(min(0.55, 0.38 + indicator_count * 0.05), 2)


def build_risk_assessment(
    *,
    indicators: list[dict],
    source_label: str,
    base_score: int | None = None,
    detected_categories: list[str] | None = None,
    source_information: dict | None = None,
) -> dict:
    """Aggregate matched rule indicators into the standardized BAIT risk result format."""
    deduped_indicators: list[dict] = []
    seen_codes: set[str] = set()
    for item in indicators:
        code = item["code"]
        if code not in seen_codes:
            deduped_indicators.append(normalize_indicator_for_client(item))
            seen_codes.add(code)

    raw_score = (
        base_score
        if base_score is not None
        else sum(int(ind.get("weight", 0)) for ind in deduped_indicators)
    )
    bounded_score = max(0, min(100, int(raw_score)))
    risk_category = categorize_risk(bounded_score)
    risk_level = risk_level_from_category(risk_category)
    confidence, confidence_score = _compute_confidence(bounded_score, len(deduped_indicators))

    if deduped_indicators:
        indicator_summaries = "; ".join(
            f"{ind['label']} (+{ind['weight']})" for ind in deduped_indicators
        )
        top_labels = ", ".join(ind["label"].lower() for ind in deduped_indicators[:3])
        simple_explanation = (
            f"This looks {risk_category.lower()} because it shows warning signs of {top_labels}."
        )
        explanation = (
            f"{source_label} scored {bounded_score}/100 ({risk_category}) based on "
            f"{len(deduped_indicators)} rule-based warning indicator(s): {indicator_summaries}. "
            f"{UNCERTAINTY_WARNING}"
        )
    else:
        simple_explanation = (
            "No common scam patterns were detected in this check, but stay cautious if anything feels unexpected."
        )
        explanation = (
            f"{source_label} scored {bounded_score}/100 ({risk_category}) because no known "
            f"scam rules matched the submitted content. Note: Low Risk does NOT mean the content "
            f"is safe or verified—new or subtle scams may bypass static rules. {UNCERTAINTY_WARNING}"
        )

    recommendations = get_safety_recommendations(deduped_indicators, risk_category)
    recommended_action = recommendations[0] if recommendations else (
        "Verify unexpected requests directly through official apps or helpline numbers."
    )

    return {
        "risk_score": bounded_score,
        "risk_category": risk_category,
        "risk_level": risk_level,
        "confidence": confidence,
        "confidence_score": confidence_score,
        "indicators": deduped_indicators,
        "signals": deduped_indicators,
        "suspicious_indicators": deduped_indicators,
        "explanation": explanation,
        "simple_explanation": simple_explanation,
        "recommendations": recommendations,
        "recommended_actions": recommendations,
        "recommended_action": recommended_action,
        "detected_categories": detected_categories or [],
        "source_information": source_information or {"analysis_engine": "BAIT deterministic heuristic engine"},
    }
