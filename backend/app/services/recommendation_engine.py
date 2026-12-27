"""Safety recommendation and personalized learning recommendation services."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from sqlalchemy.orm import Session

from app.models import (
    Lesson,
    LessonProgress,
    QuizAttempt,
    QuizQuestion,
    Simulation,
    SimulationAttempt,
    User,
)

WEAK_CATEGORY_ACCURACY_THRESHOLD = 70.0

ALL_CATEGORIES: tuple[tuple[str, str, str], ...] = (
    ("upi", "UPI Scams", "upi-safety"),
    ("bank", "Fake Bank Messages", "otp-banking"),
    ("phishing-site", "Phishing Websites", "fraudulent-urls"),
    ("fake-job", "Fake Job Offers", "fake-jobs"),
    ("qr", "QR-Code Scams", "upi-safety"),
    ("impersonation", "Impersonation Scams", "social-engineering"),
    ("investment", "Investment Fraud", "safe-browsing"),
)

CATEGORY_NAMES: dict[str, str] = {cid: name for cid, name, _ in ALL_CATEGORIES}
CATEGORY_LESSON_MAP: dict[str, str] = {cid: lesson for cid, _, lesson in ALL_CATEGORIES}

INDICATOR_RECOMMENDATIONS: dict[str, str] = {
    "URGENT_PAYMENT": "Pause before sending money. Legitimate banks, utilities, and government agencies do not demand instant payments under threat.",
    "OTP_REQUEST": "Never share an OTP, PIN, or verification code with anyone—even if they claim to be bank staff, customer support, or a friend.",
    "ACCOUNT_SUSPENSION": "Do not tap links in account-suspension warnings. Open your bank or service app directly or call the official customer care number on your card.",
    "SHORTENED_URL": "Avoid opening shortened links from unknown senders because they conceal the true destination domain.",
    "PRIZE_LOTTERY": "Treat unexpected lottery, prize, or cashback claims as suspicious—you cannot win a legitimate contest you never entered.",
    "KYC_UPDATE": "Complete KYC updates only inside the official app or at a physical branch, never through an SMS or WhatsApp link.",
    "BANK_IMPERSONATION": "Verify bank or authority claims independently through official websites or verified helpline numbers rather than replying to the message.",
    "CONFIDENTIAL_DETAILS": "Never enter card numbers, CVV, ATM PINs, netbanking passwords, or UPI PINs into forms reached from messages.",
    "FAKE_JOB_OFFER": "Legitimate employers do not ask candidates to pay registration fees, security deposits, or recharge tasks to get paid.",
    "UNREALISTIC_INVESTMENT": "Be wary of guaranteed or high daily/weekly returns. Verify any investment advisor or platform with official financial regulators.",
    "SOCIAL_ENGINEERING": "Take time to verify independently—scammers manufacture urgency, fear, or secrecy to stop you from checking with someone you trust.",
    "NO_HTTPS": "Do not submit passwords, OTPs, or payment details on unencrypted http:// pages.",
    "IP_HOSTNAME": "Avoid websites hosted directly on raw IP addresses, as legitimate services almost always use verified domain names.",
    "MISLEADING_SUBDOMAIN": "Read the domain from right to left just before the first single slash—a brand name in a subdomain does not mean the brand owns the site.",
    "PUNYCODE_OR_IDN": "Inspect lookalike or internationalized domains carefully; scammers use similar-looking characters to imitate trusted brands.",
    "SUSPICIOUS_TLD": "Exercise extra caution with unfamiliar or frequently abused top-level domains when entering credentials or payments.",
    "SUSPICIOUS_URL_KEYWORDS": "Verify the exact official domain before logging in or submitting KYC/payment details on pages with urgent action words.",
    "EXCESSIVE_URL_COMPLEXITY": "Be cautious of unusually long or obfuscated links containing '@' symbols, encoded characters, or many tracking parameters.",
    "SUSPICIOUS_PAYLOAD_EXTENSION": "Do not download or install APK or executable files linked from messages or unknown websites.",
    "DANGEROUS_URL_SCHEME": "Never open links using non-web schemes such as javascript:, data:, or file:.",
}

DEFAULT_SAFE_RECOMMENDATIONS: dict[str, list[str]] = {
    "Low Risk": [
        "Even when no known scam pattern is flagged, verify unexpected requests through an official app or website.",
        "Never share OTPs, PINs, or passwords with anyone.",
    ],
    "Suspicious": [
        "Do not click embedded links or reply with personal, banking, or OTP information.",
        "Verify the claim independently using the official app, website, or helpline number.",
    ],
    "High Risk": [
        "Do not click any link, scan any QR code, call any number listed in the message, or transfer money.",
        "Block and report the sender; if you already shared credentials or sent money, contact your bank and national cybercrime helpline immediately.",
    ],
}


def get_safety_recommendations(
    indicators: Iterable[dict],
    risk_category: str,
) -> list[str]:
    """Build deduplicated, actionable safety recommendations for detected warning signs."""
    recommendations: list[str] = []
    seen: set[str] = set()

    for indicator in indicators:
        code = indicator.get("code", "")
        rec = INDICATOR_RECOMMENDATIONS.get(code)
        if rec and rec not in seen:
            recommendations.append(rec)
            seen.add(rec)

    for fallback in DEFAULT_SAFE_RECOMMENDATIONS.get(risk_category, []):
        if fallback not in seen:
            recommendations.append(fallback)
            seen.add(fallback)

    return recommendations[:6]


def compute_category_performance(db: Session, user_id: int) -> list[dict]:
    """Compute per-category simulation and quiz attempts, accuracy, and weakness flags for a user."""
    sim_rows = (
        db.query(Simulation.category, SimulationAttempt.is_correct)
        .join(SimulationAttempt, SimulationAttempt.simulation_id == Simulation.id)
        .filter(SimulationAttempt.user_id == user_id)
        .all()
    )
    quiz_rows = (
        db.query(QuizQuestion.category, QuizAttempt.is_correct)
        .join(QuizAttempt, QuizAttempt.question_id == QuizQuestion.id)
        .filter(QuizAttempt.user_id == user_id)
        .all()
    )

    stats: dict[str, dict[str, int]] = defaultdict(lambda: {"attempts": 0, "correct": 0})
    for category, is_correct in (*sim_rows, *quiz_rows):
        stats[category]["attempts"] += 1
        if is_correct:
            stats[category]["correct"] += 1

    performance: list[dict] = []
    for category, counts in sorted(stats.items()):
        attempts = counts["attempts"]
        correct = counts["correct"]
        accuracy = round((correct / attempts) * 100.0, 2) if attempts else 0.0
        is_weak = attempts > 0 and (correct < attempts) and (accuracy < WEAK_CATEGORY_ACCURACY_THRESHOLD)
        performance.append(
            {
                "category": category,
                "attempts": attempts,
                "correct_attempts": correct,
                "accuracy_percent": accuracy,
                "is_weak": is_weak,
            }
        )

    performance.sort(key=lambda item: (not item["is_weak"], item["accuracy_percent"], item["category"]))
    return performance


def identify_weak_categories(db: Session, user_id: int) -> list[str]:
    """Return scam categories where the user has demonstrated low accuracy."""
    performance = compute_category_performance(db, user_id)
    return [item["category"] for item in performance if item["is_weak"]]


def build_progress_categories(db: Session, user_id: int) -> list[dict]:
    """Return per-category accuracy across all 7 BAIT scam categories for Progress charts."""
    sim_totals: dict[str, int] = defaultdict(int)
    for (category,) in db.query(Simulation.category).all():
        sim_totals[category] += 1

    rows = (
        db.query(Simulation.category, SimulationAttempt.is_correct)
        .join(SimulationAttempt, SimulationAttempt.simulation_id == Simulation.id)
        .filter(SimulationAttempt.user_id == user_id)
        .all()
    )
    user_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"answered": 0, "correct": 0})
    for category, is_correct in rows:
        user_stats[category]["answered"] += 1
        if is_correct:
            user_stats[category]["correct"] += 1

    result: list[dict] = []
    for cat_id, cat_name, _ in ALL_CATEGORIES:
        st = user_stats[cat_id]
        answered = st["answered"]
        accuracy = round((st["correct"] / answered) * 100.0, 1) if answered > 0 else None
        result.append(
            {
                "id": cat_id,
                "name": cat_name,
                "answered": answered,
                "total": sim_totals.get(cat_id, 0),
                "accuracy": accuracy,
            }
        )
    return result


def build_awareness_trend(db: Session, user_id: int, current_score: float) -> list[dict]:
    """Build chronological awareness score points from simulation and lesson activity."""
    attempts = (
        db.query(SimulationAttempt.completed_at, SimulationAttempt.is_correct)
        .filter(SimulationAttempt.user_id == user_id)
        .order_by(SimulationAttempt.completed_at.asc())
        .all()
    )
    lessons_done = (
        db.query(LessonProgress.completed_at)
        .filter(
            LessonProgress.user_id == user_id,
            LessonProgress.completion_status == "completed",
            LessonProgress.completed_at.isnot(None),
        )
        .order_by(LessonProgress.completed_at.asc())
        .all()
    )
    events: list[tuple] = []
    for ts, is_correct in attempts:
        events.append((ts, "sim", bool(is_correct)))
    for (ts,) in lessons_done:
        events.append((ts, "lesson", True))

    if not events:
        return []

    events.sort(key=lambda item: item[0])
    total_lessons = max(1, db.query(Lesson.id).count())
    total_sims = max(1, min(10, db.query(Simulation.id).count()))

    sim_count = 0
    sim_correct = 0
    lesson_count = 0
    points: list[dict] = []

    for idx, (_ts, kind, ok) in enumerate(events, start=1):
        if kind == "sim":
            sim_count += 1
            if ok:
                sim_correct += 1
        else:
            lesson_count += 1

        acc_pts = (sim_correct / sim_count) * 40.0 if sim_count > 0 else 0.0
        cov_pts = min(1.0, sim_correct / total_sims) * 25.0
        les_pts = min(1.0, lesson_count / total_lessons) * 35.0
        score = round(max(0.0, min(100.0, acc_pts + cov_pts + les_pts)), 1)
        points.append({"label": f"#{idx}", "score": score})

    if len(points) > 6:
        step = max(1, len(points) // 5)
        sampled = points[::step][:5]
        sampled.append({"label": "Now", "score": round(current_score, 1)})
        return sampled

    points[-1]["label"] = "Now"
    points[-1]["score"] = round(current_score, 1)
    return points


def recommend_lessons(
    db: Session,
    user: User,
    limit: int = 4,
) -> list[dict]:
    """
    Recommend incomplete lessons prioritized by:
    1. User's weak simulation categories.
    2. User's digital_literacy_level.
    3. Remaining incomplete foundational lessons.
    """
    weak_categories = identify_weak_categories(db, user.id)
    weak_lesson_slugs: dict[str, tuple[int, str]] = {}
    for idx, cat in enumerate(weak_categories):
        slug = CATEGORY_LESSON_MAP.get(cat)
        if slug and slug not in weak_lesson_slugs:
            weak_lesson_slugs[slug] = (idx, CATEGORY_NAMES.get(cat, cat))

    lessons = db.query(Lesson).order_by(Lesson.id.asc()).all()
    progress_rows = (
        db.query(LessonProgress)
        .filter(LessonProgress.user_id == user.id)
        .all()
    )
    progress_map = {row.lesson_id: row for row in progress_rows}

    incomplete: list[tuple[tuple[int, int, int], Lesson, LessonProgress | None, str]] = []
    for lesson in lessons:
        prog = progress_map.get(lesson.id)
        if prog and prog.completion_status == "completed":
            continue

        weak_match = weak_lesson_slugs.get(lesson.slug)
        if weak_match is not None:
            weak_priority, cat_label = weak_match
            is_weak = True
            reason = f"You missed a {cat_label.lower()} scenario"
        elif lesson.category in weak_categories:
            weak_priority = weak_categories.index(lesson.category)
            is_weak = True
            cat_label = CATEGORY_NAMES.get(lesson.category, lesson.category)
            reason = f"You missed a {cat_label.lower()} scenario"
        else:
            weak_priority = 999
            is_weak = False
            reason = (
                f"Matches your {user.digital_literacy_level} level"
                if lesson.difficulty == user.digital_literacy_level
                else "Not started yet"
            )

        level_mismatch = 0 if lesson.difficulty == user.digital_literacy_level else 1
        priority_key = (0 if is_weak else 1, weak_priority, level_mismatch)
        incomplete.append((priority_key, lesson, prog, reason))

    incomplete.sort(key=lambda item: (item[0], item[1].id))

    recommended: list[dict] = []
    for _, lesson, prog, reason in incomplete[:limit]:
        recommended.append(
            {
                "id": lesson.slug,
                "numeric_id": lesson.id,
                "slug": lesson.slug,
                "title": lesson.title,
                "category": lesson.category,
                "description": lesson.description,
                "difficulty": lesson.difficulty,
                "completion_status": prog.completion_status if prog else "not_started",
                "completed_at": prog.completed_at if prog else None,
                "is_recommended": True,
                "reason": reason,
            }
        )
    return recommended
