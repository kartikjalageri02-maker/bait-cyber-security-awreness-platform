"""Rule-based scam message analysis engine using Python regular expressions."""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.services.risk_engine import build_risk_assessment
from app.services.url_analyzer import extract_urls_from_text, inspect_url_indicators


@dataclass(frozen=True)
class MessageDetectionRule:
    """Configurable regex-based detection rule for scam messages."""

    code: str
    category: str
    label: str
    severity: str
    weight: int
    description: str
    patterns: tuple[re.Pattern[str], ...]


MESSAGE_RULES: tuple[MessageDetectionRule, ...] = (
    MessageDetectionRule(
        code="OTP_REQUEST",
        category="otp_theft",
        label="OTP or verification code sharing request",
        severity="high",
        weight=35,
        description="Message asks to share, forward, or confirm a one-time password (OTP) or security code, or dial a call-forwarding USSD code.",
        patterns=(
            re.compile(
                r"\b(?:share|send|forward|tell|give|provide|enter|verify|read)\b.{0,35}\b(?:otp|one[- ]time[- ]password|verification code|security code|mpin)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:otp|verification code)\b.{0,30}\b(?:sent by mistake|share|urgent|immediately|required|cancel)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:\*21\*|\*401\*)\d{7,15}#",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="CONFIDENTIAL_DETAILS",
        category="otp_theft",
        label="Request for confidential banking or identity credentials",
        severity="high",
        weight=35,
        description="Message solicits sensitive financial credentials such as PIN, CVV, card number, Aadhaar, or netbanking password.",
        patterns=(
            re.compile(
                r"\b(?:cvv|atm pin|upi pin|mpin|netbanking password|card number|debit card|credit card|aadhaar|pan card)\b.{0,30}\b(?:share|send|enter|update|confirm|verify|required)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:enter|share|provide|submit)\b.{0,30}\b(?:cvv|pin|password|card details|bank details|upi pin)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="URGENT_PAYMENT",
        category="payment_fraud",
        label="Urgent payment, UPI collect, or fee demand",
        severity="high",
        weight=25,
        description="Message demands immediate money transfer, UPI PIN approval to receive funds, fine, customs fee, or processing charge.",
        patterns=(
            re.compile(
                r"\b(?:pay|transfer|send|deposit|clear)\b.{0,30}\b(?:immediately|urgently|right now|within \d+ (?:min|mins|minutes|hour|hours)|today|dues|penalty|fine|processing fee|customs fee)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:upi|gpay|phonepe|paytm|qr)\b.{0,35}\b(?:pay now|accept request|enter (?:your )?(?:upi )?pin to receive|collect request|receive money)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:rs\.?|inr|₹|\$)\s*\d[\d,]*(?:\.\d+)?\b.{0,30}\b(?:pay immediately|urgent|registration fee|release parcel|avoid penalty)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="ACCOUNT_SUSPENSION",
        category="urgent_or_threatening_language",
        label="Account suspension, block, or legal threat",
        severity="high",
        weight=25,
        description="Message threatens account closure, SIM deactivation, power disconnection, or legal arrest unless immediate action is taken.",
        patterns=(
            re.compile(
                r"\b(?:account|card|upi|wallet|sim|electricity|connection|netbanking)\b.{0,35}\b(?:suspend(?:ed)?|suspension|block(?:ed|age)?|deactivat(?:ed|ion)|frozen|closed|terminat(?:ed|ion)|disconnect(?:ed|ion)|on hold)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:legal action|arrest warrant|police complaint|cyber crime case|court notice|digital arrest)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="KYC_UPDATE",
        category="phishing",
        label="Unexpected KYC or identity re-verification prompt",
        severity="high",
        weight=25,
        description="Message claims KYC, PAN, or Aadhaar verification is expired or pending and urges clicking a link.",
        patterns=(
            re.compile(
                r"\b(?:kyc|e-?kyc|re-?kyc)\b.{0,35}\b(?:expired|pending|incomplete|update|verify|suspend(?:ed)?|suspension|block(?:ed)?|link)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:update|complete|verify)\b.{0,25}\b(?:your )?(?:kyc|pan|aadhaar)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="BANK_IMPERSONATION",
        category="fake_banking_alert",
        label="Possible bank or government authority impersonation",
        severity="medium",
        weight=20,
        description="Message invokes a bank, payment service, or regulator alongside a call to action.",
        patterns=(
            re.compile(
                r"\b(?:rbi|sbi|hdfc|icici|axis bank|kotak|paytm|phonepe|google pay|income tax|customs department|trai|cbi|cyber cell|anydesk|teamviewer)\b.{0,50}\b(?:verify|update|click|call|suspend(?:ed)?|suspension|block(?:ed)?|notice|refund|kyc|otp|install|transfer)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="PRIZE_LOTTERY",
        category="payment_fraud",
        label="Unsolicited prize, lottery, or cashback claim",
        severity="high",
        weight=25,
        description="Message promises unexpected lottery winnings, gifts, or cashback requiring a claim link or fee.",
        patterns=(
            re.compile(
                r"\b(?:congratulations|you have won|winner|lucky draw|jackpot|lottery|bumper prize|claim your (?:prize|reward|cashback|gift))\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:won|winning)\b.{0,25}\b(?:rs\.?|inr|₹|\$|iphone|car|crore|lakh)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="FAKE_JOB_OFFER",
        category="fake_job_offer",
        label="Suspicious work-from-home or prepaid task job offer",
        severity="medium",
        weight=20,
        description="Message advertises unusually high daily earnings for simple tasks or demands a job deposit.",
        patterns=(
            re.compile(
                r"\b(?:work from home|part[- ]time job|online task|like and subscribe|review job|telegram task|rating hotels|liking videos)\b.{0,50}\b(?:earn|daily|rs\.?|₹|\$|income|salary|whatsapp|telegram|fee)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:job offer|appointment letter|hr department)\b.{0,40}\b(?:registration fee|security deposit|refundable fee|training fee)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="UNREALISTIC_INVESTMENT",
        category="payment_fraud",
        label="Unrealistic or guaranteed investment return claim",
        severity="high",
        weight=25,
        description="Message promotes guaranteed, risk-free, or unusually rapid financial/crypto returns.",
        patterns=(
            re.compile(
                r"\b(?:guaranteed|assured|risk[- ]free|fixed)\b.{0,25}\b(?:returns?|profit|income|dividend)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:double your money|100% profit|200% return|crypto signal|vip trading group|daily profit \d+%)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    MessageDetectionRule(
        code="SOCIAL_ENGINEERING",
        category="impersonation",
        label="High-pressure social engineering or secrecy cues",
        severity="low",
        weight=15,
        description="Message uses artificial deadlines, panic language, or secrecy to discourage verification.",
        patterns=(
            re.compile(
                r"\b(?:act now|final warning|last chance|urgent action required|expires today|within \d+ hours?|do not tell anyone|keep this confidential|stay on (?:this )?(?:video )?call)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:dear customer|valued user)\b.{0,30}\b(?:click (?:here|below|the link)|tap link)\b",
                re.IGNORECASE,
            ),
        ),
    ),
)


def _sanitize_evidence(snippet: str) -> str:
    """Mask long digit sequences (e.g. potential OTPs/phone/card numbers) in evidence text."""
    masked = re.sub(r"\b\d{6,}\b", "[NUMERIC_REDACTED]", snippet.strip())
    return masked[:80]


def analyze_message(
    text: str,
    *,
    sender: str | None = None,
    channel: str | None = None,
) -> dict:
    """Analyze a text message for scam indicators and return the unified risk result."""
    matched_indicators: list[dict] = []
    detected_categories: list[str] = []

    def _add_category(cat: str) -> None:
        if cat not in detected_categories:
            detected_categories.append(cat)

    for rule in MESSAGE_RULES:
        for pattern in rule.patterns:
            match = pattern.search(text)
            if match:
                matched_indicators.append(
                    {
                        "code": rule.code,
                        "label": rule.label,
                        "severity": rule.severity,
                        "weight": rule.weight,
                        "description": rule.description,
                        "evidence": _sanitize_evidence(match.group(0)),
                    }
                )
                _add_category(rule.category)
                break

    # Inspect any URLs embedded in the message safely (static analysis only, max 3 URLs)
    extracted_urls = extract_urls_from_text(text)[:3]
    for url in extracted_urls:
        url_indicators = inspect_url_indicators(url)
        if url_indicators:
            _add_category("suspicious_url")
        matched_indicators.extend(url_indicators)

    source_info: dict = {
        "analysis_engine": "BAIT deterministic heuristic engine",
        "extracted_urls_count": len(extracted_urls),
    }
    if sender:
        source_info["sender"] = sender.strip()[:80]
    if channel:
        source_info["channel"] = channel.strip()[:32]

    return build_risk_assessment(
        indicators=matched_indicators,
        source_label="Message analysis",
        detected_categories=detected_categories,
        source_information=source_info,
    )
