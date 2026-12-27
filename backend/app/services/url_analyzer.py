"""Safe static URL analysis engine (zero network calls, zero DNS lookups)."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qs, unquote, urlparse

from app.services.risk_engine import build_risk_assessment

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "buff.ly",
    "t.ly",
    "s.id",
    "v.gd",
    "bl.ink",
    "lnkd.in",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "top",
    "xyz",
    "click",
    "work",
    "zip",
    "mov",
    "buzz",
    "support",
    "loan",
    "win",
    "club",
    "online",
    "site",
}

IMPERSONATED_BRAND_TOKENS = {
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "rbi",
    "paytm",
    "phonepe",
    "gpay",
    "googlepay",
    "bhim",
    "npci",
    "upi",
    "amazon",
    "flipkart",
    "paypal",
    "microsoft",
    "apple",
    "netflix",
    "whatsapp",
    "uidai",
    "aadhaar",
    "incometax",
    "epfo",
}

OFFICIAL_EXACT_HOSTS = {
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "kotak.com",
    "rbi.org.in",
    "paytm.com",
    "phonepe.com",
    "pay.google.com",
    "npci.org.in",
    "amazon.in",
    "amazon.com",
    "flipkart.com",
    "paypal.com",
    "microsoft.com",
    "apple.com",
    "netflix.com",
    "whatsapp.com",
    "uidai.gov.in",
    "incometax.gov.in",
    "epfindia.gov.in",
}

SUSPICIOUS_URL_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "kyc",
    "update",
    "secure",
    "account",
    "suspend",
    "blocked",
    "unlock",
    "reward",
    "claim",
    "prize",
    "refund",
    "cashback",
    "otp",
    "banking",
    "wallet",
    "password",
    "confirm",
)

DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file"}
EXECUTABLE_EXTENSIONS = (".apk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".vbs", ".ps1")
URL_EXTRACT_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>'\"()]+",
    re.IGNORECASE,
)


def _is_ip_hostname(hostname: str) -> bool:
    """Detect IPv4, IPv6, or decimal/hex obfuscated IP hostnames statically."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass

    # Decimal integer IP (e.g., 2130706433) or hex IP (e.g., 0x7f000001)
    if re.fullmatch(r"\d{8,10}", cleaned) or re.fullmatch(r"0x[0-9a-fA-F]{6,8}", cleaned):
        return True
    return False


def _is_official_host(hostname: str) -> bool:
    """Check if hostname is an exact match or direct subdomain of a known official host."""
    return any(
        hostname == official or hostname.endswith(f".{official}")
        for official in OFFICIAL_EXACT_HOSTS
    )


def inspect_url_indicators(raw_url: str) -> list[dict]:
    """Inspect a URL using strictly local, static parsing and heuristics."""
    cleaned = raw_url.strip()
    indicators: list[dict] = []

    has_explicit_scheme = "://" in cleaned or ":" in cleaned.split("/")[0]
    candidate = cleaned if has_explicit_scheme else f"http://{cleaned}"
    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()

    if scheme in DANGEROUS_SCHEMES:
        indicators.append(
            {
                "code": "DANGEROUS_URL_SCHEME",
                "label": "Dangerous non-web URL scheme",
                "severity": "high",
                "weight": 45,
                "description": f"URL uses the '{scheme}:' scheme, which can execute scripts or access local resources.",
                "evidence": scheme,
            }
        )
        return indicators

    if scheme not in {"http", "https"}:
        indicators.append(
            {
                "code": "UNUSUAL_URL_SCHEME",
                "label": "Unusual URL protocol",
                "severity": "medium",
                "weight": 20,
                "description": f"URL uses non-standard scheme '{scheme}'.",
                "evidence": scheme,
            }
        )

    if scheme == "http" and "://" in cleaned:
        indicators.append(
            {
                "code": "NO_HTTPS",
                "label": "Unencrypted HTTP connection",
                "severity": "medium",
                "weight": 15,
                "description": "URL uses http:// instead of encrypted https://, exposing data in transit.",
                "evidence": "http://",
            }
        )
    elif not has_explicit_scheme:
        indicators.append(
            {
                "code": "NO_HTTPS",
                "label": "Missing explicit HTTPS scheme",
                "severity": "low",
                "weight": 10,
                "description": "URL omitted https://, so encryption cannot be assumed from the link text.",
                "evidence": cleaned[:40],
            }
        )

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        indicators.append(
            {
                "code": "MALFORMED_URL_HOST",
                "label": "Malformed or missing hostname",
                "severity": "high",
                "weight": 30,
                "description": "URL does not contain a valid, clearly identifiable domain name.",
                "evidence": cleaned[:60],
            }
        )
        return indicators

    # Embedded username/password trick like https://sbi.co.in@evil.com
    if parsed.username is not None or "@" in parsed.netloc:
        indicators.append(
            {
                "code": "EXCESSIVE_URL_COMPLEXITY",
                "label": "Embedded '@' credential obfuscation",
                "severity": "high",
                "weight": 30,
                "description": "URL contains '@' in the authority section, a common trick to disguise the real destination host.",
                "evidence": parsed.netloc[:60],
            }
        )

    # Raw IP address hostname
    if _is_ip_hostname(hostname):
        indicators.append(
            {
                "code": "IP_HOSTNAME",
                "label": "IP-address-based hostname",
                "severity": "high",
                "weight": 35,
                "description": "Link points directly to an IP address instead of a verifiable domain name.",
                "evidence": hostname,
            }
        )

    # URL shortener check
    if hostname in URL_SHORTENERS or any(hostname.endswith(f".{s}") for s in URL_SHORTENERS):
        indicators.append(
            {
                "code": "SHORTENED_URL",
                "label": "URL shortening service",
                "severity": "medium",
                "weight": 25,
                "description": "Shortened URL hides the final destination domain until opened.",
                "evidence": hostname,
            }
        )

    # Punycode / IDN / non-ASCII lookalikes
    if "xn--" in hostname or any(ord(ch) > 127 for ch in hostname):
        indicators.append(
            {
                "code": "PUNYCODE_OR_IDN",
                "label": "Punycode or internationalized domain pattern",
                "severity": "high",
                "weight": 25,
                "description": "Domain contains 'xn--' punycode or non-ASCII characters often used in homograph lookalike attacks.",
                "evidence": hostname,
            }
        )

    labels = [lbl for lbl in hostname.split(".") if lbl]
    tld = labels[-1] if labels else ""

    if tld in SUSPICIOUS_TLDS:
        indicators.append(
            {
                "code": "SUSPICIOUS_TLD",
                "label": "Frequently abused top-level domain",
                "severity": "medium",
                "weight": 20,
                "description": f"Domain uses '.{tld}', which is commonly seen in disposable or phishing campaigns.",
                "evidence": f".{tld}",
            }
        )

    # Misleading subdomains or brand impersonation outside official domains
    if not _is_official_host(hostname):
        matched_brands = [
            brand for brand in IMPERSONATED_BRAND_TOKENS if brand in hostname
        ]
        if matched_brands:
            indicators.append(
                {
                    "code": "MISLEADING_SUBDOMAIN",
                    "label": "Potential brand impersonation in domain/subdomain",
                    "severity": "high",
                    "weight": 30,
                    "description": (
                        f"Non-official hostname contains trusted brand keyword(s) ({', '.join(matched_brands[:3])}), "
                        "a hallmark of phishing lookalike domains."
                    ),
                    "evidence": hostname,
                }
            )
        elif len(labels) >= 4:
            indicators.append(
                {
                    "code": "MISLEADING_SUBDOMAIN",
                    "label": "Deeply nested subdomain structure",
                    "severity": "medium",
                    "weight": 20,
                    "description": "Domain uses 4 or more subdomain levels, which can obscure the actual root domain.",
                    "evidence": hostname,
                }
            )

    # Unusual hyphen density in domain
    if hostname.count("-") >= 3:
        indicators.append(
            {
                "code": "UNUSUAL_DOMAIN_HYPHENS",
                "label": "Excessive hyphens in domain name",
                "severity": "medium",
                "weight": 15,
                "description": "Domain contains 3 or more hyphens, common in generated phishing domains.",
                "evidence": hostname,
            }
        )

    # Suspicious keywords across host, path, and query
    decoded_target = unquote(f"{hostname}{parsed.path}?{parsed.query}").lower()
    matched_keywords = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in decoded_target]
    if len(matched_keywords) >= 2 or (
        matched_keywords and not _is_official_host(hostname)
    ):
        weight = 20 if len(matched_keywords) >= 2 else 12
        indicators.append(
            {
                "code": "SUSPICIOUS_URL_KEYWORDS",
                "label": "Suspicious phishing/action keywords in URL",
                "severity": "medium" if weight >= 20 else "low",
                "weight": weight,
                "description": "URL includes high-risk credential, KYC, payment, or urgency terms.",
                "evidence": ", ".join(matched_keywords[:4]),
            }
        )

    # Excessive complexity: length, query params, heavy percent encoding
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    percent_count = cleaned.count("%")
    if len(cleaned) > 120 or len(query_params) >= 5 or percent_count >= 5:
        indicators.append(
            {
                "code": "EXCESSIVE_URL_COMPLEXITY",
                "label": "Excessive URL length or parameter obfuscation",
                "severity": "medium",
                "weight": 15,
                "description": "URL is unusually long or heavily parameterized/encoded, making the destination harder to verify.",
                "evidence": f"length={len(cleaned)}, params={len(query_params)}",
            }
        )

    # Executable / mobile payload download indicator
    lower_path = parsed.path.lower()
    if any(lower_path.endswith(ext) for ext in EXECUTABLE_EXTENSIONS):
        indicators.append(
            {
                "code": "SUSPICIOUS_PAYLOAD_EXTENSION",
                "label": "Direct executable or APK download link",
                "severity": "high",
                "weight": 30,
                "description": "URL points directly to an installable or executable file, commonly used in banking malware scams.",
                "evidence": parsed.path.split("/")[-1][:40],
            }
        )

    return indicators


def extract_urls_from_text(text: str) -> list[str]:
    """Extract URL-like substrings from message text for safe static inspection."""
    return [match.group(0).rstrip(".,;!?)") for match in URL_EXTRACT_REGEX.finditer(text)]


def _registered_domain(hostname: str) -> str:
    """Derive a static registered-domain approximation without DNS lookups."""
    if not hostname or _is_ip_hostname(hostname):
        return hostname
    parts = [p for p in hostname.split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "org", "net", "gov", "ac", "edu"}:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname


def extract_url_info(raw_url: str) -> dict:
    """Extract static structural metadata from a URL without making any network requests."""
    cleaned = raw_url.strip()
    has_explicit_scheme = "://" in cleaned or ":" in cleaned.split("/")[0]
    candidate = cleaned if has_explicit_scheme else f"http://{cleaned}"
    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    is_ip = bool(hostname and _is_ip_hostname(hostname))
    reg_domain = _registered_domain(hostname)
    subdomains = "none"
    if hostname and not is_ip and len(hostname) > len(reg_domain) + 1:
        subdomains = hostname[: len(hostname) - len(reg_domain) - 1]
    path = (parsed.path or "/") + (f"?{parsed.query[:40]}" if parsed.query else "")
    return {
        "scheme": parsed.scheme.lower(),
        "host": hostname or "unknown",
        "registered_domain": reg_domain or "unknown",
        "subdomains": subdomains or "none",
        "path": path,
        "length": len(cleaned),
        "uses_https": parsed.scheme.lower() == "https" and "://" in cleaned,
        "is_ip_address": is_ip,
    }


def analyze_url(raw_url: str) -> dict:
    """Run static URL analysis and return the unified BAIT risk assessment structure."""
    indicators = inspect_url_indicators(raw_url)
    assessment = build_risk_assessment(
        indicators=indicators,
        source_label="Static URL inspection",
    )
    assessment["url_info"] = extract_url_info(raw_url)
    return assessment
