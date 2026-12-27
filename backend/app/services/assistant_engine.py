"""Multilingual AI cyber-safety assistant with TTS-ready spoken responses and strict privacy guardrails."""

from __future__ import annotations

import json
import os
import re
import uuid

import httpx
from sqlalchemy.orm import Session

from app.models import AnalysisHistory, AssistantMessage, AssistantSession, User
from app.services.message_analyzer import analyze_message
from app.utils.security import (
    configure_secure_logging,
    get_settings,
    redact_sensitive_text,
    utc_now,
)

logger = configure_secure_logging()

LANGUAGE_NAMES: dict[str, str] = {
    "en": "English",
    "hi": "Hindi",
    "kn": "Kannada",
    "ta": "Tamil",
    "te": "Telugu",
    "bn": "Bengali",
    "mr": "Marathi",
    "gu": "Gujarati",
    "pa": "Punjabi",
    "ml": "Malayalam",
    "or": "Odia",
    "ur": "Urdu",
    "es": "Spanish",
    "fr": "French",
    "de": "German",
    "pt": "Portuguese",
    "ar": "Arabic",
    "zh": "Chinese",
    "ja": "Japanese",
    "ko": "Korean",
    "ru": "Russian",
    "id": "Indonesian",
}

_NEVER_SHARE_REMINDER: dict[str, str] = {
    "en": "Never share your OTP, UPI PIN, ATM PIN, CVV, Aadhaar, or password with anyone—even if they claim to be from a bank or police.",
    "hi": "अपना OTP, UPI PIN, ATM PIN, CVV, आधार या पासवर्ड कभी किसी के साथ साझा न करें—चाहे कोई खुद को बैंक या पुलिस अधिकारी ही क्यों न बताए।",
    "kn": "ನಿಮ್ಮ OTP, UPI PIN, CVV ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಅನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
    "ta": "உங்கள் OTP, UPI PIN, CVV அல்லது கடவுச்சொல்லை யாரிடமும் பகிர வேண்டாம்.",
    "te": "మీ OTP, UPI PIN, CVV లేదా పాస్‌వర్డ్‌ను ఎవరితోనూ పంచుకోవద్దు.",
    "bn": "আপনার OTP, UPI PIN, CVV বা পাসওয়ার্ড কখনো কারও সাথে শেয়ার করবেন না।",
    "mr": "तुमचा OTP, UPI PIN, CVV किंवा पासवर्ड कधीही कोणासोबत शेअर करू नका.",
    "gu": "તમારો OTP, UPI PIN, CVV અથવા પાસવર્ડ ક્યારેય કોઈની સાથે શેર કરશો નહીં.",
    "pa": "ਆਪਣਾ OTP, UPI PIN, CVV ਜਾਂ ਪਾਸਵਰਡ ਕਦੇ ਵੀ ਕਿਸੇ ਨਾਲ ਸਾਂਝਾ ਨਾ ਕਰੋ।",
    "ml": "നിങ്ങളുടെ OTP, UPI PIN, CVV അല്ലെങ്കിൽ പാസ്‌വേഡ് ഒരിക്കലും ആരുമായും പങ്കിടരുത്.",
    "ur": "اپنا OTP، UPI PIN، CVV یا پاس ورڈ کبھی کسی کے ساتھ شیئر نہ کریں۔",
    "es": "Nunca compartas tu OTP, PIN, CVV o contraseña con nadie, aunque digan ser de tu banco o la policía.",
    "fr": "Ne partagez jamais votre code OTP, PIN, CVV ou mot de passe, même avec quelqu'un se disant de votre banque.",
    "de": "Teilen Sie niemals Ihren OTP-Code, Ihre PIN, Ihren CVV-Code oder Ihr Passwort.",
    "pt": "Nunca compartilhe seu OTP, PIN, CVV ou senha com ninguém.",
    "ar": "لا تشارك رمز التحقق OTP أو الرقم السري PIN أو CVV أو كلمة المرور مع أي شخص أبداً.",
    "zh": "切勿与任何人分享您的 OTP 验证码、PIN 码、CVV 或密码。",
    "ja": "OTP、暗証番号、CVV、パスワードは誰にも教えないでください。",
    "ko": "OTP, PIN, CVV 또는 비밀번호를 누구와도 공유하지 마세요.",
    "ru": "Никому не сообщайте свой OTP-код, ПИН-код, CVV или пароль.",
    "id": "Jangan pernah membagikan kode OTP, PIN, CVV, atau kata sandi Anda kepada siapa pun.",
}

_SENSITIVE_SHARE_REGEX = re.compile(
    r"(?:\b(?:my )?(?:otp|pin|cvv|password|aadhaar|card number)\s*(?:is|=|:)?\s*\d{3,}\b|\b\d{12,16}\b)",
    re.IGNORECASE,
)


def _to_spoken_text(text: str) -> str:
    """Convert reply text into clean, natural TTS-ready plain sentences without markdown or raw URLs."""
    cleaned = re.sub(r"https?://\S+", "the suspicious link", text)
    cleaned = re.sub(r"[*_`#>]+", "", cleaned)
    cleaned = re.sub(r"^\s*[-•\d.]+\s+", "", cleaned, flags=re.MULTILINE)
    cleaned = re.sub(r"\s*\n+\s*", " ", cleaned)
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    return cleaned


def _detect_topic(query: str) -> str:
    q = query.lower()
    if any(k in q for k in (
        "lost money", "scammed", "debited", "fraud happened", "cheated", "hacked", "stolen",
        "पैसे कट", "ठगी", "धोखा", "मदद", "1930",
        "ಹಣ ಕಡಿತ", "ಮೋಸ", "ವಂಚನೆ", "ಸಹಾಯ", "ಕಳವು",
    )):
        return "emergency"
    if any(k in q for k in (
        "otp", "cvv", "pin", "call forward", "*21*", "*401*",
        "ओटीपी", "पिन", "पासवर्ड",
        "ಒಟಿಪಿ", "ಪಿನ್", "ಪಾಸ್‌ವರ್ಡ್",
    )):
        return "otp"
    if any(k in q for k in (
        "upi", "collect request", "qr", "gpay", "phonepe", "paytm", "refund",
        "यूपीआई", "क्यूआर", "रिफंड", "कलेक्ट",
        "ಯುಪಿಐ", "ಕ್ಯೂಆರ್", "ರೀಫಂಡ್", "ಕಲೆಕ್ಟ್",
    )):
        return "upi"
    if any(k in q for k in (
        "digital arrest", "police", "customs", "cbi", "trai", "anydesk", "teamviewer", "video call",
        "डिजिटल अरेस्ट", "पुलिस", "कस्टम", "वीडियो कॉल",
        "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್", "ಪೊಲೀಸ್", "ಕಸ್ಟಮ್ಸ್", "ವಿಡಿಯೋ ಕರೆ",
    )):
        return "impersonation"
    if any(k in q for k in (
        "job", "work from home", "task", "telegram", "registration fee", "offer letter",
        "नौकरी", "टास्क", "जॉब",
        "ಕೆಲಸ", "ಉದ್ಯೋಗ", "ಟಾಸ್ಕ್",
    )):
        return "job"
    if any(k in q for k in (
        "invest", "crypto", "trading", "double", "guaranteed return", "stock tip",
        "निवेश", "दोगुना", "ट्रेडिंग",
        "ಹೂಡಿಕೆ", "ದ್ವಿಗುಣ", "ಟ್ರೇಡಿಂಗ್",
    )):
        return "investment"
    if any(k in q for k in (
        "link", "url", "phishing", "kyc", "sms", "domain", "https", "padlock", "whatsapp",
        "लिंक", "केवाईसी", "संदेश", "मैसेज", "फर्जी",
        "ಲಿಂಕ್", "ಕೆವೈಸಿ", "ಸಂದೇಶ", "ನಕಲಿ",
    )):
        return "phishing"
    if any(k in q for k in (
        "password", "2fa", "mfa", "two factor", "wifi", "apk",
        "वाइफाई", "सुरक्षा",
        "ವೈಫೈ", "ಸುರಕ್ಷತೆ",
    )):
        return "hygiene"
    return "general"


_TOPIC_RESPONSES: dict[str, dict[str, dict]] = {
    "emergency": {
        "en": {
            "reply": (
                "If money was taken or you shared sensitive details, act right away:\n"
                "- Call your bank's official helpline (on the back of your card) to freeze your card, UPI, and netbanking.\n"
                "- Report the incident immediately at cybercrime.gov.in or call helpline 1930.\n"
                "- Save screenshots, transaction IDs, UTR numbers, and the sender's details, and block the scammer."
            ),
            "tips": [
                "Call your bank immediately to block cards and UPI.",
                "Dial 1930 or report at cybercrime.gov.in within the golden hour.",
                "Preserve UTR numbers, screenshots, and caller numbers.",
            ],
        },
        "hi": {
            "reply": (
                "यदि पैसे कट गए हैं या आपने गलती से OTP साझा कर दिया है, तो तुरंत ये कदम उठाएं:\n"
                "- अपने बैंक की आधिकारिक हेल्पलाइन (कार्ड के पीछे लिखे नंबर) पर कॉल करके कार्ड और UPI तुरंत ब्लॉक कराएं।\n"
                "- तुरंत राष्ट्रीय साइबर क्राइम हेल्पलाइन 1930 पर कॉल करें या cybercrime.gov.in पर शिकायत दर्ज करें।\n"
                "- ट्रांजैक्शन ID, UTR नंबर और मैसेज के स्क्रीनशॉट सुरक्षित रखें।"
            ),
            "tips": [
                "तुरंत बैंक को कॉल करके कार्ड और UPI बंद कराएं।",
                "1930 हेल्पलाइन पर कॉल करें या cybercrime.gov.in पर रिपोर्ट करें।",
                "UTR नंबर और स्क्रीनशॉट सबूत के तौर पर संभालें।",
            ],
        },
        "kn": {
            "reply": (
                "ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ಅಥವಾ ತಪ್ಪಾಗಿ OTP ಹಂಚಿಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ ಕ್ರಮ ಕೈಗೊಳ್ಳಿ:\n"
                "- ನಿಮ್ಮ ಕಾರ್ಡ್‌ನ ಹಿಂಭಾಗದಲ್ಲಿರುವ ಬ್ಯಾಂಕ್ ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ ಕಾರ್ಡ್ ಮತ್ತು UPI ತಕ್ಷಣ ಬ್ಲಾಕ್ ಮಾಡಿಸಿ.\n"
                "- ತಕ್ಷಣ ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಸಹಾಯವಾಣಿ 1930ಕ್ಕೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ನೀಡಿ.\n"
                "- UTR ಸಂಖ್ಯೆ, ಟ್ರಾನ್ಸಾಕ್ಷನ್ ID ಮತ್ತು ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ಗಳನ್ನು ಸುರಕ್ಷಿತವಾಗಿ ಉಳಿಸಿ."
            ),
            "tips": [
                "ತಕ್ಷಣ ಬ್ಯಾಂಕ್‌ಗೆ ಕರೆ ಮಾಡಿ ಕಾರ್ಡ್ ಮತ್ತು UPI ಬ್ಲಾಕ್ ಮಾಡಿಸಿ.",
                "1930ಕ್ಕೆ ಕರೆ ಮಾಡಿ ಅಥವಾ cybercrime.gov.in ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.",
                "UTR ಸಂಖ್ಯೆ ಮತ್ತು ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ಗಳನ್ನು ಸಾಕ್ಷಿಯಾಗಿ ಉಳಿಸಿ.",
            ],
        },
    },
    "otp": {
        "en": {
            "reply": (
                "An OTP, PIN, or CVV is like the key to your bank vault. Real banks, couriers, and government offices never ask you to read it aloud or send it by text.\n"
                "- If someone says they sent an OTP 'by mistake', they are trying to take over your account.\n"
                "- Never dial call-forwarding codes like *21* or *401*."
            ),
            "tips": [
                "Never read an OTP, PIN, or CVV to any caller.",
                "Read the full OTP SMS to see what payment or login it authorizes.",
                "Never dial USSD codes like *21* or *401* at a stranger's request.",
            ],
        },
        "hi": {
            "reply": (
                "OTP, PIN और CVV आपके बैंक खाते की चाबी हैं। असली बैंक, कूरियर या सरकारी अधिकारी कभी भी आपसे OTP या PIN नहीं मांगते।\n"
                "- यदि कोई कहे कि गलती से आपके नंबर पर OTP चला गया है, तो बिल्कुल न बताएं।\n"
                "- किसी के कहने पर *21* या *401* जैसे कॉल फॉरवर्डिंग कोड डायल न करें।"
            ),
            "tips": [
                "किसी भी कॉलर को OTP, PIN या CVV न बताएं।",
                "OTP मैसेज को पूरा पढ़ें कि वह किस काम के लिए आया है।",
                "*21* या *401* जैसे कोड कभी डायल न करें।",
            ],
        },
        "kn": {
            "reply": (
                "OTP, PIN ಮತ್ತು CVV ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆಯ ಕೀಲಿ ಇದ್ದಂತೆ. ನಿಜವಾದ ಬ್ಯಾಂಕ್, ಕೊರಿಯರ್ ಅಥವಾ ಸರ್ಕಾರಿ ಅಧಿಕಾರಿಗಳು ಎಂದಿಗೂ OTP ಅಥವಾ PIN ಕೇಳುವುದಿಲ್ಲ.\n"
                "- ತಪ್ಪಾಗಿ ನಿಮ್ಮ ಫೋನ್‌ಗೆ OTP ಬಂದಿದೆ ಎಂದು ಯಾರಾದರೂ ಕೇಳಿದರೆ ಎಂದಿಗೂ ಹೇಳಬೇಡಿ.\n"
                "- ಅಪರಿಚಿತರ ಮಾತಿನಂತೆ *21* ಅಥವಾ *401* ನಂತಹ ಕಾಲ್ ಫಾರ್ವರ್ಡಿಂಗ್ ಕೋಡ್‌ಗಳನ್ನು ಡಯಲ್ ಮಾಡಬೇಡಿ."
            ),
            "tips": [
                "ಯಾವುದೇ ಕರೆದಾರರಿಗೆ OTP, PIN ಅಥವಾ CVV ಹೇಳಬೇಡಿ.",
                "OTP ಸಂದೇಶವನ್ನು ಪೂರ್ತಿಯಾಗಿ ಓದಿ ಅದು ಯಾವ ಪಾವತಿಗೆ ಎಂದು ನೋಡಿ.",
                "*21* ಅಥವಾ *401* ಕೋಡ್‌ಗಳನ್ನು ಡಯಲ್ ಮಾಡಬೇಡಿ.",
            ],
        },
    },
    "upi": {
        "en": {
            "reply": (
                "With UPI, you only enter your PIN to send money—receiving money never requires a PIN or scanning a QR code.\n"
                "- A 'collect request' or QR code shared for a 'refund' actually takes money out of your account.\n"
                "- Always check the payee name and verify money arrived inside your official bank app, not from screenshots."
            ),
            "tips": [
                "Never enter your UPI PIN to receive money or refunds.",
                "Decline unexpected UPI collect requests.",
                "Verify incoming payments directly in your official banking app.",
            ],
        },
        "hi": {
            "reply": (
                "UPI में PIN सिर्फ पैसे भेजने के लिए डाला जाता है—पैसे प्राप्त करने के लिए कभी PIN या QR कोड स्कैन करने की जरूरत नहीं होती।\n"
                "- 'रिफंड' के नाम पर आया कलेक्ट रिक्वेस्ट या QR कोड आपके खाते से पैसे काट लेता है।\n"
                "- स्क्रीनशॉट पर भरोसा न करें; हमेशा अपने बैंक ऐप में बैलेंस जांचें।"
            ),
            "tips": [
                "पैसे लेने या रिफंड के लिए कभी UPI PIN न डालें।",
                "अनजान कलेक्ट रिक्वेस्ट को तुरंत अस्वीकार करें।",
                "भुगतान की पुष्टि केवल अपने आधिकारिक बैंक ऐप में करें।",
            ],
        },
        "kn": {
            "reply": (
                "UPI ನಲ್ಲಿ ಹಣ ಕಳುಹಿಸಲು ಮಾತ್ರ PIN ಹಾಕಬೇಕು. ಹಣ ಪಡೆಯಲು ಅಥವಾ ರೀಫಂಡ್‌ಗೆ ಎಂದಿಗೂ PIN ಹಾಕುವುದು ಅಥವಾ QR ಸ್ಕ್ಯಾನ್ ಮಾಡುವುದು ಬೇಕಿಲ್ಲ.\n"
                "- ರೀಫಂಡ್ ಹೆಸರಿನಲ್ಲಿ ಬರುವ ಕಲೆಕ್ಟ್ ರಿಕ್ವೆಸ್ಟ್ ಅಥವಾ QR ಕೋಡ್ ನಿಮ್ಮ ಖಾತೆಯಿಂದ ಹಣ ಕಡಿತಗೊಳಿಸುತ್ತದೆ.\n"
                "- ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ನಂಬಬೇಡಿ; ನಿಮ್ಮ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್‌ನಲ್ಲಿ ಬ್ಯಾಲೆನ್ಸ್ ಪರಿಶೀಲಿಸಿ."
            ),
            "tips": [
                "ಹಣ ಪಡೆಯಲು ಅಥವಾ ರೀಫಂಡ್‌ಗೆ ಎಂದಿಗೂ UPI PIN ಹಾಕಬೇಡಿ.",
                "ಅನಿರೀಕ್ಷಿತ UPI ಕಲೆಕ್ಟ್ ರಿಕ್ವೆಸ್ಟ್ ತಿರಸ್ಕರಿಸಿ.",
                "ನಿಮ್ಮ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್‌ನಲ್ಲಿ ಹಣ ಬಂದಿದೆಯೇ ನೋಡಿ.",
            ],
        },
    },
    "impersonation": {
        "en": {
            "reply": (
                "Calls claiming 'digital arrest', customs parcel seizure, or urgent bank fraud blocks are high-pressure impersonation scams.\n"
                "- Police and regulators never arrest anyone on a video call or ask for money to 'clear' your name.\n"
                "- Never install screen-sharing apps like AnyDesk or TeamViewer. Hang up and verify independently."
            ),
            "tips": [
                "Hang up immediately—'digital arrest' does not exist in law.",
                "Never install remote-access apps like AnyDesk or TeamViewer.",
                "Never transfer money to a 'safe' or 'verification' account.",
            ],
        },
        "hi": {
            "reply": (
                "'डिजिटल अरेस्ट', कस्टम पार्सल या पुलिस के नाम पर वीडियो कॉल करके पैसे मांगना पूरी तरह से फर्जी ठगी है।\n"
                "- कोई भी पुलिस या सरकारी एजेंसी वीडियो कॉल पर गिरफ्तारी नहीं करती और न ही केस हटाने के लिए पैसे मांगती है।\n"
                "- AnyDesk या TeamViewer जैसे स्क्रीन-शेयरिंग ऐप कभी इंस्टॉल न करें।"
            ),
            "tips": [
                "तुरंत कॉल काट दें—'डिजिटल अरेस्ट' जैसा कोई कानून नहीं है।",
                "AnyDesk या TeamViewer जैसे ऐप इंस्टॉल न करें।",
                "जांच के नाम पर किसी भी खाते में पैसे न भेजें।",
            ],
        },
        "kn": {
            "reply": (
                "'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್', ಕಸ್ಟಮ್ಸ್ ಪಾರ್ಸೆಲ್ ಅಥವಾ ಪೊಲೀಸ್ ಹೆಸರಿನಲ್ಲಿ ವಿಡಿಯೋ ಕರೆ ಮಾಡಿ ಹಣ ಕೇಳುವುದು ಸಂಪೂರ್ಣ ಮೋಸವಾಗಿದೆ.\n"
                "- ಯಾವುದೇ ಪೊಲೀಸ್ ಅಥವಾ ಸರ್ಕಾರಿ ಸಂಸ್ಥೆ ವಿಡಿಯೋ ಕರೆಯಲ್ಲಿ ಬಂಧಿಸುವುದಿಲ್ಲ ಮತ್ತು ಪ್ರಕರಣ ಮುಗಿಸಲು ಹಣ ಕೇಳುವುದಿಲ್ಲ.\n"
                "- AnyDesk ಅಥವಾ TeamViewer ನಂತಹ ಸ್ಕ್ರೀನ್-ಶೇರಿಂಗ್ ಆ್ಯಪ್‌ಗಳನ್ನು ಎಂದಿಗೂ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ."
            ),
            "tips": [
                "ತಕ್ಷಣ ಕರೆ ಕಟ್ ಮಾಡಿ; 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಎಂಬ ಕಾನೂನು ಇಲ್ಲ.",
                "AnyDesk ಅಥವಾ TeamViewer ಆ್ಯಪ್‌ಗಳನ್ನು ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.",
                "ಪರಿಶೀಲನೆ ಹೆಸರಿನಲ್ಲಿ ಯಾವುದೇ ಖಾತೆಗೆ ಹಣ ವರ್ಗಾಯಿಸಬೇಡಿ.",
            ],
        },
    },
    "phishing": {
        "en": {
            "reply": (
                "Phishing messages impersonate trusted brands with urgent threats like KYC expiry or blocked accounts to push you into clicking fake links.\n"
                "- Read the web address right to left just before the first single slash to see the real owner.\n"
                "- Even sites with an HTTPS padlock can be scams—always open your official app directly instead of tapping SMS links."
            ),
            "tips": [
                "Do not tap links inside unexpected KYC or bank alerts.",
                "Check the real registered domain before the first single slash.",
                "Open your official bank app directly to verify any alert.",
            ],
        },
        "hi": {
            "reply": (
                "फ़िशिंग मैसेज KYC खत्म होने या खाता बंद होने का डर दिखाकर आपको नकली लिंक पर क्लिक करने के लिए मजबूर करते हैं।\n"
                "- वेबसाइट का असली मालिक जानने के लिए पहले स्लैश (/) से ठीक पहले वाला डोमेन नाम पढ़ें।\n"
                "- HTTPS ताला होने का मतलब यह नहीं कि वेबसाइट असली है—हमेशा बैंक का आधिकारिक ऐप खुद खोलें।"
            ),
            "tips": [
                "KYC या खाता बंद होने वाले SMS लिंक पर क्लिक न करें।",
                "लिंक में असली डोमेन नाम ध्यान से जांचें।",
                "सीधे बैंक के आधिकारिक ऐप से जानकारी की पुष्टि करें।",
            ],
        },
        "kn": {
            "reply": (
                "ಫಿಶಿಂಗ್ ಸಂದೇಶಗಳು KYC ಮುಗಿದಿದೆ ಅಥವಾ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ ಎಂದು ಹೆದರಿಸಿ ನಕಲಿ ಲಿಂಕ್ ಒತ್ತುವಂತೆ ಮಾಡುತ್ತವೆ.\n"
                "- ವೆಬ್ ವಿಳಾಸದ ಮೊದಲ ಸ್ಲ್ಯಾಶ್ (/) ಗಿಂತ ತಕ್ಷಣ ಮುಂಚೆ ಇರುವ ನಿಜವಾದ ಡೊಮೇನ್ ಹೆಸರನ್ನು ಗಮನಿಸಿ.\n"
                "- HTTPS ಲಾಕ್ ಇದ್ದರೂ ಅದು ನಕಲಿ ಸೈಟ್ ಆಗಿರಬಹುದು; ಯಾವಾಗಲೂ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ನೀವೇ ತೆರೆಯಿರಿ."
            ),
            "tips": [
                "ಅನಿರೀಕ್ಷಿತ KYC ಅಥವಾ ಬ್ಯಾಂಕ್ SMS ಲಿಂಕ್ ಒತ್ತಬೇಡಿ.",
                "ಲಿಂಕ್‌ನ ನಿಜವಾದ ಡೊಮೇನ್ ಹೆಸರನ್ನು ಪರಿಶೀಲಿಸಿ.",
                "ನೇರವಾಗಿ ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ತೆರೆದು ಪರಿಶೀಲಿಸಿ.",
            ],
        },
    },
    "job": {
        "en": {
            "reply": (
                "Legitimate employers never ask you to pay a registration fee, laptop deposit, or prepaid task recharge to get paid.\n"
                "- Task scams often pay a small sum first to build trust, then trap larger deposits.\n"
                "- Always verify job openings on the company's official careers website."
            ),
            "tips": [
                "Never pay money to get a job or unlock task earnings.",
                "Be wary of high daily pay for liking videos or rating items.",
                "Verify offers through official company career pages.",
            ],
        },
        "hi": {
            "reply": (
                "कोई भी असली कंपनी नौकरी देने या सैलरी निकालने के लिए आपसे रजिस्ट्रेशन फीस या सिक्योरिटी डिपॉजिट नहीं मांगती।\n"
                "- टास्क स्कैम में पहले छोटे पैसे देकर भरोसा जीता जाता है और फिर बड़ी रकम फंसाई जाती है।\n"
                "- हमेशा कंपनी की आधिकारिक वेबसाइट के करियर पेज से जांच करें।"
            ),
            "tips": [
                "नौकरी पाने या कमाई निकालने के लिए कभी पैसे न दें।",
                "वीडियो लाइक या रेटिंग के बदले भारी कमाई के वादों से बचें।",
                "कंपनी की आधिकारिक वेबसाइट से ऑफर की पुष्टि करें।",
            ],
        },
        "kn": {
            "reply": (
                "ನಿಜವಾದ ಕಂಪನಿಗಳು ಕೆಲಸ ಕೊಡಲು ಅಥವಾ ಸಂಬಳ ಬಿಡುಗಡೆ ಮಾಡಲು ನೋಂದಣಿ ಶುಲ್ಕ ಅಥವಾ ಡೆಪಾಸಿಟ್ ಕೇಳುವುದಿಲ್ಲ.\n"
                "- ಟಾಸ್ಕ್ ಮೋಸದಲ್ಲಿ ಮೊದಲು ಸಣ್ಣ ಹಣ ಕೊಟ್ಟು ನಂಬಿಕೆ ಹುಟ್ಟಿಸಿ ನಂತರ ದೊಡ್ಡ ಹಣ ಕಸಿದುಕೊಳ್ಳುತ್ತಾರೆ.\n"
                "- ಯಾವಾಗಲೂ ಕಂಪನಿಯ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ಉದ್ಯೋಗದ ಸತ್ಯಾಸತ್ಯತೆ ಪರಿಶೀಲಿಸಿ."
            ),
            "tips": [
                "ಕೆಲಸ ಪಡೆಯಲು ಅಥವಾ ಹಣ ತೆಗೆಯಲು ಎಂದಿಗೂ ಶುಲ್ಕ ಪಾವತಿಸಬೇಡಿ.",
                "ವಿಡಿಯೋ ಲೈಕ್ ಅಥವಾ ರೇಟಿಂಗ್‌ಗೆ ದಿನಕ್ಕೆ ಸಾವಿರಾರು ರೂಪಾಯಿ ಭರವಸೆ ನಂಬಬೇಡಿ.",
                "ಕಂಪನಿಯ ಅಧಿಕೃತ ಕರಿಯರ್ ಪುಟದಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.",
            ],
        },
    },
    "investment": {
        "en": {
            "reply": (
                "No legitimate investment can guarantee fixed high returns or double your money quickly.\n"
                "- Avoid Telegram/WhatsApp 'VIP tip' groups and never install trading apps from APK links.\n"
                "- Verify advisors against official financial regulator registries."
            ),
            "tips": [
                "Reject any scheme promising guaranteed or risk-free high returns.",
                "Install financial apps only from official app stores, never APK links.",
                "Verify investment advisors on the official regulator registry.",
            ],
        },
        "hi": {
            "reply": (
                "कोई भी असली निवेश कम समय में पैसे दोगुना करने या तय मुनाफे की गारंटी नहीं दे सकता।\n"
                "- टेलीग्राम या व्हाट्सएप के 'VIP टिप' ग्रुप से बचें और APK लिंक से कोई ट्रेडिंग ऐप डाउनलोड न करें।"
            ),
            "tips": [
                "गारंटीड मुनाफे के किसी भी दावे पर भरोसा न करें।",
                "ऐप्स केवल आधिकारिक Play Store या App Store से डाउनलोड करें।",
                "निवेश सलाहकार की जांच आधिकारिक नियामक वेबसाइट पर करें।",
            ],
        },
        "kn": {
            "reply": (
                "ಯಾವುದೇ ನಿಜವಾದ ಹೂಡಿಕೆ ಕಡಿಮೆ ಸಮಯದಲ್ಲಿ ಹಣ ದ್ವಿಗುಣಗೊಳಿಸುವ ಅಥವಾ ಖಚಿತ ಲಾಭದ ಭರವಸೆ ನೀಡಲು ಸಾಧ್ಯವಿಲ್ಲ.\n"
                "- ಟೆಲಿಗ್ರಾಮ್ ಅಥವಾ ವಾಟ್ಸಾಪ್ 'VIP ಟಿಪ್' ಗುಂಪುಗಳಿಂದ ದೂರವಿರಿ ಮತ್ತು APK ಲಿಂಕ್‌ಗಳಿಂದ ಟ್ರೇಡಿಂಗ್ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಮಾಡಬೇಡಿ."
            ),
            "tips": [
                "ಖಚಿತ ಅಥವಾ ಅಪಾಯರಹಿತ ಹೆಚ್ಚು ಲಾಭದ ಭರವಸೆಗಳನ್ನು ತಿರಸ್ಕರಿಸಿ.",
                "ಆ್ಯಪ್‌ಗಳನ್ನು ಅಧಿಕೃತ Play Store ಅಥವಾ App Store ನಿಂದ ಮಾತ್ರ ಪಡೆಯಿರಿ.",
                "ಹೂಡಿಕೆ ಸಲಹೆಗಾರರು SEBI ನಲ್ಲಿ ನೋಂದಾಯಿತರಾಗಿದ್ದಾರೆಯೇ ಪರಿಶೀಲಿಸಿ.",
            ],
        },
    },
    "hygiene": {
        "en": {
            "reply": (
                "Strong everyday habits stop most scams before they start:\n"
                "- Use unique passwords for every important account and turn on two-factor authentication.\n"
                "- Install apps only from official app stores, and avoid banking on public Wi-Fi."
            ),
            "tips": [
                "Use unique passwords and enable two-factor authentication.",
                "Never install APK files sent over chat apps.",
                "Avoid banking transactions on public Wi-Fi.",
            ],
        },
        "hi": {
            "reply": (
                "कुछ आसान आदतें आपको ज्यादातर साइबर ठगी से बचा सकती हैं:\n"
                "- हर जरूरी खाते के लिए अलग पासवर्ड रखें और टू-फैक्टर ऑथेंटिकेशन चालू करें।\n"
                "- ऐप केवल आधिकारिक स्टोर से डाउनलोड करें और पब्लिक वाई-फाई पर बैंकिंग से बचें।"
            ),
            "tips": [
                "अलग-अलग मजबूत पासवर्ड और 2FA का उपयोग करें।",
                "चैट में आए APK फाइल्स को कभी इंस्टॉल न करें।",
                "पब्लिक Wi-Fi पर बैंकिंग न करें।",
            ],
        },
        "kn": {
            "reply": (
                "ಕೆಲವು ಸರಳ ಅಭ್ಯಾಸಗಳು ಹೆಚ್ಚಿನ ಆನ್‌ಲೈನ್ ಮೋಸಗಳನ್ನು ತಡೆಯುತ್ತವೆ:\n"
                "- ಪ್ರತಿ ಮುಖ್ಯ ಖಾತೆಗೆ ಬೇರೆ ಪಾಸ್‌ವರ್ಡ್ ಬಳಸಿ ಮತ್ತು ಟು-ಫ್ಯಾಕ್ಟರ್ ದೃಢೀಕರಣ ಆನ್ ಮಾಡಿ.\n"
                "- ಅಧಿಕೃತ ಸ್ಟೋರ್‌ಗಳಿಂದ ಮಾತ್ರ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿ ಮತ್ತು ಪಬ್ಲಿಕ್ Wi-Fi ನಲ್ಲಿ ಬ್ಯಾಂಕಿಂಗ್ ತಪ್ಪಿಸಿ."
            ),
            "tips": [
                "ಬೇರೆ ಬೇರೆ ಬಲವಾದ ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು 2FA ಬಳಸಿ.",
                "ಚಾಟ್‌ನಲ್ಲಿ ಬಂದ APK ಫೈಲ್‌ಗಳನ್ನು ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.",
                "ಪಬ್ಲಿಕ್ Wi-Fi ನಲ್ಲಿ ಬ್ಯಾಂಕಿಂಗ್ ಮಾಡಬೇಡಿ.",
            ],
        },
    },
    "general": {
        "en": {
            "reply": (
                "Whenever you receive an unexpected message, link, or call asking you to act urgently, pause and follow the BAIT rule: Before you Act, Investigate & Think.\n"
                "- Ask who sent it, what they want, and what happens if you wait.\n"
                "- Verify independently using the official app or helpline number you look up yourself."
            ),
            "tips": [
                "Pause before clicking links, scanning QR codes, or transferring money.",
                "Verify unexpected claims through official apps or websites.",
                "Never share OTP, PIN, CVV, or passwords with anyone.",
            ],
        },
        "hi": {
            "reply": (
                "जब भी कोई अनजान मैसेज, लिंक या कॉल जल्दबाजी में कदम उठाने को कहे, तो पहले रुकें और जांच करें।\n"
                "- खुद से पूछें: यह किसने भेजा है, वे क्या चाहते हैं, और अगर मैं इंतजार करूं तो क्या होगा?\n"
                "- हमेशा आधिकारिक ऐप या विश्वसनीय हेल्पलाइन नंबर से स्वतंत्र रूप से पुष्टि करें।"
            ),
            "tips": [
                "जल्दबाजी में किसी लिंक पर क्लिक या पैसे ट्रांसफर न करें।",
                "आधिकारिक ऐप या वेबसाइट के जरिए खुद जांच करें।",
                "OTP, PIN, CVV या पासवर्ड कभी साझा न करें।",
            ],
        },
        "kn": {
            "reply": (
                "ಯಾವುದೇ ಅನಿರೀಕ್ಷಿತ ಸಂದೇಶ, ಲಿಂಕ್ ಅಥವಾ ಕರೆ ಅವಸರ ಮಾಡಿಸಿದರೆ ಮೊದಲು ನಿಲ್ಲಿಸಿ ಯೋಚಿಸಿ.\n"
                "- ಇದನ್ನು ಯಾರು ಕಳುಹಿಸಿದ್ದಾರೆ, ಏನು ಬೇಕಾಗಿದೆ, ಮತ್ತು ನಾನು ಕಾದರೆ ಏನಾಗುತ್ತದೆ ಎಂದು ಕೇಳಿಕೊಳ್ಳಿ.\n"
                "- ಯಾವಾಗಲೂ ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ನಿಮಗೆ ತಿಳಿದಿರುವ ಸಹಾಯವಾಣಿ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ."
            ),
            "tips": [
                "ಅವಸರದಲ್ಲಿ ಲಿಂಕ್ ಒತ್ತಬೇಡಿ ಅಥವಾ ಹಣ ಕಳುಹಿಸಬೇಡಿ.",
                "ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.",
                "OTP, PIN, CVV ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಯಾರಿಗೂ ಹೇಳಬೇಡಿ.",
            ],
        },
        "ta": {
            "reply": (
                "அவசரமாக செயல்படச் சொல்லும் எந்தவொரு எதிர்பாராத செய்தி, இணைப்பு அல்லது அழைப்பிலும் முதலில் நிறுத்தி சிந்தியுங்கள்.\n"
                "- அதிகாரப்பூர்வ செயலி அல்லது வங்கி உதவி எண் மூலம் சுயமாக சரிபார்க்கவும்."
            ),
            "tips": [
                "அவசரத்தில் எந்த இணைப்பையும் கிளிக் செய்யாதீர்கள்.",
                "OTP, PIN, CVV அல்லது கடவுச்சொல்லை யாரிடமும் பகிராதீர்கள்.",
            ],
        },
        "te": {
            "reply": (
                "తక్షణమే చర్య తీసుకోవాలని ఒత్తిడి చేసే ఏ అనుమానాస్పద సందేశం, లింక్ లేదా కాల్‌నైనా ముందు ఆపి పరిశీలించండి.\n"
                "- అధికారిక యాప్ లేదా బ్యాంక్ హెల్ప్‌లైన్ ద్వారా మాత్రమే నిర్ధారించుకోండి."
            ),
            "tips": [
                "తొందరపడి లింక్‌లపై క్లిక్ చేయవద్దు లేదా డబ్బు పంపవద్దు.",
                "OTP, PIN, CVV లేదా పాస్‌వర్డ్‌ను ఎవరితోనూ పంచుకోవద్దు.",
            ],
        },
        "bn": {
            "reply": (
                "তাড়াহুড়ো করে কোনো পদক্ষেপ নিতে বললে আগে থামুন এবং যাচাই করুন।\n"
                "- অফিসিয়াল অ্যাপ বা যাচাইকৃত হেল্পলাইনের মাধ্যমে নিজে নিশ্চিত হয়ে নিন।"
            ),
            "tips": [
                "তাড়াহুড়ো করে কোনো লিঙ্কে ক্লিক বা টাকা পাঠাবেন না।",
                "OTP, PIN, CVV বা পাসওয়ার্ড কখনো কারও সাথে শেয়ার করবেন না।",
            ],
        },
        "mr": {
            "reply": (
                "घाईगडबडीत कोणतीही कृती करण्यास सांगणाऱ्या अनोळखी मेसेज, लिंक किंवा कॉलवर आधी थांबा आणि तपासा.\n"
                "- अधिकृत अ‍ॅप किंवा बँक हेल्पलाइनवरून स्वतः खात्री करा."
            ),
            "tips": [
                "घाईत कोणत्याही लिंकवर क्लिक करू नका किंवा पैसे पाठवू नका.",
                "OTP, PIN, CVV किंवा पासवर्ड कोणासोबतही शेअर करू नका.",
            ],
        },
        "es": {
            "reply": (
                "Cuando un mensaje, enlace o llamada inesperada te pida actuar con urgencia, detente e investiga primero.\n"
                "- Verifica siempre usando la app oficial o el número de atención impreso en tu tarjeta."
            ),
            "tips": [
                "No abras enlaces sospechosos ni envíes dinero bajo presión.",
                "Nunca compartas códigos OTP, PIN, CVV ni contraseñas.",
            ],
        },
        "fr": {
            "reply": (
                "Lorsqu'un message, un lien ou un appel inattendu vous presse d'agir vite, arrêtez-vous et vérifiez.\n"
                "- Confirmez toujours via l'application officielle ou le numéro figurant sur votre carte."
            ),
            "tips": [
                "Ne cliquez pas sur des liens inconnus sous la pression.",
                "Ne partagez jamais votre OTP, code PIN, CVV ou mot de passe.",
            ],
        },
        "ar": {
            "reply": (
                "عندما يطلب منك أي رسالة أو رابط أو اتصال غير متوقع التصرف بسرعة، توقف وتحقق أولاً.\n"
                "- تحقق دائماً عبر التطبيق الرسمي أو رقم الدعم المعتمد."
            ),
            "tips": [
                "لا تضغط على الروابط المشبوهة ولا تحول أموالاً تحت الضغط.",
                "لا تشارك رمز OTP أو الرقم السري PIN أو CVV مع أي شخص.",
            ],
        },
    },
}


async def _call_configured_llm(
    *,
    message: str,
    language: str,
    context_summary: str | None,
) -> dict | None:
    """Call a configured OpenAI-compatible LLM (or free public AI when enabled) with safety guardrails."""
    settings = get_settings()

    if settings.llm_api_url and settings.llm_model:
        endpoint = settings.llm_api_url
        api_key = settings.llm_api_key
        model = settings.llm_model
        provider_label = f"llm:{model}"
        use_json_mode = True
    elif settings.enable_free_ai and settings.free_ai_api_url and not os.getenv("PYTEST_CURRENT_TEST"):
        endpoint = settings.free_ai_api_url
        api_key = ""
        model = settings.free_ai_model or "openai"
        provider_label = f"free-ai:{model}"
        use_json_mode = False
    else:
        return None

    lang_name = LANGUAGE_NAMES.get(language, "English")
    system_prompt = (
        f"You are BAIT, a calm, beginner-friendly cyber-safety assistant. Respond ONLY in {lang_name}. "
        "Explain scams in simple plain language and give 2-3 practical safety steps suitable for voice playback. "
        "NEVER ask the user for OTP, PIN, CVV, passwords, Aadhaar, PAN, or bank account numbers."
    )
    if use_json_mode:
        system_prompt += (
            ' Respond strictly as JSON with keys: '
            '{"reply": string, "spoken_response": string (plain sentences for text-to-speech, no markdown or URLs), "tips": [string]}.'
        )

    user_prompt = redact_sensitive_text(message)
    if context_summary:
        user_prompt = f"Submitted message context:\n{context_summary}\n\nUser question:\n{user_prompt}"

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    payload: dict = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.3,
    }
    if use_json_mode:
        payload["response_format"] = {"type": "json_object"}

    timeout_sec = settings.llm_timeout_seconds if use_json_mode else min(settings.llm_timeout_seconds, 8.0)

    try:
        async with httpx.AsyncClient(timeout=timeout_sec) as client:
            resp = await client.post(endpoint, headers=headers, json=payload)
        if resp.status_code != 200:
            logger.warning("LLM provider %s returned status=%s", provider_label, resp.status_code)
            return None
        data = resp.json()
        raw_content = str(data["choices"][0]["message"]["content"] or "").strip()
        if not raw_content:
            return None

        reply = ""
        spoken = ""
        tips: list[str] = []
        if raw_content.startswith("{"):
            try:
                parsed = json.loads(raw_content)
                reply = str(parsed.get("reply") or "").strip()
                spoken = _to_spoken_text(str(parsed.get("spoken_response") or reply))
                tips = [str(t) for t in (parsed.get("tips") or [])][:4]
            except (TypeError, ValueError):
                reply = ""

        if not reply:
            reply = raw_content
            spoken = _to_spoken_text(reply)
            tips = list((_TOPIC_RESPONSES.get("general", {}).get(language) or _TOPIC_RESPONSES["general"]["en"])["tips"])

        return {
            "reply": reply,
            "spoken_response": spoken,
            "tips": tips,
            "provider": provider_label,
        }
    except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError):
        logger.warning("LLM provider call failed; falling back to deterministic assistant.")
        return None


def normalize_language_code(raw_language: str | None) -> str:
    """Normalize BCP-47 tags like 'kn-IN' or 'hi-IN' to two-letter codes."""
    if not raw_language:
        return "en"
    base = raw_language.strip().lower().split("-")[0].split("_")[0]
    return base if base in LANGUAGE_NAMES else "en"


async def answer_stateless_question(
    *,
    question: str,
    language: str | None = None,
    context_message: str | None = None,
    context_result: dict | None = None,
    context_summary: str | None = None,
) -> dict:
    """
    Core assistant generator shared by both /api/v1/assistant/chat and Android's /assistant endpoint.
    """
    lang = normalize_language_code(language)
    sensitive_detected = bool(
        _SENSITIVE_SHARE_REGEX.search(question)
        or (context_message and _SENSITIVE_SHARE_REGEX.search(context_message))
    )
    sanitized_user_msg = redact_sensitive_text(question.strip())

    llm_out = await _call_configured_llm(
        message=sanitized_user_msg,
        language=lang,
        context_summary=context_summary,
    )

    if llm_out is not None:
        reply_text = llm_out["reply"]
        spoken_text = llm_out["spoken_response"]
        tips = llm_out["tips"]
        provider = llm_out["provider"]
    else:
        combined_text = f"{sanitized_user_msg} {context_message or ''}"
        topic = _detect_topic(combined_text)
        topic_bundle = _TOPIC_RESPONSES.get(topic, _TOPIC_RESPONSES["general"])
        localized = topic_bundle.get(lang) or topic_bundle["en"]
        reply_text = localized["reply"]
        tips = list(localized["tips"])
        if context_result is not None:
            score = context_result["risk_score"]
            cat = context_result["risk_category"]
            if lang == "kn":
                kn_cat = "ಹೆಚ್ಚಿನ ಅಪಾಯ" if score >= 70 else ("ಅನುಮಾನಾಸ್ಪದ" if score >= 35 else "ಕಡಿಮೆ ಅಪಾಯ")
                prefix = f"ನಿಮ್ಮ ಸಂದೇಶದ ವಿಶ್ಲೇಷಣೆ ({kn_cat}, ಅಪಾಯದ ಅಂಕ {score}/100): ಈ ಸಂದೇಶದಲ್ಲಿ ವಂಚನೆಯ ಚಿಹ್ನೆಗಳಿವೆಯೇ ಎಂದು ಎಚ್ಚರಿಕೆಯಿಂದ ಪರಿಶೀಲಿಸಿ."
            elif lang == "hi":
                hi_cat = "उच्च जोखिम" if score >= 70 else ("संदिग्ध" if score >= 35 else "कम जोखिम")
                prefix = f"आपके संदेश की जांच ({hi_cat}, जोखिम स्कोर {score}/100): कृपया इस संदेश के लिंक या मांग पर सावधानी से जांच करें।"
            else:
                prefix = (
                    f"Based on your submitted message ({cat}, score {score}/100): "
                    f"{context_result.get('simple_explanation') or context_result.get('explanation', '')}"
                )
            reply_text = f"{prefix}\n\n{reply_text}"
        spoken_text = _to_spoken_text(reply_text)
        provider = "bait-rule-assistant"

    reminder = _NEVER_SHARE_REMINDER.get(lang, _NEVER_SHARE_REMINDER["en"])
    if sensitive_detected:
        warning_prefix = (
            "Please do not share OTPs, PINs, card numbers, or passwords here or with anyone else. "
            if lang == "en"
            else f"{reminder} "
        )
        reply_text = f"{warning_prefix}\n\n{reply_text}"
        spoken_text = _to_spoken_text(f"{warning_prefix} {spoken_text}")

    return {
        "language": lang,
        "sanitized_user_msg": sanitized_user_msg,
        "reply": reply_text,
        "spoken_response": spoken_text,
        "safety_tips": tips,
        "never_share_reminder": reminder,
        "sensitive_info_detected": sensitive_detected,
        "detected_context": context_result,
        "provider": provider,
    }


async def generate_assistant_response(
    *,
    db: Session,
    user: User,
    message: str,
    language: str | None = None,
    session_id: str | None = None,
    context_message: str | None = None,
    analysis_id: int | None = None,
) -> dict:
    """Process a user's cyber-safety question with optional message context and return a TTS-ready answer."""
    lang = normalize_language_code(language or user.preferred_language)

    # Resolve or create session owned by user
    session: AssistantSession | None = None
    if session_id:
        session = (
            db.query(AssistantSession)
            .filter(
                AssistantSession.id == session_id,
                AssistantSession.user_id == user.id,
            )
            .first()
        )
    if session is None:
        session = AssistantSession(
            id=uuid.uuid4().hex,
            user_id=user.id,
            language=lang,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(session)
        db.flush()
    else:
        session.language = lang
        session.updated_at = utc_now()

    context_result: dict | None = None
    context_summary: str | None = None

    if context_message and context_message.strip():
        context_result = analyze_message(context_message.strip())
        context_summary = (
            f"Risk: {context_result['risk_category']} ({context_result['risk_score']}/100). "
            f"Summary: {context_result['simple_explanation']}"
        )
    elif analysis_id is not None:
        hist = (
            db.query(AnalysisHistory)
            .filter(
                AnalysisHistory.id == analysis_id,
                AnalysisHistory.user_id == user.id,
            )
            .first()
        )
        if hist is not None:
            context_summary = (
                f"Prior {hist.analysis_type} analysis: {hist.risk_category} "
                f"({hist.risk_score}/100). {hist.explanation}"
            )
            context_result = {
                "analysis_id": hist.id,
                "risk_category": hist.risk_category,
                "risk_score": hist.risk_score,
                "explanation": hist.explanation,
                "recommended_actions": hist.recommendations,
            }

    core = await answer_stateless_question(
        question=message,
        language=lang,
        context_message=context_message,
        context_result=context_result,
        context_summary=context_summary,
    )

    now = utc_now()
    db.add(
        AssistantMessage(
            session_id=session.id,
            role="user",
            content=core["sanitized_user_msg"],
            referenced_analysis_id=analysis_id,
            created_at=now,
        )
    )
    db.add(
        AssistantMessage(
            session_id=session.id,
            role="assistant",
            content=core["reply"],
            spoken_response=core["spoken_response"],
            referenced_analysis_id=analysis_id,
            created_at=now,
        )
    )
    db.commit()

    return {
        "session_id": session.id,
        "language": core["language"],
        "reply": core["reply"],
        "spoken_response": core["spoken_response"],
        "safety_tips": core["safety_tips"],
        "never_share_reminder": core["never_share_reminder"],
        "sensitive_info_detected": core["sensitive_info_detected"],
        "detected_context": core["detected_context"],
        "provider": core["provider"],
        "created_at": now,
    }
