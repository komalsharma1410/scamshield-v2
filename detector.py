import re

PHONE_REGEX = re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){9,13}\d")
URL_REGEX = re.compile(r"https?://\S+|www\.\S+", re.IGNORECASE)

HIGH_RISK_PATTERNS = [
    (r"\b(digital arrest|cbi|narcotics|supreme court warrant|money laundering)\b", "Digital Arrest Scam", 0.95),
    (r"\b(anydesk|teamviewer|quicksupport|rustdesk|mod\s*apk|cracked\s*apk|\.apk\b)\b", "Malicious App / APK Scam", 0.92),
    (r"\b(share|send|tell)\s+(your\s+)?(otp|pin|cvv|mpin)\b", "Phishing / Financial Scam", 0.92),
]

SCAM_WEIGHTS = [
    (r"\b(urgent|final notice|immediately|suspended|blocked|account will be)\b", 0.25),
    (r"\b(kyc|pan|debit card|lottery|prize|cashback|reward|refund)\b", 0.25),
    (r"\b(click (the )?link|unverified|register with fee|work from home)\b", 0.25),
    (r"\b(police|cyber cell|warrant|parcel|customs)\b", 0.30),
]

SAFE_PATTERNS = [
    r"\bnever share (this )?otp\b",
    r"\bif this was not you\b",
    r"\b(ticket is confirmed|lecture|notes|lab|assignment|deadline|slides|meeting link)\b",
]


def extract_phones(text: str) -> list[str]:
    phones = []
    for match in PHONE_REGEX.findall(text or ""):
        digits = "".join(ch for ch in match if ch.isdigit())
        if 10 <= len(digits) <= 15 and digits not in phones:
            phones.append(digits)
    return phones


def extract_urls(text: str) -> list[str]:
    return URL_REGEX.findall(text or "")


def detect_category(text: str) -> str:
    lower = text.lower()
    if any(k in lower for k in ["digital arrest", "cbi", "police", "narcotics", "warrant", "money laundering", "cyber cell"]):
        return "Digital Arrest Scam"
    if any(k in lower for k in [".apk", "apk", "anydesk", "teamviewer", "remote access", "mod apk", "cracked"]):
        return "Malicious App / APK Scam"
    if any(k in lower for k in ["cvv", "pin", "lottery", "prize", "kyc", "electricity", "refund", "blocked"]):
        return "Phishing / Financial Scam"
    return "General Scam"


def predict_message(text: str) -> dict:
    clean_text = (text or "").strip()
    if not clean_text:
        return {
            "is_scam": False,
            "status": "Empty Message",
            "category": "None",
            "confidence": 0.0,
            "phones": [],
            "urls": [],
        }

    phones = extract_phones(clean_text)
    urls = extract_urls(clean_text)
    lower = clean_text.lower()

    for pattern, category, conf in HIGH_RISK_PATTERNS:
        if re.search(pattern, lower):
            return {
                "is_scam": True,
                "status": f"Scam Alert — {category}",
                "category": category,
                "confidence": round(conf * 100, 1),
                "phones": phones,
                "urls": urls,
            }

    score = sum(weight for pattern, weight in SCAM_WEIGHTS if re.search(pattern, lower))
    safe_hits = sum(1 for pattern in SAFE_PATTERNS if re.search(pattern, lower))
    score = max(0.0, min(1.0, score - 0.25 * safe_hits))

    is_scam = score >= 0.65
    if is_scam:
        category = detect_category(clean_text)
        return {
            "is_scam": True,
            "status": f"Scam Alert — {category}",
            "category": category,
            "confidence": round(min(0.95, max(0.68, score)) * 100, 1),
            "phones": phones,
            "urls": urls,
        }

    return {
        "is_scam": False,
        "status": "Looks Safe",
        "category": "Safe",
        "confidence": round((1.0 - score) * 100, 1),
        "phones": phones,
        "urls": urls,
    }