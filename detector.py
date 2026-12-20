import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "scam_model.joblib"

_MODEL = None
_MODEL_LOADED = False


def _load_model():
    global _MODEL, _MODEL_LOADED
    if _MODEL_LOADED:
        return _MODEL
    _MODEL_LOADED = True
    if not MODEL_PATH.exists():
        return None
    try:
        import joblib  # type: ignore

        _MODEL = joblib.load(MODEL_PATH)
    except Exception:
        _MODEL = None
    return _MODEL


def extract_phones(text: str) -> list[str]:
    if not text:
        return []
    matches = re.findall(r"(?:\+?\d[\d\s\-]{8,14}\d)", text)
    phones: list[str] = []
    for raw in matches:
        normalized = re.sub(r"[^\d+]", "", raw)
        digits = re.sub(r"\D", "", normalized)
        if len(digits) >= 10 and normalized not in phones:
            phones.append(normalized)
    return phones


def extract_urls(text: str) -> list[str]:
    if not text:
        return []
    pattern = r"(?:https?://|www\.)[^\s<>\"']+"
    matches = re.findall(pattern, text, flags=re.IGNORECASE)
    urls: list[str] = []
    for u in matches:
        cleaned = u.rstrip(".,);!?]")
        if cleaned not in urls:
            urls.append(cleaned)
    return urls


def detect_category(text: str) -> str:
    lowered = (text or "").lower()
    if any(k in lowered for k in ("cbi", "police", "court", "cybercrime", "arrest", "warrant", "fir")):
        return "Digital Arrest / Impersonation"
    if any(k in lowered for k in ("kyc", "account blocked", "bank", "pan", "aadhaar", "upi", "pin", "otp")):
        return "Banking / KYC Phishing"
    if any(k in lowered for k in ("parcel", "courier", "customs", "fedex", "dhl", "delivery")):
        return "Parcel / Delivery Scam"
    if any(k in lowered for k in ("anydesk", "teamviewer", "quicksupport", "apk", "install")):
        return "Malicious App / Remote Access"
    if any(k in lowered for k in ("lottery", "prize", "cashback", "refund", "loan", "job", "part-time")):
        return "Reward / Job / Refund Fraud"
    return "General Message"


def predict_message(text: str) -> dict:
    cleaned = (text or "").strip()
    if not cleaned:
        return {
            "verdict": "No Input",
            "risk_score": 0,
            "category": "General Message",
            "reasons": ["No message text provided."],
            "phones": [],
            "urls": [],
        }

    lowered = cleaned.lower()
    phones = extract_phones(cleaned)
    urls = extract_urls(cleaned)
    category = detect_category(cleaned)

    rules = [
        (r"\b(otp|one[\s-]?time password|pin|cvv)\b", 32, "Requests OTP, PIN, or security code."),
        (r"\b(digital arrest|cbi|police|court|warrant|summons)\b", 42, "Uses law-enforcement or digital arrest intimidation."),
        (r"\b(kyc|suspend|suspended|blocked|freeze|frozen)\b", 28, "Creates urgency around account suspension or KYC."),
        (r"\b(anydesk|teamviewer|quicksupport|\.apk|sideload)\b", 45, "Pushes remote-access tools or sideloaded apps."),
        (r"\b(refund|cashback|lottery|prize|claim now|urgent)\b", 22, "Uses reward or urgency triggers."),
        (r"\b(parcel|customs|undelivered|courier)\b", 24, "Claims a held parcel or customs fee."),
    ]

    score = 8
    reasons: list[str] = []

    for pattern, points, label in rules:
        if re.search(pattern, lowered):
            score += points
            reasons.append(label)

    risky_tlds = (".tk", ".ml", ".ga", ".cf", ".gq", ".chu", ".xyz", ".top", ".click")
    if any(u.lower().endswith(tld) for u in urls for tld in risky_tlds):
        score += 30
        reasons.append("Contains a high-risk or uncommon link domain.")
    elif urls:
        score += 10
        reasons.append("Contains external link(s); verify sender before clicking.")

    if phones:
        reasons.append(f"Detected phone number(s): {', '.join(phones)}.")

    # Optional ML nudge only when a trained model loads cleanly and agrees on high confidence.
    model = _load_model()
    if model is not None:
        try:
            if hasattr(model, "predict_proba"):
                proba = float(model.predict_proba([cleaned])[0][1])
                if proba >= 0.80:
                    score = max(score, int(round(proba * 100)))
            else:
                pred = int(model.predict([cleaned])[0])
                if pred == 1:
                    score = max(score, 70)
        except Exception:
            pass

    # Lower false positives on routine transactional messages without high-risk triggers.
    legit_markers = ("pnr", "irctc", "seat", "coach", "invoice", "receipt", "order #", "scheduled")
    if score < 45 and any(m in lowered for m in legit_markers) and not reasons:
        score = 10

    score = max(0, min(99, score))
    if score >= 60:
        verdict = "Scam Alert"
    elif score >= 35:
        verdict = "Suspicious"
    else:
        verdict = "Looks Safe"

    if not reasons:
        reasons.append("No strong scam indicators detected.")

    return {
        "verdict": verdict,
        "risk_score": score,
        "category": category,
        "reasons": reasons,
        "phones": phones,
        "urls": urls,
    }


def score_risk(text: str) -> dict:
    payload = predict_message(text or "")
    return {
        "verdict": payload.get("verdict", "Analyzed"),
        "risk_score": payload.get("risk_score", 0),
        "category": payload.get("category", "General Message"),
        "reasons": payload.get("reasons", []),
        "phones": payload.get("phones", []),
        "urls": payload.get("urls", []),
    }