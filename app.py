import hashlib
import html
import json
import os
import random
import re
import secrets
import smtplib
import traceback
from datetime import datetime, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from PIL import Image
import pytesseract

from detector import score_risk

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "uploads"
USERS_FILE = BASE_DIR / "users.json"
REPORTS_FILE = BASE_DIR / "reports.json"

UPLOAD_FOLDER.mkdir(exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB

# Configure Tesseract binary path when present on Windows; fall back to PATH on Linux/Render.
_win_tesseract = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
if os.environ.get("TESSERACT_CMD"):
    pytesseract.pytesseract.tesseract_cmd = os.environ["TESSERACT_CMD"]
elif os.name == "nt" and _win_tesseract.exists():
    pytesseract.pytesseract.tesseract_cmd = str(_win_tesseract)

GMAIL_USER = os.environ.get("GMAIL_USER", "").strip()
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "").replace(" ", "").strip()

SAMPLE_SCAM_NUMBERS = {
    "+919876543210": "Reported for impersonating bank KYC support.",
    "+919900112233": "Reported for fake digital arrest / CBI extortion calls.",
    "+918800554433": "Reported for parcel customs fee phishing.",
}

RISKY_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".chu", ".xyz", ".top", ".click")
SUSPICIOUS_APPS = {
    "anydesk": "Remote-access tool frequently abused in screen-sharing scams.",
    "teamviewer": "Remote-access tool; never install on instructions from callers.",
    "quicksupport": "Remote-support client often used to drain UPI/banking apps.",
    "apk": "Sideloaded APK installers bypass Play Store security checks.",
}


def _now_ts() -> float:
    return datetime.now(timezone.utc).timestamp()


def _load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, type(default)) else default
    except (OSError, json.JSONDecodeError):
        return default


def _save_json(path: Path, data) -> None:
    try:
        with path.open("w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    except OSError:
        pass


def _hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(8)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
    ).hex()
    return f"{salt}${digest}"


def _verify_password(password: str, stored: str) -> bool:
    if "$" not in stored:
        return False
    salt, digest = stored.split("$", 1)
    candidate = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
    ).hex()
    return secrets.compare_digest(candidate, digest)


def _current_user() -> str | None:
    username = session.get("user")
    return username if isinstance(username, str) and username.strip() else None


def _current_user_email() -> str:
    username = _current_user()
    if not username:
        return ""
    users = _load_json(USERS_FILE, {})
    entry = users.get(username, {})
    return entry.get("email", "") if isinstance(entry, dict) else ""


def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not _current_user():
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def send_otp_email(recipient: str, otp: str) -> tuple[bool, str]:
    if not GMAIL_USER or not GMAIL_APP_PASSWORD:
        return False, "Gmail SMTP credentials are not configured on the server."

    msg = EmailMessage()
    msg["Subject"] = "ScamShield Verification OTP"
    msg["From"] = GMAIL_USER
    msg["To"] = recipient
    msg.set_content(
        f"Your ScamShield verification OTP is: {otp}\n\n"
        "This code expires in 10 minutes. If you did not request it, ignore this email."
    )

    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=12) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(GMAIL_USER, GMAIL_APP_PASSWORD)
            server.send_message(msg)
        return True, ""
    except Exception as exc:
        print(f"[OTP ERROR] {type(exc).__name__}: {exc}", flush=True)
        return False, "Failed to send OTP email. Please check Gmail App Password and try again."


def _extract_phones(text: str) -> list[str]:
    matches = re.findall(r"(?:\+?\d[\d\s\-]{8,14}\d)", text)
    cleaned = []
    for m in matches:
        norm = re.sub(r"[^\d+]", "", m)
        if len(re.sub(r"\D", "", norm)) >= 10 and norm not in cleaned:
            cleaned.append(norm)
    return cleaned


@app.context_processor
def inject_globals():
    return {
        "current_user": _current_user(),
        "reporter_email": _current_user_email(),
    }


@app.route("/")
def index():
    return render_template("index.html", active_page="home")


@app.route("/check", methods=["POST"])
def check_text():
    payload = request.get_json(silent=True) or {}
    text = (payload.get("text") or request.form.get("text") or "").strip()
    if not text:
        return jsonify({"error": "Please enter a message to analyze."}), 400
    result = score_risk(text)
    return jsonify(result)


@app.route("/check-number", methods=["GET", "POST"])
def check_number():
    result = None
    query = ""
    if request.method == "POST":
        query = (request.form.get("phone") or "").strip()
        normalized = re.sub(r"[^\d+]", "", query)
        digits = re.sub(r"\D", "", normalized)
        matched_reason = None
        for sample, reason in SAMPLE_SCAM_NUMBERS.items():
            if digits and digits[-10:] in sample:
                matched_reason = reason
                break

        reports = _load_json(REPORTS_FILE, [])
        community_hits = [
            r
            for r in reports
            if isinstance(r, dict)
            and digits
            and digits[-10:] in re.sub(r"\D", "", str(r.get("sender", "")))
        ]

        if matched_reason or community_hits:
            reasons = [matched_reason] if matched_reason else []
            if community_hits:
                reasons.append(f"Found in {len(community_hits)} community report(s).")
            result = {
                "verdict": "Scam Alert",
                "risk_score": 88,
                "reason": " ".join(reasons),
            }
        else:
            result = {
                "verdict": "No Reports Found",
                "risk_score": 15,
                "reason": "No known scam matches in sample or community reports. Still stay cautious with unexpected requests.",
            }

    return render_template(
        "check_number.html",
        active_page="check_number",
        query=query,
        result=result,
        samples=SAMPLE_SCAM_NUMBERS,
    )


@app.route("/scan", methods=["GET", "POST"])
def scan_link():
    result = None
    url_input = ""
    if request.method == "POST":
        url_input = (request.form.get("url") or "").strip()
        lowered = url_input.lower()
        reasons = []
        score = 10

        if any(lowered.endswith(tld) or f"{tld}/" in lowered for tld in RISKY_TLDS):
            reasons.append("Uses a high-risk or uncommon top-level domain.")
            score += 45
        if any(k in lowered for k in ("login", "verify", "kyc", "update", "bank", "refund", "free")):
            reasons.append("Contains credential-harvesting or urgency keywords.")
            score += 25
        if re.search(r"https?://\d+\.\d+\.\d+\.\d+", lowered):
            reasons.append("Uses a raw IP address instead of a domain name.")
            score += 25

        score = min(score, 99)
        result = {
            "verdict": "Suspicious Link" if score >= 50 else "Looks Safe",
            "risk_score": score,
            "reasons": reasons or ["No obvious phishing indicators detected."],
        }

    return render_template("scan.html", active_page="scan", url_input=url_input, result=result)


@app.route("/scan-app", methods=["GET", "POST"])
def scan_app():
    result = None
    app_name = ""
    if request.method == "POST":
        app_name = (request.form.get("app_name") or "").strip()
        lowered = app_name.lower()
        matches = [desc for key, desc in SUSPICIOUS_APPS.items() if key in lowered]
        if matches:
            result = {
                "verdict": "High Risk App",
                "risk_score": 90,
                "reasons": matches,
            }
        else:
            result = {
                "verdict": "No Known Red Flags",
                "risk_score": 20,
                "reasons": [
                    "Verify publisher details and permissions on an official app store before installing."
                ],
            }

    return render_template(
        "scan_app.html", active_page="scan_app", app_name=app_name, result=result
    )


@app.route("/scan-screenshot", methods=["GET", "POST"])
def scan_screenshot():
    result = None
    extracted_text = ""
    phones = []
    error = None

    if request.method == "POST":
        file = request.files.get("screenshot")
        if not file or not file.filename:
            error = "Please select a screenshot image to scan."
        else:
            safe_name = f"{secrets.token_hex(8)}_{Path(file.filename).name}"
            save_path = UPLOAD_FOLDER / safe_name
            try:
                file.save(save_path)
                with Image.open(save_path) as img:
                    extracted_text = pytesseract.image_to_string(img).strip()
                phones = _extract_phones(extracted_text)
                if extracted_text:
                    risk = score_risk(extracted_text)
                    result = {
                        "verdict": risk.get("verdict", "Analyzed"),
                        "risk_score": risk.get("risk_score", 0),
                        "reasons": risk.get("reasons", []),
                    }
                else:
                    error = "Could not read text from the screenshot. Try a clearer or higher-contrast image."
            except Exception as exc:
                print(f"[OCR ERROR] {type(exc).__name__}: {exc}", flush=True)
                error = "Screenshot OCR is unavailable on this server right now."
            finally:
                if save_path.exists():
                    try:
                        save_path.unlink()
                    except OSError:
                        pass

    return render_template(
        "scan_screenshot.html",
        active_page="scan_screenshot",
        result=result,
        extracted_text=extracted_text,
        phones=phones,
        error=error,
    )


@app.route("/signup", methods=["GET", "POST"])
def signup():
    error = None
    info = None
    show_otp = False
    username_val = ""
    email_val = ""

    try:
        if request.method == "POST":
            action = (request.form.get("action") or "send_otp").strip()
            users = _load_json(USERS_FILE, {})
            if not isinstance(users, dict):
                users = {}

            if action == "restart":
                session.pop("pending_signup", None)
                info = "Cleared previous signup attempt."

            elif action == "verify_otp":
                entered_otp = (request.form.get("otp") or "").strip()
                pending = session.get("pending_signup")
                if not isinstance(pending, dict):
                    error = "OTP expired or missing. Enter your details again."
                elif _now_ts() > float(pending.get("expires_at", 0) or 0):
                    session.pop("pending_signup", None)
                    error = "OTP expired. Enter your details again."
                elif not secrets.compare_digest(entered_otp, str(pending.get("otp", ""))):
                    error = "Wrong OTP. Check Gmail and try again."
                    show_otp = True
                    username_val = str(pending.get("username", ""))
                    email_val = str(pending.get("email", ""))
                else:
                    uname = str(pending["username"])
                    users[uname] = {
                        "email": str(pending["email"]),
                        "password_hash": str(pending["password_hash"]),
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    }
                    _save_json(USERS_FILE, users)
                    session.pop("pending_signup", None)
                    session["user"] = uname
                    return redirect(url_for("report"))

            else:
                username_val = (request.form.get("username") or "").strip()
                email_val = (request.form.get("email") or "").strip().lower()
                password = request.form.get("password") or ""

                if not re.fullmatch(r"[A-Za-z0-9_.-]{3,24}", username_val):
                    error = "Username must be 3-24 chars (letters, numbers, _, ., -)."
                elif username_val in users:
                    error = "Username already taken."
                elif not email_val.endswith("@gmail.com"):
                    error = "Enter a valid @gmail.com address."
                elif len(password) < 6:
                    error = "Password must be at least 6 characters."
                else:
                    otp = f"{random.randint(100000, 999999)}"
                    ok, send_err = send_otp_email(email_val, otp)
                    if not ok:
                        error = send_err
                    else:
                        session["pending_signup"] = {
                            "username": username_val,
                            "email": email_val,
                            "password_hash": _hash_password(password),
                            "otp": otp,
                            "expires_at": _now_ts() + 600,
                        }
                        show_otp = True
                        info = f"OTP sent to {email_val}."

        safe_user = html.escape(username_val)
        safe_email = html.escape(email_val)

        alert_html = ""
        if error:
            alert_html = (
                '<div style="background:#3b1118;color:#fecdd3;padding:10px 12px;'
                f'border-radius:8px;margin-bottom:14px;">{html.escape(error)}</div>'
            )
        elif info:
            alert_html = (
                '<div style="background:#0f293a;color:#bae6fd;padding:10px 12px;'
                f'border-radius:8px;margin-bottom:14px;">{html.escape(info)}</div>'
            )

        if show_otp:
            body_html = f"""
              <p style="color:#94a3b8;margin:0 0 14px;">Code sent to <b>{safe_email}</b> for <b>{safe_user}</b>.</p>
              <form method="POST" action="/signup" style="display:grid;gap:12px;">
                <label>6-Digit OTP</label>
                <input name="otp" maxlength="6" required placeholder="123456" style="padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;" />
                <div style="display:flex;gap:10px;">
                  <button type="submit" name="action" value="verify_otp" style="flex:1;padding:11px;border:0;border-radius:8px;background:#22d3ee;color:#04131c;font-weight:700;cursor:pointer;">Verify &amp; Create Account</button>
                  <button type="submit" name="action" value="restart" formnovalidate style="padding:11px 16px;border:1px solid #475569;border-radius:8px;background:transparent;color:#e2e8f0;cursor:pointer;">Restart</button>
                </div>
              </form>
            """
        else:
            body_html = f"""
              <form method="POST" action="/signup" style="display:grid;gap:12px;">
                <label>Username</label>
                <input name="username" value="{safe_user}" required placeholder="Choose a unique username" style="padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;" />
                <label>Gmail Address</label>
                <input name="email" type="email" value="{safe_email}" required placeholder="you@gmail.com" style="padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;" />
                <label>Password</label>
                <input name="password" type="password" minlength="6" required placeholder="At least 6 characters" style="padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;" />
                <button type="submit" name="action" value="send_otp" style="padding:11px;border:0;border-radius:8px;background:#22d3ee;color:#04131c;font-weight:700;cursor:pointer;">Send OTP</button>
              </form>
            """

        return f"""<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign Up — ScamShield</title></head>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#060911;color:#f8fafc;font-family:system-ui,sans-serif;">
  <div style="width:min(440px,92vw);background:#0f172a;border:1px solid #1e293b;border-radius:14px;padding:24px;">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
      <strong>ScamShield</strong>
      <a href="/login" style="color:#38bdf8;text-decoration:none;font-size:14px;">Login</a>
    </div>
    <h1 style="margin:0 0 6px;font-size:24px;">Create Account</h1>
    <p style="color:#94a3b8;margin:0 0 16px;font-size:14px;">Username, Gmail OTP, and password.</p>
    {alert_html}
    {body_html}
  </div>
</body></html>""", 200
    except Exception as exc:
        traceback.print_exc()
        return f"<pre>SIGNUP_ERR: {type(exc).__name__}: {html.escape(str(exc))}</pre>", 500


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        users = _load_json(USERS_FILE, {})
        entry = users.get(username)

        if isinstance(entry, dict) and _verify_password(
            password, entry.get("password_hash", "")
        ):
            session["user"] = username
            next_url = request.args.get("next") or url_for("report")
            if not next_url.startswith("/"):
                next_url = url_for("report")
            return redirect(next_url)
        error = "Invalid username or password."

    return render_template("login.html", active_page="login", error=error)


@app.route("/logout")
def logout():
    session.pop("user", None)
    session.pop("pending_signup", None)
    return redirect(url_for("login"))


@app.route("/report", methods=["GET", "POST"])
@login_required
def report():
    reports = _load_json(REPORTS_FILE, [])
    submitted = False

    if request.method == "POST":
        entry = {
            "type": (request.form.get("type") or "Message / SMS").strip(),
            "sender": (request.form.get("sender") or "").strip(),
            "details": (request.form.get("details") or "").strip(),
            "reported_by": _current_user(),
            "reporter_email": _current_user_email(),
            "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        reports.insert(0, entry)
        _save_json(REPORTS_FILE, reports)
        submitted = True

    return render_template(
        "report.html",
        active_page="report",
        reports=reports,
        submitted=submitted,
    )


@app.route("/safety")
def safety():
    return render_template("safety.html", active_page="safety")


@app.errorhandler(500)
def handle_500(exc):
    print("=== 500 ERROR ===", flush=True)
    traceback.print_exc()
    return f"Server error on this route: {html.escape(str(exc))}", 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=os.environ.get("FLASK_DEBUG") == "1")