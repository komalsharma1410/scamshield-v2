import json
import os
import random
import shutil
import smtplib
import time
from datetime import datetime
from email.message import EmailMessage

import pytesseract
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from PIL import Image
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from detector import predict_message

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-in-production")

REPORTS_FILE = "reports.json"
USERS_FILE = "users.json"
UPLOAD_FOLDER = "uploads"
BUILDER_KEY = os.environ.get("BUILDER_KEY", "builder123")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

tesseract_bin = shutil.which("tesseract") or r"C:\Program Files\Tesseract-OCR\tesseract.exe"
if os.path.exists(tesseract_bin):
    pytesseract.pytesseract.tesseract_cmd = tesseract_bin

DEMO_SCAM_NUMBERS = {"1234567890", "911234567890", "0000000000", "9999999999"}
DEMO_SCAM_LINKS = {
    "https://abracadabragiligili.chu",
    "http://abracadabragiligili.chu",
    "abracadabragiligili.chu",
}
RISKY_APP_KEYWORDS = [
    ".apk", "apk", "mod", "crack", "hack", "free", "kyc", "refund",
    "anydesk", "teamviewer", "quicksupport", "rustdesk", "remote",
    "loan", "cashback", "bonus", "update", "verify", "bank",
]


def load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def load_users():
    users = load_json(USERS_FILE, {})
    if isinstance(users, dict) and "demo" in users:
        users.pop("demo", None)
        save_json(USERS_FILE, users)
    return users if isinstance(users, dict) else {}


def get_current_user_record():
    user_key = session.get("user")
    if not user_key:
        return None, None
    users = load_users()
    record = users.get(user_key)
    if isinstance(record, dict):
        return user_key, record
    return None, None


def get_current_user():
    user_key, record = get_current_user_record()
    if not user_key:
        return None
    return record.get("display_name") or user_key


def save_report(sender, details, username, reporter_email="", report_type="message"):
    reports = load_json(REPORTS_FILE, [])
    reports.insert(0, {
        "type": report_type,
        "sender": sender,
        "details": details,
        "reported_by": username,
        "reporter_email": reporter_email,
        "time": datetime.now().strftime("%d %b %Y, %I:%M %p"),
    })
    save_json(REPORTS_FILE, reports)


def send_otp_email(to_email: str, otp: str) -> None:
    gmail_user = os.environ.get("GMAIL_USER", "")
    gmail_pass = os.environ.get("GMAIL_APP_PASSWORD", "")
    if not gmail_user or not gmail_pass:
        raise RuntimeError("GMAIL_USER and GMAIL_APP_PASSWORD environment variables are required.")

    msg = EmailMessage()
    msg["Subject"] = "ScamShield — Gmail OTP Verification"
    msg["From"] = gmail_user
    msg["To"] = to_email
    msg.set_content(f"Your ScamShield OTP is: {otp}\nIt expires in 5 minutes.")

    with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
        server.login(gmail_user, gmail_pass)
        server.send_message(msg)


@app.route("/")
def home():
    return render_template("index.html", current_user=get_current_user())


@app.route("/check", methods=["POST"])
def check():
    data = request.get_json(silent=True) or {}
    return jsonify(predict_message(data.get("text", "")))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    error = ""
    info = ""
    step = "request_otp"

    if request.method == "POST":
        action = request.form.get("action", "send_otp")
        users = load_users()

        if action == "send_otp":
            raw_username = " ".join(request.form.get("username", "").split())
            username_key = raw_username.lower()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")

            if not raw_username or not email or not password:
                error = "Username, Gmail address, and password are required."
            elif not email.endswith("@gmail.com"):
                error = "Please enter a valid @gmail.com address."
            elif username_key in users:
                error = "Username already exists. Pick a unique username."
            elif any(isinstance(u, dict) and u.get("email") == email for u in users.values()):
                error = "This Gmail address is already registered."
            else:
                otp = f"{random.randint(100000, 999999)}"
                session["pending_signup"] = {
                    "username_key": username_key,
                    "display_name": raw_username,
                    "email": email,
                    "password_hash": generate_password_hash(password),
                    "otp": otp,
                    "expires_at": time.time() + 300,
                    "attempts": 0,
                }
                try:
                    send_otp_email(email, otp)
                    step = "verify_otp"
                    info = f"OTP sent to {email}. Enter it below to complete sign up."
                except Exception:
                    error = "Failed to send OTP. Verify GMAIL_USER and GMAIL_APP_PASSWORD."

        elif action == "verify_otp":
            step = "verify_otp"
            pending = session.get("pending_signup")
            entered_otp = request.form.get("otp", "").strip()

            if not pending:
                error = "Sign-up session expired. Start again."
                step = "request_otp"
            elif time.time() > pending["expires_at"]:
                session.pop("pending_signup", None)
                error = "OTP expired. Request a new OTP."
                step = "request_otp"
            elif pending["attempts"] >= 5:
                session.pop("pending_signup", None)
                error = "Too many invalid OTP attempts. Start again."
                step = "request_otp"
            elif entered_otp != pending["otp"]:
                pending["attempts"] += 1
                session["pending_signup"] = pending
                error = "Invalid OTP. Please try again."
            else:
                users = load_users()
                if pending["username_key"] in users:
                    error = "Username was just taken. Choose another username."
                    step = "request_otp"
                else:
                    users[pending["username_key"]] = {
                        "email": pending["email"],
                        "email_verified": True,
                        "password_hash": pending["password_hash"],
                        "display_name": pending["display_name"],
                    }
                    save_json(USERS_FILE, users)
                    session.pop("pending_signup", None)
                    session["user"] = pending["username_key"]
                    session["display_name"] = pending["display_name"]
                    session["email"] = pending["email"]
                    return redirect(url_for("report"))

    return render_template("signup.html", error=error, info=info, step=step, current_user=get_current_user())


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        raw_username = " ".join(request.form.get("username", "").split())
        username_key = raw_username.lower()
        password = request.form.get("password", "")
        users = load_users()
        record = users.get(username_key)

        if isinstance(record, dict) and "password_hash" in record and check_password_hash(record["password_hash"], password):
            session["user"] = username_key
            session["display_name"] = record.get("display_name") or raw_username
            session["email"] = record.get("email", "")
            return redirect(url_for("report"))
        error = "Invalid username or password."

    return render_template("login.html", error=error, current_user=get_current_user())


@app.route("/logout")
def logout():
    session.pop("user", None)
    session.pop("display_name", None)
    session.pop("email", None)
    return redirect(url_for("login"))


@app.route("/scan-screenshot", methods=["GET", "POST"])
def scan_screenshot():
    extracted_text = ""
    msg_result = None
    phone_findings = []
    error = ""

    if request.method == "POST":
        file = request.files.get("screenshot")
        if not file or not file.filename:
            error = "Please upload a screenshot."
        else:
            ext = os.path.splitext(secure_filename(file.filename))[1].lower()
            if ext not in {".png", ".jpg", ".jpeg", ".webp"}:
                error = "Unsupported image format. Use PNG, JPG, JPEG, or WEBP."
            else:
                temp_path = os.path.join(UPLOAD_FOLDER, f"scan_{int(time.time() * 1000)}{ext}")
                file.save(temp_path)
                try:
                    img = Image.open(temp_path).convert("RGB")
                    extracted_text = pytesseract.image_to_string(img).strip()
                finally:
                    if os.path.exists(temp_path):
                        os.remove(temp_path)

                if not extracted_text:
                    error = "No readable text or phone numbers found in the screenshot."
                else:
                    msg_result = predict_message(extracted_text)
                    for digits in msg_result["phones"]:
                        flagged = digits in DEMO_SCAM_NUMBERS or len(digits) < 10
                        phone_findings.append({
                            "number": digits,
                            "is_scam": flagged,
                            "reason": "Flagged test/suspicious number" if flagged else "Format looks valid; verify sender",
                        })

    return render_template(
        "scan_screenshot.html",
        error=error,
        extracted_text=extracted_text,
        msg_result=msg_result,
        phone_findings=phone_findings,
        current_user=get_current_user(),
    )


@app.route("/check-number", methods=["GET", "POST"])
def check_number():
    phone = ""
    result = ""
    is_scam_num = False
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        digits = "".join(ch for ch in phone if ch.isdigit())
        if digits in DEMO_SCAM_NUMBERS:
            is_scam_num = True
            result = "SCAM ALERT: Flagged test/suspicious number."
        elif len(digits) < 10:
            is_scam_num = True
            result = "Suspicious Number: Fewer than 10 digits detected."
        else:
            result = f"Number format looks valid ({len(digits)} digits)."
    return render_template("check_number.html", phone=phone, result=result, is_scam_num=is_scam_num, current_user=get_current_user())


@app.route("/scan", methods=["GET", "POST"])
def scan():
    url = ""
    status = ""
    detail = ""
    is_risky = False
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        lower_url = url.lower()
        suspicious_words = ["login", "verify", "kyc", "free", "bonus", "prize", "bit.ly", "tinyurl", "abracadabragiligili", ".chu", ".apk"]
        if lower_url in DEMO_SCAM_LINKS or not lower_url.startswith("https://") or any(w in lower_url for w in suspicious_words):
            is_risky = True
            status = "SCAM / PHISHING LINK ALERT"
            detail = "High-risk or spoofed link pattern detected."
        else:
            status = "Basic Check Passed"
            detail = "Link uses HTTPS with no obvious keyword flags."
    return render_template("scan.html", url=url, status=status, detail=detail, is_risky=is_risky, current_user=get_current_user())


@app.route("/scan-app", methods=["GET", "POST"])
def scan_app():
    app_name = ""
    status = ""
    detail = ""
    flags = []
    is_risky = False
    if request.method == "POST":
        app_name = request.form.get("app_name", "").strip()
        lower_app = app_name.lower()
        if any(k in lower_app for k in RISKY_APP_KEYWORDS):
            is_risky = True
            status = "MALICIOUS / HIGH-RISK APP WARNING"
            detail = "Avoid sideloading or granting Accessibility/SMS permissions."
            flags.append("Risky keyword or APK indicator detected.")
        else:
            status = "No Obvious Keyword Flags"
            detail = "Verify developer and permissions in the official store."
    return render_template("scan_app.html", app_name=app_name, status=status, detail=detail, flags=flags, is_risky=is_risky, current_user=get_current_user())


@app.route("/report", methods=["GET", "POST"])
def report():
    user_key, record = get_current_user_record()
    if not user_key or not record:
        return redirect(url_for("login"))

    current_user = record.get("display_name") or user_key
    reporter_email = record.get("email") or session.get("email") or ""

    submitted = False
    error = ""
    if request.method == "POST":
        report_type = request.form.get("report_type", "message").strip()
        sender = request.form.get("sender", "").strip()
        details = request.form.get("details", "").strip()
        if not reporter_email:
            error = "No verified Gmail found on your account. Please sign up again with Gmail OTP."
        elif sender and details:
            save_report(sender, details, current_user, reporter_email=reporter_email, report_type=report_type)
            submitted = True
        else:
            error = "Please enter both the target (number/sender/link/app) and details."

    is_builder = request.args.get("key") == BUILDER_KEY
    reports = load_json(REPORTS_FILE, []) if is_builder else []
    return render_template(
        "report.html",
        submitted=submitted,
        error=error,
        reports=reports,
        is_builder=is_builder,
        current_user=current_user,
        reporter_email=reporter_email,
    )


@app.route("/builder")
def builder():
    is_builder = request.args.get("key") == BUILDER_KEY
    reports = load_json(REPORTS_FILE, []) if is_builder else []
    return render_template("report.html", submitted=False, error="", reports=reports, is_builder=is_builder, current_user=get_current_user(), reporter_email=session.get("email", ""))


@app.route("/safety")
def safety():
    return render_template("safety.html", current_user=get_current_user())


if __name__ == "__main__":
    app.run(debug=True)