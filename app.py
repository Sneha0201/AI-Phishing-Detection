import os
import re
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import (
    Flask, render_template, request,
    redirect, url_for, flash
)
from flask_login import (
    LoginManager, UserMixin, login_user,
    logout_user, login_required, current_user
)
from flask_wtf.csrf import CSRFProtect
from email_validator import validate_email, EmailNotValidError
from url_detector import analyze_url
from email_detector import analyze_email
from virustotal import scan_url_with_virustotal, get_virustotal_report

from database import (
    create_table, save_scan, get_dashboard_stats,
    register_user, verify_user, get_connection
)

load_dotenv()

app = Flask(__name__)

secret_key = os.getenv("SECRET_KEY")
if not secret_key:
    raise RuntimeError("SECRET_KEY is missing from your .env file.")

app.config["SECRET_KEY"] = secret_key
app.config["WTF_CSRF_TIME_LIMIT"] = 3600

csrf = CSRFProtect(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

class User(UserMixin):
    def __init__(self, user_data):
        self.id = str(user_data["id"])
        self.username = user_data["username"]
        self.email = user_data["email"]

@login_manager.user_loader
def load_user(user_id):
    conn = get_connection()
    try:
        user_data = conn.execute(
            "SELECT * FROM users WHERE id = ?",
            (user_id,)
        ).fetchone()
        return User(user_data) if user_data else None
    finally:
        conn.close()

def is_valid_url(value):
    try:
        parsed = urlparse(value)
        return (
            parsed.scheme in ("http", "https")
            and bool(parsed.netloc)
            and not any(char.isspace() for char in value)
        )
    except ValueError:
        return False

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or len(username) > 50:
            flash("Enter a username between 1 and 50 characters.", "danger")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")

        else:
            try:
                valid_email = validate_email(
                    email, check_deliverability=False
                )
                email = valid_email.normalized

                if register_user(username, email, password):
                    flash("Registration successful. Please log in.", "success")
                    return redirect(url_for("login"))

                flash("Username or email already exists.", "danger")

            except EmailNotValidError:
                flash("Enter a valid email address.", "danger")

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user_data = verify_user(email, password)

        if user_data:
            login_user(User(user_data))
            flash("Login successful!", "success")
            return redirect(url_for("home"))

        flash("Invalid email or password.", "danger")

    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))

@app.route("/", methods=["GET", "POST"])
@login_required
def home():
    url_result = None
    email_result = None
    vt_result = None

    if request.method == "POST":
        scan_type = request.form.get("scan_type")

        if scan_type == "url":
            url = request.form.get("url", "").strip()

            if not is_valid_url(url):
                flash("Enter a valid URL starting with http:// or https://.", "danger")
            else:
                url_result = analyze_url(url)
                save_scan("URL", url, url_result)

                try:
                    submission = scan_url_with_virustotal(url)

                    if submission.get("success"):
                        vt_result = get_virustotal_report(
                            submission["analysis_id"]
                        )
                    else:
                        vt_result = submission

                except Exception:
                    app.logger.exception("VirusTotal request failed")
                    vt_result = {
                        "success": False,
                        "message": "VirusTotal service is temporarily unavailable."
                    }

        elif scan_type == "email":
            email_text = request.form.get("email_text", "").strip()

            if not email_text:
                flash("Please enter email content.", "danger")
            elif len(email_text) > 20000:
                flash("Email content must be under 20,000 characters.", "danger")
            else:
                email_result = analyze_email(email_text)
                save_scan("Email", email_text, email_result)

        else:
            flash("Invalid scan request.", "danger")

    return render_template(
        "index.html",
        url_result=url_result,
        email_result=email_result,
        vt_result=vt_result
    )

@app.route("/history")
@login_required
def scan_history():
    conn = get_connection()
    try:
        scans = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()
    finally:
        conn.close()

    return render_template("history.html", scans=scans)

@app.route("/dashboard")
@login_required
def dashboard():
    stats = get_dashboard_stats()
    return render_template("dashboard.html", stats=stats)

if __name__ == "__main__":
    create_table()
    app.run(debug=False)