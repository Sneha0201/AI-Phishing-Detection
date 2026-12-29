import os

from flask import Flask, render_template, request, redirect, url_for, flash
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user
)

from url_detector import analyze_url
from email_detector import analyze_email
from virustotal import scan_url_with_virustotal, get_virustotal_report

from database import (
    create_table,
    save_scan,
    get_dashboard_stats,
    register_user,
    verify_user,
    get_connection
)

app = Flask(__name__)

app.config["SECRET_KEY"] = os.getenv(
    "SECRET_KEY",
    "development-secret-change-before-deployment"
)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

# User class
class User(UserMixin):

    def __init__(self, user_data):
        self.id = str(user_data["id"])
        self.username = user_data["username"]
        self.email = user_data["email"]

# Load logged-in user
@login_manager.user_loader
def load_user(user_id):

    conn = get_connection()

    user_data = conn.execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    conn.close()

    if user_data:
        return User(user_data)

    return None

# Registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.", "danger")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")

        else:
            success = register_user(username, email, password)

            if success:
                flash("Registration successful. Please log in.", "success")
                return redirect(url_for("login"))

            flash("Username or email already exists.", "danger")

    return render_template("register.html")

# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("home"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user_data = verify_user(email, password)

        if user_data:
            user = User(user_data)
            login_user(user)
            flash("Login successful!", "success")
            return redirect(url_for("home"))

        flash("Invalid email or password.", "danger")

    return render_template("login.html")

# Logout
@app.route("/logout")
@login_required
def logout():

    logout_user()
    flash("You have been logged out.", "success")

    return redirect(url_for("login"))

# Home and phishing scanners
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

            if url:
                url_result = analyze_url(url)
                save_scan("URL", url, url_result)

                submission = scan_url_with_virustotal(url)

                if submission["success"]:
                    vt_result = get_virustotal_report(
                        submission["analysis_id"]
                    )
                else:
                    vt_result = submission

        elif scan_type == "email":

            email_text = request.form.get("email_text", "").strip()

            if email_text:
                email_result = analyze_email(email_text)
                save_scan("Email", email_text, email_result)

    return render_template(
        "index.html",
        url_result=url_result,
        email_result=email_result,
        vt_result=vt_result
    )

# Scan history
@app.route("/history")
@login_required
def scan_history():

    conn = get_connection()

    scans = conn.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template("history.html", scans=scans)

# Security dashboard
@app.route("/dashboard")
@login_required
def dashboard():

    stats = get_dashboard_stats()

    return render_template("dashboard.html", stats=stats)

if __name__ == "__main__":

    create_table()
    app.run(debug=True)