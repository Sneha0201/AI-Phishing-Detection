from flask import Flask, render_template, request
from url_detector import analyze_url
from email_detector import analyze_email
from database import create_table, save_scan, get_dashboard_stats
import sqlite3

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():

    url_result = None
    email_result = None

    if request.method == "POST":

        scan_type = request.form.get("scan_type")

        if scan_type == "url":

            url = request.form.get("url", "").strip()

            if url:
                url_result = analyze_url(url)
                save_scan("URL", url, url_result)

        elif scan_type == "email":

            email_text = request.form.get("email_text", "").strip()

            if email_text:
                email_result = analyze_email(email_text)
                save_scan("Email", email_text, email_result)

    return render_template(
        "index.html",
        url_result=url_result,
        email_result=email_result
    )

@app.route('/history')
def scan_history():
    conn = sqlite3.connect('phishing_detection.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
    """)

    scans = cursor.fetchall()
    conn.close()

    return render_template('history.html', scans=scans)

@app.route('/dashboard')
def dashboard():
    stats = get_dashboard_stats()
    return render_template('dashboard.html', stats=stats)

if __name__ == "__main__":
    create_table()
    app.run(debug=True)