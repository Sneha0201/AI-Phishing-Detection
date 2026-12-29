from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3

DATABASE_NAME = "phishing_detection.db"

def get_connection():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def create_table():
    conn = get_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            scan_type TEXT NOT NULL,
            content TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            status TEXT NOT NULL,
            reasons TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Add user_id to an older scans table if needed
    columns = conn.execute("PRAGMA table_info(scans)").fetchall()
    if not any(column["name"] == "user_id" for column in columns):
        conn.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER")

    conn.commit()
    conn.close()

def register_user(username, email, password):
    conn = get_connection()
    try:
        password_hash = generate_password_hash(password)
        conn.execute("""
            INSERT INTO users (username, email, password_hash)
            VALUES (?, ?, ?)
        """, (username, email, password_hash))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()

def verify_user(email, password):
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            return user
        return None
    finally:
        conn.close()

def save_scan(scan_type, content, result, user_id):
    conn = get_connection()
    try:
        reasons = "; ".join(result.get("reasons", []))
        conn.execute("""
            INSERT INTO scans
            (user_id, scan_type, content, risk_score, status, reasons)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            user_id, scan_type, content,
            result["score"], result["status"], reasons
        ))
        conn.commit()
    finally:
        conn.close()

def get_all_scans(user_id):
    conn = get_connection()
    try:
        return conn.execute("""
            SELECT * FROM scans
            WHERE user_id = ?
            ORDER BY scanned_at DESC
        """, (user_id,)).fetchall()
    finally:
        conn.close()

def get_dashboard_stats(user_id):
    conn = get_connection()
    try:
        total = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE user_id = ?",
            (user_id,)
        ).fetchone()[0]

        high_risk = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE user_id = ? AND status = 'High Risk'",
            (user_id,)
        ).fetchone()[0]

        suspicious = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE user_id = ? AND status = 'Suspicious'",
            (user_id,)
        ).fetchone()[0]

        low_risk = conn.execute(
            "SELECT COUNT(*) FROM scans WHERE user_id = ? AND status = 'Low Risk'",
            (user_id,)
        ).fetchone()[0]

        return {
            "total": total,
            "high_risk": high_risk,
            "suspicious": suspicious,
            "low_risk": low_risk
        }
    finally:
        conn.close()