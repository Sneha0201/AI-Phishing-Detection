from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3

DATABASE_NAME = "phishing_detection.db"


def get_connection():
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def create_table():
    conn = get_connection()

    # Scan history table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_type TEXT NOT NULL,
            content TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            status TEXT NOT NULL,
            reasons TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # User accounts table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()

def save_scan(scan_type, content, result):

    conn = get_connection()

    reasons = "; ".join(result.get("reasons", []))

    conn.execute("""
        INSERT INTO scans
        (scan_type, content, risk_score, status, reasons)
        VALUES (?, ?, ?, ?, ?)
    """, (
        scan_type,
        content,
        result["score"],
        result["status"],
        reasons
    ))

    conn.commit()
    conn.close()


def get_all_scans():

    conn = get_connection()

    scans = conn.execute("""
        SELECT * FROM scans
        ORDER BY scanned_at DESC
    """).fetchall()

    conn.close()

    return scans


def get_dashboard_stats():

    conn = get_connection()

    total = conn.execute(
        "SELECT COUNT(*) FROM scans"
    ).fetchone()[0]

    high_risk = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE status = 'High Risk'"
    ).fetchone()[0]

    suspicious = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE status = 'Suspicious'"
    ).fetchone()[0]

    low_risk = conn.execute(
        "SELECT COUNT(*) FROM scans WHERE status = 'Low Risk'"
    ).fetchone()[0]

    conn.close()

    return {
        "total": total,
        "high_risk": high_risk,
        "suspicious": suspicious,
        "low_risk": low_risk
    }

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

    user = conn.execute("""
        SELECT * FROM users WHERE email = ?
    """, (email,)).fetchone()

    conn.close()

    if user and check_password_hash(user["password_hash"], password):
        return user

    return None