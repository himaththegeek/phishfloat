import sqlite3
import hashlib
import datetime

DB_PATH = "phish.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analyzed_at TEXT NOT NULL,
            filename TEXT NOT NULL,
            eml_sha256 TEXT NOT NULL,
            sender TEXT,
            recipient TEXT,
            subject TEXT,
            email_date TEXT,
            reply_to TEXT,
            return_path TEXT,
            body_preview TEXT,
            attachments TEXT,
            score INTEGER,
            risk_level TEXT,
            ai_verdict TEXT,
            ai_score INTEGER,
            ai_summary TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_id INTEGER NOT NULL REFERENCES analyses(id),
            check_name TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT
        )
    """)
    conn.commit()
    return conn

def hash_file(path):
    """Saves the hash of the file"""
    with open(path, "rb") as f:
        digest = hashlib.file_digest(f, "sha256")
        sha256 = digest.hexdigest()
    return sha256

def save_analysis(conn, path, data, score, risk_level, ai=None):
    analyzed_at = datetime.datetime.now().isoformat(timespec="seconds")
    body = " ".join(data.get("body_text", "").split())
    body_preview = body[:200]
    attachments = ", ".join(data.get("attachments") or [])

    ai_verdict = ai["verdict"] if ai else None
    ai_score = ai["score"] if ai else None
    ai_summary = ai["summary"] if ai else None

    cur = conn.execute(
        """
        INSERT INTO analyses (analyzed_at, filename, eml_sha256, sender, recipient, subject,
                              email_date, reply_to, return_path, body_preview, attachments,
                              score, risk_level, ai_verdict, ai_score, ai_summary)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            analyzed_at,
            path,
            hash_file(path),
            data.get("from"),
            data.get("to"),
            data.get("subject"),
            data.get("date"),
            data.get("reply_to"),
            data.get("return_path"),
            body_preview,
            attachments,
            score,
            risk_level,
            ai_verdict,
            ai_score,
            ai_summary,
        ),
    )
    conn.commit()
    return cur.lastrowid

def save_finding(conn, analysis_id, check_name, status, detail):
    conn.execute(
            """  
            INSERT INTO findings (analysis_id, check_name, status, detail) VALUES (?, ?, ?, ?)
            """,
           (analysis_id, check_name, status, detail) 
    )
    conn.commit()

def get_history(conn, limit=20):
    """Return the most recent scans, newest first, with a count of warnings for each."""
    rows = conn.execute(
        """
        SELECT a.id, a.analyzed_at, a.filename, a.subject,
               (SELECT COUNT(*) FROM findings f
                WHERE f.analysis_id = a.id AND f.status = 'warn'),
               a.score, a.risk_level, a.ai_verdict
        FROM analyses a
        ORDER BY a.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return rows

def get_report(conn, analysis_id):
    """Return (analysis_row, findings_list) for one scan, or (None, []) if the id doesn't exist."""
    analysis = conn.execute(
        "SELECT id, analyzed_at, filename, eml_sha256, sender, recipient, subject, "
        "email_date, reply_to, return_path, body_preview, attachments, "
        "score, risk_level, ai_verdict, ai_score, ai_summary "
        "FROM analyses WHERE id = ?",
        (analysis_id,),
    ).fetchone()
    if analysis is None:
        return None, []

    findings = conn.execute(
        "SELECT check_name, status, detail FROM findings WHERE analysis_id = ? ORDER BY id",
        (analysis_id,),
    ).fetchall()
    return analysis, findings
