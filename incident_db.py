"""SQLite storage for incidents. The file qrakshak.db is created automatically."""
import json
import sqlite3
from contextlib import closing
from pathlib import Path

DB = Path(__file__).resolve().parent / "qrakshak.db"


def connect(path=None):
    db = sqlite3.connect(path or DB)
    db.execute("CREATE TABLE IF NOT EXISTS incidents ("
               "incident_id TEXT PRIMARY KEY, user_id TEXT, email_time TEXT, report TEXT)")
    return db


def save_report(report, path=None):
    """Keep one incident per email. Checking the same email again replaces the old result."""
    with closing(connect(path)) as db, db:
        db.execute("DELETE FROM incidents WHERE incident_id = ?", (f"INC-{report['email']['email_id'][6:]}",))
        for incident in report["incidents"]:
            db.execute("INSERT INTO incidents VALUES (?, ?, ?, ?)",
                       (incident["incident_id"], incident["user_id"], report["email"]["timestamp"],
                        json.dumps(report)))


def list_incidents(path=None):
    with closing(connect(path)) as db:
        rows = db.execute("SELECT incident_id, report FROM incidents ORDER BY rowid DESC").fetchall()
    return {incident_id: json.loads(report) for incident_id, report in rows}
