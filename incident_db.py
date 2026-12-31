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
    """Save each incident once. The same email uploaded again is not saved twice."""
    with closing(connect(path)) as db, db:
        for incident in report["incidents"]:
            db.execute("INSERT OR IGNORE INTO incidents VALUES (?, ?, ?, ?)",
                       (incident["incident_id"], incident["user_id"], report["email"]["timestamp"],
                        json.dumps(report)))


def list_incidents(path=None):
    with closing(connect(path)) as db:
        rows = db.execute("SELECT incident_id, report FROM incidents ORDER BY rowid DESC").fetchall()
    return {incident_id: json.loads(report) for incident_id, report in rows}
