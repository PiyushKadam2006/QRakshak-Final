"""Checks saving to SQLite and the 8 labelled matching cases."""
from incident_db import list_incidents, save_report
from evaluation import SAMPLES, run_cases
from incident import investigate, load_demo_logins


def test_same_incident_is_saved_once(tmp_path):
    db = tmp_path / "test.db"
    report = investigate((SAMPLES / "02_qr_in_pdf.eml").read_bytes(), *load_demo_logins())
    save_report(report, db)
    save_report(report, db)
    assert len(list_incidents(db)) == 1


def test_all_labelled_cases_are_correct():
    assert all(row["Correct"] for row in run_cases())
