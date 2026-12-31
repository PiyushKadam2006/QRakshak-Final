"""Simulated live logins must go through the real detection."""
import pytest

from evaluation import SAMPLES
from incident import investigate
from incident_db import list_incidents, save_report
from live_login import UNKNOWN_DEVICE, USUAL_DEVICE, make_history, make_login

RAW = (SAMPLES / "02_qr_in_pdf.eml").read_bytes()


def run(minutes, city, device, raw=RAW, user="asha@demo.example", when="2026-12-29T04:30:00Z", mfa=1):
    return investigate(raw, make_history(user, when), [make_login(user, when, minutes, city, device, mfa)])


@pytest.mark.parametrize("minutes, city, device, incidents", [
    (15, "Frankfurt", UNKNOWN_DEVICE, 1),
    (15, "Pune", USUAL_DEVICE, 0),
    (15, "Pune", UNKNOWN_DEVICE, 0),
    (15, "Frankfurt", USUAL_DEVICE, 0),
    (73 * 60, "Frankfurt", UNKNOWN_DEVICE, 0),
])
def test_live_login_decision(minutes, city, device, incidents):
    assert len(run(minutes, city, device)["incidents"]) == incidents


def test_works_for_any_user_and_date():
    raw = RAW.replace(b"Asha@demo.example", b"judge@demo.example").replace(b"29 Dec 2026", b"05 Mar 2026")
    report = run(15, "Frankfurt", UNKNOWN_DEVICE, raw, "judge@demo.example", "2026-03-05T04:30:00Z")
    assert report["email"]["timestamp"] == "2026-03-05T04:30:00Z" and len(report["incidents"]) == 1


def test_safe_email_with_attack_login_makes_no_incident():
    assert run(15, "Frankfurt", UNKNOWN_DEVICE, (SAMPLES / "10_safe_qr.eml").read_bytes())["incidents"] == []


def test_new_check_replaces_old_incident(tmp_path):
    db = tmp_path / "test.db"
    save_report(run(15, "Frankfurt", UNKNOWN_DEVICE), db)
    save_report(run(15, "Pune", USUAL_DEVICE), db)
    assert list_incidents(db) == {}
