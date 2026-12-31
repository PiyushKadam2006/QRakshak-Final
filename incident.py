"""Connects the dashboard to the team's backend (integration/) and Module C.

Use:
    from incident import investigate, load_demo_logins
    report = investigate(eml_bytes, *load_demo_logins())
"""
import json
from pathlib import Path

from integration.pipeline import analyze_email
from module_c.correlation import check_correlation
from module_c.login_engine import analyze_login_event
from module_c.timeline import build_incident_timeline

ROOT = Path(__file__).resolve().parent
DEMO_LOGINS = ROOT / "sample_data" / "demo" / "demo_logins.json"


def load_demo_logins(path=DEMO_LOGINS):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data["history"], data["new_logins"]


def check_new_logins(history, new_logins, user_id):
    """Check this user's new logins in time order. Normal ones become part of the history."""
    known, results = list(history), []
    mine = [login for login in new_logins if str(login["user_id"]).lower() == user_id]
    for login in sorted(mine, key=lambda item: item["timestamp"]):
        result = analyze_login_event(login, known)
        results.append(result)
        if result["status"] != "LOGIN ALERT":
            known.append(login)
    return results



def investigate(raw_email, history, new_logins):
    """Input: bytes of a .eml file and the login records. Output: one full report."""
    result = analyze_email(raw_email)
    email = result["email"]
    verdict = {"risk_level": result["risk_level"], "score": result["risk_score"],
               "needs_review": result["review_required"], "reasons": result["indicators"],
               "text": result["text_analysis"]}
    logins = check_new_logins(history, new_logins, result["user_id"])
    # All matching logins for one email become ONE incident.
    matches = []
    for login in logins:
        match = check_correlation(result["email_event"], login)
        if match["confidence_score"] is not None:
            matches.append((login, match))
    incidents = []
    if matches:
        first = matches[0][1]
        incidents.append({
            "incident_id": f"INC-{result['email_id'][6:]}", "type": "Possible account takeover",
            "user_id": result["user_id"], "email_id": result["email_id"],
            "login_ids": [login["login_id"] for login, _ in matches],
            "hours_after_email": first["time_difference_hours"],
            "time_closeness_score": first["confidence_score"]})
    timeline = build_incident_timeline(email_events=[result["email_event"]], login_events=logins)["timeline"]
    return {"email": email, "links": result["url_analyses"], "verdict": verdict, "logins": logins,
            "incidents": incidents, "timeline": timeline}
