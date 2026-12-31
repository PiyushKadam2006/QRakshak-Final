"""QRakshak dashboard. Run: streamlit run dashboard.py

/          Check email: upload one email and see its risk
/incident  Incident: one timeline joining the email and the login
/results   Results: measured numbers
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import streamlit as st

from incident_db import list_incidents, save_report
from evaluation import run_cases, run_speed
from incident import investigate, load_demo_logins
from live_login import CITIES, UNKNOWN_DEVICE, USUAL_DEVICE, make_history, make_login

ROOT = Path(__file__).resolve().parent
IST = timezone(timedelta(hours=5, minutes=30))
A_SAMPLES, EXTRA = ROOT / "module_a" / "samples", ROOT / "sample_data" / "extra_emails"
SAMPLES = {
    "Phishing email (QR inside a PDF)": A_SAMPLES / "02_qr_in_pdf.eml",
    "Safe email (QR for a book fair)": A_SAMPLES / "10_safe_qr.eml",
    "Scam message with no link": EXTRA / "22_text_only_scam.eml",
    "Hindi phishing email": EXTRA / "20_hindi_phishing.eml",
    "Marathi phishing email": EXTRA / "21_marathi_phishing.eml",
    "UPI payment QR": A_SAMPLES / "05_upi_refund.eml",
    "QR that cannot be read": A_SAMPLES / "06_split_qr.eml",
}


def ist(value):
    if not value:
        return "Time unknown"
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(IST).strftime("%d %b, %I:%M %p")


def show_risk(verdict):
    risk = verdict["risk_level"]
    score = f" (link score {verdict['score']:.2f} out of 1)" if verdict["score"] is not None else ""
    if risk == "HIGH":
        st.error(f"**HIGH RISK**{score}")
    elif risk == "MEDIUM":
        st.warning(f"**MEDIUM RISK**{score}")
    elif risk == "LOW" and not verdict["needs_review"]:
        st.success(f"**LOW RISK**{score}")
    if verdict["needs_review"]:
        st.warning("**MANUAL REVIEW NEEDED.** This email is not marked safe.")


def add_logins_live(report):
    """Demo tool: add simulated logins one by one and run the real detection each time."""
    email = report["email"]
    st.subheader("Simulate a login")
    if not email["timestamp"]:
        st.info("This email has no date, so a login time cannot be compared with it.")
        return report
    st.caption(f"Only the login is made up. The detection is real. Normal habit of {email['user_id']}: "
               "Pune, usual phone, and a normal login 5 minutes before this email.")
    a, b, c, d = st.columns(4)
    minutes = a.number_input("Minutes after the email", min_value=1, max_value=6000, value=15)
    city = b.selectbox("Login from", CITIES, index=list(CITIES).index("Frankfurt"))
    device = c.selectbox("Device", ["Unknown computer", "Usual phone"])
    mfa = d.number_input("Login approval requests", min_value=1, max_value=20, value=1)
    add, clear = st.columns([1, 5])
    logins = st.session_state.live_logins
    changed = False
    if add.button("Add login", type="primary"):
        logins.append(make_login(email["user_id"], email["timestamp"], minutes, city,
                                 UNKNOWN_DEVICE if device.startswith("Unknown") else USUAL_DEVICE, mfa, len(logins) + 1))
        changed = True
    if clear.button("Clear logins"):
        logins.clear()
        changed = True
    if changed:
        report = investigate(st.session_state.raw, make_history(email["user_id"], email["timestamp"]), logins)
        save_report(report)
        st.session_state.report = report
    for login in report["logins"]:
        when = ist(login["timestamp"])
        signs = ", ".join(login["signals"]) or "no warning signs"
        if login["status"] == "LOGIN ALERT":
            st.warning(f"{when}: **suspicious login** ({signs})")
        else:
            st.success(f"{when}: login accepted as normal ({signs}). 2 or more signs are needed for an alert.")
    return report


# ---------- / ----------
def check_email():
    st.title("Check a suspicious email")
    left, right = st.columns(2)
    with left:
        upload = st.file_uploader("Upload an email (.eml)", type=["eml"])
    with right:
        sample = st.selectbox("Or use a sample email", SAMPLES)
        st.caption("Links are never opened. Attachments are never run.")
    mode = st.radio("Login records", ["Saved demo logins", "Add logins live (simulated)"], horizontal=True)
    if st.button("Check email", type="primary"):
        raw = upload.getvalue() if upload else SAMPLES[sample].read_bytes()
        try:
            with st.spinner("Reading the email, scoring links and checking logins..."):
                live = mode.startswith("Add")
                report = investigate(raw, *(([], []) if live else load_demo_logins()))
            save_report(report)
            st.session_state.update(report=report, raw=raw, live=live, live_logins=[])
        except ValueError as error:
            st.session_state.pop("report", None)
            st.error(f"This file could not be read: {error}")

    report = st.session_state.get("report")
    if not report:
        return
    email = report["email"]
    st.divider()
    show_risk(report["verdict"])
    facts, why = st.columns(2)
    with facts:
        st.subheader("What we found")
        st.text(f"To: {email['user_id']}\nSubject: {email['subject']}\nReceived: {ist(email['timestamp'])}")
        for item in email["url_details"]:
            st.text("Link found in " + (item["file"] or "the email body"))
            st.code(item["url"], language=None)
        st.text("Message")
        st.code(email["body_text"][:600] or "(no text)", language=None, wrap_lines=True)
        for upi in email["upi_details"]:
            st.text("UPI payment request")
            st.code(f"Pay to: {upi['vpa']}\nName: {upi['payee']}\nAmount: Rs {upi['amount']}", language=None)
    with why:
        st.subheader("Why")
        for reason in report["verdict"]["reasons"]:
            if "ML lexical" not in reason:
                short = reason.split(": ", 1)[-1] if reason.startswith("http") else reason
                st.text("• " + short[:1].upper() + short[1:])
    if st.session_state.get("live"):
        report = add_logins_live(report)
    if report["incidents"]:
        st.error("A suspicious login followed this email. **1 incident created.**")
        if st.button("Open incident", type="primary"):
            st.switch_page(INCIDENT)
    else:
        st.info("No incident. This email is not linked to a suspicious login.")


# ---------- /incident ----------
def incident_page():
    st.title("Incident")
    saved = list_incidents()
    if not saved:
        st.info("No incidents yet. Check an email first.")
        return
    chosen = st.selectbox("Incident", saved) if len(saved) > 1 else next(iter(saved))
    report = saved[chosen]
    incident = next(item for item in report["incidents"] if item["incident_id"] == chosen)
    st.error("**POSSIBLE ACCOUNT TAKEOVER**")
    a, b, c = st.columns(3)
    a.metric("Separate alerts", "3 → 1", help="Email with QR, risky link and suspicious login, joined into 1 incident")
    b.metric("Login after email", f"{incident['hours_after_email'] * 60:.0f} min"
             if incident["hours_after_email"] < 1 else f"{incident['hours_after_email']:.0f} hours")
    score = report["verdict"]["score"]
    c.metric("Link risk score", "No link" if score is None else f"{score:.2f}")
    st.text(f"User: {incident['user_id']}")

    st.subheader("Timeline")
    logins = {login["login_id"]: login for login in report["logins"]}
    for event in report["timeline"]:
        when, what = st.columns([1, 4])
        when.text(ist(event["timestamp"]))
        if event["event_type"] == "email":
            what.markdown(":red[**Phishing email received**]")
            what.text("Hidden link: " + ", ".join(report["email"]["extracted_urls"]))
        else:
            login = logins[event["event_id"]]
            if login["status"] == "LOGIN ALERT":
                what.markdown(":red[**Suspicious login**]")
                what.text(", ".join(login["signals"]) + f"\nDevice: {login['evidence']['device_id']}"
                          + (f", {login['evidence']['distance_km']:,.0f} km from the last login"
                             if login["evidence"]["distance_km"] else ""))
            else:
                what.markdown("**Normal login**")
                what.text(f"Usual device: {login['evidence']['device_id']}")

    st.subheader("What to do")
    st.markdown("1. Reset the password\n2. End all active sessions\n3. Call the user and confirm")
    st.caption("This shows a likely connection, not proof. We cannot know if the user scanned the QR.")
    st.download_button("Download report", json.dumps(report, indent=2), f"{chosen}.json", "application/json")


# ---------- /results ----------
def results_page():
    st.title("Results")
    st.subheader("Link model")
    data = json.loads((ROOT / "module_b/artifacts/eval_report.json").read_text(encoding="utf-8"))
    metrics = data["metrics"]
    for column, (label, key) in zip(st.columns(4), [("Accuracy", "accuracy"), ("Precision", "precision"),
                                                    ("Recall", "recall"), ("False-positive rate", "fpr")]):
        column.metric(label, f"{metrics[key]:.1%}")
    st.caption(f"Tested on {data['split']['test_rows']:,} links from websites the model never saw in training.")

    st.subheader("Message text model")
    text = json.loads((ROOT / "module_b/artifacts/text_eval_report.json").read_text(encoding="utf-8"))
    percent = lambda value: "-" if value is None else f"{value:.0%}"
    st.dataframe([{"Email source": row["source"], "Emails": row["emails"], "Accuracy": percent(row["accuracy"]),
                   "Precision": percent(row["precision"]), "Recall": percent(row["recall"]),
                   "False-positive rate": percent(row["false_positive_rate"])} for row in text["results"]],
                 hide_index=True, width="stretch")
    st.caption("Each source was tested by a model that never saw it. The last two sources contain only bad emails. "
               "The app combines this model with wording rules.")

    st.subheader("Email-to-login matching")
    if st.button("Run the test", type="primary"):
        with st.spinner("Running 10 cases and a speed test on 200 emails..."):
            st.session_state.cases, st.session_state.speed = run_cases(), run_speed()
    rows = st.session_state.get("cases")
    if rows:
        a, b, c = st.columns(3)
        a.metric("Correct", f"{sum(row['Correct'] for row in rows)} of {len(rows)}")
        b.metric("Half of emails finish in", f"{st.session_state.speed['p50_ms']} ms")
        c.metric("95% of emails finish in", f"{st.session_state.speed['p95_ms']} ms")
        st.dataframe(rows, hide_index=True, width="stretch")
    st.caption("These 10 cases were made by our team. They are separate from the organisers' test set.")


st.set_page_config(page_title="QRakshak", page_icon="🛡️", layout="wide")
CHECK = st.Page(check_email, title="Check email", default=True)
INCIDENT = st.Page(incident_page, title="Incident", url_path="incident")
RESULTS = st.Page(results_page, title="Results", url_path="results")
page = st.navigation([CHECK, INCIDENT, RESULTS], position="top")
st.markdown("**:blue[QRakshak]**  |  Team ByteForge")
page.run()
