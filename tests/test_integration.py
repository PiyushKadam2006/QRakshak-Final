"""End-to-end tests for the integrated QRakshak backend (Modules A + B + C)."""

from __future__ import annotations

import csv
import json
from email.message import EmailMessage
from pathlib import Path

import pytest

from integration import (
    QRakshakDatabase,
    QRakshakService,
    analyze_email,
    correlate_events,
)

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "module_a" / "samples"
MODULE_C_DATA = ROOT / "sample_data" / "module_c"
NORMAL_LOGINS = MODULE_C_DATA / "normal_logins.csv"
ANOMALY_LOGINS = MODULE_C_DATA / "test_logins_anomalies.csv"


def _high_risk_email(
    *,
    to: str = "asha@example.com",
    body: str = "Your KYC is pending. Verify now: http://sbi-kyc-update.xyz/login?verify=pan",
    date: str = "Mon, 28 Dec 2026 09:00:00 +0000",
    message_id: str = "<integration-high-risk@demo.example>",
) -> bytes:
    msg = EmailMessage()
    msg["From"] = "SBI Support <help@sbi-kyc-update.example>"
    msg["To"] = to
    msg["Subject"] = "[TEST] KYC verification required"
    msg["Date"] = date
    msg["Message-ID"] = message_id
    msg.set_content(body)
    return msg.as_bytes()


def _csv_records(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


# ---------- Pipeline: Module A -> Module B -> Module C event shapes ----------


def test_email_pipeline_high_risk_pdf_qr():
    result = analyze_email((SAMPLES / "02_qr_in_pdf.eml").read_bytes())

    assert result["risk_level"] == "HIGH"
    assert result["review_required"] is False
    assert result["risk_score"] == pytest.approx(0.9897, abs=0.05)
    assert len(result["url_analyses"]) == 1

    analysis = result["url_analyses"][0]
    assert analysis["url"] == "http://sbi-kyc-update.example/login?user=asha"
    assert analysis["risk_level"] == "HIGH"
    assert analysis["source"] == "qr_pdf_page_2"
    assert analysis["email_id"] == result["email_id"]
    assert analysis["user_id"] == "asha@demo.example"

    event = result["email_event"]
    assert event["event_id"] == result["email_id"]
    assert event["user_id"] == "asha@demo.example"
    assert event["timestamp"] == "2026-12-29T04:30:00Z"
    assert event["risk"] == "HIGH" and event["risk_level"] == "HIGH"
    assert event["evidence"]["url_analyses"][0]["url"] == analysis["url"]
    assert any("brand impersonation" in ind for ind in event["indicators"])

    url_events = result["url_events"]
    assert len(url_events) == 1
    assert url_events[0]["event_id"] == f"{result['email_id']}-URL-1"
    assert url_events[0]["timestamp"] == event["timestamp"]
    assert url_events[0]["risk_level"] == "HIGH"
    assert url_events[0]["url_metadata"]["final_score"] == analysis["final_score"]

    qr_events = result["qr_events"]
    assert len(qr_events) == 1
    assert qr_events[0]["event_id"] == f"{result['email_id']}-QR-1"
    assert qr_events[0]["qr_metadata"]["kind"] == "url"
    assert qr_events[0]["qr_metadata"]["source"] == "qr_pdf_page_2"
    assert qr_events[0]["risk_level"] == "HIGH"

    json.dumps(result)  # must be JSON serializable for API/DB


def test_email_pipeline_aggregation_policy_cases():
    def run(name: str) -> dict:
        return analyze_email((SAMPLES / f"{name}.eml").read_bytes())

    safe_plain = run("08_safe_plain")
    assert safe_plain["risk_level"] == "LOW"
    assert safe_plain["review_required"] is False
    assert safe_plain["url_analyses"] == []
    assert safe_plain["indicators"] == [
        "no suspicious URL, attachment, or payment indicators detected"
    ]

    safe_link = run("09_safe_link")
    assert safe_link["risk_level"] == "LOW"
    assert safe_link["url_analyses"][0]["risk_level"] == "LOW"
    assert safe_link["risk_score"] == 0.005

    js_attachment = run("04_js_attachment")
    assert js_attachment["risk_level"] == "HIGH"
    assert js_attachment["risk_score"] is None
    assert any("suspicious attachment" in ind for ind in js_attachment["indicators"])

    upi = run("05_upi_refund")
    assert upi["risk_level"] == "MEDIUM"
    assert upi["review_required"] is False
    assert upi["qr_events"][0]["qr_metadata"]["kind"] == "upi"
    assert any("UPI payment request" in ind for ind in upi["indicators"])

    invalid_upi = run("18_upi_missing_id")
    assert invalid_upi["risk_level"] == "MEDIUM"
    assert invalid_upi["review_required"] is True
    assert "missing VPA" in invalid_upi["indicators"][0]

    split_qr = run("06_split_qr")
    assert split_qr["risk_level"] == "MEDIUM"
    assert split_qr["review_required"] is True
    assert any("manual review" in ind for ind in split_qr["indicators"])

    no_date = run("12_no_date")
    assert no_date["email"]["timestamp"] is None
    assert no_date["risk_level"] == "MEDIUM"
    assert no_date["review_required"] is True
    assert no_date["email_event"]["timestamp"] is None


def test_unknown_short_link_requires_manual_review():
    raw = _high_risk_email(
        body="Open this link: https://bit.ly/unmapped-mystery-qr-999",
        message_id="<integration-shortlink@demo.example>",
    )
    result = analyze_email(raw)
    analysis = result["url_analyses"][0]
    assert analysis["manual_review"] is True
    assert analysis["risk_level"] == "HIGH"
    assert result["review_required"] is True
    assert result["risk_level"] == "HIGH"
    assert any("manual review" in ind for ind in result["indicators"])


def test_invalid_email_raises_value_error():
    with pytest.raises(ValueError):
        analyze_email(b"this is not an email")


# ---------- Direct correlation helper ----------


def test_correlate_events_filters_pairs_by_user_risk_and_alert():
    emails = json.loads((MODULE_C_DATA / "test_email_events.json").read_text(encoding="utf-8"))
    logins = [
        {
            "event_id": "LOGIN_ALERT",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-29T10:30:00Z",
            "status": "LOGIN ALERT",
        },
        {
            "event_id": "LOGIN_SAFE",
            "user_id": "asha@example.com",
            "timestamp": "2026-12-29T10:30:00Z",
            "status": "NO LOGIN ALERT",
        },
        {
            "event_id": "LOGIN_OTHER",
            "user_id": "priya@example.com",
            "timestamp": "2026-12-29T10:30:00Z",
            "status": "LOGIN ALERT",
        },
    ]
    results = correlate_events(emails, logins)

    # Only EMAIL_HIGH_01 + asha's LOGIN ALERT is a plausible cross-channel pair.
    assert len(results) == 1
    assert results[0]["email_event_id"] == "EMAIL_HIGH_01"
    assert results[0]["login_event_id"] == "LOGIN_ALERT"
    assert results[0]["status"] == "Possible cross-channel correlation"
    assert results[0]["time_difference_hours"] == 25.5
    assert results[0]["confidence_score"] == 64.58


# ---------- Service + SQLite ----------


def test_service_ingest_email_deduplicates_by_email_id(tmp_path):
    service = QRakshakService(db_path=tmp_path / "svc.db")
    try:
        raw = _high_risk_email()
        first = service.ingest_email(raw)
        assert first["risk_level"] == "HIGH"
        assert first["duplicate"] is False

        second = service.ingest_email(raw)
        assert second["duplicate"] is True
        assert second["email_id"] == first["email_id"]

        listed = service.list_emails()
        assert len(listed) == 1
        assert listed[0]["email_id"] == first["email_id"]
        assert listed[0]["risk_level"] == "HIGH"
        assert listed[0]["user_id"] == "asha@example.com"

        stored = service.get_email(first["email_id"])
        assert stored is not None
        assert stored["risk_level"] == "HIGH"
        assert "duplicate" not in stored
        assert stored["email"]["email_id"] == first["email_id"]
    finally:
        service.close()


def test_service_folder_ingest_skips_duplicates_and_survives_bad_files(tmp_path):
    folder = tmp_path / "emls"
    folder.mkdir()
    safe = (SAMPLES / "08_safe_plain.eml").read_bytes()
    (folder / "a.eml").write_bytes(safe)
    (folder / "b.eml").write_bytes(safe)
    (folder / "broken.eml").write_bytes(b"not an email")

    service = QRakshakService(db_path=tmp_path / "folder.db")
    try:
        out = service.ingest_email_folder(folder)
        assert out["summary"] == {
            "total": 3,
            "ok": 1,
            "duplicate": 1,
            "error": 1,
            "high_risk": 0,
        }
        statuses = {row["file"]: row["status"] for row in out["files"]}
        assert statuses == {"a.eml": "ok", "b.eml": "duplicate", "broken.eml": "error"}
    finally:
        service.close()


def test_service_full_correlation_timeline_and_analytics(tmp_path):
    expected = json.loads(
        (MODULE_C_DATA / "expected_alerts.json").read_text(encoding="utf-8")
    )
    service = QRakshakService(db_path=tmp_path / "full.db")
    try:
        ingested = service.ingest_email(_high_risk_email())
        assert ingested["risk_level"] == "HIGH"

        login_results = service.process_login_events(ANOMALY_LOGINS, NORMAL_LOGINS)
        assert len(login_results) == 14
        assert sum(r["status"] == "LOGIN ALERT" for r in login_results) == 6
        assert len(service.list_login_events()) == 14

        correlations = service.correlate_stored()
        by_login = {c["login_event_id"]: c for c in correlations}
        assert set(by_login) == {
            "SCEN_IT_01",
            "SCEN_ALL_01",
            "SCEN_VPN_SIM_01",
            "SCEN_CORR_71H",
            "SCEN_CORR_72H",
            "SCEN_CORR_73H",
        }

        it = by_login["SCEN_IT_01"]
        assert it["status"] == "Possible cross-channel correlation"
        assert it["time_difference_hours"] == 25.5
        assert it["confidence_score"] == 64.58
        assert it["evidence"]["email"]["event_id"] == ingested["email_id"]
        assert it["evidence"]["email"]["risk"] == "HIGH"
        assert it["evidence"]["login"]["signals"] == ["New device", "Impossible travel"]

        assert by_login["SCEN_CORR_71H"]["status"] == "Possible cross-channel correlation"
        assert by_login["SCEN_CORR_71H"]["confidence_score"] == 1.39
        assert by_login["SCEN_CORR_72H"]["status"] == "Possible cross-channel correlation"
        assert by_login["SCEN_CORR_72H"]["confidence_score"] == 0.0
        assert by_login["SCEN_CORR_73H"]["status"] == "No correlation: Outside 72-hour window"

        possible = service.list_correlations(only_possible=True)
        assert len(possible) == 5

        timeline = service.build_timeline()
        assert timeline["total_events"] == 16  # 1 email + 1 URL + 14 login results
        entries = timeline["timeline"]
        email_idx = next(i for i, e in enumerate(entries) if e["event_id"] == ingested["email_id"])
        url_idx = next(i for i, e in enumerate(entries) if e["event_id"].endswith("-URL-1"))
        login_idx = next(i for i, e in enumerate(entries) if e["event_id"] == "SCEN_IT_01")
        assert email_idx < url_idx < login_idx
        assert entries[login_idx]["risk_level"] == "LOGIN ALERT"
        json.dumps(timeline)

        rahul_timeline = service.build_timeline(user_id="rahul@example.com")
        assert rahul_timeline["total_events"] == 1
        assert rahul_timeline["timeline"][0]["event_id"] == "SCEN_INSUFF_01"

        assert service.analytics() == expected["expected_analytics"]
        assert service.email_risk_summary() == {"LOW": 0, "MEDIUM": 0, "HIGH": 1}
    finally:
        service.close()


# ---------- FastAPI JSON backend + local URL checker UI ----------


@pytest.mark.enable_socket  # Windows asyncio self-pipe needs socketpair; requests stay in-process
def test_api_backend_end_to_end(tmp_path):
    from fastapi.testclient import TestClient

    from app import create_app

    client = TestClient(create_app(db_path=str(tmp_path / "api.db")))

    assert client.get("/health").json()["status"] == "ok"

    raw = _high_risk_email(message_id="<api-test@demo.example>")
    analyzed = client.post("/api/emails/analyze", content=raw)
    assert analyzed.status_code == 200
    analyzed_body = analyzed.json()
    assert analyzed_body["risk_level"] == "HIGH"
    assert len(analyzed_body["url_analyses"]) == 1
    # /analyze must not persist
    assert client.get("/api/emails").json()["emails"] == []

    assert client.post("/api/emails", content=b"not an email").status_code == 400

    first = client.post("/api/emails", content=raw)
    assert first.status_code == 200
    assert first.json()["duplicate"] is False
    second = client.post("/api/emails", content=raw).json()
    assert second["duplicate"] is True
    assert second["email_id"] == analyzed_body["email_id"]

    emails = client.get("/api/emails").json()["emails"]
    assert len(emails) == 1 and emails[0]["email_id"] == analyzed_body["email_id"]
    detail = client.get(f"/api/emails/{analyzed_body['email_id']}")
    assert detail.status_code == 200 and detail.json()["risk_level"] == "HIGH"
    assert client.get("/api/emails/DOES-NOT-EXIST").status_code == 404

    history = _csv_records(NORMAL_LOGINS)
    events = _csv_records(ANOMALY_LOGINS)
    login_response = client.post(
        "/api/logins/analyze", json={"events": events, "history": history}
    )
    assert login_response.status_code == 200
    login_body = login_response.json()
    assert len(login_body["results"]) == 14
    assert len(login_body["alerts"]) == 6
    assert len(client.get("/api/logins").json()["logins"]) == 14

    assert client.post("/api/logins/analyze", json={"events": []}).status_code == 422
    assert client.post("/api/logins/analyze", json={"history": []}).status_code == 422
    assert client.post("/api/correlations/run", json={"window_hours": 0}).status_code == 422

    corr_response = client.post("/api/correlations/run", json={"window_hours": 72.0})
    assert corr_response.status_code == 200
    corr_body = corr_response.json()
    assert corr_body["possible_count"] == 5
    possible_ids = {
        r["login_event_id"]
        for r in corr_body["results"]
        if r["status"] == "Possible cross-channel correlation"
    }
    assert possible_ids == {
        "SCEN_IT_01",
        "SCEN_ALL_01",
        "SCEN_VPN_SIM_01",
        "SCEN_CORR_71H",
        "SCEN_CORR_72H",
    }
    assert any(
        r["login_event_id"] == "SCEN_CORR_73H"
        and r["status"] == "No correlation: Outside 72-hour window"
        for r in corr_body["results"]
    )
    stored = client.get("/api/correlations", params={"only_possible": True}).json()
    assert len(stored["correlations"]) == 5

    timeline = client.get("/api/timeline").json()
    assert timeline["total_events"] == 16  # email + URL + 14 login results
    assert timeline["valid_timestamp_count"] == 14
    assert timeline["missing_timestamp_count"] == 2
    assert timeline["timeline"][0]["event_id"] == analyzed_body["email_id"]

    analytics = client.get("/api/analytics").json()
    assert analytics["total_incidents"] == 14
    assert analytics["incidents_by_severity"] == {"LOGIN ALERT": 6, "NO LOGIN ALERT": 8}
    assert analytics["emails_by_risk"] == {"LOW": 0, "MEDIUM": 0, "HIGH": 1}

    rahul = client.get("/api/timeline", params={"user_id": "rahul@example.com"}).json()
    assert rahul["total_events"] == 1


URL_RESULT_KEYS = {
    "email_id",
    "user_id",
    "url",
    "resolved_url",
    "ml_probability",
    "rule_score",
    "final_score",
    "risk_level",
    "manual_review",
    "reasons",
    "timestamp",
    "error",
}


@pytest.mark.enable_socket  # Windows asyncio self-pipe needs socketpair; requests stay in-process
def test_url_checker_ui_serves_offline_static_assets(tmp_path):
    from fastapi.testclient import TestClient

    from app import create_app

    client = TestClient(create_app(db_path=str(tmp_path / "ui.db")))

    page = client.get("/")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert "URL Risk Checker" in page.text
    assert 'id="url-form"' in page.text
    assert 'id="url-input"' in page.text
    assert 'id="results"' in page.text
    assert "/static/styles.css" in page.text
    assert "/static/app.js" in page.text
    # Offline UI: no external stylesheet/script/font links.
    assert 'src="http' not in page.text
    assert 'href="http' not in page.text

    css = client.get("/static/styles.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    assert ".verdict-card" in css.text
    assert "prefers-reduced-motion" in css.text
    assert "http://" not in css.text and "https://" not in css.text
    assert "@import" not in css.text

    js = client.get("/static/app.js")
    assert js.status_code == 200
    assert "javascript" in js.headers["content-type"]
    assert "fetch('/api/url/analyze'" in js.text
    # Untrusted URL/reasons must be rendered as text, never as markup.
    assert "innerHTML" not in js.text
    assert "textContent" in js.text
    # The only network call targets the local relative endpoint.
    assert 'fetch("http' not in js.text and "fetch('http" not in js.text

    assert client.get("/docs").status_code == 200


@pytest.mark.enable_socket  # Windows asyncio self-pipe needs socketpair; requests stay in-process
def test_api_url_analyze_contract_results_and_errors(tmp_path):
    from fastapi.testclient import TestClient

    from app import create_app

    client = TestClient(create_app(db_path=str(tmp_path / "url.db")))

    high = client.post(
        "/api/url/analyze", json={"url": "http://sbi-kyc-update.xyz/login?verify=pan"}
    )
    assert high.status_code == 200
    high_body = high.json()
    assert set(high_body) == URL_RESULT_KEYS
    assert high_body["risk_level"] == "HIGH"
    assert high_body["error"] is None
    assert high_body["email_id"] is None and high_body["user_id"] is None
    assert isinstance(high_body["ml_probability"], float)
    assert high_body["final_score"] >= 0.9
    assert isinstance(high_body["reasons"], list) and high_body["reasons"]

    # Known short link resolves through the offline map (no network).
    resolved = client.post(
        "/api/url/analyze",
        json={"url": "https://bit.ly/qr-demo-sbi-kyc", "email_id": "E-1", "user_id": "Asha@Example.com"},
    ).json()
    assert set(resolved) == URL_RESULT_KEYS
    assert resolved["resolved_url"] == "http://sbi-kyc-update.xyz/login?verify=account"
    assert resolved["risk_level"] == "HIGH"
    assert resolved["email_id"] == "E-1"
    assert resolved["user_id"] == "asha@example.com"

    # Unknown short link can never be LOW and is flagged for manual review.
    unknown = client.post(
        "/api/url/analyze", json={"url": "https://bit.ly/unmapped-mystery-qr-999"}
    ).json()
    assert unknown["manual_review"] is True
    assert unknown["risk_level"] in {"HIGH", "MEDIUM"}

    low = client.post(
        "/api/url/analyze", json={"url": "https://www.wikipedia.org/wiki/QR_code"}
    ).json()
    assert low["risk_level"] == "LOW"
    assert low["error"] is None

    # Malformed input is a controlled 200 result with null scores (not a crash).
    for bad_url in ("not a url", ""):
        bad = client.post("/api/url/analyze", json={"url": bad_url})
        assert bad.status_code == 200
        bad_body = bad.json()
        assert set(bad_body) == URL_RESULT_KEYS
        assert bad_body["risk_level"] is None
        assert bad_body["ml_probability"] is None
        assert bad_body["rule_score"] is None
        assert bad_body["final_score"] is None
        assert bad_body["manual_review"] is True
        assert bad_body["error"].startswith("invalid_url:")
        assert bad_body["reasons"]

    assert client.post("/api/url/analyze", json={}).status_code == 422
    assert client.post("/api/url/analyze", json={"url": 123}).status_code == 422

    # URL checks are stateless: nothing was persisted alongside the UI/database.
    assert client.get("/api/emails").json()["emails"] == []
    assert client.get("/api/logins").json()["logins"] == []
    assert client.get("/api/correlations").json()["correlations"] == []


def test_database_in_memory_roundtrip():
    db = QRakshakDatabase(":memory:")
    try:
        result = analyze_email((SAMPLES / "09_safe_link.eml").read_bytes())
        assert db.save_email_analysis(result) is True
        assert db.save_email_analysis(result) is False
        assert db.get_email(result["email_id"])["risk_level"] == "LOW"
        assert db.known_email_ids() == {result["email_id"]}
        db.save_login_events(
            [
                {
                    "event_id": "L1",
                    "user_id": "asha@example.com",
                    "timestamp": "2026-12-29T10:30:00Z",
                    "status": "LOGIN ALERT",
                    "signal_count": 2,
                }
            ]
        )
        assert db.list_login_events()[0]["event_id"] == "L1"
        db.save_correlations(
            [
                {
                    "email_event_id": result["email_id"],
                    "login_event_id": "L1",
                    "user_id": "asha@example.com",
                    "status": "No correlation: Email is not high risk",
                    "confidence_score": None,
                }
            ]
        )
        assert len(db.list_correlations()) == 1
        assert db.list_correlations(only_possible=True) == []
    finally:
        db.close()
