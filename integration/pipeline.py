"""Cross-module integration pipeline for QRakshak.

Wires Module A (email / QR / UPI extraction) -> Module B (offline URL analysis)
-> Module C (login anomaly detection, cross-channel correlation, timeline and
analytics). Everything here is deterministic and offline.

Note: ``email["body_html"]`` is raw attacker-controlled HTML and must never be
rendered by a frontend; it is only carried through as plain text/evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from email.utils import parseaddr
from typing import Any, Iterable, Mapping

from module_a import process_email
from module_b.url_analyzer import URLAnalyzer, analyze_url
from module_b.text_analyzer import analyze_text
from module_c.correlation import check_correlation
from module_c.timeline import build_incident_timeline

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
UPI_RISK_LEVEL = "MEDIUM"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sender_domain(sender: Any) -> str | None:
    if not isinstance(sender, str) or not sender.strip():
        return None
    _, address = parseaddr(sender)
    if "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().lower()
    return domain or None


def user_key(event: Mapping[str, Any]) -> str:
    return str(event.get("user_id") or "").strip().lower()


def _email_risk(event: Mapping[str, Any]) -> str:
    return str(event.get("risk") or event.get("risk_level") or "").strip().upper()


def _login_status(event: Mapping[str, Any]) -> str:
    return str(event.get("status") or event.get("result") or "").strip().upper()


def _analyze_one_url(
    url: str,
    email_id: str,
    user_id: str,
    url_analyzer: URLAnalyzer | None,
) -> dict[str, Any]:
    if url_analyzer is not None:
        return url_analyzer.analyze(url=url, email_id=email_id, user_id=user_id)
    return analyze_url(url=url, email_id=email_id, user_id=user_id)


def _build_qr_events(
    email_data: Mapping[str, Any],
    url_analyses: list[dict[str, Any]],
    email_id: str,
    user_id: str,
) -> list[dict[str, Any]]:
    detail_by_url = {d.get("url"): d for d in email_data.get("url_details") or []}
    extracted_urls = email_data.get("extracted_urls") or []
    analysis_by_url = dict(zip(extracted_urls, url_analyses))
    timestamp = email_data.get("timestamp")
    qr_events: list[dict[str, Any]] = []

    for index, payload in enumerate(email_data.get("qr_payloads") or [], start=1):
        text = str(payload)
        lowered = text.lower()
        base = {
            "event_id": f"{email_id}-QR-{index}",
            "user_id": user_id,
            "event_type": "qr",
            "timestamp": timestamp,
        }
        if lowered.startswith(("http://", "https://")):
            analysis = analysis_by_url.get(text) or {}
            detail = detail_by_url.get(text) or {}
            risk_level = analysis.get("risk_level")
            reasons = analysis.get("reasons") or []
            if risk_level not in ("MEDIUM", "HIGH"):
                reasons = []
            qr_events.append(
                {
                    **base,
                    "risk_level": risk_level,
                    "qr_metadata": {
                        "payload": text,
                        "kind": "url",
                        "url": text,
                        "source": detail.get("source"),
                        "file": detail.get("file"),
                        "resolved_url": analysis.get("resolved_url"),
                        "final_score": analysis.get("final_score"),
                        "manual_review": analysis.get("manual_review"),
                    },
                    "indicators": reasons,
                }
            )
        elif lowered.startswith("upi:"):
            upi = next(
                (u for u in email_data.get("upi_details") or [] if u.get("payload") == text),
                {},
            )
            qr_events.append(
                {
                    **base,
                    "risk_level": UPI_RISK_LEVEL,
                    "qr_metadata": {
                        "payload": text,
                        "kind": "upi",
                        "vpa": upi.get("vpa"),
                        "payee": upi.get("payee"),
                        "amount": upi.get("amount"),
                        "currency": upi.get("currency"),
                        "valid": upi.get("valid"),
                    },
                    "indicators": [
                        "UPI payment QR"
                        + ("" if upi.get("valid") else " (invalid: missing VPA)")
                    ],
                }
            )
        else:
            qr_events.append(
                {
                    **base,
                    "risk_level": None,
                    "qr_metadata": {"payload": text, "kind": "text"},
                    "indicators": [],
                }
            )
    return qr_events


def analyze_email(
    raw_email: bytes,
    url_analyzer: URLAnalyzer | None = None,
) -> dict[str, Any]:
    """Run Module A extraction followed by Module B analysis for every URL.

    Returns the raw Module A output, every Module B URL analysis, an aggregated
    email risk level, and Module C-ready ``email_event`` / timeline events.

    Raises:
        ValueError: propagated from Module A for invalid or oversized emails.
    """
    email_data = process_email(raw_email)
    email_id = email_data["email_id"]
    user_id = email_data["user_id"]

    detail_by_url = {d.get("url"): d for d in email_data.get("url_details") or []}
    url_analyses: list[dict[str, Any]] = []
    for url in email_data.get("extracted_urls") or []:
        analysis = dict(_analyze_one_url(url, email_id, user_id, url_analyzer))
        detail = detail_by_url.get(url) or {}
        analysis["source"] = detail.get("source")
        analysis["shown_text"] = detail.get("shown_text")
        analysis["file"] = detail.get("file")
        url_analyses.append(analysis)

    suspicious_files = list(email_data.get("suspicious_files") or [])
    upi_details = list(email_data.get("upi_details") or [])
    invalid_upi = [u for u in upi_details if not u.get("valid")]
    url_levels = [a.get("risk_level") for a in url_analyses if a.get("risk_level") in RISK_ORDER]
    highest_url_risk = (
        max(url_levels, key=lambda level: RISK_ORDER[level]) if url_levels else None
    )
    url_manual_review = any(
        bool(a.get("manual_review")) or bool(a.get("error")) for a in url_analyses
    )

    # Deterministic aggregation policy (documented in README.md):
    # HIGH   -> any URL rated HIGH, or any suspicious HTML/script attachment.
    # MEDIUM -> any URL rated MEDIUM, URL needing manual review / failing analysis,
    #           any UPI payment request, or Module A asking for manual review.
    # LOW    -> everything else.
    if highest_url_risk == "HIGH" or suspicious_files:
        risk_level = "HIGH"
    elif (
        highest_url_risk == "MEDIUM"
        or url_manual_review
        or upi_details
        or email_data.get("needs_review")
    ):
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Message text: raises LOW to MEDIUM, and a MEDIUM link to HIGH. It never lowers the risk.
    text_analysis = analyze_text(email_data.get("subject"), email_data.get("body_text"))
    if text_analysis["suspicious"]:
        if risk_level == "LOW":
            risk_level = "MEDIUM"
        elif highest_url_risk == "MEDIUM":
            risk_level = "HIGH"

    risk_score: float | None = None
    final_scores = [
        float(a["final_score"]) for a in url_analyses if isinstance(a.get("final_score"), (int, float))
    ]
    if final_scores:
        risk_score = round(max(final_scores), 4)

    review_required = bool(
        email_data.get("needs_review") or url_manual_review or invalid_upi
    )

    indicators: list[str] = []

    def add_indicator(text: str) -> None:
        if text and text not in indicators:
            indicators.append(text)

    for analysis in url_analyses:
        label = analysis.get("url") or "(blank URL)"
        if analysis.get("risk_level") in ("MEDIUM", "HIGH") or analysis.get("manual_review") or analysis.get("error"):
            for reason in analysis.get("reasons") or []:
                add_indicator(f"{label}: {reason}")
        if analysis.get("error"):
            add_indicator(f"{label}: analysis error: {analysis['error']}")

    for bad_file in suspicious_files:
        name = bad_file.get("filename") or "(unknown file)"
        add_indicator(f"suspicious attachment: {name} ({bad_file.get('type')})")
        for reason in bad_file.get("reasons") or []:
            add_indicator(f"attachment {name}: {reason}")

    for upi in upi_details:
        vpa = upi.get("vpa") or "missing VPA"
        state = "valid" if upi.get("valid") else "invalid"
        amount = upi.get("amount")
        currency = upi.get("currency") or ""
        suffix = f", amount {amount} {currency}".rstrip() if amount else ""
        add_indicator(f"UPI payment request found ({state}): {vpa}{suffix}")

    for reason in email_data.get("review_reasons") or []:
        add_indicator(f"manual review: {reason}")

    for reason in text_analysis["reasons"]:
        add_indicator(reason)

    if not indicators:
        add_indicator("no suspicious URL, attachment, or payment indicators detected")

    review_reasons = list(email_data.get("review_reasons") or [])
    for analysis in url_analyses:
        if analysis.get("manual_review") or analysis.get("error"):
            label = analysis.get("url") or "(blank URL)"
            review_reasons.append(f"{label}: {'; '.join(analysis.get('reasons') or [])}")
    for upi in invalid_upi:
        review_reasons.append(f"UPI payment request is missing a valid VPA: {upi.get('payload')}")

    email_event: dict[str, Any] = {
        "event_id": email_id,
        "email_id": email_id,
        "user_id": user_id,
        "timestamp": email_data.get("timestamp"),
        "risk": risk_level,
        "risk_level": risk_level,
        "indicators": indicators,
        "evidence": {
            "subject": email_data.get("subject"),
            "sender": email_data.get("sender"),
            "sender_domain": _sender_domain(email_data.get("sender")),
            "risk_score": risk_score,
            "review_required": review_required,
            "url_count": len(url_analyses),
            "suspicious_file_count": len(suspicious_files),
            "upi_count": len(upi_details),
            "review_reasons": review_reasons,
            "url_analyses": url_analyses,
            "suspicious_files": suspicious_files,
            "upi_details": upi_details,
        },
    }

    timestamp = email_data.get("timestamp")
    url_events: list[dict[str, Any]] = []
    for index, analysis in enumerate(url_analyses, start=1):
        url_events.append(
            {
                "event_id": f"{email_id}-URL-{index}",
                "user_id": user_id,
                "event_type": "url",
                "timestamp": timestamp,
                "risk_level": analysis.get("risk_level"),
                "url_metadata": {
                    "email_id": email_id,
                    "url": analysis.get("url"),
                    "resolved_url": analysis.get("resolved_url"),
                    "ml_probability": analysis.get("ml_probability"),
                    "rule_score": analysis.get("rule_score"),
                    "final_score": analysis.get("final_score"),
                    "manual_review": analysis.get("manual_review"),
                    "source": analysis.get("source"),
                    "shown_text": analysis.get("shown_text"),
                    "file": analysis.get("file"),
                    "error": analysis.get("error"),
                },
                "reasons": analysis.get("reasons") or [],
            }
        )

    return {
        "email_id": email_id,
        "user_id": user_id,
        "email": email_data,
        "url_analyses": url_analyses,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "text_analysis": text_analysis,
        "review_required": review_required,
        "indicators": indicators,
        "email_event": email_event,
        "url_events": url_events,
        "qr_events": _build_qr_events(email_data, url_analyses, email_id, user_id),
        "analyzed_at": _utc_now_iso(),
    }


def as_email_event(item: Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(item.get("email_event"), Mapping):
        return item["email_event"]
    return item


def correlate_events(
    email_events: Iterable[Mapping[str, Any]],
    login_events: Iterable[Mapping[str, Any]],
    window_hours: float = 72.0,
) -> list[dict[str, Any]]:
    """Run Module C correlation for plausible cross-channel pairs.

    Accepts either full analyzed-email results (from :func:`analyze_email`) or
    bare Module C email events, plus Module C login results. Only pairs that
    share a user, have a HIGH-risk email and a ``LOGIN ALERT`` login are sent
    to :func:`module_c.correlation.check_correlation`; timing/window outcomes
    are still decided by Module C.
    """
    emails = [as_email_event(item) for item in email_events]
    logins = list(login_events)
    results: list[dict[str, Any]] = []
    for email_event in emails:
        if _email_risk(email_event) != "HIGH":
            continue
        email_user = user_key(email_event)
        if not email_user:
            continue
        for login_event in logins:
            if _login_status(login_event) != "LOGIN ALERT":
                continue
            if user_key(login_event) != email_user:
                continue
            results.append(
                check_correlation(
                    dict(email_event),
                    dict(login_event),
                    window_hours=window_hours,
                )
            )
    return results


def assemble_timeline(
    email_results: Iterable[Mapping[str, Any]] = (),
    login_results: Iterable[Mapping[str, Any]] = (),
    extra_events: Iterable[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Merge analyzed emails (email/QR/URL events) and login events via Module C."""
    email_events: list[Mapping[str, Any]] = []
    qr_events: list[Mapping[str, Any]] = []
    url_events: list[Mapping[str, Any]] = []
    for item in email_results:
        if isinstance(item.get("email_event"), Mapping):
            email_events.append(item["email_event"])
            qr_events.extend(item.get("qr_events") or [])
            url_events.extend(item.get("url_events") or [])
        else:
            email_events.append(item)
    return build_incident_timeline(
        events=list(extra_events),
        email_events=email_events,
        qr_events=qr_events,
        url_events=url_events,
        login_events=list(login_results),
    )
