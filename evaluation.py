"""Measures the full system on made-up labelled cases, and link detection on a CSV file.

python evaluation.py                     matching cases and speed
python evaluation.py --links test.csv    precision, recall and false-positive rate on a labelled CSV
                                         (columns: url,label where 1 = phishing and 0 = safe)
"""
import copy
import csv
import sys
import time
from pathlib import Path

from incident import investigate, load_demo_logins

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "module_a" / "samples"
EXTRA = ROOT / "sample_data" / "extra_emails"
DAY1, H71, H73 = "2026-12-29T05:10:00Z", "2027-01-01T03:30:00Z", "2027-01-01T05:30:00Z"

# (case, email file, [(login time, user, is it an attack login?)], incidents expected)
CASES = [
    ("Attack login 40 minutes after the email", SAMPLES / "02_qr_in_pdf.eml", [(DAY1, "asha", True)], 1),
    ("Attack login 71 hours after the email", SAMPLES / "02_qr_in_pdf.eml", [(H71, "asha", True)], 1),
    ("Attack login 73 hours after the email", SAMPLES / "02_qr_in_pdf.eml", [(H73, "asha", True)], 0),
    ("Attack login before the email", SAMPLES / "02_qr_in_pdf.eml", [("2026-12-29T04:00:00Z", "asha", True)], 0),
    ("Attack login on a different user", SAMPLES / "02_qr_in_pdf.eml", [(DAY1, "ravi", True)], 0),
    ("Normal login after a phishing email", SAMPLES / "02_qr_in_pdf.eml", [(DAY1, "asha", False)], 0),
    ("Attack login after a safe email", SAMPLES / "10_safe_qr.eml", [(DAY1, "asha", True)], 0),
    ("Phishing link in an HTML file, then attack login", SAMPLES / "03_html_attachment.eml", [(DAY1, "asha", True)], 1),
    ("Two attack logins after one email", SAMPLES / "02_qr_in_pdf.eml",
     [(DAY1, "asha", True), ("2026-12-29T06:10:00Z", "asha", True)], 1),
    ("Hindi phishing email, then attack login", EXTRA / "20_hindi_phishing.eml", [(DAY1, "asha", True)], 1),
]


def run_cases():
    history, (normal, attack) = load_demo_logins()
    investigate((SAMPLES / "10_safe_qr.eml").read_bytes(), history, [])  # load the models before timing
    rows = []
    for name, path, logins, expected in CASES:
        events = []
        for number, (when, user, is_attack) in enumerate(logins, 1):
            event = copy.deepcopy(attack if is_attack else normal)
            event.update(timestamp=when, user_id=f"{user}@demo.example", login_id=f"CASE{number}")
            events.append(event)
        raw = path.read_bytes()
        start = time.perf_counter()
        found = len(investigate(raw, history, events)["incidents"])
        rows.append({"Case": name, "Expected incidents": expected, "Found": found, "Correct": found == expected,
                     "Time (ms)": round((time.perf_counter() - start) * 1000)})
    return rows


def run_speed(total=200):
    """Processing time per email over all sample emails, in milliseconds."""
    history, new_logins = load_demo_logins()
    emails = [p.read_bytes() for p in sorted(SAMPLES.glob("*.eml")) + sorted(EXTRA.glob("*.eml"))]
    times = []
    for number in range(total):
        start = time.perf_counter()
        investigate(emails[number % len(emails)], history, new_logins)
        times.append((time.perf_counter() - start) * 1000)
    times.sort()
    return {"emails": total, "p50_ms": round(times[total // 2]), "p95_ms": round(times[int(total * 0.95)]),
            "per_second": round(1000 * total / sum(times), 1)}


def evaluate_links(path):
    """Flagged = MEDIUM, HIGH or manual review."""
    from module_b.url_analyzer import analyze_url
    tp = fp = fn = tn = 0
    with open(path, encoding="utf-8-sig", newline="") as file:
        for row in csv.DictReader(file):
            result = analyze_url(row["url"])
            flagged = result["risk_level"] in ("MEDIUM", "HIGH") or bool(result["manual_review"])
            bad = row["label"].strip() == "1"
            tp, fp, fn, tn = tp + (flagged and bad), fp + (flagged and not bad), fn + (not flagged and bad), tn + (
                not flagged and not bad)
    ratio = lambda a, b: round(a / b, 4) if b else None
    return {"links": tp + fp + fn + tn, "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
            "false_positive_rate": ratio(fp, fp + tn), "accuracy": ratio(tp + tn, tp + fp + fn + tn)}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--links":
        print(evaluate_links(sys.argv[2]))
    else:
        rows = run_cases()
        for row in rows:
            print("OK  " if row["Correct"] else "FAIL", row["Case"], "->", row["Found"], "incident(s)")
        print(f"Matching accuracy: {sum(r['Correct'] for r in rows)} of {len(rows)}")
        print("Speed:", run_speed())
