# Backend and API (Modules A, B and C)

This describes the team's backend. For the full project, start with the [main README](../README.md).

Offline **quishing-to-incident** prototype backend. This workspace unifies the two
submission archives from `a b c module.zip` into one runnable backend with a shared
SQLite store and an integration layer. It also ships a simple, fully offline
single-page **URL checker UI** at `http://127.0.0.1:8000/` that shows every field
returned by Module B for a pasted URL.

| Part | Owner | Role |
|---|---|---|
| `module_a/` | Member 1 (Piyush) | Reads `.eml` files: links, QR payloads, UPI requests, suspicious HTML/script attachments. Never opens links or runs attachments. |
| `module_b/` | Member 2 | Offline hybrid URL phishing intelligence: TF-IDF + LogisticRegression model + deterministic rule engine. Zero network calls. |
| `module_c/` | Member 3 | Login anomaly detection, email ↔ login correlation (72 h window), multi-channel timeline, incident analytics. |
| `integration/` + `app.py` + `static/` | Integration | Wires A → B → C, aggregates email risk, persists to SQLite, exposes JSON API and CLI, and serves the local URL checker UI. |

Both zips shipped an identical copy of `module_b/`; it was de-duplicated into a single
`module_b/` (all 11 files verified byte-identical before merging). Sample data from both
archives lives under `sample_data/`; Module A's samples stay in `module_a/samples/`.

## Project layout

```text
QRakshak-Final
├── module_a/                 # Module A + samples/ (29 tests moved to tests/test_module_a.py)
├── module_b/                 # Module B + trained artifacts/ (model.joblib, vectorizer.joblib)
├── module_c/                 # Module C + its tests/ suite
├── sample_data/
│   ├── module_b/url_fixtures.json
│   └── module_c/             # login CSVs, email/multichannel events, expected alerts
├── integration/
│   ├── pipeline.py           # A → B analysis, risk aggregation, Module C event builders
│   ├── database.py           # SQLite persistence
│   ├── service.py            # QRakshakService orchestration
│   └── cli.py                # CLI (demo / analyze-email / analyze-logins / serve)
├── app.py                    # FastAPI backend + serves the URL checker UI
├── static/
│   ├── index.html            # Single-page URL checker markup
│   ├── styles.css            # Offline stylesheet (no external fonts/CDNs)
│   └── app.js                # Calls POST /api/url/analyze and renders all fields as text
├── tests/
│   ├── test_module_a.py
│   ├── test_module_b.py
│   └── test_integration.py   # 12 end-to-end integration/API/UI tests
├── requirements.txt          # Combined dependencies for all modules + backend
├── pytest.ini                # Runs all suites from the project root
└── README.md
```

## Setup

```powershell
python -m pip install -r requirements.txt
```

Verified with Python 3.14 and the packages currently installed in this environment.

## Run everything

```powershell
# All tests from the project root (see the main README for the test count)
python -m pytest -q

# End-to-end demo: ingest sample emails, analyze demo logins, correlate, timeline, analytics
python -m integration.cli demo --db data/demo.db

# Analyze a single .eml through Module A + Module B without saving
python -m integration.cli analyze-email module_a/samples/02_qr_in_pdf.eml

# Start the backend + URL checker UI, then open http://127.0.0.1:8000/
python -m integration.cli serve --db data/qrakashak.db
# or: uvicorn app:app --reload
# interactive API docs: http://127.0.0.1:8000/docs
```

`pytest.ini` enables `--disable-socket` for the whole suite. The three API/UI tests
are marked `enable_socket` only because Windows' asyncio event loop needs an in-process
socketpair; they use Starlette's in-process `TestClient`, so no external traffic occurs.

## Local URL Checker UI

Open `http://127.0.0.1:8000/` after starting the server. The page is fully self-hosted
from `static/` (no CDN, no external fonts, no network calls other than the local
`POST /api/url/analyze` request):

- Paste any URL (or click one of the example chips) and press **Check URL**.
- The result card shows the risk level, score gauge, manual-review and offline
  short-link-resolution flags, any analysis error, the final/ML/rule scores, every
  reason string, a table of every Module B contract field (`email_id`, `user_id`,
  `url`, `resolved_url`, `ml_probability`, `rule_score`, `final_score`, `risk_level`,
  `manual_review`, `reasons`, `timestamp`, `error`), and the raw JSON response with a
  copy button.
- Analysis is **string-only**: Module B never visits the URL, performs DNS lookups,
  or contacts any external host. Known short links are expanded only through the
  bundled offline `module_b/shortlink_map.json`.
- URL checks are stateless and are not saved to SQLite.
- All returned strings (URL, reasons, errors) are inserted with `textContent`, never
  as HTML.

## Integration contract

### `integration.analyze_email(raw_email_bytes, url_analyzer=None)`

Runs Module A `process_email()` and then Module B `analyze_url()` for every extracted
URL. Returns a JSON-serializable dictionary:

| Key | Meaning |
|---|---|
| `email_id`, `user_id` | Identifiers from Module A (`user_id` lowercased) |
| `email` | Full Module A output (includes raw `body_html` — **never render it**; show as text only) |
| `url_analyses` | Each Module B result plus `source`, `shown_text`, `file` from Module A's `url_details` |
| `risk_level` | Aggregated email risk: `HIGH`, `MEDIUM`, or `LOW` |
| `risk_score` | Maximum Module B `final_score` across URLs, or `null` when there are no URLs (never fabricated) |
| `review_required` | `true` if Module A flagged review, any URL needs manual review / errored, or a UPI request lacks a VPA |
| `indicators` | Human-readable, de-duplicated reasons for the risk level and review flags (fed to Module C) |
| `email_event` | Module C-ready email event (`event_id`, `user_id`, `timestamp`, `risk`, `indicators`, `evidence`) |
| `url_events` | Module C timeline events for every URL (event IDs `<email_id>-URL-<n>`) |
| `qr_events` | Module C timeline events for every QR payload (URL, UPI, or text; IDs `<email_id>-QR-<n>`) |
| `analyzed_at` | UTC ISO 8601 analysis time |

### Email risk aggregation policy

| Risk | Trigger |
|---|---|
| `HIGH` | Any URL rated `HIGH` by Module B, **or** any suspicious HTML/script attachment flagged by Module A |
| `MEDIUM` | Any URL rated `MEDIUM`, any URL needing manual review or failing analysis, any UPI payment request QR, or Module A `needs_review` (missing/broken date, unreadable file, unreadable QR, unsupported attachment) |
| `LOW` | None of the above |

### Cross-channel correlation

`integration.correlate_events()` sends candidate pairs to Module C
`check_correlation()`: same normalized `user_id`, email risk `HIGH`, login status
`LOGIN ALERT`. Timing rules (login after email, inclusive 72-hour window) and the
provisional temporal proximity score (`100 * (1 - dt / 72)`, **not** a probability of
account compromise) remain exactly as defined in Module C. Other pairs are filtered out
and not reported.

### SQLite persistence (`integration/database.py`)

Default database: `data/qrakashak.db` (override with `--db` or `QRAKSHAK_DB`).

| Table | Key | Notes |
|---|---|---|
| `emails` | `email_id` PK | `INSERT OR IGNORE`; same email = same `email_id` is skipped on re-ingest (returns `duplicate: true`) |
| `url_analyses` | `(email_id, url)` unique | Queryable URL scores/reasons; full evidence also inside `emails.payload_json` |
| `login_events` | `login_id` PK | Module C results; deterministic auto ID if `login_id`/`event_id` is missing |
| `correlations` | `(email_event_id, login_event_id)` PK | Stores all tested candidate pairs with `is_possible` flag |

### JSON API (`app.py`)

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Local URL checker UI (`static/index.html`) |
| `GET` | `/static/*` | UI stylesheet and script |
| `GET` | `/health` | Service and module status |
| `POST` | `/api/url/analyze` | JSON `{ "url": "...", "email_id"?: "...", "user_id"?: "..." }`; stateless Module B analysis returning the full contract (invalid URLs return `200` with `risk_level: null` and `error: "invalid_url: ..."`) |
| `POST` | `/api/emails/analyze` | Body = raw `.eml` bytes; analyze only, no persistence |
| `POST` | `/api/emails` | Body = raw `.eml` bytes; analyze + persist; returns `duplicate` flag |
| `GET` | `/api/emails?limit=100` | Stored email summaries (newest first) |
| `GET` | `/api/emails/{email_id}` | Full stored analysis, `404` if missing |
| `POST` | `/api/logins/analyze` | JSON: `{ "events": [...], "history": [...] }` or `"history_path": "sample_data/module_c/normal_logins.csv"`, plus optional Module C thresholds (`min_logins`, `mfa_threshold`, `speed_threshold`, `min_signals`, `assume_utc`) |
| `GET` | `/api/logins` | Stored login results |
| `POST` | `/api/correlations/run` | Optional JSON `{ "window_hours": 72 }`; correlates all stored emails with stored logins and persists results |
| `GET` | `/api/correlations?only_possible=true` | Stored correlation results |
| `GET` | `/api/timeline?user_id=` | Chronological timeline built from stored emails/QR/URL/logins (optional user filter) |
| `GET` | `/api/analytics` | Module C login analytics plus stored email counts by risk |

Example:

```powershell
curl.exe --data-binary "@module_a/samples/02_qr_in_pdf.eml" http://127.0.0.1:8000/api/emails/analyze
```

## Test status

```text
Module A tests        29 passed
Module B tests        54 passed
Module C tests        44 passed
Integration/API tests 12 passed
Total                139 passed
```

The integration tests cover: PDF-QR email → HIGH URL risk → email/URL/QR events;
aggregation-policy cases (safe plain/link, JS attachment, valid/invalid UPI, split QR,
missing date); unknown short-link manual review; correlation filtering; duplicate
email skipping; folder ingest with duplicates and bad files; end-to-end correlation
(25.5 h, 71 h, 72 h, 73 h boundary), timeline, analytics, SQLite persistence, the
FastAPI flow, and the URL checker UI (`GET /`, static assets served offline, safe
text-only rendering, `POST /api/url/analyze` contract, offline short-link resolution,
controlled invalid-URL results, `422` validation, and no persistence).

## Module documentation

- [Module A README](../module_a/README.md)
- [Module B README](../module_b/README.md)
- [Module C README](../module_c/README.md) / [Module C test report](../module_c/TEST_REPORT.md)

Original module docs may mention standalone folder layouts; in this workspace all
tests run from the project root via `pytest.ini`. Module B's note that `app.py` and
`database.py` (Member 4) were untouched refers to its original archive; in the
integrated workspace those responsibilities now live in `app.py` and
`integration/database.py`.
