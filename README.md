# QRakshak

**From a QR phishing email to one explained incident.** Team ByteForge, Incursion 2027, problem statement FZ-1.

QRakshak reads a suspicious email, decodes its QR code without opening the link, scores the risk, checks the same
user's logins, and joins everything into one incident timeline.

## Run

```
pip install -r requirements.txt
streamlit run dashboard.py
```

Open http://localhost:8501. The first check takes a few seconds, because the models load.

| Command | What it does |
|---|---|
| `python -m pytest -q` | Runs all 176 tests with internet access blocked |
| `python evaluation.py` | Matching accuracy and speed |
| `python evaluation.py --links test.csv` | Precision, recall and false-positive rate on a labelled CSV (`url,label`, 1 = phishing) |
| `python -m integration.cli serve` | JSON API at http://127.0.0.1:8000/docs |

## How it works

```mermaid
flowchart TD
    E[Email file .eml] --> A[Module A: text, links, QR, PDF, UPI, files]
    A --> B1[Module B: link score, ML and rules]
    A --> B2[Module B: message text check, ML and rules]
    B1 --> R[Email risk with reasons]
    B2 --> R
    L[Login records] --> C1[Module C: strange login check]
    R --> C2{Same user, HIGH risk,<br/>login within 72 hours?}
    C1 --> C2
    C2 -- Yes --> I[One incident with a timeline]
    C2 -- No --> S[Alerts stay separate]
    I --> D[(SQLite)] --> U[Streamlit dashboard]
```

| FZ-1 asks for | Where |
|---|---|
| Phishing email with a QR code | `module_a/samples/02_qr_in_pdf.eml` |
| Decode without visiting | `module_a/module_a.py` |
| Score links and message text | `module_b/url_analyzer.py`, `module_b/text_analyzer.py` |
| Strange login for the same user | `module_c/login_engine.py`, `sample_data/demo/demo_logins.json` |
| One incident timeline | `incident.py`, Incident page |
| Precision, recall, false-positive rate | Results page |
| Matching accuracy and processing time | `evaluation.py`, Results page |
| Bonus: Hindi and Marathi samples | `sample_data/extra_emails/` |

## Results

**Link model:** 87.6% accuracy, 86.7% precision, 87.4% recall, 12.2% false-positive rate, on 198,301 links from websites
it never saw in training. An earlier version reached 99.6%, but we rejected it: safe links in that dataset had no page
path, so the model had learned a shortcut.

**Message text model:** each email source was tested by a model that never saw it. Accuracy was 82% to 96% on the four
sources that have both good and bad emails. Recall was only 34% on one phishing-only source (Nazario), so wording rules
work beside it.

**Matching:** 10 of 10 cases correct. Our team made these cases, so this is a small test and not proof for real use.

## Limits

- Results on the organisers' common test set are still to be added.
- Login records are simulated. The live login box on the Check email page also makes simulated logins only.
- The incident shows a likely connection. It cannot prove that the user scanned the QR code.
- Very blurry QR codes, and QR codes split into two images, go to manual review.
- The text ML score works only on English messages with enough words. Hindi and Marathi use rules only.
- Short links are expanded only from our saved list.
- No live website is opened.

More: [data sources](docs/DATA.md), [backend and API](docs/BACKEND.md), [Module A](module_a/README.md),
[Module B](module_b/README.md), [Module C](module_c/README.md).

## Team and tools

| Part | Owner |
|---|---|
| Module A: email and QR | Piyush |
| Module B: link risk | Rahul |
| Module C: logins and matching | Mayuresh |
| Integration and API | Pranav |

The joining files, dashboard, message text check and parts of Module A were made with help from an AI assistant (Claude).
Libraries: zxing-cpp, OpenCV, PyMuPDF, BeautifulSoup, scikit-learn, pandas, tldextract, FastAPI, SQLite and Streamlit.
