"""Trains the message text model and tests it on email sources it did not see.

Data: https://github.com/rokibulroni/Phishing-Email-Dataset (CC BY-SA 4.0, says its README).
The emails are not stored in this repo.

Run:  python -m module_b.train_text_model <folder with the CSV files>
"""
import json
import sys
from pathlib import Path

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from module_b.text_analyzer import ML_THRESHOLD, clean

SOURCES = ["CEAS_08", "Enron", "Ling", "SpamAssasin", "Nazario", "Nigerian_Fraud"]
OUT = Path(__file__).resolve().parent / "artifacts"


def load(folder):
    parts = []
    for name in SOURCES:
        data = pd.read_csv(Path(folder) / f"{name}.csv", on_bad_lines="skip", encoding_errors="replace")
        text = (data["subject"].fillna("") + " " + data["body"].fillna("")).map(clean)
        parts.append(pd.DataFrame({"text": text, "label": pd.to_numeric(data["label"], errors="coerce"), "src": name}))
    data = pd.concat(parts)
    data = data[data.label.isin([0, 1]) & (data.text.str.len() > 20)].drop_duplicates("text")
    return data.assign(label=data.label.astype(int))


def fit(data):
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), min_df=50, max_df=0.5, max_features=30000, sublinear_tf=True)
    model = LogisticRegression(C=2, max_iter=300, class_weight="balanced")
    model.fit(vectorizer.fit_transform(data.text), data.label)
    return vectorizer, model


def evaluate(data):
    """Leave one source out: train on the other sources, test on this one."""
    rows = []
    for source in SOURCES:
        vectorizer, model = fit(data[data.src != source])
        test = data[data.src == source]
        flagged = model.predict_proba(vectorizer.transform(test.text))[:, 1] >= ML_THRESHOLD
        bad = (test.label == 1).to_numpy()
        tp, fp = int((flagged & bad).sum()), int((flagged & ~bad).sum())
        fn, tn = int((~flagged & bad).sum()), int((~flagged & ~bad).sum())
        both = bool(fp + tn)
        rows.append({"source": source, "emails": len(test), "recall": round(tp / (tp + fn), 3),
                     "precision": round(tp / (tp + fp), 3) if both else None,
                     "false_positive_rate": round(fp / (fp + tn), 3) if both else None,
                     "accuracy": round((tp + tn) / len(test), 3) if both else None})
        print(rows[-1], flush=True)
    return rows


def main():
    data = load(sys.argv[1])
    report = {"method": "leave one source out", "threshold": ML_THRESHOLD, "emails": len(data), "results": evaluate(data)}
    vectorizer, model = fit(data)
    terms = {t: [round(float(vectorizer.idf_[i]), 4), round(float(model.coef_[0][i]), 4)]
             for t, i in sorted(vectorizer.vocabulary_.items())}
    (OUT / "text_model.json").write_text(
        json.dumps({"intercept": float(model.intercept_[0]), "terms": terms}, separators=(",", ":")), encoding="utf-8")
    (OUT / "text_eval_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
