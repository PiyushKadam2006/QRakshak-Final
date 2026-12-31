"""Scores the words of an email. Works fully offline.

Two parts:
1. Rules: groups of scam wording in English, Hindi and Marathi.
2. ML: TF-IDF + Logistic Regression, stored as plain JSON (no pickle file).

The message is called suspicious when 2 or more rule groups match,
or when 1 rule group matches and the ML score is 0.80 or more.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path

MODEL_PATH = Path(__file__).resolve().parent / "artifacts" / "text_model.json"
ML_THRESHOLD = 0.80
MIN_KNOWN_WORDS = 15  # with fewer known words the ML score is not reliable

RULES = {
    "asks for account or identity details": (
        r"\bkyc\b", r"\b(verify|confirm|update|validate)\b.{0,30}\b(account|identity|details|password|pan|card)\b",
        r"\b(share|enter|send|tell)\b.{0,20}\b(otp|pin|password|cvv)\b",
        "केवाईसी", "केवायसी", "ओटीपी", "पासवर्ड", "पिन नंबर"),
    "creates urgency": (
        r"\burgent(ly)?\b", r"\bimmediate(ly)?\b", r"\bwithin \d+ (hours?|minutes?)\b", r"\b(expires?|act) (today|now)\b",
        r"\bfinal (notice|warning)\b", r"\bis pending\b",
        "तुरंत", "तत्काल", "ताबडतोब", "लगेच", "घंटे के भीतर", "तासांच्या आत"),
    "threatens to block or punish": (
        r"\b(account|card|sim|service|kyc)\b.{0,40}\b(blocked|suspended|locked|deactivated|closed|disconnected)\b",
        r"\blegal action\b", r"\bpenalty\b", r"\b(unlock|reactivate|restore)\b.{0,20}\baccount\b",
        r"बंद (हो|कर|होईल|होणार|केले)", "ब्लॉक", "कारवाई", "कार्रवाई"),
    "offers money or a reward": (
        r"\b(refund|cashback|lottery|prize|reward)\b", r"\bwon\b.{0,30}\b(rs|inr|lakh|crore|prize)\b",
        "रिफंड", "इनाम", "बक्षीस", "लॉटरी", "कैशबैक", "कॅशबॅक"),
    "asks to scan a QR code or click": (
        r"\bscan\b", r"\b(click|tap)\b.{0,20}\b(here|link|below|button)\b",
        "स्कैन", "स्कॅन", "क्लिक"),
}
# Scanning alone is normal (events, menus), so this group needs another group beside it.
WEAK = {"asks to scan a QR code or click"}


def clean(text: str) -> str:
    text = str(text)[:5000].lower()
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"(https?://|www\.)\S+", " ", text)
    text = re.sub(r"\S+@\S+", " ", text)
    text = re.sub(r"[^a-z\s]", " ", text)
    return re.sub(r"\s+", " ", text).strip()


@lru_cache(maxsize=1)
def _model() -> dict:
    return json.loads(MODEL_PATH.read_text(encoding="utf-8"))


def ml_score(text: str) -> float | None:
    """Probability from 0 to 1, or None when there are too few known English words."""
    if not MODEL_PATH.exists():
        return None
    model = _model()
    words = [w for w in clean(text).split() if len(w) >= 2]
    counts: dict[str, int] = {}
    for term in words + [f"{a} {b}" for a, b in zip(words, words[1:])]:
        if term in model["terms"]:
            counts[term] = counts.get(term, 0) + 1
    if sum(" " not in term for term in counts) < MIN_KNOWN_WORDS:
        return None
    weights = {t: (1 + math.log(n)) * model["terms"][t][0] for t, n in counts.items()}
    norm = math.sqrt(sum(w * w for w in weights.values()))
    total = model["intercept"] + sum(w / norm * model["terms"][t][1] for t, w in weights.items())
    return round(1 / (1 + math.exp(-total)), 4)


def analyze_text(subject: str | None, body: str | None) -> dict:
    text = f"{subject or ''} {body or ''}".strip()
    lowered = text.lower()
    groups = [name for name, patterns in RULES.items() if any(re.search(p, lowered, re.S) for p in patterns)]
    strong = [g for g in groups if g not in WEAK]
    probability = ml_score(text)
    ml_high = probability is not None and probability >= ML_THRESHOLD
    suspicious = bool(strong) and (len(groups) >= 2 or ml_high)
    reasons = [f"message {g}" for g in groups] if suspicious else []
    if suspicious and ml_high:
        reasons.append(f"message wording looks like known scam emails (ML {probability:.2f})")
    return {"suspicious": suspicious, "ml_probability": probability, "rule_groups": groups, "reasons": reasons}
