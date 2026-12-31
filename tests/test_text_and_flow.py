"""Message text check, single incident and extra language samples."""
import pytest

from evaluation import EXTRA, SAMPLES, evaluate_links
from incident import investigate, load_demo_logins
from integration.pipeline import analyze_email
from module_b.text_analyzer import analyze_text, ml_score


@pytest.mark.parametrize("text", [
    "Your account will be blocked today. Share your OTP to verify your account.",
    "आपका खाता ब्लॉक हो जाएगा। तुरंत केवाईसी पूरा करें।",
    "तुमचे खाते बंद होईल. ताबडतोब केवायसी पूर्ण करा.",
])
def test_scam_wording_is_found(text):
    assert analyze_text("", text)["suspicious"]


@pytest.mark.parametrize("text", [
    "Your electricity bill is ready. Click here to view it.",
    "Your OTP is 123456. Do not share it with anyone.",
    "Your order has shipped and will arrive within 24 hours.",
    "Team lunch tomorrow, please confirm your attendance.",
    "Scan the QR for event details.",
])
def test_normal_wording_is_not_flagged(text):
    assert not analyze_text("", text)["suspicious"]


def test_ml_gives_no_score_for_very_short_text():
    assert ml_score("hello") is None


def test_text_only_scam_is_not_low():
    result = analyze_email((EXTRA / "22_text_only_scam.eml").read_bytes())
    assert result["risk_level"] == "MEDIUM" and result["text_analysis"]["suspicious"]


def test_normal_notice_is_low():
    assert analyze_email((EXTRA / "23_normal_notice.eml").read_bytes())["risk_level"] == "LOW"


@pytest.mark.parametrize("name", ["20_hindi_phishing", "21_marathi_phishing"])
def test_indian_language_phishing_makes_one_incident(name):
    report = investigate((EXTRA / f"{name}.eml").read_bytes(), *load_demo_logins())
    assert report["verdict"]["risk_level"] == "HIGH" and len(report["incidents"]) == 1


def test_first_sample_is_high_through_short_link():
    assert analyze_email((SAMPLES / "01_phishing_qr.eml").read_bytes())["risk_level"] == "HIGH"


def test_link_csv_evaluation(tmp_path):
    file = tmp_path / "links.csv"
    file.write_text("url,label\nhttp://sbi-kyc-update.example/login,1\nhttps://www.python.org,0\n", encoding="utf-8")
    result = evaluate_links(file)
    assert result["precision"] == result["recall"] == 1 and result["false_positive_rate"] == 0
