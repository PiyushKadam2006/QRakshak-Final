"""Creates 4 extra made-up emails in sample_data/extra_emails: Hindi, Marathi, text-only scam and a normal notice.

Run: python make_extra_samples.py
"""
import io
from email.message import EmailMessage
from pathlib import Path

import qrcode

OUT = Path(__file__).resolve().parent / "sample_data" / "extra_emails"


def save(name, sender, subject, body, qr=None):
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = sender, "Asha <asha@demo.example>", subject
    mail["Date"], mail["Message-ID"] = "Tue, 29 Dec 2026 10:00:00 +0530", f"<{name}@demo.example>"
    mail.set_content(body)
    if qr:
        image = io.BytesIO()
        qrcode.make(qr).save(image, "PNG")
        mail.add_attachment(image.getvalue(), maintype="image", subtype="png", filename="qr.png")
    (OUT / f"{name}.eml").write_bytes(mail.as_bytes())


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    save("20_hindi_phishing", "SBI <help@sbi-kyc-update.example>", "केवाईसी अपडेट करें",
         "आपका खाता ब्लॉक हो जाएगा। तुरंत QR कोड स्कैन करें और केवाईसी पूरा करें।",
         "http://sbi-kyc-update.example/login?user=asha")
    save("21_marathi_phishing", "SBI <help@sbi-kyc-update.example>", "केवायसी अपडेट करा",
         "तुमचे खाते बंद होईल. ताबडतोब QR कोड स्कॅन करा आणि केवायसी पूर्ण करा.",
         "http://sbi-kyc-update.example/login?user=asha")
    save("22_text_only_scam", "Bank Help <help@bank-help.example>", "Final notice",
         "Your account will be blocked today. Reply urgently and share your OTP and card PIN to verify your account.")
    save("23_normal_notice", "College Office <office@college.example>", "Annual day practice",
         "Practice for the annual day starts at 4 PM in the main hall. Please bring your identity card.")
    print("Created 4 emails in", OUT)


if __name__ == "__main__":
    main()
