"""Simulated live logins for the demo. No real account or password is used.

The user's normal habits are copied from the demo history and moved to the days before the email.
One normal login is added 5 minutes before the email, so the system knows where the user was.
"""
from datetime import datetime, timedelta

from incident import load_demo_logins

CITIES = {
    "Pune": (18.5204, 73.8567), "Mumbai": (19.0760, 72.8777), "Delhi": (28.6139, 77.2090),
    "Bengaluru": (12.9716, 77.5946), "Singapore": (1.3521, 103.8198), "Frankfurt": (50.1109, 8.6821),
    "New York": (40.7128, -74.0060),
}
USUAL_DEVICE, UNKNOWN_DEVICE = "USUAL-PHONE", "UNKNOWN-PC"


def _time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def _text(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_login(user_id, email_time, minutes, city, device, mfa_requests=1, number=1):
    """One simulated login, some minutes after the email."""
    latitude, longitude = CITIES[city]
    return {"login_id": f"LIVE{number:03}", "user_id": user_id,
            "timestamp": _text(_time(email_time) + timedelta(minutes=minutes)),
            "latitude": latitude, "longitude": longitude, "device_id": device,
            "ip_address": "203.0.113.10" if device == USUAL_DEVICE else "198.51.100.77",
            "mfa_attempts": int(mfa_requests), "status": "success"}


def make_history(user_id, email_time):
    """Normal logins for this user, ending 5 minutes before the email."""
    history, _ = load_demo_logins()
    received = _time(email_time)
    last_day = max(_time(login["timestamp"]) for login in history)
    move = timedelta(days=(received.date() - last_day.date()).days - 1)
    moved = [{**login, "user_id": user_id, "device_id": USUAL_DEVICE,
              "timestamp": _text(_time(login["timestamp"]) + move)} for login in history]
    recent = make_login(user_id, email_time, -5, "Pune", USUAL_DEVICE)
    return moved + [{**recent, "login_id": "LAST-NORMAL"}]
