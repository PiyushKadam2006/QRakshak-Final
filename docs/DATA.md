# Data sources and how the demo data was made

| Data | Used for | Licence or origin |
|---|---|---|
| [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) | Link model | CC BY 4.0 |
| `malicious_phish.csv`, `ealvaradob/phishing-dataset` | Link model | Public datasets, named in `module_b/README.md`. Check their licence pages |
| [Phishing-Email-Dataset](https://github.com/rokibulroni/Phishing-Email-Dataset) | Message text model | Its README says CC BY-SA 4.0. Emails are not stored here |
| Sample emails | Demo and tests | Made by `module_a/make_samples.py` and `make_extra_samples.py` |
| Login records | Demo and tests | Made by us, see below |

## Normal and attack logins

**`sample_data/demo/demo_logins.json`**, for the made-up user `asha@demo.example`:

- **Normal:** one login a day from 1 to 28 December 2026, from Pune, on the device `ASHA-PHONE`, between 04:00 and
  12:00 UTC, with 1 MFA request.
- **Attack:** one login 40 minutes after the phishing email, from Frankfurt, on `UNKNOWN-PC`, with 4 MFA requests.
  Frankfurt is 6,679 km from the login 20 minutes earlier.

**`sample_data/module_c/`** holds the separate test scenarios for Module C. Its README describes each one.

All IP addresses come from ranges reserved for documentation. All demo websites end in `.example` or are never opened.
