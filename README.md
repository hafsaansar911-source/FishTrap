# 🛡️ PhishTrap AI
Intelligent phishing detection, email security, threat monitoring and awareness training (Flask + SQLite).

## Quick start (Windows 11)
1. Install **Python 3.10+** from python.org (tick *Add python.exe to PATH*).
2. Unzip this folder, double-click **START.bat**. First run creates a virtual environment and installs dependencies (internet needed once).
3. The console prints a one-time admin password (also in `data/FIRST_RUN_PASSWORD.txt`). Browser opens at http://127.0.0.1:5000. Sign in as `admin`, then change the password in **Settings**.

Manual: `python -m venv .venv && .venv\Scripts\activate && pip install -r requirements.txt && python app.py`
Tests: `python -m unittest tests.test_phishtrap -v`

## Phone + laptop demo on the same Wi-Fi
By default the server listens on **127.0.0.1 only** (not exposed). For the demo run **START_LAN.bat**, find the laptop's IPv4 address with `ipconfig`, open `http://<that-ip>:5000` on the phone. Allow Python through Windows Firewall for *Private* networks when asked. Training links use the host you browsed with, so generate them from the LAN address if you want the phone to open them. Stop the server afterwards.

## What works offline vs online
| Check | Needs internet/API? |
|---|---|
| Email format, disposable list, lookalike/typo domains | No |
| URL structure analysis (HTTPS, IP host, `@`, punycode, TLD, keywords, brand-in-subdomain…) | No |
| Email text analysis (urgency, credential requests, fake offers, impersonation, link/anchor mismatch, attachments) | No |
| Risk score, alerts, dashboard, simulation, self-test, reports | No |
| Domain DNS existence and MX records | **Internet** (Settings → online checks) |
| Redirect trace (HEAD only, public hosts only) | **Internet**, opt-in per scan |
| Google Safe Browsing reputation | **Internet + `GSB_API_KEY`** |
| AI explanation of the findings | **Internet + `ANTHROPIC_API_KEY`** + Settings toggle |

No API key is required. Optional keys (set before starting, e.g. `set GSB_API_KEY=...`). If a feed is not configured the result says so, and no reputation verdict is ever invented. The AI only explains findings; it never changes the score.

## Scoring
Score = sum of weighted findings, capped at 100. **Low** <25, **Medium** 25-49, **High** 50-74, **Critical** ≥75. Alerts are created at/above the threshold in Settings (default 40).

## Safety design
Passwords hashed (scrypt), CSRF tokens, login/IP rate limits, parameterised SQL, upload limited to `.eml/.txt` ≤1 MB read in memory only, security headers, CSV-injection guard, output auto-escaped. Pages are never opened by scans. The simulation uses fictional brands, its page has **no input fields**, and stores only an anonymous event name. PhishTrap never accesses or modifies external accounts.

## Known limitations (be honest in your presentation)
* Rule-based detection cannot catch well-written, keyword-free social engineering (the self-test includes one such case that fails on purpose).
* Lookalike matching can false-positive on short legitimate names. A valid email format never proves a real mailbox.
* Development server (Flask) is for demos, not production. Use a real WSGI server + HTTPS for deployment.
* `START.bat` was written for Windows 11 but could only be tested logic-wise; the Python app itself was tested on Linux.

See `docs/ARCHITECTURE.md`, `docs/architecture.svg`, `docs/dataflow.svg`, `PROJECT_PROGRESS.md`.
