# PROJECT_PROGRESS

## Completed and tested (automated: 22 unit/integration tests pass; plus a live-server run over HTTP)
* A Email address checker · B Email analyzer (paste + .eml/.txt) · C URL scanner · D Risk engine + score breakdown
* E Alerts (auto-create, history, reviewed status, admin-only review) · F Safe simulation (fictional brands, no inputs, anonymous events)
* G System self-detection of generated emails/links · H Self-test (expected vs actual, includes a deliberate known-limitation failure)
* I Dashboard + Live Monitoring from real DB data · J Recommendations/warnings · K History search/filter, CSV and PDF reports
* Login, roles (admin/viewer), password hashing, CSRF, rate limiting, upload validation

## Not verified
* `START.bat` / `START_LAN.bat` on a real Windows 11 machine (written carefully, not executed here).
* Online features: DNS/MX, redirect trace, Google Safe Browsing, AI explanation. The sandbox had no internet or API keys, so only the offline-fallback paths ran.

## Pending / ideas
* ML classifier for keyword-free social engineering · VirusTotal/PhishTank feeds · DKIM/SPF header validation · HTTPS for LAN mode.

## Continue
`python app.py` → edit rules in `detector.py` (lists at top) → add cases to `CASES` in `app.py` and `tests/` → `python -m unittest tests.test_phishtrap`.
