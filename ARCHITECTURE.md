# Architecture & Data Flow

![Architecture](architecture.svg)
![Data flow](dataflow.svg)

## Modules
* `detector.py`: stateless engine (email address, URL, email text, unified risk, optional AI explanation). Every finding is `{rule, points, text, source: offline|online}`.
* `app.py`: Flask routes, auth/CSRF/rate-limit, SQLite access, alert pipeline, simulation, self-test, reports.
* `templates/`, `static/style.css`: Jinja pages (dark navy/cyan, responsive sidebar). Live Monitoring polls `/api/live` every 4 s.
* SQLite tables: `users, scans, alerts, sim_links, sim_events, selftests, reports, settings`.

## Pipeline
User input → validation → `detector` → `save_scan` (scans table) → if score ≥ threshold → `alerts` row → dashboard/live read the same tables. System-generated content (training emails/links, self-test samples) uses the identical engine.

```mermaid
flowchart LR
 U[User] --> W[Flask routes + auth/CSRF/rate limit] --> D[Detector: offline rules + optional online checks]
 D --> S[(SQLite)] --> A[Alerts] --> UI[Dashboard / Live / Reports]
 SIM[Simulation + Self-test generators] --> D
```
