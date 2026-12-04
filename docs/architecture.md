# Architecture

```
                         HPE Aruba Networking Central (New Central)
                       ▲ REST API: poll, sweep, apply   │ webhooks (optional, when published)
                       │                                ▼
┌──────────────────────────────── Central Hub (one process) ───────────────────────────────────┐
│ FastAPI (uvicorn)                                                                            │
│  ├─ /webhook/central/<token> ──► normalize ──► alerts ──► incidents ──► AI agent (optional)  │
│  ├─ dashboard (login, CSRF)                         │            │                           │
│  └─ /api/v1 (bearer token)                          ▼            ▼                           │
│ background loops                               notifications ◄── findings ◄── detectors      │
│  ├─ poller: alerts 2 min, events 5 min                ▲            ▲                          │
│  ├─ incident analysis                                 │            └── sweep (device state,   │
│  ├─ proactive sweep + finding analysis + fix plans    │                client counts, events)│
│  ├─ notification flush, daily summary                 │                                       │
│  └─ chat commands (APPROVE / REJECT / ...) ───────────┤                                       │
│ SQLite (data/central-hub.db)                          │                                       │
└───────────────────────────────────────────────────────┼───────────────────────────────────────┘
                                                        ▼
                 Telegram Bot API · WhatsApp Cloud API · wa-gateway (Node, 127.0.0.1:3100)
```

## Components (`app/`)

| Module | Role |
|---|---|
| `main.py` | FastAPI app: lifecycle, network guard, security headers, login/CSRF, webhook, dashboard, API |
| `config.py` | Settings from the environment and `.env` |
| `settings_store.py` | Settings saved from the dashboard (encrypted secrets, audit) |
| `db.py` | SQLite schema and helpers (one connection + lock, WAL) |
| `central.py` | Central REST client (OAuth, retries, paging) and the alert/event poller |
| `normalize.py` | Turns webhook and API payloads into one alert/event format |
| `notify.py` | Telegram / WhatsApp senders, auto-notify rules, consolidated outbox |
| `licensing.py` | Device subscription (license) state from the device inventory and GreenLake end dates |
| `greenlake.py` | GreenLake platform API client (read-only: subscriptions) |
| `incidents.py` | Groups alerts into incidents, schedules AI analysis, incident messages |
| `agent.py` | Claude agent loop with read-only tools for incidents and findings |
| `detectors.py` | Rule-based detectors D1–D9 (pure functions) |
| `sweep.py` | Proactive sweep: signals, findings lifecycle, baselines, finding messages, daily summary |
| `plans.py` | Fix plans: build against current config, diff, approve/apply with rollback |
| `report.py` | Rule-based STATUS report: offline/license, client issues, recurring issues, correlation |
| `chat.py` | Chat commands over the WhatsApp gateway inbox and Telegram |
| `logging_setup.py` | Console + rotating log files |

`wa-gateway/index.js` is a small Node service (Baileys) for WhatsApp QR login: `/status`, `/send`, `/inbox`,
`/logout`, all on `127.0.0.1` with a token.

## Data (`data/central-hub.db`)

| Table | Content |
|---|---|
| `alerts`, `events` | Normalized alerts and events with the raw payload |
| `incidents`, `incident_alerts` | Incidents, their alerts and AI analysis |
| `findings`, `baselines`, `device_state` | Proactive findings, per-hour-of-week baselines, last device state |
| `plans` | Fix plans with steps, diff, decision and result |
| `recipients`, `notify_log`, `outbox` | Notification recipients, delivery log, queued notifications |
| `device_license`, `subscriptions` | Subscription key and tier per device; GreenLake subscriptions with end date and status |
| `webhook_log` | Last webhook requests |
| `settings`, `config_audit` | Dashboard settings (encrypted secrets) and their audit trail |

Old rows are purged after `RETENTION_DAYS` (open alerts and open findings are kept).

## Design choices

- **One process, SQLite**: simple to run and back up; background loops share the process. Run one instance per
  database.
- **Polling first, webhooks optional**: works without exposing anything to the internet.
- **Rules detect, AI explains**: detection and notification never depend on the AI or its cost.
- **Human in the loop for writes**: every change to Central is a reviewed plan with rollback.
