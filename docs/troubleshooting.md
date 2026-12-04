# Troubleshooting

## Where to look

| File | Content |
|---|---|
| `logs/run.log` | What `./run.sh` did: installs, starts, stops, failures |
| `logs/error.log` | Warnings and errors only: start here |
| `logs/central-hub.log` | Everything the app logs (requests, polls, sweeps, notifications) |
| `logs/central-hub.console.log` | Raw output of the web process (crashes before logging starts) |
| `logs/wa-gateway.log` | WhatsApp gateway |

Logs rotate at 10 MB. systemd install: `/var/log/central-hub/` and `journalctl -u central-hub -u wa-gateway`.

`./run.sh status` shows whether the processes run and answer `/healthz`. `./run.sh foreground` shows startup output
directly. More detail: `LOG_LEVEL=DEBUG` in `.env`, then `./run.sh restart`.

## Starting

| Symptom | Fix |
|---|---|
| `Python 3.10+ is still not available` | Install Python 3.10+ manually (python.org, your package manager), then `./run.sh`. |
| `installing Python dependencies failed` | No internet or a proxy: set `HTTPS_PROXY`/`HTTP_PROXY` in the shell and run again; details in `logs/run.log`. |
| `port 8000 on 127.0.0.1 is in use` | Another program uses the port: set `PORT=8010` in `.env` (and `PUBLIC_BASE_URL`). |
| `Configuration incomplete: …` | A required value in `.env` is empty or too short (`SECRET_KEY` ≥ 32, `ADMIN_PASSWORD` ≥ 10, `WEBHOOK_PATH_TOKEN` ≥ 16). Fix the value, or delete `.env` to have a new one generated (a new `SECRET_KEY` makes secrets saved in Settings unreadable: enter them again). |
| WhatsApp gateway skipped | Node.js 20+ is missing; install it, `./run.sh restart`. |
| `the WhatsApp gateway exited right away` | Port 3100 in use or a broken session: see `logs/wa-gateway.log`. |

## Dashboard

| Symptom | Fix |
|---|---|
| Login succeeds but goes back to the login page | `COOKIE_SECURE=1` over plain HTTP: set `COOKIE_SECURE=0` or use HTTPS. |
| 404 for every page from another machine | Its IP is not in `DASHBOARD_ALLOW_CIDRS`, or `HOST` is `127.0.0.1`. |
| Forgot the admin password | Stop, delete the `admin_password_hash` row (`sqlite3 data/central-hub.db "DELETE FROM settings WHERE key='admin_password_hash'"`), set `ADMIN_PASSWORD` in `.env`, start. |

## Central API

| Symptom | Fix |
|---|---|
| `token 400/401 unauthorized_request` | Wrong or rotated client ID/secret, a deleted API client, or one made for Classic Central. Re-enter it in Settings and **Test Central connection**. |
| `CERTIFICATE_VERIFY_FAILED` | SSL inspection on the network: install the corporate root CA in the OS trust store, or set `CENTRAL_CA_BUNDLE`. |
| `403` | The API client's role cannot read that resource, or the feature needs another license. |
| `429` | Central API rate limit: increase the poll intervals. |
| No events, no findings | Polling is not configured; events only come from the API. |

## Webhooks

| Symptom | Fix |
|---|---|
| Nothing in the Webhook log | Not published, or blocked: `curl https://<host>/healthz` from outside; check DNS, tunnel or port forward. |
| Central reports 404 | The token in Central's URL differs from `WEBHOOK_PATH_TOKEN`. |
| Verification failed | The shared secret in Central and in Settings differ. |
| Signature `invalid` | Keep `WEBHOOK_HMAC_MODE=log` (the URL token still protects the endpoint) and compare the secrets. |

## Notifications

| Symptom | Fix |
|---|---|
| Nothing is sent | Auto-notify off, severity below the minimum, a filter excludes it, or no enabled recipients. Check the delivery log. |
| WhatsApp "not connected" | Notifications → scan the QR again; `logs/wa-gateway.log`. |
| Cloud API error 131047/131026 | Outside the 24-hour window without a template, or the template is not approved. |
| Chat command gets no answer | Sender not in Approvers, chat commands off, a group chat, or sent from the gateway number itself. |

## AI agent

| Symptom | Fix |
|---|---|
| `Anthropic account has no credit left` | Top up at console.anthropic.com (Plans & Billing). Detection and rule-based messages keep working. |
| `monthly token budget exhausted` | Raise `AGENT_MONTHLY_TOKEN_BUDGET` or wait for next month. |
| Analysis stays `skipped` | AI investigation off, agent mode off or no key, or Info severity. |
