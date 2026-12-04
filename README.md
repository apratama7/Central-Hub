# Central Hub

Self-hosted companion for **HPE Aruba Networking Central (New Central)** that turns alerts and events into action:
a dashboard, WhatsApp/Telegram notifications, AI-assisted incident analysis, proactive troubleshooting and
human-approved fix plans.

```bash
./run.sh
```

That is the whole install. The first run creates a Python environment, installs every dependency, writes a `.env`
with random secrets, starts the app and checks that it is healthy. Open **http://127.0.0.1:8000** and sign in as
`admin` with the `ADMIN_PASSWORD` from `.env`.

> Central Hub is an independent project and is not affiliated with or endorsed by HPE.

## What it does

| Feature | Description |
|---|---|
| **Alerts and events** | Polls Central's REST API (alerts every 2 min, events every 5 min) and receives Central webhooks when published. |
| **Dashboard** | Alerts, incidents, findings, fix plans, events, webhook log and settings, with login and CSRF protection. |
| **Notifications** | Telegram, WhatsApp Cloud API (official) or a WhatsApp QR-login gateway, with rules. Everything is consolidated into one message per window (default 5 min), same issue at many sites = one entry. |
| **AI incident analysis** (optional) | Alerts from one site are grouped into an incident and investigated by a Claude agent with read-only tools. |
| **Proactive troubleshooting** | A health sweep runs rule-based detectors (device offline, IP change, auth server down, auth failure spikes, DHCP timeouts, onboarding failures, poor signal, client drops, config changes) and opens *findings* before users complain. No AI needed. |
| **Fix plans** | The agent may propose a small config change; an admin approves it in the dashboard or by replying `APPROVE P-XXXXXX` in chat. Nothing is written to Central without that approval. |
| **Chat commands** | `STATUS [site]` (rule-based report: offline APs vs license, client issues across sites, recurring issues, correlated next steps), `PLANS`, `APPROVE`, `REJECT`, `REBUILD` from allow-listed WhatsApp numbers or Telegram chats. |
| **Read-only API** | `/api/v1` for findings, plans and the daily summary (used by the aruba-central MCP server in Claude Desktop). |
| **Logs** | Everything goes to `logs/`: `central-hub.log`, `error.log` (warnings and errors only), `wa-gateway.log`, `run.log`. |

## Requirements

- Linux or macOS with `bash`.
- Python 3.10+ (installed automatically with apt, dnf, yum or Homebrew when missing).
- Optional: Node.js 20+ for the WhatsApp QR-login gateway (installed automatically on macOS with Homebrew; on Linux
  install it from nodejs.org or NodeSource). Without it, everything else works.
- Outbound HTTPS to Central's API gateway, `sso.common.cloud.hpe.com`, and the notification/AI services you use.

## Commands

| Command | What it does |
|---|---|
| `./run.sh` | Install/update dependencies when needed, create `.env` on first run, start in the background, health check |
| `./run.sh stop` | Stop the app and the WhatsApp gateway |
| `./run.sh restart` | Stop, then start (use after editing `.env`) |
| `./run.sh status` | Running state and health |
| `./run.sh logs` | Follow `logs/central-hub.log` |
| `./run.sh test` | Run the test suites |
| `./run.sh foreground` | Run in the foreground (containers, process supervisors) |

## First steps after starting

1. Sign in, open **Settings → Aruba Central API**, enter the region base URL, client ID and client secret
   (HPE GreenLake → Manage Workspace → Personal API clients → for the Central instance), and click
   **Test Central connection**. Alerts and events start flowing within two minutes.
2. **Notifications**: add a Telegram bot token or scan the WhatsApp QR code, then add recipients and turn on
   auto-notify.
3. Optional: **AI agent** (Anthropic API key), **Proactive troubleshooting** (shadow → active), **Chat commands**.

Details: [docs/getting-started.md](docs/getting-started.md).

## Receiving webhooks from Central (publishing)

By default Central Hub listens on `127.0.0.1` and is **not reachable from the internet**. It still gets every alert
through API polling (within about two minutes). To also receive Central's **webhooks** in real time, the webhook
endpoint `https://<your-domain>/webhook/central/<WEBHOOK_PATH_TOKEN>` must be reachable over HTTPS from the internet.
Pick one:

- **Cloudflare Tunnel** (no open ports): `cloudflared tunnel --url http://127.0.0.1:8000` for a quick test, or a named
  tunnel with your own domain for production, limited to `/webhook/central/*`.
- **Reverse proxy + domain**: Caddy (`deploy/Caddyfile`) or nginx with a public DNS name, ports 80/443 forwarded to
  the server, the dashboard limited to internal IPs.

Then create the webhook in Central with that URL and a shared secret, and enter the same secret in
**Settings → Webhook from Central**. Step-by-step guide: [docs/publishing.md](docs/publishing.md).

## Documentation

| Document | Content |
|---|---|
| [Getting started](docs/getting-started.md) | `./run.sh`, first login, connecting Central, notifications |
| [Configuration](docs/configuration.md) | Every setting in `.env` and on the Settings page |
| [Publishing webhooks](docs/publishing.md) | Making the webhook reachable from Central safely |
| [Production deployment](docs/production.md) | systemd install, HTTPS, backups, upgrades, monitoring |
| [Features](docs/features.md) | Incidents and AI, proactive findings, fix plans, chat commands, daily summary |
| [Notifications](docs/notifications.md) | Telegram, WhatsApp Cloud API, WhatsApp QR gateway, rules |
| [API](docs/api.md) | Read-only `/api/v1` and the webhook endpoint |
| [Security](docs/security.md) | Threat model, secrets, hardening checklist |
| [Troubleshooting](docs/troubleshooting.md) | Logs and common problems |
| [Architecture](docs/architecture.md) | Components, data flow, storage |
| [Development](docs/development.md) | Code layout, tests, local development |

## Project layout

```
run.sh               one-command launcher
app/                 FastAPI application (dashboard, webhook, poller, sweep, agent, plans, chat)
wa-gateway/          optional WhatsApp QR-login sidecar (Node.js)
deploy/              systemd units, Caddy configs and helpers for a Linux server install
docs/                documentation
tests/               test suites (./run.sh test)
.env.example         every setting with its default
```

Runtime folders created by `./run.sh` and ignored by git: `.venv/`, `.env`, `data/` (SQLite database, WhatsApp
session), `logs/`, `run/` (pid files).

## License

MIT, see [LICENSE](LICENSE).
