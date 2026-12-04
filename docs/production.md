# Production deployment

Two supported ways to run Central Hub in production:

| | `./run.sh` | systemd install (`deploy/install.sh`) |
|---|---|---|
| Platforms | Linux, macOS | Ubuntu 22.04 / 24.04 (Debian-like) |
| Runs as | the user who starts it | dedicated `centralhub` system user, hardened units |
| Starts at boot | add the cron line below | yes |
| Config | `.env` in the project folder | `/etc/central-hub/central-hub.env` |
| Data / logs | `./data`, `./logs` | `/var/lib/central-hub`, `/var/log/central-hub` + journald |

Run **one** instance per database: the app keeps background loops (poller, sweep, notifications) in-process and uses
SQLite, so do not run several workers or copies against the same `data/`.

## Option 1: `./run.sh` on a server

```bash
./run.sh
```

Start at boot (crontab of the same user, `crontab -e`):

```
@reboot cd /opt/central-hub && ./run.sh >/dev/null 2>&1
```

For a process supervisor or container, use `./run.sh foreground` (keeps the web app in the foreground; the WhatsApp
gateway runs in the background).

## Option 2: systemd install (Ubuntu)

```bash
sudo bash deploy/install.sh
```

Without the WhatsApp QR gateway:

```bash
sudo WITH_WA=0 bash deploy/install.sh
```

The installer copies the code to `/opt/central-hub`, creates the `centralhub` user, a Python environment, the env file
`/etc/central-hub/central-hub.env` (random secrets, `chmod 640 root:centralhub`), the helper commands
`central-hub-set-secret`, `central-hub-set-anthropic-key`, `central-hub-webhook-url`, and the `central-hub` /
`wa-gateway` services. Re-running it updates the code and keeps the env file and data.

The service listens on `127.0.0.1:8000`; put HTTPS in front:

- Public domain: `deploy/Caddyfile` (Let's Encrypt), see [publishing.md](publishing.md).
- Internal IP only: `deploy/Caddyfile.internal-ip` (Caddy internal CA; replace `192.0.2.10` with the server IP).
  Its `:8081` listener serves only the webhook and health check to a Cloudflare quick tunnel
  (`deploy/cloudflared-quick.service`); `sudo central-hub-webhook-url` prints the current tunnel URL.

| Task | Command |
|---|---|
| Status | `systemctl status central-hub wa-gateway` |
| Logs | `sudo journalctl -u central-hub -f`, files in `/var/log/central-hub/` |
| Restart | `sudo systemctl restart central-hub wa-gateway` |
| Update | copy the new code, `sudo bash deploy/install.sh` |

## HTTPS and cookies

Behind HTTPS set `COOKIE_SECURE=1` and `PUBLIC_BASE_URL=https://…`. Over plain HTTP (only acceptable on a trusted
LAN or `127.0.0.1`), `COOKIE_SECURE=0` is required or the login does not stick.

## Backups

Back up while running (SQLite WAL is safe to copy with the backup API):

```bash
.venv/bin/python -c "import sqlite3; s=sqlite3.connect('data/central-hub.db'); d=sqlite3.connect('central-hub-backup.db'); s.backup(d)"
```

Also back up `.env` (or `/etc/central-hub/central-hub.env`) and `data/wa-auth/` (WhatsApp session). Keep backups
private: the database contains alert data, and secrets saved in Settings (encrypted with `SECRET_KEY`).

## Upgrades

1. `./run.sh stop` (or `systemctl stop central-hub`).
2. Back up `data/` and `.env`.
3. Replace the code (`git pull`).
4. `./run.sh` (reinstalls dependencies when `requirements.txt` changed). Database tables are created or extended
   automatically.
5. `./run.sh status`, check `logs/error.log`.

## Monitoring

- `GET /healthz` returns `{"status":"ok","version":"…"}`; use it for uptime checks.
- `logs/error.log` only holds warnings and errors; alert on new lines there.
- The dashboard shows the last webhook, last poll, poll errors and the last sweep (Alerts and Findings pages).

## Sizing

One small VM (1 vCPU, 1 GB RAM) is plenty for hundreds of devices. Disk use is dominated by events
(`RETENTION_DAYS`, default 30). Central API usage: about 1 alerts call per 2 minutes, 1 events call per site per
5 minutes, and 3–4 calls per sweep; stay within your Central API daily quota for large numbers of sites.
