# Security

## Exposure

| Surface | Who can reach it |
|---|---|
| `/webhook/central/<token>`, `/healthz` | Anyone who can reach the app (internet only if you publish it) |
| Dashboard, `/api/v1` | Only `DASHBOARD_ALLOW_CIDRS` (private networks by default), and only with a login or bearer token |
| WhatsApp gateway | `127.0.0.1` only, token required |

By default `./run.sh` listens on `127.0.0.1`; nothing is reachable from other machines. The network guard in the app
returns 404 for any non-webhook path requested from outside the allowed networks, also through tunnels and reverse
proxies (the real client IP comes from trusted `X-Forwarded-For` or `Cf-Connecting-Ip`).

## Authentication and sessions

- One admin user. Password from `ADMIN_PASSWORD` until changed in Settings; then stored as a salted scrypt hash.
- Failed logins are slowed down; login redirects only go to local paths.
- Signed session cookie, `HttpOnly`, `SameSite=Lax`, `Secure` when `COOKIE_SECURE=1`, 12-hour lifetime.
- CSRF token on every form.
- Security headers: `Content-Security-Policy` (no external sources, no framing), `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`; API and webhook responses are `no-store`.
- `/api/v1` uses a bearer token compared in constant time; empty token = API off.

## Webhooks

- The URL contains a long random token; a wrong token gets 404.
- GreenLake's verification challenge is answered with an HMAC of the shared secret.
- Signatures (RFC 9421 HTTP message signatures, legacy HMAC) are checked; `WEBHOOK_HMAC_MODE=enforce` rejects invalid
  ones. Start with `log` and switch to `enforce` once the Webhook log shows `valid`.
- Bodies are size-limited; Central test messages and sample alerts are not stored.

## Secrets

| Secret | Stored in |
|---|---|
| `SECRET_KEY`, initial admin password, tokens | `.env` (`chmod 600`, created by `./run.sh`) or `/etc/central-hub/central-hub.env` (`640 root:centralhub`) |
| Secrets saved in Settings (Central client secret, API keys, bot tokens) | SQLite, encrypted with Fernet using a key derived from `SECRET_KEY` |
| WhatsApp session | `data/wa-auth/` (`chmod 700`) |

Never commit `.env`, `data/` or `logs/` (they are in `.gitignore`). Secrets are never shown in full in the dashboard,
never written to logs by the app, and redacted from everything the AI agent sees and from plan views.

## Changes to Central

- The Central API client is used read-only, except when an admin approves a fix plan.
- Writing needs all of: `PLANS_WRITE_ENABLED`, a plan younger than `PLAN_TTL_MINUTES`, an explicit approval (typed
  plan id in the dashboard, or an allow-listed chat approver within `CHAT_APPROVE_MAX_AGE_MINUTES`).
- Plans proposed by the agent are limited to update / assign / unassign on a short list of profile types, never
  secrets. Failed steps roll back; every apply is audited.
- For monitoring only, use a read-only Central API client.

## AI

The agent has read-only tools only. It sends alert, event and device data (names, MACs, IPs) to the Anthropic API.
Turn `AGENT_MODE` off if that is not acceptable.

## Hardening checklist

- [ ] Keep `HOST=127.0.0.1` unless the dashboard must be reached from the LAN; then use HTTPS.
- [ ] Behind HTTPS: `COOKIE_SECURE=1`.
- [ ] Publish only `/webhook/central/*` and `/healthz` (see [publishing.md](publishing.md)).
- [ ] `WEBHOOK_HMAC_MODE=enforce` once signatures validate.
- [ ] Change the admin password after the first login.
- [ ] Narrow `DASHBOARD_ALLOW_CIDRS` to your admin networks.
- [ ] Use a dedicated number for the WhatsApp QR gateway, or the official Cloud API.
- [ ] Keep `PLANS_WRITE_ENABLED=0` until you need it; keep `CHAT_APPROVERS` short.
- [ ] Back up `.env` and `data/` and store the backups privately.
