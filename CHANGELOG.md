# Changelog

## 1.1.0 (2026-12-04)

- Consolidated notifications: alerts, findings and incidents go to an outbox and are sent as one message per window
  (default 5 min, set in Notifications). The same issue at many sites is one entry listing the sites. Critical can
  still go out right away. Replaces `NOTIFY_DIGEST_THRESHOLD`.
- License check for offline devices: the device inventory is read every `LICENSE_REFRESH_MINUTES`; D1 findings,
  device-down alerts and the daily summary say whether a device is unlicensed / expired or really down.

## 1.0.0 (2026-12-04)

First public release.

- One-command launcher `./run.sh` (installs Python dependencies and the optional WhatsApp gateway, generates `.env`
  with random secrets, starts, health-checks; `stop`, `restart`, `status`, `logs`, `test`, `foreground`).
- Logging to `logs/` (`central-hub.log`, `error.log`, `wa-gateway.log`, `run.log`) with rotation.
- New Central webhooks (verification challenge, rate negotiation, RFC 9421 signatures) and API polling.
- Dashboard: alerts, incidents, findings, fix plans, events, notifications, webhook log, settings.
- Telegram, WhatsApp Cloud API and WhatsApp QR-gateway notifications with rules, debounce and digests.
- AI incident analysis with read-only tools and a monthly token budget.
- Proactive troubleshooting: detectors D1–D9, findings lifecycle, daily summary.
- Fix plans with diff, typed approval, rollback and audit; chat commands for approvers.
- Read-only `/api/v1` for the aruba-central MCP server.
- Network guard: only the webhook and health check are reachable from outside internal networks.
- Security headers, safe login redirects, pinned dependencies.
