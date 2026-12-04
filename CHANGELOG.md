# Changelog

## 1.3.0 (2026-12-04)

- Optional GreenLake platform API client (Settings > Aruba Central API) reads subscriptions with end date and status.
  An offline device whose subscription ended is now flagged "(license expired)" even when the key is still
  assigned; active ones show "until <date>" and a renew hint when they end within `LICENSE_EXPIRY_WARN_DAYS`.
- STATUS and the daily summary list subscriptions ending soon. "Test GreenLake subscriptions" button in Settings.

## 1.2.4 (2026-12-04)

- STATUS: "No DHCP traffic detected" gets DHCP advice.

## 1.2.3 (2026-12-04)

- STATUS "usual level" ignores hours with far fewer stored events than now (before polling ran fully), which still
  inflated the comparison.

## 1.2.2 (2026-12-04)

- STATUS "usual level" only counts hours that actually have stored events, so a hub that started polling recently
  no longer reports inflated "N x the usual level" values.
- Advice for 802.11r "PMK-R0 key holder (R0KH) unreachable".

## 1.2.1 (2026-12-04)

- Onboarding events with reason SSID age-out or "roamed to another AP" are normal behaviour, no longer failures
  (STATUS and detector D6, which overstated onboarding failure rates).
- STATUS compares each client issue with its usual level of the previous 24 h; chronic background is shown as
  "(usual level)" and gets no action. Advice depends on the reason (MIC failure, MAC auth, RADIUS, DNS, DHCP).
- No false "started at N sites at the same time" right after the hub starts watching.

## 1.2.0 (2026-12-04)

- `STATUS` chat command is now a rule-based report (no AI): offline APs per site split into down vs license, client
  failures grouped by reason across sites, open issues per site with recurrence, and correlated next steps
  (site uplink, shared NAC/RADIUS cause, VLAN/DHCP, RF, few bad clients, issues starting together at many sites).
- `STATUS <site>` for one site; `GET /api/v1/status?site=` returns the same text.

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
