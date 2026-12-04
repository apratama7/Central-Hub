# Configuration

Central Hub reads its settings from:

1. **Process environment** (systemd `EnvironmentFile`, container env, shell).
2. **`.env`** in the project folder (or the file named by `ENV_FILE`); it only fills variables not set in step 1.
3. **Settings page** in the dashboard: values saved there override 1 and 2, take effect immediately and are audited
   under *Recent changes*. Secrets saved there are encrypted with a key derived from `SECRET_KEY`.

After editing `.env`, run `./run.sh restart`. Settings changed in the dashboard need no restart.

`.env.example` lists every variable with its default. The tables below explain them.

## Web server and logs

| Variable | Default | Meaning |
|---|---|---|
| `HOST` | `127.0.0.1` | Listen address used by `./run.sh`. `0.0.0.0` = reachable from the network. |
| `PORT` | `8000` | Listen port used by `./run.sh`. |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Reverse proxies whose `X-Forwarded-*` headers are trusted. |
| `DASHBOARD_ALLOW_CIDRS` | private ranges + loopback + 100.64.0.0/10 | Networks that may use the dashboard and `/api/v1`. Others only reach the webhook and `/healthz`. |
| `LOG_DIR` | `./logs` | Folder for `central-hub.log` and `error.log` (rotated at 10 MB, 5 kept). Empty = console only. |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `DATA_DIR` | `./data` | SQLite database and WhatsApp session. |
| `RETENTION_DAYS` | `30` | Events, logs of webhooks/notifications and closed records older than this are deleted. |
| `TIMEZONE` | `Asia/Jakarta` | Time zone for the dashboard, messages and the daily summary hour. |

## Dashboard login

| Variable | Default | Meaning |
|---|---|---|
| `SECRET_KEY` | generated | Signs sessions and encrypts secrets saved in Settings. At least 32 characters. Changing it logs everyone out and makes saved secrets unreadable. |
| `ADMIN_USER` | `admin` | Login name. |
| `ADMIN_PASSWORD` | generated | Initial password (≥ 10 characters) until it is changed in Settings. |
| `COOKIE_SECURE` | `1` (`0` from `./run.sh`) | `1` sends the session cookie over HTTPS only. Must be `0` when the dashboard is served over plain HTTP. |
| `PUBLIC_BASE_URL` | `http://127.0.0.1:<PORT>` | Dashboard URL used in links inside notifications. |

## Aruba Central API (polling, sweep, fix plans)

| Variable | Default | Meaning |
|---|---|---|
| `CENTRAL_BASE_URL` | — | Region API gateway, e.g. `https://in1.api.central.arubanetworks.com`. |
| `CENTRAL_CLIENT_ID` / `CENTRAL_CLIENT_SECRET` | — | GreenLake personal API client for the Central instance. |
| `CENTRAL_TOKEN_URL` | GreenLake SSO | OAuth token endpoint. |
| `CENTRAL_CA_BUNDLE` | — | PEM file of a corporate SSL-inspection root CA, when it is not in the OS trust store. |
| `POLL_ENABLED` | `1` | Poll alerts and events. |
| `POLL_ALERTS_SECONDS` / `POLL_EVENTS_SECONDS` | `120` / `300` | Poll intervals. |
| `POLL_EVENTS_PER_SITE` | `100` | Events fetched per site and poll. |

## Webhook from Central

| Variable | Default | Meaning |
|---|---|---|
| `WEBHOOK_PATH_TOKEN` | generated | Secret part of the webhook URL `/webhook/central/<token>` (≥ 16 characters). |
| `GREENLAKE_WEBHOOK_SECRET` | — | Shared secret entered on the webhook in New Central (answers the verification challenge, checks signatures). `GREENLAKE_WEBHOOK_SECRET2` during rotation. |
| `WEBHOOK_HMAC_MODE` | `log` | `off`, `log` (record the signature check result) or `enforce` (reject invalid signatures). |
| `WEBHOOK_HMAC_TOKEN` | — | Classic Central HMAC token (legacy). |
| `WEBHOOK_ALLOWED_RATE` | `120` | Requests per minute offered during GreenLake rate negotiation. |
| `WEBHOOK_MAX_BYTES` | `1000000` | Largest accepted webhook body. |

## Notifications

| Variable | Default | Meaning |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | — | Telegram bot token from @BotFather. |
| `WA_CLOUD_TOKEN`, `WA_CLOUD_PHONE_NUMBER_ID` | — | Meta WhatsApp Cloud API credentials. |
| `WA_CLOUD_TEMPLATE`, `WA_CLOUD_TEMPLATE_LANG` | —, `en` | Approved template with one body variable `{{1}}`. Empty = free text (24-hour window only). |
| `WA_GATEWAY_URL` | `http://127.0.0.1:3100` | WhatsApp QR gateway. Empty disables it. |
| `WA_GATEWAY_TOKEN` | generated | Shared token between the hub and the gateway (≥ 16 characters). |
| `DEFAULT_COUNTRY_CODE` | `62` | Added to WhatsApp numbers written with a leading 0. |
| `NOTIFY_FLUSH_SECONDS` | `20` | How often the outbox is checked. The consolidation window is set in the dashboard (Notifications, default 5 min). |

Recipients and auto-notify rules are managed on the Notifications page (stored in the database).

## AI agent

| Variable | Default | Meaning |
|---|---|---|
| `AGENT_MODE` | `off` | `off`, `shadow` (analysis in the dashboard only) or `active` (one AI message per incident replaces per-alert messages). |
| `ANTHROPIC_API_KEY` | — | Anthropic API key (console.anthropic.com). |
| `AGENT_MODEL` | `claude-opus-5-5` | `claude-opus-5-5`, `claude-sonnet-5-5` or `claude-haiku-5-5`. |
| `AGENT_EFFORT` | `medium` | `low`, `medium`, `high`. |
| `AGENT_WINDOW_SECONDS` | `90` | Quiet time after the last alert before an incident is analysed. |
| `AGENT_MAX_WAIT_SECONDS` | `300` | Analyse at the latest after this, even if alerts keep coming. |
| `AGENT_MERGE_MINUTES` | `30` | New alerts join an open incident of the same site this recent. |
| `AGENT_TIMEOUT_SECONDS` | `120` | Time limit per analysis. |
| `AGENT_MAX_TOOL_CALLS` | `15` | Tool calls per analysis. |
| `AGENT_MAX_REANALYSIS` | `3` | Re-analyses when new alerts join. |
| `AGENT_MAX_CONCURRENT` | `2` | Parallel analyses. |
| `AGENT_MONTHLY_TOKEN_BUDGET` | `5000000` | Stop calling the model when the month's tokens are used; rule-based messages continue. |

## Proactive troubleshooting

| Variable | Default | Meaning |
|---|---|---|
| `PROACTIVE_MODE` | `shadow` | `off`, `shadow` (findings in the dashboard) or `active` (findings are also sent). |
| `PROACTIVE_AI` | `1` | Let the agent investigate Minor+ findings (needs the AI agent). |
| `PROACTIVE_MIN_SEVERITY` | `Major` | Lowest severity sent in active mode. |
| `SWEEP_SECONDS` | `300` | Sweep interval (also runs right after each events poll). |
| `PROACTIVE_COOLDOWN_MINUTES` | `30` | A symptom returning within this time reopens the same finding without a new message. |
| `PROACTIVE_RECOVER_SWEEPS` | `2` | Quiet sweeps before a finding counts as recovered. |
| `DET_OFFLINE_MINUTES` | `2` | D1: device offline longer than this. |
| `LICENSE_REFRESH_MINUTES` | `30` | How often the device inventory (and GreenLake subscriptions) are read for the license check of offline devices. |
| `LICENSE_EXPIRY_WARN_DAYS` | `30` | Subscriptions ending within this many days are listed in STATUS and the daily summary. |
| `GREENLAKE_CLIENT_ID` / `GREENLAKE_CLIENT_SECRET` | empty | Optional GreenLake platform API client (read Subscriptions) for subscription end dates. Also in Settings. |
| `GREENLAKE_API_BASE` | `https://global.api.greenlake.hpe.com` | GreenLake platform API. |
| `GREENLAKE_TOKEN_URL` | `https://sso.common.cloud.hpe.com/as/token.oauth2` | Token endpoint (client credentials). |
| `DET_AUTH_FAIL_MIN` | `5` | D4: auth failures per SSID in 10 minutes. |
| `DET_DHCP_TIMEOUT_MIN` | `3` | D5: clients with DHCP timeouts in 15 minutes. |
| `DET_ONBOARD_FAIL_PCT` / `DET_ONBOARD_MIN_ATTEMPTS` | `20` / `10` | D6: onboarding failure rate and minimum attempts in 15 minutes. |
| `DET_POOR_SNR_CLIENTS` | `3` | D7: clients with poor SNR on one AP in 15 minutes. |
| `DET_CLIENT_DROP_PCT` | `50` | D8: client count drop versus the baseline for the same hour of the week. |

## Fix plans and daily summary

| Variable | Default | Meaning |
|---|---|---|
| `PLANS_ENABLED` | `1` | The agent may propose fix plans. |
| `PLANS_WRITE_ENABLED` | `0` | Approved plans may be applied to Central. |
| `PLAN_TTL_MINUTES` | `30` | Older plans must be rebuilt before approval. |
| `DIGEST_ENABLED` / `DIGEST_HOUR` | `1` / `8` | Daily summary in active mode, at this local hour. |

## Chat commands and API

| Variable | Default | Meaning |
|---|---|---|
| `CHAT_COMMANDS_ENABLED` | `0` | Answer commands from approvers. |
| `CHAT_APPROVERS` | — | WhatsApp numbers and `tg:<chat id>`, comma separated. |
| `CHAT_APPROVE_MAX_AGE_MINUTES` | `15` | Plans older than this cannot be approved from chat (send `REBUILD`). |
| `HUB_API_TOKEN` | — | Bearer token for `/api/v1` (≥ 24 characters). Empty disables the API. |
