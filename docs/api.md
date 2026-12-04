# API

## Read-only API (`/api/v1`)

Enabled when `HUB_API_TOKEN` is set (at least 24 characters, e.g. `openssl rand -hex 32`); otherwise every call
returns 401. Reachable only from `DASHBOARD_ALLOW_CIDRS` (internal networks).

```
Authorization: Bearer <HUB_API_TOKEN>
```

| Endpoint | Returns |
|---|---|
| `GET /api/v1/findings?status=open&severity=&limit=20` | Findings (`status`: `open`, `recovered`, `closed`, or empty for all) and the sweep status |
| `GET /api/v1/findings/<id>` | One finding with evidence, metrics, AI analysis and its fix plans |
| `GET /api/v1/plans?status=proposed&limit=20` | Fix plans with steps and diff (secrets redacted) and whether applying is allowed |
| `GET /api/v1/summary` | The current daily summary text |
| `GET /api/v1/status?site=` | The rule-based STATUS report (all sites, or sites whose name contains `site`) |

`limit` is capped at 100. Responses are JSON; errors use HTTP status codes (401 bad token, 404 unknown id).

Example:

```bash
curl -s -H "Authorization: Bearer $HUB_API_TOKEN" http://127.0.0.1:8000/api/v1/findings
```

The API is read-only by design: approving plans requires the dashboard (typed confirmation) or an allow-listed chat
approver.

### Claude Desktop (MCP)

The aruba-central MCP server has tools `central_hub_findings`, `central_hub_finding`, `central_hub_plans` and
`central_hub_summary` that use this API. Configure it with `CENTRAL_HUB_URL`, `CENTRAL_HUB_TOKEN` and, when the hub
uses a private CA (e.g. Caddy `tls internal`), `CENTRAL_HUB_CA_BUNDLE`.

## Webhook endpoint

```
POST /webhook/central/<WEBHOOK_PATH_TOKEN>
```

| Method | Behaviour |
|---|---|
| `POST` | Stores alerts (one object, a list, an object with a list, or a CloudEvent). Answers GreenLake's verification challenge with `{"verification": hex HMAC-SHA256(secret, challengeRequest)}`. |
| `OPTIONS` | Rate negotiation: 200 with `WebHook-Allowed-Rate`. |
| `GET` | Confirms the endpoint is up (browser check). |

A wrong token returns 404, a body over `WEBHOOK_MAX_BYTES` 413, non-JSON 400, an invalid signature in `enforce` mode
401. Every request is recorded in the **Webhook log** (last 50 shown).

## Health

`GET /healthz` → `{"status": "ok", "version": "1.0.0"}`. Public, no authentication.
