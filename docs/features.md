# Features

## Alerts and events

- **Polling** (needs the Central API client): active and cleared alerts every `POLL_ALERTS_SECONDS`, events per site
  every `POLL_EVENTS_SECONDS`. The first alert poll only builds a baseline, so turning polling on does not send old
  alerts.
- **Webhooks** (optional, see [publishing.md](publishing.md)): alerts arrive in real time. Webhook and polled alerts
  are merged by alert id.
- New Central's webhook challenge, `OPTIONS` rate negotiation, CloudEvents payloads, RFC 9421 signatures and Classic
  Central HMAC signatures are supported.

## Incidents and AI analysis

New active alerts from the same site that arrive within `AGENT_MERGE_MINUTES` form one **incident**. After
`AGENT_WINDOW_SECONDS` without new alerts (at most `AGENT_MAX_WAIT_SECONDS`) the agent investigates it with read-only
tools: incident alerts, site devices, device details, events, site health, other active alerts and earlier incidents.
The result (title, severity, likely cause with confidence, impact, evidence, recommended actions, message) is stored
with a log of every tool call.

- `AGENT_MODE=shadow`: analysis visible in the dashboard only; rule-based notifications continue.
- `AGENT_MODE=active`: one AI message per incident replaces per-alert messages. Any failure (no credit, timeout,
  budget used up) falls back to a rule-based message, so no alert is dropped.

The agent uses the Anthropic API (paid per token, separate from Claude.ai subscriptions). Cost is capped by
`AGENT_MONTHLY_TOKEN_BUDGET`. **Settings → Test Anthropic key** checks the key without using tokens.

## Proactive troubleshooting (findings)

After each events poll (at least every `SWEEP_SECONDS`) the sweep reads device state, client counts per site, the
client list (to map BSSIDs to SSIDs) and the last 30 minutes of events, and runs rule-based detectors:

| Detector | Fires when | Severity |
|---|---|---|
| D1 | a device is offline longer than `DET_OFFLINE_MINUTES`; the license is checked (see below) | Major |
| D1b | an AP rebooted (uptime went down) | Minor |
| D2 | a device's IP changed (cable, port or DHCP lease) | Minor |
| D3 | an authentication server (e.g. `sys_central_nac`) is down > 1 min / flapped | Major / Minor |
| D4 | auth failures per SSID ≥ `DET_AUTH_FAIL_MIN` in 10 min (with 2 weeks of baseline: also ≥ 3× usual) | Major |
| D5 | DHCP timeouts from ≥ `DET_DHCP_TIMEOUT_MIN` clients, or one client ≥ 3 times, in 15 min | Minor |
| D6 | onboarding failures ≥ `DET_ONBOARD_FAIL_PCT`% of ≥ `DET_ONBOARD_MIN_ATTEMPTS` attempts in 15 min | Major |
| D7 | ≥ `DET_POOR_SNR_CLIENTS` clients with poor SNR on one AP in 15 min | Minor |
| D8 | client count ≥ `DET_CLIENT_DROP_PCT`% below the baseline for the same hour of the week | Major |
| D9 | a device's configuration changed (`configLastModifiedAt`), used for correlation | Info |

PMKID retries after a role change and clients walking away are not counted as failures.

One problem is one **finding** (deduplicated per detector, site and object). It recovers after
`PROACTIVE_RECOVER_SWEEPS` quiet sweeps; a symptom returning within `PROACTIVE_COOLDOWN_MINUTES` reopens the same
finding without a new message. With `PROACTIVE_AI=1` and the AI agent enabled, Minor+ findings are investigated.
Each finding has 👍 / 👎 feedback buttons to measure usefulness.

- `PROACTIVE_MODE=shadow`: findings on the **Findings** page only.
- `PROACTIVE_MODE=active`: findings at or above `PROACTIVE_MIN_SEVERITY` and their recoveries are sent to all
  recipients, plus the **daily summary**.

Detection and notifications need no AI; the AI adds the investigation and fix proposals.


### Offline because of the license?

The sweep reads Central's device inventory (`network-monitoring/v1/device-inventory`, every
`LICENSE_REFRESH_MINUTES`). For every offline device (D1 finding, "down/disconnected/offline" alerts, daily summary)
the message says which case it is:

| Data shows | Message |
|---|---|
| no tier and no key in the inventory | title gets "(no license)": "Cause is most likely licensing … assign one in GreenLake" |
| the device's subscription ended (GreenLake end date passed, or status ENDED/CANCELLED/SUSPENDED) | title gets "(license expired)": "the subscription ended on 12 Nov 2026 … renew or reassign it" |
| subscription active (GreenLake) | "License is fine (ADVANCED_AP, until 01 Mar 2027), so this is real downtime." Plus "ends in N days: renew it" when it ends within `LICENSE_EXPIRY_WARN_DAYS` |
| key assigned, GreenLake API not set up | "License assigned … most likely real downtime. Expiry not checked" |
| device not in the inventory / no API access | "License status unknown" |

The device inventory of Central has the subscription key and tier but **no end date**. An expired subscription
that is still assigned to a device looks fine there. For end dates, set up the optional **GreenLake API client**:

1. GreenLake → Manage workspace → Personal API clients → Create, service **HPE GreenLake platform** (not Central),
   with a role that can read Subscriptions.
2. Dashboard → Settings → Aruba Central API → *GreenLake client ID* and *secret* → Save → **Test GreenLake
   subscriptions**.

The hub then reads `GET /subscriptions/v1/subscriptions` (global.api.greenlake.hpe.com) with every inventory refresh
and matches each device's subscription key to its end date and status. STATUS and the daily summary also list
subscriptions that end within `LICENSE_EXPIRY_WARN_DAYS`.

The AI agent sees the same license state in its `get_device` tool.

## Fix plans

While investigating a finding the agent may propose **one small config change**: update fields of a profile, or
assign / unassign a profile, for `wlan-ssids`, `roles`, `policies`, `policy-groups`, `layer2-vlan`, `aliases`,
`net-services`, `server-groups`, `auth-servers`. It never creates or deletes profiles and never sets passphrases or
secrets.

The proposal is validated against Central's **current** configuration and stored as a **plan**: steps, diff, and a
rollback for each step. Nothing is written yet.

To apply: open **Plans → the plan**, type its id to confirm, **Approve and apply**. Steps run in order; if one fails
the completed steps are rolled back where possible. Every apply is recorded in the plan and in *Recent changes*.

- A plan is valid for `PLAN_TTL_MINUTES`; older plans must be **rebuilt** so the diff matches the current config.
- Applying is off until **Settings → Proactive troubleshooting → Allow applying plans to Central** is on, and needs a
  Central API client with write rights.

## Chat commands

With **Chat commands** on and **Approvers** set, these commands work in a direct chat with the hub's WhatsApp gateway
number or Telegram bot:

| Command | Effect |
|---|---|
| `STATUS` | status report of all sites (see below) |
| `STATUS <site>` | the same for one site (part of the name is enough), with the offline AP names |
| `PLANS` | plans waiting for a decision, with their diff |
| `APPROVE P-XXXXXX` | apply a plan (same checks as the dashboard; plans younger than `CHAT_APPROVE_MAX_AGE_MINUTES` only) |
| `REJECT P-XXXXXX` | reject a plan |
| `REBUILD P-XXXXXX` | rebuild against the current config and reply with the new plan id |
| `HELP` | list the commands |

Messages from anyone not listed get no answer. Group chats are ignored. A message sent from the gateway number to
itself is ignored too, so approvers must use another number. The approver is recorded as `wa:<number>` or
`tg:<chat id>`.

### The STATUS report

Rule-based, no AI: it reads the hub's own database (device state, licenses, the last 60 minutes of events,
findings, incidents, plans) and correlates them. Sections:

| Section | Content |
|---|---|
| Overview | open findings by severity, open incidents, plans waiting |
| 📴 APs offline | offline APs, split into really down and license (unlicensed/expired); per site `down/total` |
| 👥 Client issues | client failures of the last 60 min grouped by reason across sites: count, clients, top sites. Each group is compared with its usual hourly level over the previous 24 h: ⬆️ = at least 2x usual, "(usual level)" = chronic background, which gets no action. Needs 3 h of history. |
| 🔁 Issues per site | open client-side findings per site (auth, DHCP, onboarding, signal, client drop), most persistent first, with how long open and how often they came back |
| 🧭 Next steps | patterns turned into actions, most urgent first |

Patterns it recognises:

| Pattern | Reading |
|---|---|
| ≥ 3 devices and ≥ half of a site down, license fine | upstream switch, PoE, power or WAN at that site |
| offline devices with no or an expired subscription | licensing, not an outage |
| the same failure at ≥ 3 sites, above its usual level | shared cause, with advice per reason: MIC failure → wrong/changed PSK; MAC auth → NAC policy / client tags; 802.1X/EAP/RADIUS → RADIUS server; no DNS traffic → DNS servers / role ACL; DHCP timeout → DHCP server, scopes, relays |
| a few clients cause ≥ 60% of a failure type | those devices (password, certificate, MAC randomization) |
| auth failures or onboarding failures + DHCP timeouts at one site | role VLAN, DHCP relay or role ACL |
| auth server down + onboarding failures | RADIUS/NAC reachability |
| poor signal + onboarding failures | coverage / RF |
| client drop + devices offline | site outage |
| ≥ 2 APs rebooted / ≥ 2 IP changes at one site | PoE/power / DHCP leases or uplink ports |
| the same issue starting within 15 min at ≥ 3 sites | common cause (NAC/RADIUS, WAN, config push); findings opened by the hub's first sweeps are ignored |

"Onboarding failure" events whose reason is normal client behaviour (SSID age-out, roamed to another AP, client
left, PMKID retry) are not counted as failures, neither here nor in detector D6.

The reply stays under 3,800 characters (WhatsApp limit). The same text is available at `GET /api/v1/status?site=`.

## Daily summary

In active mode, one message per day at `DIGEST_HOUR` (local `TIMEZONE`): findings of the last 24 hours, open findings,
incidents, fix plans and offline devices. **Findings → Daily summary** shows a preview and can send it now.
