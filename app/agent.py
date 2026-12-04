"""AI agent (phase 1): investigates one incident with read-only Central tools and returns a
structured analysis. Uses the Claude Messages API with a manual tool loop so we can cap tool
calls, enforce a time budget and keep an audit log of every call."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any

import anthropic

from . import central, config, db, licensing

log = logging.getLogger("central-hub.agent")

RESULT_LIMIT = 8000  # max characters of one tool result sent back to the model
FMT = "%Y-%m-%dT%H:%M:%SZ"

SYSTEM_PROMPT = """You are the network operations analyst inside Central Hub, a system that receives \
alerts from HPE Aruba Networking Central (New Central) for an enterprise Wi-Fi/LAN network.

You are given one incident: a group of alerts from the same site that arrived close together. \
Investigate it with the read-only tools, then report what most likely happened.

How to work:
- Start from the incident alerts. Check the devices involved, the site's other devices and \
their status, recent events, and site health. Correlate the timeline: config change or \
uplink/power problem -> symptom (devices offline, client failures) -> alerts.
- Look for one shared cause behind many alerts (one switch or uplink, one RADIUS server, one \
subscription batch, one power event). Say so when the alerts look unrelated.
- Every claim in root_cause and evidence must come from tool results you actually received. \
If the data does not show the cause, say what is known, set confidence to low, and suggest \
what an engineer should check.
- You cannot change anything in the network. Do not suggest that you will take action; \
recommend actions for a human engineer.
- Be economical: usually 3 to 8 tool calls are enough. Stop investigating once the picture \
is clear.

Final answer: a JSON object matching the required schema. Write it in English.
- title: one line naming the incident and its likely cause, under 90 characters.
- severity: the operational severity of the whole incident, not just the highest alert.
- impact: who or what is affected, with numbers when the tools gave them.
- affected_clients: number of affected clients if known, otherwise -1.
- evidence: short facts from the tool results, each under 160 characters.
- recommended_actions: concrete next steps for an on-call engineer, most useful first.
- message: the WhatsApp/Telegram message for the on-call engineer. Plain text, no markdown \
tables or headings, at most 900 characters. Start with the severity and title, then impact, \
likely cause with confidence, and the top 1-3 actions."""

OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "severity": {"type": "string", "enum": ["Critical", "Major", "Minor", "Info"]},
        "root_cause": {"type": "string"},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "impact": {"type": "string"},
        "affected_clients": {"type": "integer"},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
        "message": {"type": "string"},
    },
    "required": ["title", "severity", "root_cause", "confidence", "impact", "affected_clients",
                 "evidence", "recommended_actions", "message"],
    "additionalProperties": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_incident_alerts",
        "description": "List the alerts grouped into this incident (name, severity, status, device, "
                       "summary, time, raw details). Call this first.",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_site_devices",
        "description": "List devices at the incident's site with status, model, IP and last-seen time. "
                       "Use it to see how many devices are offline and which switch/gateway they may share.",
        "input_schema": {
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": ["ONLINE", "OFFLINE", "ANY"],
                           "description": "Filter by status; ANY for all."},
                "device_type": {"type": "string", "enum": ["ACCESS_POINT", "SWITCH", "GATEWAY", "ANY"]},
            },
            "required": ["status", "device_type"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_device",
        "description": "Details of one device by serial number: status, uplink, ports/radios, firmware, "
                       "uptime, last seen, and its subscription (license) state. Works for access points, "
                       "switches and gateways. An offline device with license 'unlicensed' or 'expired' is a "
                       "licensing problem, not a network outage.",
        "input_schema": {
            "type": "object",
            "properties": {"serial": {"type": "string", "description": "Device serial number"}},
            "required": ["serial"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_events",
        "description": "Troubleshooting events (association, auth, DHCP, port, reboot, uplink) at the "
                       "site or for one device/client, for the last N minutes.",
        "input_schema": {
            "type": "object",
            "properties": {
                "minutes": {"type": "integer", "description": "Look-back window, 5 to 180"},
                "context_type": {"type": "string",
                                 "enum": ["SITE", "ACCESS_POINT", "SWITCH", "GATEWAY", "WIRELESS_CLIENT"]},
                "identifier": {"type": "string",
                               "description": "Serial (device) or MAC (client); empty for SITE"},
                "search": {"type": "string", "description": "Optional keyword; empty for none"},
            },
            "required": ["minutes", "context_type", "identifier", "search"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_site_health",
        "description": "Site health summary: device and client counts by health, and the reasons "
                       "Central gives for poor health.",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_active_alerts_at_site",
        "description": "All currently active alerts at the site in Central, including ones outside "
                       "this incident (to spot a wider problem).",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_recent_incidents",
        "description": "Earlier incidents at the same site from Central Hub's history, with their "
                       "titles and root causes (to spot repeats).",
        "input_schema": {
            "type": "object",
            "properties": {"days": {"type": "integer", "description": "1 to 14"}},
            "required": ["days"],
            "additionalProperties": False,
        },
    },
]

DEVICE_KEYS = ("deviceName", "serialNumber", "deviceType", "model", "status", "ipv4", "lastSeenAt",
               "uptimeInMillis", "firmwareVersion", "siteName", "macAddress", "configStatus",
               "configLastModifiedAt")


class AgentError(Exception):
    pass


def _dump(obj: Any) -> str:
    text = json.dumps(obj, ensure_ascii=False, default=str)
    return text if len(text) <= RESULT_LIMIT else text[:RESULT_LIMIT] + " …[truncated]"


def _slim(d: dict) -> dict:
    return {k: d.get(k) for k in DEVICE_KEYS if d.get(k) not in (None, "")}


class Tools:
    """Read-only tools bound to one incident."""

    def __init__(self, incident: dict, alerts: list[dict], client: central.CentralClient | None):
        self.incident, self.alerts, self.client = incident, alerts, client
        self.site_id = incident.get("site_id")

    def _need_central(self) -> central.CentralClient:
        if self.client is None:
            raise AgentError("Central API polling is not configured on this server")
        return self.client

    def _need_site(self) -> str:
        if not self.site_id:
            raise AgentError("site id unknown for this incident")
        return str(self.site_id)

    async def get_incident_alerts(self) -> Any:
        out = []
        for a in self.alerts:
            raw = json.loads(a.get("raw") or "{}")
            extra = {k: raw.get(k) for k in ("impactedEntities", "additionalDetails", "rootCause", "category")
                     if raw.get(k)}
            out.append({"name": a["name"], "severity": a["severity"], "status": a["status"],
                        "device": a["device"], "device_type": a["device_type"], "summary": a["summary"],
                        "time": a["created_at"] or a["first_seen"], **extra})
        return {"site": self.incident.get("site"), "alerts": out}

    async def list_site_devices(self, status: str, device_type: str) -> Any:
        c, site = self._need_central(), self._need_site()
        parts = [f"siteId eq '{site}'"]
        if status in ("ONLINE", "OFFLINE"):
            parts.append(f"status eq '{status}'")
        if device_type in ("ACCESS_POINT", "SWITCH", "GATEWAY"):
            parts.append(f"deviceType eq '{device_type}'")
        body = await c.get("network-monitoring/v1/devices", {"filter": " and ".join(parts), "limit": 200})
        items = body.get("items") or []
        return {"total": body.get("total", len(items)), "devices": [_slim(d) for d in items]}

    async def get_device(self, serial: str) -> Any:
        c = self._need_central()
        serial = serial.strip()
        if not serial.isalnum() or len(serial) > 32:
            raise AgentError("serial must be alphanumeric")
        errors = []
        lic = licensing.info(serial)
        for path in ("aps", "switches", "gateways"):
            try:
                return {"type": path, "device": await c.get(f"network-monitoring/v1/{path}/{serial}"),
                        "license": lic}
            except central.CentralError as e:
                errors.append(f"{path}: {str(e)[:80]}")
        if lic["state"] != "unknown":
            return {"type": "inventory only", "device": None, "license": lic,
                    "note": "not in monitoring; " + licensing.offline_verdict(lic)}
        raise AgentError("device not found: " + "; ".join(errors))

    async def get_events(self, minutes: int, context_type: str, identifier: str, search: str) -> Any:
        c, site = self._need_central(), self._need_site()
        minutes = max(5, min(int(minutes), 180))
        if context_type != "SITE" and not identifier.strip():
            raise AgentError("identifier is required unless context_type is SITE")
        end = time.time()
        body = await c.get("network-troubleshooting/v1/events", {
            "site-id": site, "context-type": context_type,
            "context-identifier": identifier.strip() if context_type != "SITE" else site,
            "start-at": time.strftime(FMT, time.gmtime(end - minutes * 60)),
            "end-at": time.strftime(FMT, time.gmtime(end)),
            "search": search.strip() or None, "limit": 100,
        })
        events = body.get("events") or body.get("items") or []
        keep = ("timeAt", "eventName", "category", "sourceName", "sourceType", "description", "severity")
        return {"total": body.get("total", len(events)),
                "events": [{k: e.get(k) for k in keep if e.get(k)} for e in events]}

    async def get_site_health(self) -> Any:
        c, site = self._need_central(), self._need_site()
        return await c.get(f"network-monitoring/v1/site-health/{site}")

    async def get_active_alerts_at_site(self) -> Any:
        c, site = self._need_central(), self._need_site()
        body = await c.get("network-notifications/v1/alerts",
                           {"filter": f"status eq 'Active' and siteId eq '{site}'", "limit": 100})
        keep = ("name", "severity", "deviceType", "summary", "createdAt", "category", "rootCause")
        items = body.get("items") or []
        return {"total": body.get("total", len(items)), "alerts": [{k: a.get(k) for k in keep} for a in items]}

    async def get_recent_incidents(self, days: int) -> Any:
        days = max(1, min(int(days), 14))
        rows = db.query(
            "SELECT id, created_at, title, severity, status, analysis FROM incidents "
            "WHERE site IS ? AND id != ? AND created_at >= datetime('now', ?) ORDER BY id DESC LIMIT 20",
            (self.incident.get("site"), self.incident["id"], f"-{days} days"),
        )
        out = []
        for r in rows:
            a = json.loads(r["analysis"] or "{}")
            out.append({"id": r["id"], "created_at": r["created_at"], "title": r["title"],
                        "status": r["status"], "root_cause": a.get("root_cause")})
        return {"incidents": out}

    async def run(self, name: str, args: dict) -> str:
        fn = getattr(self, name, None)
        if name not in {t["name"] for t in TOOLS} or fn is None:
            raise AgentError(f"unknown tool {name}")
        return _dump(await fn(**args))


def _user_prompt(incident: dict, alerts: list[dict]) -> str:
    lines = [
        f"Incident #{incident['id']} at site: {incident.get('site') or 'unknown'}",
        f"Current time (UTC): {db.now_iso()}",
        f"Alerts in this incident: {len(alerts)}",
    ]
    for a in alerts[:30]:
        lines.append(f"- [{a['severity']}] {a['name']} | device: {a['device'] or '-'} | "
                     f"status: {a['status']} | {(a['summary'] or '')[:160]}")
    if len(alerts) > 30:
        lines.append(f"- … and {len(alerts) - 30} more (use get_incident_alerts)")
    prev = json.loads(incident.get("analysis") or "{}")
    if prev:
        lines += ["", "New alerts arrived after an earlier analysis. Earlier conclusion:",
                  f"{prev.get('title')} — {prev.get('root_cause')}",
                  "Update the analysis with the new information."]
    lines += ["", "Investigate and return the final JSON."]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Phase 2: findings from the proactive sweep
# ---------------------------------------------------------------------------

FINDING_SYSTEM_PROMPT = """You are the network operations analyst inside Central Hub, which monitors an \
HPE Aruba Networking Central (New Central) Wi-Fi/LAN network proactively.

A rule-based detector raised one finding: a symptom seen in Central's events or device state, \
often before any Central alert or user complaint. Investigate it with the read-only tools and \
report what most likely happened and what an engineer should do.

How to work:
- Start with get_finding, then check the device(s), clients and events around the finding's time. \
Use get_related_findings to see other symptoms and config changes at the same site.
- Correlate the timeline: config change / uplink or power change -> symptom -> impact. Time \
order alone is not cause: say how the earlier change could produce this symptom, or say the \
link is uncertain. Example: a client-role ACL cannot take an AP offline from Central.
- Mobile devices use private (random) MAC addresses: a manufacturer of "Private" is normal, and \
a new MAC on a new SSID has not been profiled yet.
- Every claim must come from tool results you received. If the data does not show the cause, \
set confidence to low and list what to check on site.
- You cannot change anything. Recommend actions for a human engineer; never include secrets.
- Be economical: usually 3 to 6 tool calls.

Final answer: a JSON object matching the required schema, in English.
- title: one line naming the symptom and its likely cause, under 90 characters.
- severity: operational severity (a symptom that already recovered with no impact is Info or Minor).
- affected_clients: number if known, otherwise -1.
- message: plain-text WhatsApp/Telegram message, at most 900 characters: severity and title, \
site/object, likely cause with confidence, top 1-3 actions.

remediation (a fix an admin can approve with one click; null when not applicable):
- Propose one only when the cause is a configuration setting in Central, your confidence is high \
or medium, and you read the current profile with get_config_profile first.
- Only the smallest reversible change: action update (only the fields that change), assign or \
unassign. Never create or delete, never set passphrases or secrets.
- Allowed profile types: wlan-ssids, roles, policies, policy-groups, layer2-vlan, aliases, \
net-services, server-groups, auth-servers.
- body_json: JSON object as a string with only the fields to change (update), or "" for \
assign/unassign. scope: 'global', a site name or a scope id for assign/unassign, else "". \
device_function: CAMPUS_AP unless it is a switch or gateway profile.
- Physical, ISP, DHCP-server or client-side causes get remediation null; put the steps in \
recommended_actions instead. A human reviews every plan before anything is written."""

FINDING_OUTPUT_SCHEMA = {
    **OUTPUT_SCHEMA,
    "properties": {
        **OUTPUT_SCHEMA["properties"],
        "remediation": {"anyOf": [{"type": "null"}, {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["update", "assign", "unassign"]},
                "profile_type": {"type": "string"},
                "name": {"type": "string"},
                "body_json": {"type": "string"},
                "scope": {"type": "string"},
                "device_function": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["action", "profile_type", "name", "body_json", "scope", "device_function", "reason"],
            "additionalProperties": False,
        }]},
    },
    "required": OUTPUT_SCHEMA["required"] + ["remediation"],
}

CLIENT_KEYS = ("macAddress", "clientName", "hostName", "status", "wlanName", "role", "authenticationType",
               "clientCategory", "clientOperatingSystem", "clientFunction", "ipv4", "vlanId", "apName",
               "connectedTo", "bssid", "snr", "wirelessBand", "connectedAt", "clientTags", "keyManagement")

FINDING_TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_finding",
        "description": "The finding under investigation: detector, object, severity, evidence lines, metrics, "
                       "first/last seen and how many sweeps it fired. Call this first.",
        "input_schema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "get_related_findings",
        "description": "Other findings at the same site in the last N hours, including config changes (D9), "
                       "IP changes (D2), reboots (D1b) and their times. Use it to correlate.",
        "input_schema": {
            "type": "object",
            "properties": {"hours": {"type": "integer", "description": "1 to 48"}},
            "required": ["hours"], "additionalProperties": False,
        },
    },
    {
        "name": "list_clients",
        "description": "Clients currently connected at the site, optionally only one SSID: MAC, SSID, role, auth "
                       "type, category/OS, IP, AP, SNR.",
        "input_schema": {
            "type": "object",
            "properties": {"ssid": {"type": "string", "description": "SSID name, empty for all"}},
            "required": ["ssid"], "additionalProperties": False,
        },
    },
    {
        "name": "get_client",
        "description": "Details of one client by MAC (connected or recently seen): SSID, role, auth type, "
                       "category/OS, IP, VLAN, AP, signal.",
        "input_schema": {
            "type": "object",
            "properties": {"mac": {"type": "string", "description": "aa:bb:cc:dd:ee:ff"}},
            "required": ["mac"], "additionalProperties": False,
        },
    },
    {
        "name": "get_config_profile",
        "description": "Current configuration of one profile in Central (secrets redacted), e.g. profile_type "
                       "'wlan-ssids' name 'CORP', 'roles', 'policies', 'policy-groups' (name = policy name).",
        "input_schema": {
            "type": "object",
            "properties": {"profile_type": {"type": "string"}, "name": {"type": "string"}},
            "required": ["profile_type", "name"], "additionalProperties": False,
        },
    },
    {
        "name": "get_config_assignments",
        "description": "Where a profile is assigned (scope, device function). Empty name = all profiles of that type.",
        "input_schema": {
            "type": "object",
            "properties": {"profile_type": {"type": "string"}, "name": {"type": "string"}},
            "required": ["profile_type", "name"], "additionalProperties": False,
        },
    },
] + [t for t in TOOLS if t["name"] in ("list_site_devices", "get_device", "get_events", "get_site_health",
                                       "get_active_alerts_at_site")]


class FindingTools(Tools):
    def __init__(self, finding: dict, client: central.CentralClient | None):
        super().__init__({"id": 0, "site": finding.get("site"), "site_id": finding.get("site_id")}, [], client)
        self.finding = finding

    async def get_finding(self) -> Any:
        f = self.finding
        return {k: f.get(k) for k in ("id", "detector", "site", "object", "severity", "status", "title", "summary",
                                      "first_seen", "last_seen", "hits")} | {
            "evidence": json.loads(f.get("evidence") or "[]"), "metrics": json.loads(f.get("metrics") or "{}")}

    async def get_related_findings(self, hours: int) -> Any:
        hours = max(1, min(int(hours), 48))
        rows = db.query(
            "SELECT id, detector, object, severity, status, title, summary, first_seen, last_seen FROM findings "
            "WHERE site IS ? AND id != ? AND last_seen >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?) "
            "ORDER BY first_seen DESC LIMIT 30",
            (self.finding.get("site"), self.finding["id"], f"-{hours} hours"))
        return {"findings": rows}

    async def list_clients(self, ssid: str) -> Any:
        c, site = self._need_central(), self._need_site()
        items = await c.paged("network-monitoring/v1/clients", {"site-id": site, "limit": 100})
        if ssid.strip():
            items = [i for i in items if (i.get("wlanName") or "") == ssid.strip()]
        return {"total": len(items), "clients": [{k: i.get(k) for k in CLIENT_KEYS if i.get(k) not in (None, "")}
                                                  for i in items[:60]]}

    async def get_client(self, mac: str) -> Any:
        c = self._need_central()
        mac = mac.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            raise AgentError("mac must look like aa:bb:cc:dd:ee:ff")
        d = await c.get(f"network-monitoring/v1/clients/{mac}")
        return {k: d.get(k) for k in CLIENT_KEYS if d.get(k) not in (None, "")}

    async def get_config_profile(self, profile_type: str, name: str) -> Any:
        from . import plans

        try:
            data = await plans.get_profile(self._need_central(), profile_type.strip(), name.strip())
        except plans.PlanError as e:
            raise AgentError(str(e)) from e
        return plans.redact(data) if data else {"error": f"{profile_type}/{name} not found"}

    async def get_config_assignments(self, profile_type: str, name: str) -> Any:
        from . import plans

        rows = [a for a in await plans.assignments(self._need_central())
                if a.get("profile-type") == profile_type.strip()
                and (not name.strip() or a.get("profile-instance") == name.strip())]
        return {"assignments": rows[:60]}

    async def run(self, name: str, args: dict) -> str:
        fn = getattr(self, name, None)
        if name not in {t["name"] for t in FINDING_TOOLS} or fn is None:
            raise AgentError(f"unknown tool {name}")
        return _dump(await fn(**args))


def _finding_prompt(f: dict) -> str:
    lines = [f"Finding #{f['id']} ({f['detector']}) at site {f.get('site') or 'unknown'}",
             f"Current time (UTC): {db.now_iso()}",
             f"Severity (rule): {f['severity']} | object: {f.get('object')} | status: {f['status']}",
             f"Rule summary: {f.get('summary')}", "Evidence:"]
    lines += [f"- {x}" for x in json.loads(f.get("evidence") or "[]")[:12]]
    if f.get("reopened"):
        lines.append("Note: this symptom came back within the cooldown after it had recovered.")
    lines += ["", "Investigate and return the final JSON."]
    return "\n".join(lines)


async def analyze_finding(finding: dict, central_client: central.CentralClient | None) -> dict:
    system = FINDING_SYSTEM_PROMPT
    if not config.PLANS_ENABLED:
        system += "\n\nPlans are disabled on this server: always return remediation null."
    return await _run(system, FINDING_TOOLS, FindingTools(finding, central_client), _finding_prompt(finding),
                      FINDING_OUTPUT_SCHEMA)


def _month_key() -> str:
    return "agent_tokens_" + time.strftime("%Y-%m", time.gmtime())


def budget_left() -> int:
    used = int(db.get_setting(_month_key()) or 0)
    return config.AGENT_MONTHLY_TOKEN_BUDGET - used


def _add_tokens(n: int) -> None:
    key = _month_key()
    db.set_setting(key, str(int(db.get_setting(key) or 0) + n))


async def analyze(incident: dict, alerts: list[dict], central_client: central.CentralClient | None) -> dict:
    """Run the agent on an incident. Returns {analysis, tool_log, usage, model, duration_ms}; raises AgentError."""
    return await _run(SYSTEM_PROMPT, TOOLS, Tools(incident, alerts, central_client), _user_prompt(incident, alerts))


async def _run(system: str, tool_defs: list[dict], tools: Tools, prompt: str,
               schema: dict[str, Any] = OUTPUT_SCHEMA) -> dict:
    if budget_left() <= 0:
        raise AgentError("monthly token budget exhausted")
    client = anthropic.AsyncAnthropic(api_key=config.ANTHROPIC_API_KEY, timeout=90.0, max_retries=2)
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
    tool_log: list[dict[str, Any]] = []
    usage = {"input": 0, "output": 0}
    calls = 0
    started = time.monotonic()

    async def loop() -> dict:
        nonlocal calls
        for _turn in range(config.AGENT_MAX_TOOL_CALLS + 3):
            resp = await client.beta.messages.create(
                model=config.AGENT_MODEL,
                max_tokens=16000,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                cache_control={"type": "ephemeral"},
                system=system,
                tools=tool_defs,
                output_config={"effort": config.AGENT_EFFORT,
                               "format": {"type": "json_schema", "schema": schema}},
                messages=messages,
            )
            u = resp.usage
            used_in = (u.input_tokens or 0) + (getattr(u, "cache_creation_input_tokens", 0) or 0) \
                + (getattr(u, "cache_read_input_tokens", 0) or 0)
            usage["input"] += used_in
            usage["output"] += u.output_tokens or 0
            _add_tokens(used_in + (u.output_tokens or 0))

            if resp.stop_reason == "refusal":
                cat = getattr(getattr(resp, "stop_details", None), "category", None)
                raise AgentError(f"model declined the request (category: {cat})")
            if resp.stop_reason == "max_tokens":
                raise AgentError("model hit max_tokens before finishing")
            if resp.stop_reason == "tool_use":
                messages.append({"role": "assistant", "content": resp.content})
                uses = [b for b in resp.content if b.type == "tool_use"]

                async def run_one(b):
                    nonlocal calls
                    calls += 1
                    t0 = time.monotonic()
                    entry = {"tool": b.name, "input": b.input}
                    if calls > config.AGENT_MAX_TOOL_CALLS:
                        res, err = "Tool budget used up. Write the final JSON answer now.", True
                    else:
                        try:
                            res, err = await tools.run(b.name, dict(b.input or {})), False
                        except (AgentError, central.CentralError, TypeError, ValueError) as e:
                            res, err = f"Error: {e}", True
                    entry.update(ok=not err, ms=int((time.monotonic() - t0) * 1000), result=res[:1500])
                    tool_log.append(entry)
                    return {"type": "tool_result", "tool_use_id": b.id, "content": res, "is_error": err}

                results = await asyncio.gather(*(run_one(b) for b in uses))
                messages.append({"role": "user", "content": list(results)})
                continue
            # end_turn: the JSON answer is in the text block (output_config.format)
            text = next((b.text for b in resp.content if b.type == "text"), "")
            try:
                data = json.loads(text)
            except json.JSONDecodeError as e:
                raise AgentError(f"final answer is not valid JSON: {e}") from e
            missing = [k for k in schema["required"] if k not in data]
            if missing:
                raise AgentError(f"final answer missing fields: {missing}")
            return {"analysis": data, "model": getattr(resp, "model", config.AGENT_MODEL)}
        raise AgentError("agent did not finish within the turn limit")

    def fail(msg: str) -> AgentError:
        err = AgentError(msg)
        err.tool_log, err.usage = tool_log, usage  # kept for the dashboard / audit
        return err

    try:
        out = await asyncio.wait_for(loop(), timeout=config.AGENT_TIMEOUT_SECONDS)
    except AgentError as e:
        raise fail(str(e)) from e
    except asyncio.TimeoutError as e:
        raise fail(f"analysis timed out after {config.AGENT_TIMEOUT_SECONDS}s") from e
    except anthropic.AuthenticationError as e:
        raise fail("Anthropic API key rejected") from e
    except anthropic.RateLimitError as e:
        raise fail("Anthropic API rate limited") from e
    except anthropic.APIStatusError as e:
        detail = ""
        if isinstance(e.body, dict):
            detail = str((e.body.get("error") or {}).get("message") or "")
        if "credit balance" in detail.lower():
            raise fail("Anthropic account has no credit left (Plans & Billing)") from e
        raise fail(f"Anthropic API error {e.status_code}: {(detail or str(e.message))[:160]}") from e
    except anthropic.APIConnectionError as e:
        raise fail("cannot reach the Anthropic API") from e
    finally:
        await client.close()
    out.update(tool_log=tool_log, usage=usage, duration_ms=int((time.monotonic() - started) * 1000))
    return out
