"""Settings managed from the dashboard (Settings page).

Values saved in the GUI override the env file. They live in the `settings` table as
`cfg:<NAME>`; secrets are encrypted with a key derived from SECRET_KEY (which stays in the
root-owned env file), so a copy of the database alone does not reveal them.
Saving applies the value to the running app at once; no restart needed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from . import config, db


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    section: str
    kind: str = "text"          # text | secret | select | int | bool
    options: tuple[str, ...] = ()
    help: str = ""
    placeholder: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


SECTIONS = {
    "agent": "AI agent",
    "proactive": "Proactive troubleshooting",
    "chat": "Chat commands & API",
    "central": "Aruba Central API",
    "webhook": "Webhook from Central",
    "notify": "Telegram & WhatsApp",
    "general": "General",
}

FIELDS: tuple[Field, ...] = (
    Field("AGENT_MODE", "Mode", "agent", "select", ("off", "shadow", "active"),
          "shadow = analysis in the dashboard only; active = one AI message per incident replaces rule notifications."),
    Field("ANTHROPIC_API_KEY", "Anthropic API key", "agent", "secret", help="From console.anthropic.com → API keys.",
          placeholder="sk-ant-..."),
    Field("AGENT_MODEL", "Model", "agent", "select", ("claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5"),
          "Opus is the most capable; Sonnet and Haiku cost less per incident."),
    Field("AGENT_EFFORT", "Effort", "agent", "select", ("low", "medium", "high"),
          "Higher effort investigates more thoroughly and uses more tokens."),
    Field("AGENT_WINDOW_SECONDS", "Correlation window (seconds)", "agent", "int",
          help="Quiet time after the last alert before the agent analyses the incident.", extra={"min": 15, "max": 900}),
    Field("AGENT_MONTHLY_TOKEN_BUDGET", "Monthly token budget", "agent", "int",
          help="When used up, incidents fall back to rule-based messages until next month.",
          extra={"min": 0, "max": 1_000_000_000}),
    Field("PROACTIVE_MODE", "Mode", "proactive", "select", ("off", "shadow", "active"),
          "Health sweep with rule detectors. shadow = findings in the dashboard only; active = findings at or above "
          "the minimum severity are also sent to recipients."),
    Field("PROACTIVE_AI", "AI investigation", "proactive", "bool",
          help="Let the AI agent investigate new Minor+ findings (uses the agent's key, model and token budget)."),
    Field("PROACTIVE_MIN_SEVERITY", "Notify from severity", "proactive", "select", ("Critical", "Major", "Minor"),
          "Active mode only. Lower-severity findings stay in the dashboard."),
    Field("SWEEP_SECONDS", "Sweep interval (seconds)", "proactive", "int",
          help="The sweep also runs right after each events poll.", extra={"min": 60, "max": 3600}),
    Field("PROACTIVE_COOLDOWN_MINUTES", "Cooldown (minutes)", "proactive", "int",
          help="A symptom that returns within this time after recovering reopens the same finding, without a new "
               "notification.", extra={"min": 5, "max": 1440}),
    Field("DET_OFFLINE_MINUTES", "Device offline after (minutes)", "proactive", "int", extra={"min": 1, "max": 120}),
    Field("DET_AUTH_FAIL_MIN", "Auth failures per 10 min", "proactive", "int",
          help="Per SSID. Once two weeks of baseline exist, also needs 3x the usual rate.", extra={"min": 1, "max": 1000}),
    Field("DET_DHCP_TIMEOUT_MIN", "DHCP timeout clients per 15 min", "proactive", "int", extra={"min": 1, "max": 1000}),
    Field("DET_ONBOARD_FAIL_PCT", "Onboarding failure % per 15 min", "proactive", "int",
          help="Needs at least 10 attempts. PMKID retries and clients walking away are ignored.",
          extra={"min": 1, "max": 100}),
    Field("PLANS_ENABLED", "Fix plans from the agent", "proactive", "bool",
          help="The agent may propose a small config fix (update, assign, unassign) for a finding. Nothing is written "
               "until an admin approves it."),
    Field("PLANS_WRITE_ENABLED", "Allow applying plans to Central", "proactive", "bool",
          help="Off = plans can be reviewed but the Approve button is disabled. The Central API client needs write "
               "rights."),
    Field("PLAN_TTL_MINUTES", "Plan valid for (minutes)", "proactive", "int",
          help="An older plan must be rebuilt against the current config before it can be approved.",
          extra={"min": 5, "max": 1440}),
    Field("DIGEST_ENABLED", "Daily summary", "proactive", "bool",
          help="Active mode only: one message per day with findings, incidents, plans and offline devices."),
    Field("DIGEST_HOUR", "Daily summary hour (local time)", "proactive", "int", extra={"min": 0, "max": 23}),
    Field("CHAT_COMMANDS_ENABLED", "Chat commands", "chat", "bool",
          help="Answer STATUS, PLANS, APPROVE P-xxxx, REJECT P-xxxx and REBUILD P-xxxx sent by an approver over "
               "WhatsApp (QR gateway, direct chat) or Telegram. Messages from anyone else are ignored."),
    Field("CHAT_APPROVERS", "Approvers", "chat",
          help="Comma separated: WhatsApp numbers (e.g. 62812...) and Telegram chat ids as tg:123456. APPROVE also "
               "needs 'Allow applying plans to Central'.", placeholder="62812xxxx, tg:123456789"),
    Field("CHAT_APPROVE_MAX_AGE_MINUTES", "Chat approve window (minutes)", "chat", "int",
          help="A plan older than this cannot be approved from chat; send REBUILD P-xxxx for a fresh one.",
          extra={"min": 1, "max": 120}),
    Field("HUB_API_TOKEN", "API token (read-only)", "chat", "secret",
          help="Bearer token for /api/v1 (findings, plans, summary), used by the aruba-central MCP server in "
               "Claude Desktop. At least 24 characters; leave empty to disable the API."),
    Field("CENTRAL_BASE_URL", "API base URL", "central", help="Region API gateway, e.g. https://in1.api.central.arubanetworks.com",
          placeholder="https://in1.api.central.arubanetworks.com"),
    Field("CENTRAL_CLIENT_ID", "Client ID", "central", help="GreenLake → Manage Workspace → Personal API clients."),
    Field("CENTRAL_CLIENT_SECRET", "Client secret", "central", "secret"),
    Field("GREENLAKE_CLIENT_ID", "GreenLake client ID (subscriptions, optional)", "central",
          help="Personal API client for the HPE GreenLake platform service (not the Central one) with read access to "
               "Subscriptions. Used to see whether an offline device's subscription expired."),
    Field("GREENLAKE_CLIENT_SECRET", "GreenLake client secret", "central", "secret"),
    Field("POLL_ENABLED", "Poll alerts and events", "central", "bool",
          help="Read-only polling: alerts every 2 min, events every 5 min."),
    Field("GREENLAKE_WEBHOOK_SECRET", "Shared secret", "webhook", "secret",
          help="Exactly the shared secret entered on the webhook in Central. Used to answer Central's verification "
               "challenge and check signatures."),
    Field("WEBHOOK_HMAC_MODE", "Signature check", "webhook", "select", ("off", "log", "enforce"),
          "log = accept everything and record the result; enforce = reject requests whose signature is not valid."),
    Field("TELEGRAM_BOT_TOKEN", "Telegram bot token", "notify", "secret", help="From @BotFather.",
          placeholder="123456:ABC..."),
    Field("WA_CLOUD_TOKEN", "WhatsApp Cloud API token", "notify", "secret", help="Meta system user token (official API)."),
    Field("WA_CLOUD_PHONE_NUMBER_ID", "WhatsApp phone number ID", "notify"),
    Field("WA_CLOUD_TEMPLATE", "WhatsApp template name", "notify",
          help="Approved template with one body variable {{1}}; empty = free text (24 h window only)."),
    Field("WA_CLOUD_TEMPLATE_LANG", "Template language", "notify", placeholder="en"),
    Field("PUBLIC_BASE_URL", "Dashboard URL", "general",
          help="Used for links in notification messages, e.g. https://central-hub.example.com", placeholder="https://..."),
)
BY_NAME = {f.name: f for f in FIELDS}
PREFIX = "cfg:"

# Snapshot of the env-file values, so "reset to default" can restore them.
_ENV_DEFAULTS: dict[str, Any] = {f.name: getattr(config, f.name) for f in FIELDS}


def _fernet() -> Fernet:
    key = hashlib.sha256(("central-hub-settings:" + config.SECRET_KEY).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def _encode(f: Field, value: str) -> str:
    return "enc:" + _fernet().encrypt(value.encode()).decode() if f.kind == "secret" else value


def _decode(raw: str) -> str | None:
    if raw.startswith("enc:"):
        try:
            return _fernet().decrypt(raw[4:].encode()).decode()
        except InvalidToken:
            return None  # SECRET_KEY changed: treat as unset
    return raw


def _cast(f: Field, value: str) -> Any:
    if f.kind == "int":
        return int(value)
    if f.kind == "bool":
        return value in ("1", "true", "on", "yes")
    if f.name in ("CENTRAL_BASE_URL", "PUBLIC_BASE_URL"):
        return value.rstrip("/")
    return value


def overrides() -> dict[str, str]:
    out = {}
    for r in db.query("SELECT key, value FROM settings WHERE key LIKE 'cfg:%'"):
        name = r["key"][len(PREFIX):]
        if name in BY_NAME:
            val = _decode(r["value"] or "")
            if val is not None:
                out[name] = val
    return out


def apply() -> None:
    """Push saved overrides (or env defaults) into the running config."""
    ov = overrides()
    for f in FIELDS:
        setattr(config, f.name, _cast(f, ov[f.name]) if f.name in ov else _ENV_DEFAULTS[f.name])
    config.VERSION += 1


def validate(f: Field, value: str) -> str | None:
    v = value.strip()
    if f.kind == "select" and v not in f.options:
        return f"{f.label}: choose one of {', '.join(f.options)}"
    if f.kind == "int":
        try:
            n = int(v)
        except ValueError:
            return f"{f.label}: must be a whole number"
        if not f.extra.get("min", 0) <= n <= f.extra.get("max", 10**12):
            return f"{f.label}: must be between {f.extra.get('min')} and {f.extra.get('max')}"
    if f.name in ("CENTRAL_BASE_URL", "PUBLIC_BASE_URL") and v and not v.startswith("https://"):
        return f"{f.label}: must start with https://"
    if f.name == "ANTHROPIC_API_KEY" and v and not v.startswith("sk-ant-"):
        return "Anthropic API key should start with sk-ant-"
    if f.name == "HUB_API_TOKEN" and v and len(v) < 24:
        return "API token must be at least 24 characters"
    if f.name == "CHAT_APPROVERS" and v:
        for item in (x.strip() for x in v.split(",") if x.strip()):
            if not (re.fullmatch(r"\+?\d{8,15}", item) or re.fullmatch(r"tg:-?\d{3,20}", item)):
                return f"Approvers: '{item}' is not a WhatsApp number or tg:<chat id>"
    if f.name == "GREENLAKE_WEBHOOK_SECRET" and v and not 4 <= len(v) <= 100:
        return "Shared secret must be 4-100 characters"
    if any(c in v for c in "\r\n"):
        return f"{f.label}: must be a single line"
    return None


def save(changes: dict[str, str], clear: set[str], user: str) -> list[str]:
    """Save changed fields. Empty secret input = keep current. Returns names changed."""
    changed = []
    for name in clear:
        if name in BY_NAME:
            db.execute("DELETE FROM settings WHERE key = ?", (PREFIX + name,))
            changed.append(name)
    for name, value in changes.items():
        f = BY_NAME.get(name)
        if not f or name in clear:
            continue
        value = value.strip()
        if f.kind == "secret" and not value:
            continue
        current = overrides().get(name)
        new = _cast(f, value) if value or f.kind != "int" else None
        if new is None:
            continue
        if (current is None and new == _ENV_DEFAULTS[name]) or (current is not None and _cast(f, current) == new):
            continue
        db.set_setting(PREFIX + name, _encode(f, value))
        changed.append(name)
    if changed:
        db.execute("INSERT INTO config_audit(changed_at, user, fields) VALUES (?, ?, ?)",
                   (db.now_iso(), user, ", ".join(sorted(changed))))
        apply()
    return changed


def view() -> list[dict[str, Any]]:
    """Fields with display values for the Settings page (secrets masked)."""
    ov = overrides()
    out = []
    for f in FIELDS:
        current = getattr(config, f.name)
        item = {"f": f, "source": "dashboard" if f.name in ov else "env file"}
        if f.kind == "secret":
            s = str(current or "")
            item["set"] = bool(s)
            item["hint"] = f"•••• {s[-4:]}" if len(s) >= 12 else ("••••" if s else "")
        else:
            item["value"] = current
        out.append(item)
    return out


# --- admin password (stored as scrypt hash; overrides ADMIN_PASSWORD from the env file) ---

def _hash(pw: str, salt: bytes) -> str:
    return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def check_admin_password(pw: str) -> bool:
    stored = db.get_setting("admin_password_hash")
    if stored and ":" in stored:
        salt_hex, digest = stored.split(":", 1)
        return hmac.compare_digest(_hash(pw, bytes.fromhex(salt_hex)), digest)
    return hmac.compare_digest(pw.encode(), config.ADMIN_PASSWORD.encode())


def set_admin_password(pw: str, user: str) -> None:
    salt = os.urandom(16)
    db.set_setting("admin_password_hash", f"{salt.hex()}:{_hash(pw, salt)}")
    db.execute("INSERT INTO config_audit(changed_at, user, fields) VALUES (?, ?, ?)",
               (db.now_iso(), user, "admin password"))
