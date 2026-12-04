"""Telegram / WhatsApp notifications, auto-notify rules and debounce (alert storm protection)."""

from __future__ import annotations

import logging
import re
import threading
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

import httpx

from . import config, db

log = logging.getLogger("central-hub.notify")

CHANNELS = {
    "telegram": "Telegram",
    "wa_cloud": "WhatsApp (official Cloud API)",
    "wa_gateway": "WhatsApp (QR login)",
}
SEV_ICON = {"Critical": "🔴", "Major": "🟠", "Minor": "🟡", "Warning": "🟡"}

_queue: list[tuple[int, dict[str, Any], str]] = []
_qlock = threading.Lock()
_http = httpx.Client(timeout=httpx.Timeout(20, connect=10))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw or "")
    if digits.startswith("0"):
        digits = config.DEFAULT_COUNTRY_CODE + digits[1:]
    return digits


def local_time(iso: str | None) -> str:
    if not iso:
        return "-"
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        tz = ZoneInfo(config.TIMEZONE)
        return dt.astimezone(tz).strftime("%d %b %Y %H:%M ") + (dt.astimezone(tz).tzname() or "")
    except (ValueError, KeyError):
        return iso


def channel_ready(channel: str) -> bool:
    if channel == "telegram":
        return bool(config.TELEGRAM_BOT_TOKEN)
    if channel == "wa_cloud":
        return bool(config.WA_CLOUD_TOKEN and config.WA_CLOUD_PHONE_NUMBER_ID)
    if channel == "wa_gateway":
        return bool(config.WA_GATEWAY_URL)
    return False


def format_alert(alert_id: int, a: dict[str, Any], change: str = "new") -> str:
    sev = a.get("severity") or "-"
    head = "✅ CLEARED" if change == "status_changed" and a.get("status") == "Cleared" else f"{SEV_ICON.get(sev, '🔵')} {sev}"
    lines = [
        f"{head} | {a.get('name')}",
        f"Site   : {a.get('site') or '-'}",
        f"Device : {a.get('device') or '-'} ({a.get('device_type') or '-'})",
        f"Time   : {local_time(a.get('created_at'))}",
        "",
        (a.get("summary") or "")[:600],
    ]
    if config.PUBLIC_BASE_URL:
        lines += ["", f"{config.PUBLIC_BASE_URL}/alerts/{alert_id}"]
    return "\n".join(lines).strip()


def format_digest(items: list[tuple[int, dict[str, Any], str]]) -> str:
    by_name: dict[str, list[dict]] = {}
    for _, a, _ in items:
        by_name.setdefault(f"{a.get('severity') or '-'} | {a.get('name')}", []).append(a)
    lines = [f"⚠️ {len(items)} new alerts from Aruba Central", ""]
    for key, group in sorted(by_name.items(), key=lambda kv: -len(kv[1])):
        sites = sorted({g.get("site") or "-" for g in group})
        lines.append(f"• {key} ×{len(group)} — site: {', '.join(sites[:6])}{' …' if len(sites) > 6 else ''}")
    if config.PUBLIC_BASE_URL:
        lines += ["", f"Detail: {config.PUBLIC_BASE_URL}/"]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Senders
# ---------------------------------------------------------------------------

def _send_telegram(chat_id: str, text: str) -> tuple[bool, str]:
    r = _http.post(
        f"{config.TELEGRAM_API_BASE}/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage",
        json={"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True},
    )
    ok = r.status_code == 200 and r.json().get("ok") is True
    return ok, "ok" if ok else f"{r.status_code} {r.text[:300]}"


def _send_wa_cloud(phone: str, text: str) -> tuple[bool, str]:
    url = f"{config.WA_CLOUD_API_BASE}/{config.WA_CLOUD_PHONE_NUMBER_ID}/messages"
    if config.WA_CLOUD_TEMPLATE:
        # Template parameters may not contain newlines or tabs.
        flat = re.sub(r"\s*\n+\s*", " | ", text).replace("\t", " ")
        flat = re.sub(r" {4,}", "   ", flat)[:1000]
        payload = {
            "messaging_product": "whatsapp", "to": phone, "type": "template",
            "template": {
                "name": config.WA_CLOUD_TEMPLATE,
                "language": {"code": config.WA_CLOUD_TEMPLATE_LANG},
                "components": [{"type": "body", "parameters": [{"type": "text", "text": flat}]}],
            },
        }
    else:
        payload = {"messaging_product": "whatsapp", "to": phone, "type": "text",
                   "text": {"body": text[:4000], "preview_url": False}}
    r = _http.post(url, json=payload, headers={"Authorization": f"Bearer {config.WA_CLOUD_TOKEN}"})
    ok = r.status_code == 200
    return ok, "ok" if ok else f"{r.status_code} {r.text[:300]}"


def _send_wa_gateway(phone: str, text: str) -> tuple[bool, str]:
    r = _http.post(
        f"{config.WA_GATEWAY_URL}/send",
        json={"to": phone, "text": text[:4000]},
        headers={"x-api-key": config.WA_GATEWAY_TOKEN},
    )
    ok = r.status_code == 200
    return ok, "ok" if ok else f"{r.status_code} {r.text[:300]}"


def send(channel: str, target: str, text: str, alert_id: int | None = None) -> tuple[bool, str]:
    if not channel_ready(channel):
        ok, detail = False, f"channel {channel} is not configured"
    else:
        if channel.startswith("wa_"):
            target = normalize_phone(target)
        try:
            fn = {"telegram": _send_telegram, "wa_cloud": _send_wa_cloud, "wa_gateway": _send_wa_gateway}[channel]
            ok, detail = fn(target, text)
        except Exception as e:  # noqa: BLE001
            ok, detail = False, f"error: {e}"
    db.log_notify(channel, target, alert_id, ok, detail, text)
    if not ok:
        log.warning("notify %s -> %s failed: %s", channel, target, detail)
    return ok, detail


def broadcast(text: str, alert_id: int | None = None) -> int:
    sent = 0
    for r in db.query("SELECT channel, target FROM recipients WHERE enabled = 1"):
        ok, _ = send(r["channel"], r["target"], text, alert_id)
        sent += ok
    return sent


# ---------------------------------------------------------------------------
# wa-gateway helpers (status and QR for the UI)
# ---------------------------------------------------------------------------

def gateway_call(method: str, path: str) -> dict[str, Any]:
    if not config.WA_GATEWAY_URL:
        return {"state": "disabled"}
    try:
        r = _http.request(method, f"{config.WA_GATEWAY_URL}{path}",
                          headers={"x-api-key": config.WA_GATEWAY_TOKEN}, timeout=8)
        return r.json()
    except Exception as e:  # noqa: BLE001
        return {"state": "unreachable", "error": str(e)}


def telegram_updates() -> list[dict[str, str]]:
    """Chats that have messaged the bot (to look up a chat_id)."""
    if not config.TELEGRAM_BOT_TOKEN:
        return []
    r = _http.get(f"{config.TELEGRAM_API_BASE}/bot{config.TELEGRAM_BOT_TOKEN}/getUpdates")
    chats: dict[str, dict[str, str]] = {}
    for u in r.json().get("result", []):
        msg = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
        chat = msg.get("chat") or {}
        if chat.get("id") is not None:
            name = chat.get("title") or " ".join(filter(None, [chat.get("first_name"), chat.get("last_name")]))
            chats[str(chat["id"])] = {"id": str(chat["id"]), "name": name or "-", "type": chat.get("type", "")}
    return list(chats.values())


# ---------------------------------------------------------------------------
# Auto-notify rules + debounce
# ---------------------------------------------------------------------------

def _matches_rules(a: dict[str, Any]) -> bool:
    min_sev = db.SEVERITY_ORDER.get(db.get_setting("min_severity").lower(), 0)
    if db.SEVERITY_ORDER.get((a.get("severity") or "").lower(), 0) < min_sev:
        return False
    for key, field in (("name_filter", "name"), ("site_filter", "site")):
        terms = [t.strip().lower() for t in db.get_setting(key).split(",") if t.strip()]
        if terms and not any(t in (a.get(field) or "").lower() for t in terms):
            return False
    return True


def on_alert(alert_id: int, a: dict[str, Any], change: str) -> None:
    """Called for every stored alert (webhook or poll)."""
    if db.get_setting("auto_notify") != "1":
        return
    if config.agent_enabled() and config.AGENT_MODE == "active":
        return  # incidents.py sends one message per incident instead
    is_new_active = change == "new" and a.get("status") == "Active"
    is_cleared = (change == "status_changed" and a.get("status") == "Cleared"
                  and db.get_setting("notify_cleared") == "1")
    if (is_new_active or is_cleared) and _matches_rules(a):
        with _qlock:
            _queue.append((alert_id, a, change))


def flush() -> None:
    with _qlock:
        items = _queue[:]
        _queue.clear()
    if not items:
        return
    if len(items) > config.NOTIFY_DIGEST_THRESHOLD:
        broadcast(format_digest(items))
    else:
        for alert_id, a, change in items:
            broadcast(format_alert(alert_id, a, change), alert_id)
