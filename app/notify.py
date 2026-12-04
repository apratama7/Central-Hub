"""Telegram / WhatsApp notifications, auto-notify rules and the consolidated outbox."""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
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
# Auto-notify rules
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
    from . import licensing

    if db.get_setting("auto_notify") != "1":
        return
    if config.agent_enabled() and config.AGENT_MODE == "active":
        return  # incidents.py sends one message per incident instead
    is_new_active = change == "new" and a.get("status") == "Active"
    is_cleared = (change == "status_changed" and a.get("status") == "Cleared"
                  and db.get_setting("notify_cleared") == "1")
    if not (is_new_active or is_cleared) or not _matches_rules(a):
        return
    line = f"{a.get('device') or '-'} ({a.get('site') or '-'})"
    full = format_alert(alert_id, a, change)
    if is_new_active and licensing.is_down_alert(a):
        lic = licensing.info(name=a.get("device"))
        if lic["state"] != "unknown":
            full += "\n\n" + licensing.offline_verdict(lic)
            tag = licensing.short_tag(lic)
            line += f" - {tag}" if tag else ""
    if is_cleared:
        enqueue("recovered", "cleared|" + (a.get("name") or ""), f"Cleared: {a.get('name')}", line, full,
                a.get("severity"), a.get("site"), alert_id)
    else:
        enqueue("alert", "alert|" + (a.get("name") or ""), a.get("name") or "Alert", line, full,
                a.get("severity"), a.get("site"), alert_id)


# ---------------------------------------------------------------------------
# Outbox: everything that should be notified is queued here and sent as ONE consolidated message per
# window ("notify_window_minutes"). Items of the same kind (same alert name, same detector) are listed
# together, so "auth failures at 10 sites" is one entry with 10 sites, not 10 messages.
# ---------------------------------------------------------------------------

MAX_GROUPS = 12
MAX_LINES = 5


def enqueue(kind: str, grp: str, label: str, line: str, full_text: str, severity: str | None = None,
            site: str | None = None, alert_id: int | None = None) -> None:
    db.execute("INSERT INTO outbox(created_at, kind, grp, label, severity, site, line, full_text, alert_id) "
               "VALUES (?,?,?,?,?,?,?,?,?)",
               (db.now_iso(), kind, grp, label, severity, site, line, full_text, alert_id))


def window_minutes() -> int:
    try:
        return max(0, min(int(db.get_setting("notify_window_minutes") or 0), 240))
    except ValueError:
        return 5


def _rank(sev: str | None) -> int:
    return db.SEVERITY_ORDER.get((sev or "").lower(), 0)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _hm(ts: str | datetime) -> str:
    dt = _parse(ts) if isinstance(ts, str) else ts
    return dt.astimezone(ZoneInfo(config.TIMEZONE)).strftime("%H:%M")


def format_summary(items: list[dict[str, Any]], now: datetime) -> str:
    """One message for many queued items, grouped by kind."""
    new = [i for i in items if i["kind"] != "recovered"]
    rec = [i for i in items if i["kind"] == "recovered"]
    groups: dict[str, list[dict]] = {}
    for i in new:
        groups.setdefault(i["grp"], []).append(i)
    ordered = sorted(groups.values(), key=lambda g: (-max(_rank(i["severity"]) for i in g), -len(g), g[0]["label"]))
    t0 = min(i["created_at"] for i in items)
    head = f"📋 Central Hub | {len(new)} new" + (f", {len(rec)} recovered" if rec else "")
    lines = [f"{head} ({_hm(t0)}-{_hm(now)} {now.astimezone(ZoneInfo(config.TIMEZONE)).tzname() or ''})".strip()]
    for g in ordered[:MAX_GROUPS]:
        sev = max((i["severity"] for i in g), key=_rank) or "-"
        sites = sorted({i["site"] for i in g if i["site"]})
        where = f"{len(sites)} sites" if len(sites) > 1 else (sites[0] if sites else "")
        lines += ["", f"{SEV_ICON.get(sev, '🔵')} {g[0]['label']}" + (f" x{len(g)}" if len(g) > 1 else "")
                  + (f" | {where}" if where else "")]
        lines += [f"  • {i['line']}" for i in g[:MAX_LINES]]
        if len(g) > MAX_LINES:
            lines.append(f"  + {len(g) - MAX_LINES} more")
    if len(ordered) > MAX_GROUPS:
        lines += ["", f"+ {len(ordered) - MAX_GROUPS} more groups ({sum(len(g) for g in ordered[MAX_GROUPS:])} items)"]
    if rec:
        lines += ["", f"✅ Recovered ({len(rec)})"] + [f"  • {i['label'].removeprefix('Cleared: ')}: {i['line']}"
                                                     for i in rec[:MAX_LINES]]
        if len(rec) > MAX_LINES:
            lines.append(f"  + {len(rec) - MAX_LINES} more")
    if config.PUBLIC_BASE_URL:
        lines += ["", f"Details: {config.PUBLIC_BASE_URL}/"]
    return "\n".join(lines)


def _send_batch(items: list[dict[str, Any]], now: datetime) -> None:
    if len(items) == 1:
        broadcast(items[0]["full_text"], items[0]["alert_id"])
    else:
        broadcast(format_summary(items, now))


def flush(now: datetime | None = None) -> int:
    """Send what is due. Returns the number of queued items that were sent."""
    rows = db.query("SELECT * FROM outbox ORDER BY id")
    if not rows:
        return 0
    now = now or datetime.now(timezone.utc)
    win = window_minutes()
    crit_now = db.get_setting("notify_critical_instant") == "1"
    critical = [r for r in rows if r["kind"] != "recovered" and (r["severity"] or "").lower() == "critical"]
    waiting = [r for r in rows if r not in critical] if crit_now else rows
    due: list[dict[str, Any]] = []
    if win == 0 or (waiting and (now - _parse(waiting[0]["created_at"])).total_seconds() >= win * 60):
        due = rows  # the window is over: everything goes out in one message
    elif crit_now and critical:
        due = critical  # critical items do not wait for the window
    if not due:
        return 0
    ids = [r["id"] for r in due]
    db.execute(f"DELETE FROM outbox WHERE id IN ({','.join('?' * len(ids))})", ids)
    _send_batch(due, now)
    return len(due)
