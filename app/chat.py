"""Phase 2b: commands over WhatsApp (QR gateway) and Telegram.

Only senders listed in CHAT_APPROVERS get an answer; everything else is ignored silently.
  HELP | STATUS | PLANS | APPROVE P-XXXXXX | REJECT P-XXXXXX | REBUILD P-XXXXXX
APPROVE goes through the same plans.apply() as the dashboard (write switch, expiry, rollback, audit) and is
only accepted for plans younger than CHAT_APPROVE_MAX_AGE_MINUTES.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import datetime, timezone

import httpx

from . import central, config, db, notify, plans

log = logging.getLogger("central-hub.chat")
FMT = "%Y-%m-%dT%H:%M:%SZ"
CMD_RE = re.compile(r"^\s*(APPROVE|REJECT|REBUILD)\s+(P-[0-9A-F]{6})\s*$", re.I)
HELP = ("Central Hub commands:\n"
        "STATUS - open findings and plans waiting\n"
        "PLANS - plans waiting for a decision\n"
        "APPROVE P-XXXXXX - apply a plan to Aruba Central\n"
        "REJECT P-XXXXXX - reject a plan\n"
        "REBUILD P-XXXXXX - rebuild a plan against the current config")


def approvers() -> set[str]:
    out = set()
    for item in (x.strip() for x in config.CHAT_APPROVERS.split(",") if x.strip()):
        out.add(item if item.startswith("tg:") else "wa:" + notify.normalize_phone(item))
    return out


def plan_text(p: dict) -> str:
    lines = [f"🛠️ {p['id']}: {p['title']}"]
    if p.get("reason"):
        lines.append(p["reason"][:300])
    for i, s in enumerate(json.loads(p["steps"])):
        lines.append(f"{i + 1}. {s['description']}")
        lines += [f"   {d}" for d in (s.get("diff") or [])[:6]]
    lines.append(f"Valid until {notify.local_time(p['expires_at'])}")
    return "\n".join(lines)


def _age_minutes(p: dict) -> float:
    created = datetime.fromisoformat(p["created_at"].replace("Z", "+00:00"))
    return (datetime.now(timezone.utc) - created).total_seconds() / 60


async def handle(sender: str, text: str) -> str | None:
    """sender: 'wa:628...' or 'tg:123'. Returns the reply, or None to stay silent."""
    if sender not in approvers():
        log.info("chat command from unknown sender %s ignored", sender)
        return None
    word = text.strip().split()[0].upper() if text.strip() else ""
    log.info("chat command from %s: %s", sender, text.strip()[:60])
    if word == "STATUS":
        rows = db.query("SELECT severity, title, site, first_seen FROM findings WHERE status = 'open' ORDER BY "
                        "CASE severity WHEN 'Critical' THEN 0 WHEN 'Major' THEN 1 WHEN 'Minor' THEN 2 ELSE 3 END, "
                        "first_seen LIMIT 8")
        waiting = db.one("SELECT COUNT(*) n FROM plans WHERE status = 'proposed' AND expires_at > ?",
                         (datetime.now(timezone.utc).strftime(FMT),))["n"]
        lines = [f"Open findings: {len(rows)}" if rows else "No open findings."]
        lines += [f"• {r['severity']} {r['title']} ({r['site'] or '-'}, since {notify.local_time(r['first_seen'])})"
                  for r in rows]
        lines.append(f"Plans waiting: {waiting}" + (" (send PLANS)" if waiting else ""))
        return "\n".join(lines)
    if word == "PLANS":
        rows = db.query("SELECT * FROM plans WHERE status = 'proposed' AND expires_at > ? ORDER BY created_at DESC "
                        "LIMIT 5", (datetime.now(timezone.utc).strftime(FMT),))
        if not rows:
            return "No plans waiting for a decision."
        return "\n\n".join(plan_text(p) for p in rows) + "\n\nReply APPROVE <id> or REJECT <id>."
    m = CMD_RE.match(text)
    if not m:
        return HELP
    action, pid = m.group(1).upper(), m.group(2).upper()
    p = plans.get(pid)
    if not p:
        return f"Plan {pid} not found."
    if action == "REJECT":
        if p["status"] != "proposed":
            return f"Plan {pid} is {p['status']}; nothing to reject."
        await asyncio.to_thread(plans.reject, pid, sender)
        return f"❌ Plan {pid} rejected."
    if not config.central_configured():
        return "Central API is not configured on the hub."
    c = central.CentralClient()
    try:
        if action == "REBUILD":
            new = await plans.rebuild(c, pid, sender)
            return "Rebuilt against the current config:\n\n" + plan_text(plans.get(new)) + f"\n\nReply APPROVE {new}"
        if p["status"] == "proposed" and _age_minutes(p) > config.CHAT_APPROVE_MAX_AGE_MINUTES:
            return (f"Plan {pid} is older than {config.CHAT_APPROVE_MAX_AGE_MINUTES} min. Send REBUILD {pid} to get "
                    "a fresh plan against the current config, then approve that one.")
        res = await plans.apply(c, pid, sender)
        lines = [f"✅ Plan {pid} applied." if res["status"] == "applied" else f"⚠️ Plan {pid} FAILED."]
        lines += [f"{r['no']}. {r['step']}: {r['status']}" + (f" ({r['error'][:150]})" if r.get("error") else "")
                  for r in res["results"]]
        lines += [f"Rollback {r['step']}: {r['rollback']}" for r in res["rollback"]]
        if res["status"] == "applied":
            lines.append("The next sweeps will show whether the finding recovers.")
        return "\n".join(lines)
    except (plans.PlanError, central.CentralError) as e:
        return f"{action} {pid} failed: {str(e)[:300]}"
    finally:
        await c.close()


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------

_http = httpx.AsyncClient(timeout=httpx.Timeout(15, connect=5))


async def _wa_poll() -> list[tuple[str, str, dict]]:
    if not config.WA_GATEWAY_URL:
        return []
    r = await _http.get(f"{config.WA_GATEWAY_URL}/inbox", headers={"x-api-key": config.WA_GATEWAY_TOKEN})
    if r.status_code != 200:
        return []
    out = []
    for m in r.json().get("messages") or []:
        if m.get("number"):
            out.append(("wa:" + notify.normalize_phone(m["number"]), m.get("text") or "", m))
    return out


async def _wa_reply(msg: dict, text: str) -> None:
    await _http.post(f"{config.WA_GATEWAY_URL}/send", json={"jid": msg["jid"], "text": text},
                     headers={"x-api-key": config.WA_GATEWAY_TOKEN})


async def _tg_poll() -> list[tuple[str, str, dict]]:
    if not config.TELEGRAM_BOT_TOKEN or not any(a.startswith("tg:") for a in approvers()):
        return []
    offset = int(db.get_setting("tg_offset") or 0)
    r = await _http.get(f"{config.TELEGRAM_API_BASE}/bot{config.TELEGRAM_BOT_TOKEN}/getUpdates",
                        params={"offset": offset, "timeout": 0, "allowed_updates": json.dumps(["message"])})
    if r.status_code != 200:
        return []
    out = []
    for u in r.json().get("result") or []:
        offset = max(offset, int(u["update_id"]) + 1)
        msg = u.get("message") or {}
        chat = msg.get("chat") or {}
        if msg.get("text") and chat.get("type") == "private":
            out.append((f"tg:{chat['id']}", msg["text"], {"chat_id": chat["id"]}))
    db.set_setting("tg_offset", str(offset))
    return out


async def _tg_reply(msg: dict, text: str) -> None:
    await _http.post(f"{config.TELEGRAM_API_BASE}/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage",
                     json={"chat_id": msg["chat_id"], "text": text[:4000], "disable_web_page_preview": True})


async def loop(stop: asyncio.Event) -> None:
    announced = None
    while not stop.is_set():
        on = config.CHAT_COMMANDS_ENABLED and bool(config.CHAT_APPROVERS.strip())
        if announced != on:
            announced = on
            log.info("chat commands: %s", f"on for {len(approvers())} approver(s)" if on else "off")
        if on:
            for poll, reply in ((_wa_poll, _wa_reply), (_tg_poll, _tg_reply)):
                try:
                    for sender, text, msg in await poll():
                        answer = await handle(sender, text)
                        if answer:
                            await reply(msg, answer)
                            db.log_notify("chat", sender, None, True, "command reply", f"> {text[:200]}\n{answer}")
                except Exception:  # noqa: BLE001 - keep the loop alive
                    log.exception("chat poll failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=5)
        except asyncio.TimeoutError:
            pass
    await _http.aclose()


def chat_hint() -> str:
    """Line added to finding messages when a fix can be approved from chat."""
    if config.CHAT_COMMANDS_ENABLED and config.PLANS_WRITE_ENABLED and config.CHAT_APPROVERS.strip():
        return f" Approvers can reply APPROVE <id> within {config.CHAT_APPROVE_MAX_AGE_MINUTES} min."
    return ""

