"""Incident correlation + analysis scheduling (phase 1).

Alerts from the same site that arrive close together form one incident. After a quiet period
(AGENT_WINDOW_SECONDS, at most AGENT_MAX_WAIT_SECONDS) the agent analyses the incident once.
Modes:
  shadow - analysis is stored and shown in the dashboard; rule-based notifications continue.
  active - one agent message per incident replaces per-alert notifications; on any agent failure
           a rule-based summary is sent instead (no alert is ever dropped).
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from . import agent, central, config, db, notify

log = logging.getLogger("central-hub.incidents")
SEV_RANK = db.SEVERITY_ORDER


def _parse(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _site_id_for(a: dict) -> str | None:
    if a.get("site_id"):
        return str(a["site_id"])
    raw = a.get("raw") if isinstance(a.get("raw"), dict) else {}
    if raw.get("siteId"):
        return str(raw["siteId"])
    for sid, name in db.site_map().items():
        if name == a.get("site"):
            return sid
    return None


def active_mode() -> bool:
    return config.agent_enabled() and config.AGENT_MODE == "active"


# ---------------------------------------------------------------------------
# Correlation (called for every stored alert)
# ---------------------------------------------------------------------------

def on_alert(alert_id: int, a: dict[str, Any], change: str) -> None:
    if config.AGENT_MODE == "off":
        return
    if change == "new" and a.get("status") == "Active":
        _attach(alert_id, a)
    elif change == "status_changed" and a.get("status") == "Cleared":
        _check_resolved(alert_id)


def _attach(alert_id: int, a: dict) -> None:
    now = db.now_iso()
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=config.AGENT_MERGE_MINUTES)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    inc = db.one(
        "SELECT * FROM incidents WHERE status = 'open' AND site IS ? AND last_alert_at >= ? "
        "ORDER BY id DESC LIMIT 1", (a.get("site"), cutoff))
    if inc is None:
        inc_id = db.execute(
            "INSERT INTO incidents(site, site_id, created_at, updated_at, last_alert_at, pending_since, "
            "analysis_state, severity, title, mode) VALUES (?,?,?,?,?,?, 'pending', ?, ?, ?)",
            (a.get("site"), _site_id_for(a), now, now, now, now, a.get("severity"),
             a.get("name"), config.AGENT_MODE))
        log.info("incident #%s opened (site %s)", inc_id, a.get("site"))
    else:
        inc_id = inc["id"]
        # Re-analyse when new alerts join an already analysed incident (bounded).
        state = inc["analysis_state"]
        if state in ("done", "failed", "skipped") and inc["analysis_count"] < config.AGENT_MAX_REANALYSIS:
            state = "pending"
        db.execute(
            "UPDATE incidents SET last_alert_at = ?, updated_at = ?, analysis_state = ?, "
            "pending_since = COALESCE(CASE WHEN ? = 'pending' THEN pending_since END, ?) WHERE id = ?",
            (now, now, state, inc["analysis_state"], now, inc_id))
        if (SEV_RANK.get((a.get("severity") or "").lower(), 0)
                > SEV_RANK.get((inc["severity"] or "").lower(), 0) and inc["analysis_state"] == "pending"):
            db.execute("UPDATE incidents SET severity = ? WHERE id = ?", (a.get("severity"), inc_id))
    db.execute("INSERT OR IGNORE INTO incident_alerts(incident_id, alert_id) VALUES (?, ?)", (inc_id, alert_id))


def _check_resolved(alert_id: int) -> None:
    row = db.one("SELECT incident_id FROM incident_alerts WHERE alert_id = ?", (alert_id,))
    if not row:
        return
    inc_id = row["incident_id"]
    open_left = db.one(
        "SELECT COUNT(*) n FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id "
        "WHERE ia.incident_id = ? AND a.status = 'Active'", (inc_id,))["n"]
    if open_left == 0:
        now = db.now_iso()
        db.execute("UPDATE incidents SET status = 'resolved', resolved_at = ?, updated_at = ? "
                   "WHERE id = ? AND status = 'open'", (now, now, inc_id))
        log.info("incident #%s resolved", inc_id)


def incident_alerts(inc_id: int) -> list[dict]:
    return db.query(
        "SELECT a.* FROM alerts a JOIN incident_alerts ia ON ia.alert_id = a.id "
        "WHERE ia.incident_id = ? ORDER BY COALESCE(a.created_at, a.first_seen)", (inc_id,))


# ---------------------------------------------------------------------------
# Notifications for incidents
# ---------------------------------------------------------------------------

def _rules_match(inc: dict, alerts: list[dict]) -> bool:
    if db.get_setting("auto_notify") != "1":
        return False
    return any(notify._matches_rules(a) for a in alerts)  # noqa: SLF001 - shared rule logic


def _fallback_message(inc: dict, alerts: list[dict], reason: str) -> str:
    items = [(a["id"], a, "new") for a in alerts]
    msg = notify.format_digest(items) if len(items) > 1 else notify.format_alert(alerts[0]["id"], alerts[0])
    return msg + f"\n\n(AI analysis unavailable: {reason})"


def _with_link(text: str, inc_id: int) -> str:
    if config.PUBLIC_BASE_URL:
        return f"{text.strip()}\n\n{config.PUBLIC_BASE_URL}/incidents/{inc_id}"
    return text.strip()


def _send_incident(inc_id: int, text: str, title: str | None, severity: str | None, site: str | None,
                   kind: str = "incident", update: bool = False) -> None:
    line = ("🔄 " if update else "") + f"{title or 'Incident'} ({site or '-'})"
    if kind == "recovered":
        notify.enqueue("recovered", "incident-resolved", "Incident resolved", line, _with_link(text, inc_id),
                       severity, site)
    else:
        notify.enqueue("incident", "incident|" + (severity or ""), "Incidents", line, _with_link(text, inc_id),
                       severity, site)
    db.execute("UPDATE incidents SET notified_at = ? WHERE id = ?", (db.now_iso(), inc_id))


def _send_resolved_updates() -> None:
    for inc in db.query("SELECT * FROM incidents WHERE status = 'resolved' AND resolved_notified = 0"):
        db.execute("UPDATE incidents SET resolved_notified = 1 WHERE id = ?", (inc["id"],))
        if active_mode() and inc["notified_at"] and db.get_setting("notify_cleared") == "1":
            _send_incident(inc["id"], f"✅ RESOLVED | {inc['title'] or 'Incident'}\n"
                                      f"Site: {inc['site'] or '-'}\nAll alerts in this incident have cleared.",
                           inc["title"], inc["severity"], inc["site"], kind="recovered")


# ---------------------------------------------------------------------------
# Analysis loop
# ---------------------------------------------------------------------------

def _ready(inc: dict, now: datetime) -> bool:
    last, since = _parse(inc["last_alert_at"]), _parse(inc["pending_since"]) or _parse(inc["created_at"])
    quiet = last and (now - last).total_seconds() >= config.AGENT_WINDOW_SECONDS
    overdue = since and (now - since).total_seconds() >= config.AGENT_MAX_WAIT_SECONDS
    return bool(quiet or overdue)


async def process(inc_id: int, client: central.CentralClient | None, force: bool = False) -> None:
    inc = db.one("SELECT * FROM incidents WHERE id = ?", (inc_id,))
    if not inc:
        return
    alerts = incident_alerts(inc_id)
    if not alerts:
        db.execute("UPDATE incidents SET analysis_state = 'skipped', error = 'no alerts' WHERE id = ?", (inc_id,))
        return
    db.execute("UPDATE incidents SET analysis_state = 'running', pending_since = NULL, "
               "analysis_count = analysis_count + 1 WHERE id = ?", (inc_id,))
    is_update = bool(inc["notified_at"])
    try:
        if not config.agent_enabled():
            raise agent.AgentError("agent disabled (AGENT_MODE off or ANTHROPIC_API_KEY empty)")
        out = await agent.analyze(inc, alerts, client)
        a = out["analysis"]
        db.execute(
            "UPDATE incidents SET analysis_state = 'done', analysis = ?, tool_log = ?, title = ?, severity = ?, "
            "error = NULL, model = ?, input_tokens = input_tokens + ?, output_tokens = output_tokens + ?, "
            "duration_ms = ?, updated_at = ? WHERE id = ?",
            (json.dumps(a, ensure_ascii=False), json.dumps(out["tool_log"], ensure_ascii=False, default=str),
             a["title"], a["severity"], out["model"], out["usage"]["input"], out["usage"]["output"],
             out["duration_ms"], db.now_iso(), inc_id))
        log.info("incident #%s analysed in %sms (%s tool calls)", inc_id, out["duration_ms"], len(out["tool_log"]))
        if active_mode() and _rules_match(inc, alerts):
            prefix = "🔄 UPDATE\n" if is_update else ""
            _send_incident(inc_id, prefix + a["message"], a["title"], a["severity"], inc["site"],
                           update=is_update)
    except agent.AgentError as e:
        err = str(e)
        db.execute(
            "UPDATE incidents SET analysis_state = 'failed', error = ?, tool_log = ?, "
            "input_tokens = input_tokens + ?, output_tokens = output_tokens + ?, updated_at = ? WHERE id = ?",
            (err[:500], json.dumps(getattr(e, "tool_log", []), ensure_ascii=False, default=str),
             getattr(e, "usage", {}).get("input", 0), getattr(e, "usage", {}).get("output", 0),
             db.now_iso(), inc_id))
        log.warning("incident #%s analysis failed: %s", inc_id, err)
        if active_mode() and _rules_match(inc, alerts) and not is_update:
            _send_incident(inc_id, _fallback_message(inc, alerts, err), inc["title"] or alerts[0].get("name"),
                           inc["severity"] or alerts[0].get("severity"), inc["site"])


async def loop(stop: asyncio.Event) -> None:
    """Runs for the app's lifetime; follows AGENT_MODE / key / Central changes from the dashboard."""
    sem = asyncio.Semaphore(config.AGENT_MAX_CONCURRENT)
    running: set[asyncio.Task] = set()
    holder: dict[str, Any] = {"client": None, "version": -1}
    stale: list[central.CentralClient] = []
    last_mode = None
    # Analyses interrupted by a restart start again.
    db.execute("UPDATE incidents SET analysis_state = 'pending', pending_since = ? WHERE analysis_state = 'running'",
               (db.now_iso(),))

    def current_client() -> central.CentralClient | None:
        if holder["version"] != config.VERSION:
            if holder["client"]:
                stale.append(holder["client"])  # closed later, a running analysis may still use it
            holder["client"] = central.CentralClient() if config.central_configured() else None
            holder["version"] = config.VERSION
        return holder["client"]

    async def guarded(inc_id: int) -> None:
        async with sem:
            try:
                await process(inc_id, current_client())
            except Exception:  # noqa: BLE001 - keep the loop alive
                log.exception("incident #%s processing crashed", inc_id)
                db.execute("UPDATE incidents SET analysis_state = 'failed', error = 'internal error' "
                           "WHERE id = ?", (inc_id,))

    try:
        while not stop.is_set():
            if config.AGENT_MODE != last_mode:
                last_mode = config.AGENT_MODE
                if last_mode == "off":
                    log.info("AI agent disabled (AGENT_MODE=off)")
                elif not config.ANTHROPIC_API_KEY:
                    log.warning("AGENT_MODE=%s but no Anthropic API key: incidents are grouped, analysis "
                                "falls back to rule-based messages", last_mode)
                else:
                    log.info("AI agent mode: %s (model %s)", last_mode, config.AGENT_MODEL)
            if config.AGENT_MODE != "off":
                now = datetime.now(timezone.utc)
                current_client()
                for inc in db.query("SELECT * FROM incidents WHERE analysis_state = 'pending'"):
                    if _ready(inc, now):
                        db.execute("UPDATE incidents SET analysis_state = 'running' WHERE id = ?", (inc["id"],))
                        t = asyncio.create_task(guarded(inc["id"]))
                        running.add(t)
                        t.add_done_callback(running.discard)
                await asyncio.to_thread(_send_resolved_updates)
            if stale and not running:
                for c in stale:
                    await c.close()
                stale.clear()
            try:
                await asyncio.wait_for(stop.wait(), timeout=10)
            except asyncio.TimeoutError:
                pass
    finally:
        for t in running:
            t.cancel()
        for c in stale + ([holder["client"]] if holder["client"] else []):
            await c.close()


def reanalyze(inc_id: int) -> None:
    db.execute("UPDATE incidents SET analysis_state = 'pending', pending_since = '2000-01-01T00:00:00Z' "
               "WHERE id = ? AND analysis_state != 'running'", (inc_id,))
