"""Phase 2: proactive health sweep.

Each sweep (right after the poller stored new events, at most every SWEEP_SECONDS):
  1. collect signals: device list, site health (client counts), clients (BSSID -> SSID), events from the DB
  2. run the rule detectors (detectors.py) - no AI, no cost
  3. turn signals into findings: dedup by detector|site|object, escalation, recovery, cooldown/reopen
  4. new findings go to the agent (read-only tools) when AI is enabled and budget is left
  5. PROACTIVE_MODE=active: notify new/escalated findings at or above PROACTIVE_MIN_SEVERITY, and recoveries
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from . import agent, central, config, db, detectors, licensing, notify, plans

log = logging.getLogger("central-hub.sweep")
FMT = "%Y-%m-%dT%H:%M:%SZ"
SEV_RANK = detectors.SEV_RANK
SEV_ICON = {"Critical": "🔴", "Major": "🟠", "Minor": "🟡", "Info": "🔵"}
_AP_IN_DESC = re.compile(r"AP hostname (\S+)")
BASELINE_MATURE = 24          # samples per hour-of-week bucket (~2 weeks of 5-min sweeps)


def _iso(dt: datetime) -> str:
    return dt.strftime(FMT)


def _parse(ts: str | None) -> datetime | None:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None


# ---------------------------------------------------------------------------
# Signals
# ---------------------------------------------------------------------------

def load_events(now: datetime, minutes: int = 30) -> list[dict[str, Any]]:
    rev = {v: k for k, v in db.site_map().items()}
    out = []
    for r in db.query("SELECT name, site, time_at, description, raw FROM events WHERE time_at >= ? AND time_at <= ?",
                      (_iso(now - timedelta(minutes=minutes)), _iso(now))):
        t = _parse(r["time_at"])
        if not t:
            continue
        raw = json.loads(r["raw"] or "{}")
        desc = r["description"] or raw.get("description") or ""
        m = _AP_IN_DESC.search(desc)
        src_type = (raw.get("sourceType") or "").lower()
        out.append({
            "time": t, "eid": str(raw.get("eventId") or ""), "name": r["name"] or raw.get("eventName"),
            "reason": raw.get("reason"), "client": raw.get("clientMacAddress"), "serial": raw.get("serialNumber"),
            "ap_name": m.group(1) if m else (raw.get("sourceName") if "access point" in src_type else None),
            "bssid": raw.get("bssid"), "site": r["site"], "site_id": rev.get(r["site"]), "desc": desc,
        })
    return out


def _how(now: datetime) -> int:
    return now.weekday() * 24 + now.hour


def baseline_get(keys: list[str], now: datetime) -> dict[str, float | None]:
    how, out = _how(now), {}
    for k in keys:
        row = db.one("SELECT n, mean FROM baselines WHERE mkey = ? AND how = ?", (k, how))
        out[k] = row["mean"] if row and row["n"] >= BASELINE_MATURE else None
    return out


def baseline_add(key: str, value: float, now: datetime) -> None:
    how = _how(now)
    row = db.one("SELECT n, mean FROM baselines WHERE mkey = ? AND how = ?", (key, how))
    n, mean = (row["n"], row["mean"]) if row else (0, 0.0)
    n += 1
    mean += (value - mean) / min(n, 50)  # running mean that slowly forgets after 50 samples
    db.execute("INSERT INTO baselines(mkey, how, n, mean) VALUES (?,?,?,?) "
               "ON CONFLICT(mkey, how) DO UPDATE SET n = excluded.n, mean = excluded.mean", (key, how, n, mean))


def _bssid_map(clients: list[dict]) -> dict[str, str]:
    try:
        m = json.loads(db.get_setting("bssid_map") or "{}")
    except json.JSONDecodeError:
        m = {}
    for c in clients:
        if c.get("bssid") and c.get("wlanName"):
            m[c["bssid"].lower()] = c["wlanName"]
    db.set_setting("bssid_map", json.dumps(m))
    return m


def _save_state(state: dict[str, dict]) -> None:
    for s in state.values():
        db.execute(
            "INSERT INTO device_state(serial, name, site, site_id, dtype, status, ipv4, uptime_ms, config_at, "
            "offline_since, updated_at) VALUES (:serial,:name,:site,:site_id,:dtype,:status,:ipv4,:uptime_ms,"
            ":config_at,:offline_since,:updated_at) ON CONFLICT(serial) DO UPDATE SET name=excluded.name, "
            "site=excluded.site, site_id=excluded.site_id, dtype=excluded.dtype, status=excluded.status, "
            "ipv4=excluded.ipv4, uptime_ms=excluded.uptime_ms, config_at=excluded.config_at, "
            "offline_since=excluded.offline_since, updated_at=excluded.updated_at", s)


async def collect_and_detect(client: central.CentralClient, now: datetime) -> list[dict]:
    sites = await client.paged("network-monitoring/v1/sites-health", {"limit": 100})
    db.save_site_map({str(s.get("id")): s.get("siteName") for s in sites})
    site_clients = {(s.get("siteName"), str(s.get("id"))): int((s.get("clients") or {}).get("count") or 0)
                    for s in sites}
    devices = await client.paged("network-monitoring/v1/devices", {"limit": 100})
    try:
        clients = await client.paged("network-monitoring/v1/clients", {"limit": 100})
    except central.CentralError as e:  # SSID names are a nice-to-have
        log.warning("clients list failed: %s", e)
        clients = []
    bmap = await asyncio.to_thread(_bssid_map, clients)

    try:
        await licensing.refresh(client)
    except central.CentralError as e:  # license info is a nice-to-have
        log.warning("device inventory (licenses) failed: %s", e)
    lic = await asyncio.to_thread(licensing.all_states)
    prev = {r["serial"]: r for r in db.query("SELECT * FROM device_state")}
    sig_dev, state = detectors.device_signals(devices, prev, now, lic)
    await asyncio.to_thread(_save_state, state)

    events = await asyncio.to_thread(load_events, now)
    keys = [f"{m}|{s}" for (s, _), _n in site_clients.items() for m in ("auth_fail", "clients")]
    base = await asyncio.to_thread(baseline_get, keys, now)
    sig_ev = detectors.event_signals(events, now, bmap, base)
    sig_cd = detectors.client_drop_signals(site_clients, base)

    # Feed the baselines after detection, so a spike is judged against the past, not itself.
    cut = now - timedelta(minutes=10)
    for (site, _sid), n in site_clients.items():
        fails = sum(1 for e in events if e["site"] == site and e["time"] >= cut
                    and detectors.ev_kind(e) == "auth_fail")
        await asyncio.to_thread(baseline_add, f"auth_fail|{site}", fails, now)
        await asyncio.to_thread(baseline_add, f"clients|{site}", n, now)
    return sig_dev + sig_ev + sig_cd


# ---------------------------------------------------------------------------
# Findings lifecycle
# ---------------------------------------------------------------------------

def _ai_eligible(severity: str) -> bool:
    return config.PROACTIVE_AI and config.agent_enabled() and SEV_RANK.get(severity, 0) >= SEV_RANK["Minor"]


def _notify_eligible(severity: str) -> bool:
    return (config.PROACTIVE_MODE == "active"
            and SEV_RANK.get(severity, 0) >= SEV_RANK.get(config.PROACTIVE_MIN_SEVERITY, 3))


def _incident_for(site: str | None, now: datetime) -> int | None:
    row = db.one("SELECT id FROM incidents WHERE site IS ? AND status = 'open' AND last_alert_at >= ? "
                 "ORDER BY id DESC LIMIT 1", (site, _iso(now - timedelta(minutes=30))))
    return row["id"] if row else None


def apply_signals(signals: list[dict], now: datetime) -> dict[str, int]:
    stamp, stats = _iso(now), {"new": 0, "updated": 0, "reopened": 0, "recovered": 0}
    seen: set[str] = set()
    for s in signals:
        key = f"{s['detector']}|{s['site']}|{s['object']}"
        if key in seen:
            continue
        seen.add(key)
        ev, met = json.dumps(s["evidence"], ensure_ascii=False), json.dumps(s["metrics"], ensure_ascii=False, default=str)
        row = db.one("SELECT * FROM findings WHERE fkey = ? AND status = 'open' ORDER BY id DESC LIMIT 1", (key,))
        if row is None:
            cool = _iso(now - timedelta(minutes=config.PROACTIVE_COOLDOWN_MINUTES))
            row = db.one("SELECT * FROM findings WHERE fkey = ? AND status = 'recovered' AND recovered_at >= ? "
                         "ORDER BY id DESC LIMIT 1", (key, cool))
            if row is not None:  # came back within the cooldown: reopen, do not notify again
                db.execute("UPDATE findings SET status = 'open', reopened = reopened + 1, recovered_at = NULL, "
                           "recovered_notified = 0, quiet_sweeps = 0, hits = hits + 1, last_seen = ?, summary = ?, "
                           "evidence = ?, metrics = ? WHERE id = ?", (stamp, s["summary"], ev, met, row["id"]))
                stats["reopened"] += 1
                continue
            db.execute(
                "INSERT INTO findings(fkey, detector, site, site_id, object, severity, title, summary, evidence, "
                "metrics, first_seen, last_seen, analysis_state, notify_state, mode, incident_id) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (key, s["detector"], s["site"], s["site_id"], s["object"], s["severity"], s["title"], s["summary"],
                 ev, met, stamp, stamp, "pending" if _ai_eligible(s["severity"]) else "skipped",
                 "due" if _notify_eligible(s["severity"]) else "none", config.PROACTIVE_MODE,
                 _incident_for(s["site"], now)))
            stats["new"] += 1
            log.info("finding opened: %s (%s)", s["title"], key)
            continue
        escalated = SEV_RANK.get(s["severity"], 0) > SEV_RANK.get(row["severity"], 0)
        sets = ["last_seen = ?", "hits = hits + 1", "quiet_sweeps = 0", "summary = ?", "evidence = ?", "metrics = ?"]
        params: list[Any] = [stamp, s["summary"], ev, met]
        if escalated:
            sets += ["severity = ?", "title = ?"]
            params += [s["severity"], s["title"]]
            if _ai_eligible(s["severity"]) and row["analysis_state"] != "running":
                sets.append("analysis_state = 'pending'")
            if _notify_eligible(s["severity"]):
                sets.append("notify_state = 'due'")
        db.execute(f"UPDATE findings SET {', '.join(sets)} WHERE id = ?", params + [row["id"]])
        stats["updated"] += 1

    for row in db.query("SELECT id, fkey, quiet_sweeps FROM findings WHERE status = 'open'"):
        if row["fkey"] in seen:
            continue
        if row["quiet_sweeps"] + 1 >= config.PROACTIVE_RECOVER_SWEEPS:
            db.execute("UPDATE findings SET status = 'recovered', recovered_at = ?, quiet_sweeps = quiet_sweeps + 1 "
                       "WHERE id = ?", (stamp, row["id"]))
            stats["recovered"] += 1
        else:
            db.execute("UPDATE findings SET quiet_sweeps = quiet_sweeps + 1 WHERE id = ?", (row["id"],))
    return stats


# ---------------------------------------------------------------------------
# Analysis + notifications
# ---------------------------------------------------------------------------

async def analyze(fid: int, client: central.CentralClient | None) -> None:
    f = db.one("SELECT * FROM findings WHERE id = ?", (fid,))
    if not f:
        return
    try:
        out = await agent.analyze_finding(f, client)
        a = out["analysis"]
        rem = a.get("remediation")
        if rem and config.PLANS_ENABLED and client is not None:
            try:
                body = json.loads(rem["body_json"]) if rem.get("body_json", "").strip() else None
                req = {"action": rem["action"], "profile_type": rem["profile_type"], "name": rem["name"],
                       "body": body, "scope": rem.get("scope") or "", "device_function": rem.get("device_function")}
                a["plan_id"] = await plans.propose(client, req, "agent", fid, rem.get("reason") or "")
            except (plans.PlanError, central.CentralError, ValueError, KeyError) as e:
                a["remediation_error"] = str(e)[:300]
                log.info("finding #%s: proposed fix not turned into a plan: %s", fid, e)
        db.execute(
            "UPDATE findings SET analysis_state = 'done', analysis = ?, tool_log = ?, error = NULL, model = ?, "
            "input_tokens = input_tokens + ?, output_tokens = output_tokens + ?, duration_ms = ? WHERE id = ?",
            (json.dumps(a, ensure_ascii=False), json.dumps(out["tool_log"], ensure_ascii=False, default=str),
             out["model"], out["usage"]["input"], out["usage"]["output"], out["duration_ms"], fid))
        log.info("finding #%s analysed in %sms", fid, out["duration_ms"])
    except agent.AgentError as e:
        db.execute(
            "UPDATE findings SET analysis_state = 'failed', error = ?, tool_log = ?, "
            "input_tokens = input_tokens + ?, output_tokens = output_tokens + ? WHERE id = ?",
            (str(e)[:500], json.dumps(getattr(e, "tool_log", []), ensure_ascii=False, default=str),
             getattr(e, "usage", {}).get("input", 0), getattr(e, "usage", {}).get("output", 0), fid))
        log.warning("finding #%s analysis failed: %s", fid, e)


def link(fid: int) -> str:
    return f"\n\n{config.PUBLIC_BASE_URL}/findings/{fid}" if config.PUBLIC_BASE_URL else ""


def _plan_line(f: dict) -> str:
    p = db.one("SELECT id, title FROM plans WHERE finding_id = ? AND status = 'proposed' ORDER BY created_at DESC "
               "LIMIT 1", (f["id"],))
    if not p:
        return ""
    from . import chat

    return f"\n\n🛠️ Proposed fix {p['id']}: {p['title']}. Review and approve in the dashboard.{chat.chat_hint()}"


def format_finding(f: dict) -> str:
    a = json.loads(f.get("analysis") or "{}") if f.get("analysis_state") == "done" else {}
    if a.get("message"):
        return a["message"].strip() + _plan_line(f) + link(f["id"])
    ev = json.loads(f.get("evidence") or "[]")
    lines = [f"{SEV_ICON.get(f['severity'], '🔵')} {f['severity']} | {f['title']}",
             f"Site   : {f.get('site') or '-'}", f"Object : {f.get('object') or '-'}",
             f"Since  : {notify.local_time(f['first_seen'])}", "", f.get("summary") or ""]
    if ev:
        lines += ["", "Evidence:"] + [f"- {x}" for x in ev[:4]]
    if f.get("analysis_state") == "failed":
        lines += ["", f"(AI analysis unavailable: {f.get('error')})"]
    return "\n".join(lines).strip() + link(f["id"])


DETECTOR_LABEL = {
    "D1": "Device offline", "D1b": "Device rebooted", "D2": "Device IP changed", "D3": "Auth server problem",
    "D4": "Authentication failures", "D5": "DHCP timeouts", "D6": "Onboarding failures",
    "D7": "Poor client signal", "D8": "Client count drop", "D9": "Config change",
}


def short_line(f: dict) -> str:
    """One line for a finding inside a consolidated message."""
    m = json.loads(f.get("metrics") or "{}")
    site, obj, det = f.get("site") or "-", f.get("object") or "-", f.get("detector")
    if det == "D1":
        tag = licensing.short_tag({"state": m.get("license")})
        return f"{obj} ({site}{', ' + tag.upper() if tag else ''})"
    if det == "D6" and "pct" in m:
        return f"{site} {m['pct']}% ({m.get('failures')}/{m.get('attempts')})"
    if det == "D8" and "drop_pct" in m:
        return f"{site} -{m['drop_pct']}%"
    if det == "D4":
        return f"{obj} @ {site} ({m.get('failures', '?')} failures)"
    if det == "D5":
        return f"{site} ({m.get('clients', '?')} clients)"
    return f"{obj} ({site})"


def send_due(now: datetime) -> int:
    """Send findings marked 'due' once their analysis finished (or timed out)."""
    sent = 0
    wait = config.AGENT_TIMEOUT_SECONDS + 60
    for f in db.query("SELECT * FROM findings WHERE notify_state = 'due'"):
        if config.PROACTIVE_MODE != "active":
            db.execute("UPDATE findings SET notify_state = 'skipped' WHERE id = ?", (f["id"],))
            continue
        age = (now - _parse(f["last_seen"])).total_seconds()
        if f["analysis_state"] in ("pending", "running") and age < wait:
            continue
        prefix = "⬆️ ESCALATED\n" if f["notified_at"] else ""
        notify.enqueue("finding", f"finding|{f['detector']}", DETECTOR_LABEL.get(f["detector"], f["detector"]),
                       ("⬆️ " if prefix else "") + short_line(f), prefix + format_finding(f), f["severity"], f.get("site"))
        db.execute("UPDATE findings SET notify_state = 'sent', notified_at = ? WHERE id = ?", (_iso(now), f["id"]))
        sent += 1
    for f in db.query("SELECT * FROM findings WHERE status = 'recovered' AND notified_at IS NOT NULL "
                      "AND recovered_notified = 0"):
        db.execute("UPDATE findings SET recovered_notified = 1 WHERE id = ?", (f["id"],))
        if config.PROACTIVE_MODE == "active":
            notify.enqueue("recovered", f"recovered|{f['detector']}",
                           "Recovered: " + DETECTOR_LABEL.get(f["detector"], f["detector"]), short_line(f),
                           f"✅ RECOVERED | {f['title']}\nSite: {f.get('site') or '-'}\n"
                           f"No longer seen since {notify.local_time(f['recovered_at'])}." + link(f["id"]),
                           f["severity"], f.get("site"))
    return sent


# ---------------------------------------------------------------------------
# Daily summary
# ---------------------------------------------------------------------------

def build_digest(now: datetime) -> str:
    from zoneinfo import ZoneInfo

    since = _iso(now - timedelta(hours=24))
    local = now.astimezone(ZoneInfo(config.TIMEZONE))
    new = db.query("SELECT severity, COUNT(*) n FROM findings WHERE first_seen >= ? GROUP BY severity", (since,))
    by_sev = {r["severity"]: r["n"] for r in new}
    recovered = db.one("SELECT COUNT(*) n FROM findings WHERE recovered_at >= ?", (since,))["n"]
    open_rows = db.query("SELECT * FROM findings WHERE status = 'open' ORDER BY "
                         "CASE severity WHEN 'Critical' THEN 0 WHEN 'Major' THEN 1 WHEN 'Minor' THEN 2 ELSE 3 END, "
                         "first_seen LIMIT 6")
    n_open = db.one("SELECT COUNT(*) n FROM findings WHERE status = 'open'")["n"]
    inc_new = db.one("SELECT COUNT(*) n FROM incidents WHERE created_at >= ?", (since,))["n"]
    inc_open = db.one("SELECT COUNT(*) n FROM incidents WHERE status = 'open'")["n"]
    pl = {r["status"]: r["n"] for r in db.query(
        "SELECT status, COUNT(*) n FROM plans WHERE created_at >= ? OR status = 'proposed' GROUP BY status", (since,))}
    offline = db.query("SELECT serial, name, site, offline_since FROM device_state WHERE status = 'OFFLINE' "
                       "ORDER BY offline_since")
    lines = [f"☀️ Central Hub daily summary, {local:%d %b %Y}", "",
             f"Findings (24 h): {sum(by_sev.values())} new"
             + (" (" + ", ".join(f"{k} {v}" for k, v in sorted(by_sev.items(), key=lambda kv: -SEV_RANK.get(kv[0], 0)))
                + ")" if by_sev else "") + f", {recovered} recovered, {n_open} still open"]
    for f in open_rows:
        lines.append(f"• {SEV_ICON.get(f['severity'], '🔵')} {f['title']} ({f.get('site') or '-'}, since "
                     f"{notify.local_time(f['first_seen'])})")
    lines.append(f"Incidents: {inc_new} new, {inc_open} open")
    if pl:
        lines.append("Fix plans: " + ", ".join(f"{v} {k}" for k, v in pl.items()))
    if offline:
        def _off(d: dict) -> str:
            tag = licensing.short_tag(licensing.info(d["serial"]))
            return f"{d['name']} ({d['site']}{', ' + tag if tag else ''})"

        lines.append(f"Offline now ({len(offline)}): " + ", ".join(_off(d) for d in offline[:8])
                     + (" …" if len(offline) > 8 else ""))
        n_lic = sum(1 for d in offline if licensing.short_tag(licensing.info(d["serial"])))
        if n_lic:
            lines.append(f"  of which {n_lic} without a valid license (licensing, not downtime)")
    soon = licensing.expiring(now)
    if soon:
        lines.append(f"Subscriptions ending within {config.LICENSE_EXPIRY_WARN_DAYS} days: {len(soon)} (first in "
                     f"{soon[0]['days_left']} days)")
    else:
        lines.append("All devices online.")
    if config.PUBLIC_BASE_URL:
        lines += ["", f"{config.PUBLIC_BASE_URL}/findings"]
    return "\n".join(lines)


def maybe_send_digest(now: datetime) -> bool:
    from zoneinfo import ZoneInfo

    if not (config.DIGEST_ENABLED and config.PROACTIVE_MODE == "active"):
        return False
    local = now.astimezone(ZoneInfo(config.TIMEZONE))
    today = local.strftime("%Y-%m-%d")
    if local.hour != config.DIGEST_HOUR or db.get_setting("last_digest") == today:
        return False
    db.set_setting("last_digest", today)
    notify.broadcast(build_digest(now))
    log.info("daily summary sent")
    return True


# ---------------------------------------------------------------------------
# Loop
# ---------------------------------------------------------------------------

async def loop(stop: asyncio.Event) -> None:
    sem = asyncio.Semaphore(config.AGENT_MAX_CONCURRENT)
    running: set[asyncio.Task] = set()
    holder: dict[str, Any] = {"client": None, "version": -1}
    stale: list[central.CentralClient] = []
    last_sweep, last_events_seen, announced = 0.0, None, None
    db.execute("UPDATE findings SET analysis_state = 'pending' WHERE analysis_state = 'running'")

    def current_client() -> central.CentralClient | None:
        if holder["version"] != config.VERSION:
            if holder["client"]:
                stale.append(holder["client"])
            holder["client"] = central.CentralClient() if config.central_configured() else None
            holder["version"] = config.VERSION
        return holder["client"]

    async def guarded(fid: int) -> None:
        async with sem:
            try:
                await analyze(fid, current_client())
            except Exception:  # noqa: BLE001
                log.exception("finding #%s analysis crashed", fid)
                db.execute("UPDATE findings SET analysis_state = 'failed', error = 'internal error' WHERE id = ?",
                           (fid,))

    try:
        while not stop.is_set():
            on = config.proactive_on()
            if announced != (on, config.PROACTIVE_MODE):
                announced = (on, config.PROACTIVE_MODE)
                log.info("proactive sweep: %s", f"mode {config.PROACTIVE_MODE}" if on else
                         "off (PROACTIVE_MODE=off or Central API not configured)")
            if on:
                now_t = time.time()
                ev_poll = db.get_setting("last_poll_events")
                due = now_t - last_sweep >= config.SWEEP_SECONDS or (ev_poll and ev_poll != last_events_seen
                                                                     and now_t - last_sweep >= 60)
                if due:
                    last_sweep, last_events_seen = now_t, ev_poll
                    now = datetime.now(timezone.utc)
                    client = current_client()
                    try:
                        signals = await collect_and_detect(client, now)
                        stats = await asyncio.to_thread(apply_signals, signals, now)
                        db.set_setting("last_sweep", _iso(now))
                        db.set_setting("last_sweep_error", "")
                        db.set_setting("last_sweep_stats", json.dumps({"signals": len(signals), **stats}))
                        if any(stats.values()):
                            log.info("sweep: %d signals, %s", len(signals), stats)
                    except Exception as e:  # noqa: BLE001 - keep the loop alive
                        log.exception("sweep failed")
                        db.set_setting("last_sweep_error", f"{_iso(now)} {e}"[:500])
                if config.agent_enabled() and config.PROACTIVE_AI:
                    for f in db.query("SELECT id FROM findings WHERE analysis_state = 'pending' ORDER BY id"):
                        db.execute("UPDATE findings SET analysis_state = 'running' WHERE id = ?", (f["id"],))
                        t = asyncio.create_task(guarded(f["id"]))
                        running.add(t)
                        t.add_done_callback(running.discard)
                else:
                    db.execute("UPDATE findings SET analysis_state = 'skipped' WHERE analysis_state = 'pending'")
                await asyncio.to_thread(send_due, datetime.now(timezone.utc))
                await asyncio.to_thread(maybe_send_digest, datetime.now(timezone.utc))
            if stale and not running:
                for c in stale:
                    await c.close()
                stale.clear()
            try:
                await asyncio.wait_for(stop.wait(), timeout=15)
            except asyncio.TimeoutError:
                pass
    finally:
        for t in running:
            t.cancel()
        for c in stale + ([holder["client"]] if holder["client"] else []):
            await c.close()


def reanalyze(fid: int) -> None:
    db.execute("UPDATE findings SET analysis_state = 'pending' WHERE id = ? AND analysis_state != 'running'", (fid,))
