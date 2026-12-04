"""Rule-based status report (the STATUS chat command): what is going on in Central right now, without AI.

Reads only the hub's own database (device state, licenses, events, findings, incidents, plans) and correlates:
- offline devices per site, licensing vs real downtime, sites where many APs went down together;
- client failures grouped by reason across sites, and whether a few clients cause most of them;
- issues that keep coming back at the same site;
- issues that started together at many sites (a common cause), and combinations at one site
  (auth failures + DHCP timeouts, poor signal + onboarding failures, ...),
then turns those patterns into suggested next steps.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

from . import config, db, detectors, licensing, sweep

MAX_CHARS = 3800
CLIENT_KINDS = {"auth_fail": "Auth failure", "onboard_fail": "Onboarding failure", "dhcp_timeout": "DHCP timeout",
                "poor_snr": "Poor signal (SNR)"}
SEV_ORDER = "CASE severity WHEN 'Critical' THEN 0 WHEN 'Major' THEN 1 WHEN 'Minor' THEN 2 ELSE 3 END"


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(ts: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None
    except ValueError:
        return None


def _dur(minutes: float) -> str:
    m = int(minutes)
    return f"{m // 1440}d {m % 1440 // 60}h" if m >= 1440 else (f"{m // 60}h {m % 60}m" if m >= 60 else f"{m}m")


def _top(counter: Counter, n: int = 4) -> str:
    items = counter.most_common()
    out = ", ".join(f"{k} {v}" for k, v in items[:n])
    return out + (f" +{len(items) - n} more" if len(items) > n else "")


def _match(site: str | None, site_filter: str | None) -> bool:
    return not site_filter or site_filter.lower() in (site or "").lower()


# ---------------------------------------------------------------------------
# Data collection
# ---------------------------------------------------------------------------

def offline_devices(site_filter: str | None = None) -> dict[str, Any]:
    lic = licensing.all_states()
    total_by_site: Counter = Counter()
    rows = []
    for d in db.query("SELECT serial, name, site, dtype, status, offline_since FROM device_state"):
        if not _match(d["site"], site_filter):
            continue
        total_by_site[d["site"] or "-"] += 1
        if d["status"] == "OFFLINE":
            st = (lic.get(d["serial"]) or {}).get("state", "unknown")
            rows.append({**d, "license": st, "lic_issue": st in ("unlicensed", "expired"),
                         "is_ap": (d["dtype"] or "").upper() in ("ACCESS_POINT", "AP", "IAP")})
    return {"rows": rows, "total_by_site": total_by_site}


def _group_key(e: dict) -> tuple[str, str] | None:
    kind = detectors.ev_kind(e)
    if kind not in CLIENT_KINDS:
        return None
    return kind, ((e.get("reason") or "").strip() or CLIENT_KINDS[kind])[:60]


def history_rates(now: datetime, minutes: int, site_filter: str | None = None,
                  current_total: int = 0) -> tuple[dict[tuple, float], float]:
    """Usual events per hour for each (kind, reason), from the 24 h before the report window.

    Only hours with a comparable event volume count (at least a quarter of the current window's events per hour):
    hours from before polling ran fully, or with only a few stray events, would make everything look "up".
    Returns (rates, hours of history used)."""
    end = now - timedelta(minutes=minutes)
    per_hour: dict[str, Counter] = defaultdict(Counter)
    volume: Counter = Counter()
    for e in sweep.load_events(end, 24 * 60):
        h = e["time"].strftime("%Y%m%d%H")
        volume[h] += 1
        if _match(e.get("site"), site_filter):
            k = _group_key(e)
            if k:
                per_hour[h][k] += 1
    floor = current_total * 60 / max(minutes, 1) / 4
    good = [h for h, n in volume.items() if n >= floor]
    if len(good) < 3:
        return {}, float(len(good))
    counts: Counter = Counter()
    for h in good:
        counts.update(per_hour[h])
    return {k: v / len(good) for k, v in counts.items()}, float(len(good))


def client_issues(events: list[dict], rates: dict[tuple, float] | None = None, hist_hours: float = 0,
                  minutes: int = 60) -> list[dict[str, Any]]:
    """Client failures grouped by (kind, reason) across sites, compared with their usual level."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in events:
        k = _group_key(e)
        if k:
            groups[k].append(e)
    out = []
    for (kind, reason), evs in groups.items():
        clients = Counter(e.get("client") or "?" for e in evs)
        top3 = sum(n for _, n in clients.most_common(3))
        usual = (rates or {}).get((kind, reason), 0.0) * minutes / 60 if hist_hours >= 3 else None
        if usual is None:
            trend = "new"            # not enough history to tell
        elif len(evs) >= max(10, 2 * usual):
            trend = "up"
        else:
            trend = "usual"
        out.append({"kind": kind, "reason": reason, "count": len(evs), "clients": len(clients),
                    "sites": Counter(e.get("site") or "-" for e in evs), "top_clients": clients.most_common(3),
                    "concentrated": len(evs) >= 10 and top3 * 100 >= 60 * len(evs),
                    "usual": usual, "trend": trend})
    return sorted(out, key=lambda g: (g["trend"] == "usual", -g["count"]))


def advice(kind: str, reason: str) -> str:
    """What a failure reason usually means."""
    r = reason.lower()
    if "r0kh" in r or "pmk-r0" in r or "802.11r" in r:
        return ("802.11r fast roaming: the key holder is unreachable. Check that the APs of a mobility domain can "
                "reach each other, or turn 802.11r off on that SSID")
    if "mic" in r:
        return "MIC failure = wrong passphrase on the clients. Was the PSK changed, or do clients have an old one saved"
    if "dns" in r:
        return "clients got an IP but DNS does not answer: check the DNS servers and that the role ACL allows DNS"
    if "mac auth" in r:
        return "check the NAC/MAC-auth policy and client tags (shared cause, not local RF)"
    if any(w in r for w in ("802.1x", "eap", "radius", "reject", "timeout")) and kind != "dhcp_timeout" and "dhcp" not in r:
        return "check the RADIUS/NAC server, its certificates and reachability"
    if kind == "dhcp_timeout" or "dhcp" in r:
        return "check the DHCP server, scope usage and the relays shared by these sites"
    if kind == "poor_snr":
        return "coverage/RF: AP placement, channel and power"
    return "same failure at many sites points to a shared cause (NAC/RADIUS policy, SSID config), not local RF"


def site_findings(now: datetime, site_filter: str | None = None) -> dict[str, list[dict]]:
    """Open findings per site, with how often the same issue came up at that site in the last 24 h."""
    since = _iso(now - timedelta(hours=24))
    recent = Counter((r["detector"], r["site"]) for r in db.query(
        "SELECT detector, site FROM findings WHERE first_seen >= ? OR status = 'open'", (since,)))
    out: dict[str, list[dict]] = defaultdict(list)
    for f in db.query(f"SELECT * FROM findings WHERE status = 'open' ORDER BY {SEV_ORDER}, first_seen"):
        if not _match(f["site"], site_filter):
            continue
        first = _parse(f["first_seen"]) or now
        f["age_min"] = (now - first).total_seconds() / 60
        f["times_24h"] = recent[(f["detector"], f["site"])]
        f["recurring"] = f["reopened"] > 0 or f["times_24h"] > 1 or f["age_min"] >= 60
        out[f["site"] or "-"].append(f)
    return out


# ---------------------------------------------------------------------------
# Correlation -> suggested actions
# ---------------------------------------------------------------------------

def correlate(off: dict[str, Any], issues: list[dict], by_site: dict[str, list[dict]]) -> list[str]:  # noqa: C901
    acts: list[tuple[int, str]] = []
    rows = off["rows"]

    soon = licensing.expiring()
    if soon:
        acts.append((2, f"{len(soon)} subscription(s) end within {config.LICENSE_EXPIRY_WARN_DAYS} days (first in "
                        f"{soon[0]['days_left']} days). Renew them before devices drop offline."))
    lic_rows = [r for r in rows if r["lic_issue"]]
    if lic_rows:
        acts.append((1, f"Licensing: {len(lic_rows)} offline device(s) have no valid subscription "
                        f"({_top(Counter(r['site'] or '-' for r in lic_rows), 3)}). Assign or renew them in "
                        "GreenLake; these are not network outages."))

    down = Counter(r["site"] or "-" for r in rows if not r["lic_issue"])
    for site, n in down.most_common():
        total = off["total_by_site"].get(site, n)
        if n >= 3 and n * 2 >= total:
            acts.append((0, f"{site}: {n} of {total} devices down together. Check the upstream switch, PoE, power "
                            "or WAN link at this site before the APs themselves."))
        elif n >= 3:
            acts.append((2, f"{site}: {n} devices down. If they share a switch or closet, check that first."))

    for g in issues:
        if len(g["sites"]) >= 3 and g["trend"] != "usual":
            level = (f"{g['count']}x, about {g['count'] / max(g['usual'], 1):.0f}x the usual level"
                     if g["trend"] == "up" and g["usual"] else f"{g['count']}x")
            acts.append((1, f"'{g['reason']}' at {len(g['sites'])} sites ({level}; {_top(g['sites'], 3)}): "
                            f"{advice(g['kind'], g['reason'])}."))
        if g["concentrated"]:
            c = ", ".join(f"{m} ({n}x)" for m, n in g["top_clients"] if n >= 2)
            acts.append((3, f"'{g['reason']}': most of the {g['count']} events come from a few clients ({c}). Likely "
                            "those devices (wrong password/cert, MAC randomization), not the network."))

    # Combinations at one site and issues that started together at many sites
    started: dict[str, list[tuple[datetime, str]]] = defaultdict(list)
    for site, fs in by_site.items():
        dets = {f["detector"] for f in fs}
        if {"D4", "D5"} <= dets or ({"D6", "D5"} <= dets):
            acts.append((1, f"{site}: authentication problems and DHCP timeouts together. Clients that do connect get no "
                            "IP: check the VLAN of the user role, DHCP relay and role ACLs (DHCP must be allowed)."))
        if "D3" in dets and dets & {"D4", "D6"}:
            acts.append((0, f"{site}: auth server down while onboarding fails. Check reachability of the RADIUS/NAC "
                            "server from this site (WAN, firewall, server health)."))
        if "D7" in dets and "D6" in dets:
            acts.append((2, f"{site}: poor signal and onboarding failures. Likely coverage/RF: check AP placement, "
                            "channel and power, sticky clients."))
        if "D8" in dets and (down.get(site) or "D1" in dets):
            acts.append((0, f"{site}: client count dropped while devices are offline. Treat as a site outage."))
        reboots = sum(1 for f in fs if f["detector"] == "D1b")
        if reboots >= 2:
            acts.append((2, f"{site}: {reboots} APs rebooted. Check PoE budget / power on the access switch."))
        ipch = sum(1 for f in fs if f["detector"] == "D2")
        if ipch >= 2:
            acts.append((3, f"{site}: {ipch} devices changed IP. DHCP leases or uplink ports changed."))
        for f in fs:
            t = _parse(f["first_seen"])
            if t and f["detector"] in ("D3", "D4", "D5", "D6", "D8"):
                started[f["detector"]].append((t, site))
    first_ever = _parse(db.one("SELECT MIN(first_seen) t FROM findings")["t"])
    for det, items in started.items():
        # Findings opened by the very first sweeps only mean "the hub started watching", not a common onset.
        items = sorted(x for x in items if not first_ever or x[0] - first_ever > timedelta(minutes=20))
        for i in range(len(items)):
            win = [s for t, s in items if timedelta(0) <= t - items[i][0] <= timedelta(minutes=15)]
            if len(set(win)) >= 3:
                local = items[i][0].astimezone(ZoneInfo(config.TIMEZONE))
                acts.append((0, f"{sweep.DETECTOR_LABEL.get(det, det)} started within 15 min at {len(set(win))} sites "
                                f"(from {local:%H:%M}): a common cause (NAC/RADIUS, WAN, a config push), not each site."))
                break

    seen, out = set(), []
    for _, text in sorted(acts, key=lambda a: a[0]):
        if text not in seen:
            seen.add(text)
            out.append(text)
    return out


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def build_status(now: datetime | None = None, site_filter: str | None = None, minutes: int = 60) -> str:
    now = now or datetime.now(timezone.utc)
    site_filter = (site_filter or "").strip() or None
    local = now.astimezone(ZoneInfo(config.TIMEZONE))
    n_lines = 8 if site_filter else 5

    all_events = sweep.load_events(now, minutes)
    events = [e for e in all_events if _match(e.get("site"), site_filter)]
    off = offline_devices(site_filter)
    rates, hist_hours = history_rates(now, minutes, site_filter, len(all_events))
    issues = client_issues(events, rates, hist_hours, minutes)
    by_site = site_findings(now, site_filter)
    actions = correlate(off, issues, by_site)

    sev = Counter(f["severity"] for fs in by_site.values() for f in fs)
    inc = db.one("SELECT COUNT(*) n FROM incidents WHERE status = 'open'")["n"]
    waiting = db.one("SELECT COUNT(*) n FROM plans WHERE status = 'proposed' AND expires_at > ?", (_iso(now),))["n"]
    title = f"📊 STATUS{' ' + site_filter if site_filter else ''} | {local:%d %b %H:%M} {local.tzname() or ''}".strip()
    out = [title, "",
           f"Open findings: {sum(sev.values())}"
           + (" (" + ", ".join(f"{k} {v}" for k, v in sorted(sev.items(), key=lambda kv: -sweep.SEV_RANK.get(kv[0], 0)))
              + ")" if sev else "")
           + f" · incidents open: {inc} · plans waiting: {waiting}" + (" (send PLANS)" if waiting else "")]

    # 1. Offline
    rows = off["rows"]
    aps = [r for r in rows if r["is_ap"]]
    other = len(rows) - len(aps)
    if rows:
        n_lic = sum(1 for r in aps if r["lic_issue"])
        out += ["", f"📴 APs offline: {len(aps)} ({len(aps) - n_lic} down, {n_lic} license)"
                + (f" · other devices offline: {other}" if other else "")]
        per = defaultdict(lambda: [0, 0])
        for r in aps:
            per[r["site"] or "-"][0] += 1
            per[r["site"] or "-"][1] += r["lic_issue"]
        for site, (n, nl) in sorted(per.items(), key=lambda kv: -kv[1][0])[:n_lines]:
            total = off["total_by_site"].get(site, n)
            out.append(f"• {site}: {n} of {total} devices" + (f" ({nl} license)" if nl else ""))
        if len(per) > n_lines:
            out.append(f"  + {len(per) - n_lines} more sites")
        if site_filter:
            out += [f"  - {r['name']}" + (f" [{r['license']}]" if r["lic_issue"] else "")
                    + (f" since {_dur((now - _parse(r['offline_since'])).total_seconds() / 60)}"
                       if _parse(r["offline_since"]) else "") for r in aps[:10]]
    else:
        out += ["", "📴 All devices online."]

    soon = licensing.expiring(now)
    if soon:
        out.append(f"⏳ Subscriptions ending within {config.LICENSE_EXPIRY_WARN_DAYS} days: {len(soon)} "
                   f"(first: {soon[0]['tier'] or soon[0]['sub_type'] or 'subscription'} in {soon[0]['days_left']} days)")

    # 2. Client issues
    if issues:
        hist = f", compared with the last {hist_hours:.0f} h" if hist_hours >= 3 else ", no history yet"
        out += ["", f"👥 Client issues (last {minutes} min{hist})"]
        for g in issues[:n_lines]:
            tag = {"up": " ⬆️", "usual": " (usual level)"}.get(g["trend"], "")
            out.append(f"• {g['reason']}{tag}: {g['count']}x, {g['clients']} clients, {len(g['sites'])} site(s): "
                       f"{_top(g['sites'], 3)}")
    else:
        out += ["", f"👥 No client failures in the last {minutes} min."]

    # 3. Recurring / open issues per site
    client_dets = {"D3", "D4", "D5", "D6", "D7", "D8"}
    site_rows = []
    for site, fs in by_site.items():
        rel = [f for f in fs if f["detector"] in client_dets]
        if not rel:
            continue
        parts = []
        for f in rel[:4]:
            label = sweep.DETECTOR_LABEL.get(f["detector"], f["detector"]).lower()
            m = json.loads(f.get("metrics") or "{}")
            if f["detector"] == "D6" and "pct" in m:
                label = f"onboarding {m['pct']}%"
            elif f["detector"] == "D4":
                label = f"auth failures on {f['object']}"
            parts.append(label)
        rec = [f for f in rel if f["recurring"]]
        oldest = max(f["age_min"] for f in rel)
        reopen = sum(f["reopened"] for f in rel)
        score = len(rel) * 2 + len(rec) + reopen
        site_rows.append((score, f"• {site}: {' · '.join(parts)} (open {_dur(oldest)}"
                                 + (f", came back {reopen}x" if reopen else "") + ")"))
    if site_rows:
        out += ["", "🔁 Issues per site (open, most persistent first)"]
        site_rows.sort(key=lambda x: -x[0])
        out += [t for _, t in site_rows[:n_lines]]
        if len(site_rows) > n_lines:
            out.append(f"  + {len(site_rows) - n_lines} more sites")

    # 4. Correlation and actions
    if actions:
        out += ["", "🧭 What it looks like / next steps"]
        out += [f"{i}. {a}" for i, a in enumerate(actions[:6], 1)]

    out += ["", "Send STATUS <site> for one site." if not site_filter else "Send STATUS for all sites."]
    if config.PUBLIC_BASE_URL:
        out.append(f"{config.PUBLIC_BASE_URL}/findings")
    text = "\n".join(out)
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS - 20].rsplit("\n", 1)[0] + "\n… (truncated)"
    return text
