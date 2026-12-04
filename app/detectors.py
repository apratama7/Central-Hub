"""Phase 2 detectors: plain rules over signals collected by the sweep. No AI, no I/O.

Every detector returns a list of Signal dicts:
  {detector, object, site, site_id, severity, title, summary, evidence: [str], metrics: {}}
The sweep turns signals into findings (dedup by detector|site|object, cooldown, recovery).
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from . import config

SEV_RANK = {"Critical": 4, "Major": 3, "Minor": 2, "Info": 1}

# New Central event ids (eventId = event TYPE, not unique)
EV_SUCCESS = "10015"
EV_FAIL_DEAUTH = "10016"      # "Onboarding failed ... Deauthentication/Disassociation"
EV_FAIL_ASSOC = "10017"       # "... Authentication/Association" (often Invalid PMKID after a role change)
EV_FAIL_MACAUTH = "10018"     # "... MAC Authentication"
EV_DHCP_TIMEOUT = "55"
EV_AUTH_UP = "114"
EV_AUTH_DOWN = "115"
EV_AP_OFFLINE = "20101"
EV_POOR_SNR = "63"

# "Onboarding failure" events whose reason is normal client behaviour, not a failed connection
NOISE_REASONS = ("client left", "age-out", "ageout", "age out", "roamed", "roaming", "idle timeout")

_AUTH_SRV = re.compile(r"[Aa]uthentication server (\S+) is (up|down)")


def _sig(detector: str, obj: str, site: str | None, site_id: str | None, severity: str, title: str,
         summary: str, evidence: list[str], **metrics: Any) -> dict[str, Any]:
    return {"detector": detector, "object": obj, "site": site, "site_id": site_id, "severity": severity,
            "title": title, "summary": summary, "evidence": evidence[:12], "metrics": metrics}


def _hm(t: datetime) -> str:
    from .notify import local_time

    return local_time(t.strftime("%Y-%m-%dT%H:%M:%SZ"))


def ev_kind(e: dict[str, Any]) -> str:
    """Classify one event. e: {eid, name, reason, ...}."""
    eid, name, reason = e.get("eid") or "", (e.get("name") or "").lower(), (e.get("reason") or "").lower()
    if eid == EV_SUCCESS or name == "client onboarding success":
        return "success"
    if eid == EV_FAIL_MACAUTH or ("onboarding failure" in name and ("mac auth" in name or "802.1x" in name)):
        return "auth_fail"
    if "onboarding failure" in name or eid in (EV_FAIL_ASSOC, EV_FAIL_DEAUTH):
        if "pmkid" in reason:
            return "pmkid"           # normal after CoA / role change, usually followed by success
        if any(w in reason for w in NOISE_REASONS):
            return "client_left"     # user walked away, idle age-out, roamed to another AP: normal, not a failure
        return "onboard_fail"
    if eid == EV_DHCP_TIMEOUT or "dhcp timeout" in name:
        return "dhcp_timeout"
    if eid in (EV_AUTH_DOWN, EV_AUTH_UP) or name.startswith("auth server"):
        return "auth_server"
    if eid == EV_POOR_SNR or "poor snr" in name:
        return "poor_snr"
    if eid == EV_AP_OFFLINE:
        return "ap_offline"
    return "other"


def _within(events: list[dict], now: datetime, minutes: int) -> list[dict]:
    cut = now - timedelta(minutes=minutes)
    return [e for e in events if e["time"] >= cut]


def _ssid(e: dict, bssid_map: dict[str, str]) -> str:
    b = (e.get("bssid") or "").lower()
    if b and b in bssid_map:
        return bssid_map[b]
    return f"BSSID {b}" if b else (e.get("ap_name") or e.get("serial") or "unknown")


# ---------------------------------------------------------------------------
# Device-state detectors (D1 offline, D1b reboot, D2 IP change, D9 config change)
# ---------------------------------------------------------------------------

def device_signals(devices: list[dict], prev: dict[str, dict], now: datetime,
                   licenses: dict[str, dict] | None = None) -> tuple[list[dict], dict[str, dict]]:
    """devices: current rows from network-monitoring/v1/devices. prev: serial -> device_state row.
    licenses: serial -> licensing state (optional). Returns (signals, new_state)."""
    from . import licensing

    out, state = [], {}
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    for d in devices:
        serial = d.get("serialNumber") or d.get("id")
        if not serial:
            continue
        name = d.get("deviceName") or serial
        site, sid = d.get("siteName"), str(d.get("siteId") or "") or None
        status = (d.get("status") or "").upper()
        p = prev.get(serial) or {}
        offline_since = p.get("offline_since") if status == "OFFLINE" else None
        if status == "OFFLINE" and not offline_since:
            offline_since = stamp
        st = {"serial": serial, "name": name, "site": site, "site_id": sid, "dtype": d.get("deviceType"),
              "status": status, "ipv4": d.get("ipv4"), "uptime_ms": d.get("uptimeInMillis"),
              "config_at": d.get("configLastModifiedAt"), "offline_since": offline_since, "updated_at": stamp}
        state[serial] = st
        kind = (d.get("deviceType") or "device").replace("_", " ").lower()

        # D1: offline longer than the threshold
        if offline_since:
            since = datetime.fromisoformat(offline_since.replace("Z", "+00:00"))
            mins = (now - since).total_seconds() / 60
            if mins >= config.DET_OFFLINE_MINUTES:
                lic = (licenses or {}).get(serial) or {"state": "unknown"}
                tag = licensing.short_tag(lic)
                out.append(_sig("D1", name, site, sid, "Major", f"{name} offline" + (f" ({tag})" if tag else ""),
                                f"{kind} {name} ({serial}) has been offline for {int(mins)} min. "
                                + licensing.offline_verdict(lic),
                                [f"status OFFLINE since {_hm(since)}", f"last IP {p.get('ipv4') or d.get('ipv4') or '-'}",
                                 licensing.evidence_line(lic)],
                                offline_minutes=int(mins), serial=serial, license=lic.get("state")))
        if not p or status != "ONLINE":
            continue
        # D1b: reboot while we were watching (uptime went down)
        up_old, up_new = p.get("uptime_ms"), d.get("uptimeInMillis")
        if p.get("status") == "ONLINE" and up_old and up_new is not None and up_new + 60_000 < up_old:
            out.append(_sig("D1b", name, site, sid, "Minor", f"{name} rebooted",
                            f"{kind} {name} restarted: uptime dropped from {up_old // 60000} min to {up_new // 60000} min.",
                            [f"uptime {up_old // 60000} min -> {up_new // 60000} min"], serial=serial))
        # D2: IP address changed (often: cable moved to another port / DHCP renumbered)
        if p.get("ipv4") and d.get("ipv4") and p["ipv4"] != d["ipv4"]:
            out.append(_sig("D2", name, site, sid, "Minor", f"{name} IP changed",
                            f"{kind} {name} came back with a different IP: {p['ipv4']} -> {d['ipv4']}. "
                            "Uplink cable, port or DHCP lease may have changed.",
                            [f"IPv4 {p['ipv4']} -> {d['ipv4']}"], serial=serial, old_ip=p["ipv4"], new_ip=d["ipv4"]))
        # D9: configuration pushed to the device
        if p.get("config_at") and d.get("configLastModifiedAt") and p["config_at"] != d["configLastModifiedAt"]:
            out.append(_sig("D9", name, site, sid, "Info", f"Config change on {name}",
                            f"Configuration of {name} changed at {d['configLastModifiedAt']}.",
                            [f"configLastModifiedAt {p['config_at']} -> {d['configLastModifiedAt']}"],
                            serial=serial, config_at=d["configLastModifiedAt"]))
    return out, state


# ---------------------------------------------------------------------------
# Event detectors (D3 auth server, D4 auth failures, D5 DHCP, D6 onboarding, D7 SNR)
# ---------------------------------------------------------------------------

def event_signals(events: list[dict], now: datetime, bssid_map: dict[str, str],
                  baseline: dict[str, float | None]) -> list[dict]:
    """events: last ~30 min, each {time, eid, name, reason, client, serial, ap_name, bssid, site, site_id, desc}.
    baseline: metric|site -> mature mean or None."""
    out: list[dict] = []
    by_site: dict[tuple, list[dict]] = defaultdict(list)
    for e in events:
        e["kind"] = ev_kind(e)
        by_site[(e.get("site"), e.get("site_id"))].append(e)

    for (site, sid), evs in by_site.items():
        evs.sort(key=lambda e: e["time"])

        # D3: authentication server down / flapping (per AP + server)
        srv: dict[tuple, list[dict]] = defaultdict(list)
        for e in evs:
            if e["kind"] == "auth_server":
                m = _AUTH_SRV.search(e.get("desc") or "")
                if m:
                    srv[(m.group(1), e.get("ap_name") or e.get("serial"))].append({**e, "state": m.group(2)})
        for (server, ap), seq in srv.items():
            last = seq[-1]
            downs = [x for x in seq if x["state"] == "down"]
            if last["state"] == "down" and (now - last["time"]).total_seconds() >= 60:
                out.append(_sig("D3", f"{server}@{ap}", site, sid, "Major", f"Auth server {server} down",
                                f"{ap} reports authentication server {server} down since {_hm(last['time'])}. "
                                "New clients on SSIDs using it may fail to connect.",
                                [f"{_hm(x['time'])} {server} {x['state']} ({ap})" for x in seq[-6:]],
                                server=server, ap=ap))
            elif downs:
                down_s = next((int((x["time"] - d["time"]).total_seconds())
                               for d in downs for x in seq if x["state"] == "up" and x["time"] > d["time"]), None)
                out.append(_sig("D3", f"{server}@{ap}", site, sid, "Minor", f"Auth server {server} flapped",
                                f"{ap} lost authentication server {server} {len(downs)}x in the last 30 min"
                                + (f" (back after {down_s}s)." if down_s is not None else "."),
                                [f"{_hm(x['time'])} {server} {x['state']} ({ap})" for x in seq[-6:]],
                                server=server, ap=ap, downs=len(downs)))

        # D4: authentication failure spike (per SSID)
        fails = [e for e in _within(evs, now, 10) if e["kind"] == "auth_fail"]
        by_ssid: dict[str, list[dict]] = defaultdict(list)
        for e in fails:
            by_ssid[_ssid(e, bssid_map)].append(e)
        for ssid, fl in by_ssid.items():
            base = baseline.get(f"auth_fail|{site}")
            if len(fl) >= config.DET_AUTH_FAIL_MIN and (base is None or len(fl) >= 3 * max(base, 1)):
                clients = sorted({e.get("client") or "?" for e in fl})
                out.append(_sig("D4", ssid, site, sid, "Major", f"Auth failures on {ssid}",
                                f"{len(fl)} authentication failures in 10 min on {ssid} from {len(clients)} client(s)"
                                + (f" (baseline {base:.1f})." if base is not None else "."),
                                [f"{_hm(e['time'])} {e.get('client')} {e.get('reason') or e.get('name')}" for e in fl[-8:]],
                                failures=len(fl), clients=len(clients), client_macs=clients[:10], baseline=base))

        # D5: DHCP timeouts
        dh = [e for e in _within(evs, now, 15) if e["kind"] == "dhcp_timeout"]
        per_client: dict[str, int] = defaultdict(int)
        for e in dh:
            per_client[e.get("client") or "?"] += 1
        worst = max(per_client.values(), default=0)
        if len(per_client) >= config.DET_DHCP_TIMEOUT_MIN or worst >= 3:
            out.append(_sig("D5", "dhcp", site, sid, "Minor", f"DHCP timeouts at {site}",
                            f"{len(dh)} DHCP timeouts in 15 min from {len(per_client)} client(s). "
                            "Clients get no IP: DHCP server, relay, VLAN or a role ACL blocking DHCP.",
                            [f"{_hm(e['time'])} {e.get('client')} via {_ssid(e, bssid_map)}" for e in dh[-8:]],
                            timeouts=len(dh), clients=len(per_client), client_macs=sorted(per_client)[:10]))

        # D6: onboarding failure rate (PMKID retries and "client left" are ignored)
        win = _within(evs, now, 15)
        ok = sum(1 for e in win if e["kind"] == "success")
        bad = [e for e in win if e["kind"] in ("auth_fail", "onboard_fail")]
        attempts = ok + len(bad)
        if attempts >= config.DET_ONBOARD_MIN_ATTEMPTS and len(bad) * 100 >= config.DET_ONBOARD_FAIL_PCT * attempts:
            pct = round(len(bad) * 100 / attempts)
            out.append(_sig("D6", "onboarding", site, sid, "Major", f"{pct}% onboarding failures at {site}",
                            f"{len(bad)} of {attempts} connection attempts failed in 15 min ({pct}%).",
                            [f"{_hm(e['time'])} {e.get('client')} {e.get('reason') or e.get('name')}" for e in bad[-8:]],
                            attempts=attempts, failures=len(bad), pct=pct))

        # D7: poor SNR clients per AP
        snr: dict[str, set] = defaultdict(set)
        for e in _within(evs, now, 15):
            if e["kind"] == "poor_snr":
                snr[e.get("ap_name") or e.get("serial") or "?"].add(e.get("client") or "?")
        for ap, cl in snr.items():
            if len(cl) >= config.DET_POOR_SNR_CLIENTS:
                out.append(_sig("D7", ap, site, sid, "Minor", f"Poor signal at {ap}",
                                f"{len(cl)} clients with poor SNR on {ap} in 15 min: coverage gap, interference "
                                "or clients far from the AP.", [f"client {c}" for c in sorted(cl)[:10]],
                                clients=len(cl)))
    return out


# ---------------------------------------------------------------------------
# D8: client count drop vs baseline
# ---------------------------------------------------------------------------

def client_drop_signals(site_clients: dict[tuple, int], baseline: dict[str, float | None]) -> list[dict]:
    out = []
    for (site, sid), n in site_clients.items():
        base = baseline.get(f"clients|{site}")
        if base is None or base < 5:
            continue
        drop = round((1 - n / base) * 100)
        if drop >= config.DET_CLIENT_DROP_PCT:
            out.append(_sig("D8", "clients", site, sid, "Major", f"Clients dropped {drop}% at {site}",
                            f"{n} clients connected now vs {base:.0f} usual for this hour of the week.",
                            [f"now {n}, baseline {base:.1f}"], clients=n, baseline=base, drop_pct=drop))
    return out
