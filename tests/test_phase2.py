"""Phase 2 tests: detectors + findings lifecycle, replaying a real-world incident (MAC auth failures, DHCP timeouts, IP change).

Run: .venv/bin/python -m pytest -q tests   (or: .venv/bin/python tests/test_phase2.py)
"""

from __future__ import annotations

import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
_tmp = Path(tempfile.mkdtemp())
os.environ["DATA_DIR"] = str(_tmp)
os.environ["ENV_FILE"] = ""   # never read the real .env
os.environ["LOG_DIR"] = ""    # console logging only
os.environ["DB_PATH"] = str(_tmp / "t.db")

from app import config, db, detectors, sweep  # noqa: E402

T0 = datetime(2026, 11, 26, 7, 16, tzinfo=timezone.utc)
SITE, SID = "HQ", "1000000000000000002"
BMAP = {"02:00:00:00:00:23": "corp-restricted", "02:00:00:00:00:13": "corp-restricted",
        "02:00:00:00:00:33": "corp-restricted", "02:00:00:00:00:20": "corp-staff"}


def ev(minutes_ago: float, eid: str, name: str, reason: str = "", client: str = "", bssid: str = "",
       desc: str = "", ap: str = "AP-01") -> dict:
    return {"time": T0 - timedelta(minutes=minutes_ago), "eid": eid, "name": name, "reason": reason,
            "client": client, "serial": "TEST000001", "ap_name": ap, "bssid": bssid, "site": SITE,
            "site_id": SID, "desc": desc}


def nov26_events() -> list[dict]:
    mac_fail = "Client Onboarding Failure - MAC Authentication"
    out = [ev(m, "10018", mac_fail, "MAC authentication failed", c, b) for m, c, b in [
        (6, "02:11:11:11:11:01", "02:00:00:00:00:33"), (5.8, "02:11:11:11:11:01", "02:00:00:00:00:23"),
        (5.6, "02:11:11:11:11:01", "02:00:00:00:00:33"), (5.5, "02:11:11:11:11:01", "02:00:00:00:00:23"),
        (4.4, "02:11:11:11:11:02", "02:00:00:00:00:23"), (4.2, "02:11:11:11:11:02", "02:00:00:00:00:13")]]
    out += [ev(3, "55", "Client DHCP Timeout", client="02:11:11:11:11:02", bssid="02:00:00:00:00:13"),
            ev(1, "55", "Client DHCP Timeout", client="02:11:11:11:11:02", bssid="02:00:00:00:00:13"),
            ev(0.5, "55", "Client DHCP Timeout", client="02:11:11:11:11:02", bssid="02:00:00:00:00:13")]
    out += [ev(1, "10017", "Client Onboarding Failure - Authentication/Association", "Invalid PMKID", "x"),
            ev(1, "10016", "Client Onboarding Failure - Deauthentication/Disassociation",
               "Client left the access point", "y")]
    return out


def test_classification():
    assert detectors.ev_kind({"eid": "10018"}) == "auth_fail"
    assert detectors.ev_kind({"eid": "10017", "name": "Client Onboarding Failure - x", "reason": "Invalid PMKID"}) == "pmkid"
    assert detectors.ev_kind({"eid": "10016", "name": "Client Onboarding Failure - x",
                              "reason": "Client left the access point"}) == "client_left"
    assert detectors.ev_kind({"eid": "55"}) == "dhcp_timeout"


def test_nov26_auth_and_dhcp():
    sigs = detectors.event_signals(nov26_events(), T0, BMAP, {})
    by = {s["detector"]: s for s in sigs}
    assert by["D4"]["object"] == "corp-restricted" and by["D4"]["metrics"]["failures"] == 6
    assert by["D4"]["metrics"]["clients"] == 2
    assert by["D5"]["metrics"]["timeouts"] == 3          # one client timed out 3x
    assert "D6" not in by                                  # PMKID / client-left are not failures


def test_auth_fail_below_threshold_and_baseline():
    few = nov26_events()[:3]
    assert not [s for s in detectors.event_signals(few, T0, BMAP, {}) if s["detector"] == "D4"]
    # 6 failures but the usual rate is 4 per 10 min: not 3x the baseline -> quiet
    sigs = detectors.event_signals(nov26_events(), T0, BMAP, {f"auth_fail|{SITE}": 4.0})
    assert not [s for s in sigs if s["detector"] == "D4"]


def test_auth_server_flap_and_down():
    flap = [ev(70 / 60, "115", "Auth Server Down", desc="Authentication server sys_central_nac is down"),
            ev(0.1, "114", "Auth Server Up", desc="Authentication server sys_central_nac is up")]
    s = [x for x in detectors.event_signals(flap, T0, BMAP, {}) if x["detector"] == "D3"]
    assert s and s[0]["severity"] == "Minor" and "flapped" in s[0]["title"]
    down = [ev(3, "115", "Auth Server Down", desc="Authentication server sys_central_nac is down")]
    s = [x for x in detectors.event_signals(down, T0, BMAP, {}) if x["detector"] == "D3"]
    assert s and s[0]["severity"] == "Major"


def _dev(status="ONLINE", ip="192.168.1.4", up=6_000_000, cfg="2026-11-26T07:00:00Z"):
    return {"serialNumber": "TEST000001", "deviceName": "AP-01", "siteName": SITE, "siteId": SID,
            "deviceType": "ACCESS_POINT", "status": status, "ipv4": ip, "uptimeInMillis": up,
            "configLastModifiedAt": cfg}


def test_device_offline_ip_reboot_config():
    _, st = detectors.device_signals([_dev()], {}, T0)
    s, st = detectors.device_signals([_dev(status="OFFLINE")], st, T0 + timedelta(minutes=1))
    assert not [x for x in s if x["detector"] == "D1"]    # 1 min < threshold
    s, st = detectors.device_signals([_dev(status="OFFLINE")], st, T0 + timedelta(minutes=4))
    assert [x for x in s if x["detector"] == "D1"]
    s, st = detectors.device_signals([_dev(ip="192.168.1.9")], st, T0 + timedelta(minutes=9))
    assert {x["detector"] for x in s} == {"D2"}  # back online with a new IP (.4 -> .9)
    s, st = detectors.device_signals([_dev(ip="192.168.1.5", up=60_000, cfg="2026-11-26T07:20:00Z")], st,
                                     T0 + timedelta(minutes=14))
    assert {x["detector"] for x in s} == {"D1b", "D2", "D9"}


def test_lifecycle_dedup_recover_reopen():
    config.PROACTIVE_MODE, config.PROACTIVE_RECOVER_SWEEPS, config.PROACTIVE_COOLDOWN_MINUTES = "active", 2, 30
    config.PROACTIVE_MIN_SEVERITY, config.AGENT_MODE = "Major", "off"
    db.conn()
    sig = detectors.event_signals(nov26_events(), T0, BMAP, {})
    st = sweep.apply_signals(sig, T0)
    assert st["new"] == 2
    st = sweep.apply_signals(sig, T0 + timedelta(minutes=5))
    assert st["new"] == 0 and st["updated"] == 2
    d4 = db.one("SELECT * FROM findings WHERE detector = 'D4'")
    assert d4["hits"] == 2 and d4["notify_state"] == "due" and d4["analysis_state"] == "skipped"
    d5 = db.one("SELECT * FROM findings WHERE detector = 'D5'")
    assert d5["notify_state"] == "none"                   # Minor < Major
    sweep.apply_signals([], T0 + timedelta(minutes=10))
    st = sweep.apply_signals([], T0 + timedelta(minutes=15))
    assert st["recovered"] == 2
    st = sweep.apply_signals(sig, T0 + timedelta(minutes=25))
    assert st["reopened"] == 2 and st["new"] == 0
    assert db.one("SELECT COUNT(*) n FROM findings")["n"] == 2


def test_message_fallback():
    f = db.one("SELECT * FROM findings WHERE detector = 'D4'")
    msg = sweep.format_finding(f)
    assert "Auth failures on corp-restricted" in msg and "Evidence" in msg


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
