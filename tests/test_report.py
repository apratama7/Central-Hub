"""STATUS report tests: offline/license per site, client issues across sites, recurring issues, correlation.

Run: .venv/bin/python tests/test_report.py   (add -v to print the report)
"""

from __future__ import annotations

import asyncio
import json
import re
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
os.environ["CHAT_APPROVERS"] = "080000000001"
os.environ["CHAT_COMMANDS_ENABLED"] = "1"

from app import chat, config, db, report  # noqa: E402

NOW = datetime(2026, 12, 4, 3, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _seed() -> None:
    db.conn()
    stamp = _iso(NOW)
    devs, lic = [], []
    # SITE-A: 4 of 5 APs down (uplink-like), SITE-B: 2 APs down, both unlicensed, SITE-C all fine
    for i in range(5):
        devs.append((f"A{i}", f"A-AP-{i}", "SITE-A", "ACCESS_POINT", "OFFLINE" if i < 4 else "ONLINE"))
        lic.append((f"A{i}", f"A-AP-{i}", None, "ADVANCED_AP", 1, None, stamp))
    for i in range(3):
        devs.append((f"B{i}", f"B-AP-{i}", "SITE-B", "ACCESS_POINT", "OFFLINE" if i < 2 else "ONLINE"))
        lic.append((f"B{i}", f"B-AP-{i}", None, None if i < 2 else "ADVANCED_AP", 0 if i < 2 else 1, None, stamp))
    devs.append(("C0", "C-AP-0", "SITE-C", "ACCESS_POINT", "ONLINE"))
    devs.append(("SW1", "C-SW-1", "SITE-C", "SWITCH", "OFFLINE"))
    for serial, name, site, dtype, status in devs:
        db.execute("INSERT INTO device_state(serial, name, site, dtype, status, offline_since, updated_at) "
                   "VALUES (?,?,?,?,?,?,?)", (serial, name, site, dtype, status,
                                              _iso(NOW - timedelta(minutes=40)) if status == "OFFLINE" else None, stamp))
    db.executemany("INSERT INTO device_license(serial, name, mac, tier, has_key, expires_at, updated_at) "
                   "VALUES (?,?,?,?,?,?,?)", lic)

    # Events: MAC auth failures at 4 sites (mostly one client at SITE-D), DHCP timeouts at SITE-D
    n = 0

    def ev(minutes_ago: float, eid: str, name: str, reason: str, client: str, site: str) -> None:
        nonlocal n
        n += 1
        raw = {"eventId": eid, "reason": reason, "clientMacAddress": client}
        db.execute("INSERT INTO events(ext_id, name, site, time_at, raw) VALUES (?,?,?,?,?)",
                   (f"e{n}", name, site, _iso(NOW - timedelta(minutes=minutes_ago)), json.dumps(raw)))

    mac = "Client Onboarding Failure - MAC Authentication"
    for site, k in (("SITE-D", 12), ("SITE-E", 4), ("SITE-F", 3), ("SITE-G", 2)):
        for j in range(k):
            client = "02:aa:00:00:00:01" if site == "SITE-D" and j < 10 else f"02:bb:00:00:{k:02x}:{j:02x}"
            ev(5 + j, "10018", mac, "MAC authentication failed", client, site)
    for j in range(5):
        ev(3 + j, "55", "Client DHCP Timeout", "", f"02:cc:00:00:00:{j:02x}", "SITE-D")
    ev(200, "55", "Client DHCP Timeout", "", "02:dd:00:00:00:01", "SITE-D")   # outside the 60 min window
    ev(20 * 60, "55", "Client DHCP Timeout", "", "02:dd:00:00:00:02", "SITE-D")  # lone old event: not 20 h of history

    # Findings: SITE-D auth + DHCP (D4 reopened), onboarding started together at 3 sites
    def finding(det: str, site: str, obj: str, sev: str, first_min: int, reopened: int = 0, **m) -> None:
        db.execute("INSERT INTO findings(fkey, detector, site, object, severity, title, summary, evidence, metrics, "
                   "first_seen, last_seen, status, reopened, analysis_state, notify_state, mode) "
                   "VALUES (?,?,?,?,?,?,?,?,?,?,?,'open',?,'skipped','none','active')",
                   (f"{det}|{site}|{obj}", det, site, obj, sev, f"{det} {site}", "", "[]", json.dumps(m),
                    _iso(NOW - timedelta(minutes=first_min)), stamp, reopened))

    finding("D4", "SITE-D", "corp-staff", "Major", 90, reopened=2, failures=12)
    finding("D5", "SITE-D", "dhcp", "Minor", 30, clients=5)
    for site, start in (("SITE-D", 50), ("SITE-E", 45), ("SITE-F", 41)):
        finding("D6", site, "onboarding", "Major", start, pct=60, failures=6, attempts=10)


_seed()


def test_full_report():
    t = report.build_status(NOW)
    if "-v" in sys.argv:
        print(t)
    assert len(t) <= report.MAX_CHARS
    assert "APs offline: 6 (4 down, 2 license) · other devices offline: 1" in t
    assert "• SITE-A: 4 of 5 devices" in t and "• SITE-B: 2 of 3 devices (2 license)" in t
    assert "no history yet" in t
    assert "MAC authentication failed: 21x" in t and "4 site(s)" in t
    assert "DHCP timeout: 5x" in t                                     # the old one is outside the window
    assert "SITE-D: auth failures on corp-staff" in t and "came back 2x" in t
    assert "SITE-A: 4 of 5 devices down together" in t                 # uplink pattern, not licensing
    assert "Licensing: 2 offline device(s)" in t
    assert "'MAC authentication failed' at 4 sites (21x;" in t and "NAC/MAC-auth policy" in t
    assert "authentication problems and DHCP timeouts together" in t
    assert "started within 15 min at 3 sites" in t                     # concurrence
    assert t.index("down together") < t.index("Licensing")             # most urgent first


def test_site_report_and_few_clients():
    t = report.build_status(NOW, "site-d")
    if "-v" in sys.argv:
        print(t)
    assert t.startswith("📊 STATUS site-d") and "SITE-A" not in t
    assert "come from a few clients (02:aa:00:00:00:01 (10x)" in t


def test_noise_history_and_startup_guard():
    from app import detectors

    for reason in ("SSID Age-out", "Station has roamed to another AP", "Client left"):
        assert detectors.ev_kind({"eid": "10016", "name": "Client Onboarding Failure", "reason": reason}) == "client_left"
    assert detectors.ev_kind({"eid": "10017", "name": "Client Onboarding Failure", "reason": "MIC Failure"}) == "onboard_fail"

    # 6 h of history with MIC failures at the same rate as now -> "usual level", no action
    n = db.one("SELECT COUNT(*) n FROM events")["n"]
    raw = json.dumps({"eventId": "10017", "reason": "MIC Failure", "clientMacAddress": "02:ee:00:00:00:01"})
    rows = []
    for h in range(0, 7 * 60, 10):           # one every 10 min for 7 hours, incl. the report window
        for site in ("SITE-H", "SITE-I", "SITE-J"):
            n += 1
            rows.append((f"m{n}", "Client Onboarding Failure", site, _iso(NOW - timedelta(minutes=h + 1)), raw))
    db.executemany("INSERT INTO events(ext_id, name, site, time_at, raw) VALUES (?,?,?,?,?)", rows)
    t = report.build_status(NOW)
    assert re.search(r"compared with the last [6-8] h", t)
    assert "MIC Failure (usual level): 18x" in t and "'MIC Failure' at" not in t
    assert "'MAC authentication failed' at 4 sites" in t                # new, so still raised

    # findings that only exist because the hub just started are not a "common onset"
    db.execute("UPDATE findings SET first_seen = ? WHERE detector = 'D6'", (_iso(NOW - timedelta(minutes=89)),))
    assert "started within 15 min" not in report.build_status(NOW)


def test_advice_by_reason():
    assert "DHCP server" in report.advice("onboard_fail", "No DHCP traffic detected")
    assert "DNS servers" in report.advice("onboard_fail", "No DNS traffic detected")
    assert "802.11r" in report.advice("onboard_fail", "Pairwise master key (PMK-R0) key holder (R0KH) unreachable")
    assert "passphrase" in report.advice("onboard_fail", "MIC Failure")


def test_chat_status_command():
    config.CHAT_APPROVERS = "080000000001"
    reply = asyncio.run(chat.handle("wa:" + config.DEFAULT_COUNTRY_CODE + "80000000001", "status site-b"))
    assert reply and "STATUS site-b" in reply and "B-AP-0 [unlicensed]" in reply
    assert "STATUS <site>" in chat.HELP


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
