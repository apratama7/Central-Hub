"""Notification tests: consolidated outbox (window, grouping, critical right away) and AP-down license checks.

Run: .venv/bin/python tests/test_notify.py
"""

from __future__ import annotations

import json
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

from app import config, db, detectors, licensing, notify, sweep  # noqa: E402

T0 = datetime(2026, 12, 4, 2, 0, tzinfo=timezone.utc)
SENT: list[str] = []
notify.broadcast = lambda text, *a: SENT.append(text) or 1
config.PUBLIC_BASE_URL = "https://hub.example.test"


def _reset(window: str = "5", critical: str = "1") -> None:
    db.execute("DELETE FROM outbox")
    db.set_setting("notify_window_minutes", window)
    db.set_setting("notify_critical_instant", critical)
    SENT.clear()


def _age_outbox(minutes: float) -> None:
    ts = (T0 - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute("UPDATE outbox SET created_at = ?", (ts,))


def _finding(det: str, site: str, obj: str, sev: str = "Major", **metrics) -> dict:
    return {"detector": det, "site": site, "object": obj, "severity": sev, "title": f"{det} at {site}",
            "metrics": json.dumps(metrics)}


def test_same_kind_many_sites_is_one_entry():
    _reset()
    for i, site in enumerate(["SITE-A", "SITE-B", "SITE-C", "SITE-D", "SITE-E", "SITE-F", "SITE-G"]):
        f = _finding("D6", site, "onboarding", pct=30 + i, failures=3, attempts=10)
        notify.enqueue("finding", "finding|D6", "Onboarding failures", sweep.short_line(f), "full", "Major", site)
    notify.enqueue("finding", "finding|D5", "DHCP timeouts", "SITE-A (4 clients)", "full", "Minor", "SITE-A")
    assert notify.flush(T0) == 0 and not SENT          # window not over yet
    _age_outbox(6)
    assert notify.flush(T0) == 8 and len(SENT) == 1      # everything in ONE message
    msg = SENT[0]
    assert "8 new" in msg and "Onboarding failures x7 | 7 sites" in msg
    assert "SITE-A 30% (3/10)" in msg and "+ 2 more" in msg
    assert msg.index("Onboarding failures") < msg.index("DHCP timeouts")   # Major before Minor
    assert db.one("SELECT COUNT(*) n FROM outbox")["n"] == 0
    assert notify.flush(T0) == 0


def test_single_item_keeps_full_detail():
    _reset()
    notify.enqueue("alert", "alert|AP Down", "AP Down", "AP-1 (HQ)", "FULL ALERT TEXT", "Major", "HQ", 7)
    _age_outbox(5)
    notify.flush(T0)
    assert SENT == ["FULL ALERT TEXT"]


def test_critical_goes_out_right_away():
    _reset()
    notify.enqueue("alert", "alert|Minor thing", "Minor thing", "x (HQ)", "minor", "Minor", "HQ")
    notify.enqueue("alert", "alert|Gateway down", "Gateway down", "GW-1 (HQ)", "CRIT", "Critical", "HQ")
    _age_outbox(1)
    assert notify.flush(T0) == 1 and SENT == ["CRIT"]
    assert db.one("SELECT COUNT(*) n FROM outbox")["n"] == 1   # the Minor one waits for the window
    _reset(critical="0")
    notify.enqueue("alert", "alert|Gateway down", "Gateway down", "GW-1 (HQ)", "CRIT", "Critical", "HQ")
    _age_outbox(1)
    assert notify.flush(T0) == 0                                  # waits like everything else
    _age_outbox(5)
    assert notify.flush(T0) == 1


def test_window_zero_and_recovered():
    _reset(window="0")
    notify.enqueue("alert", "alert|AP Down", "AP Down", "AP-1 (HQ)", "a", "Major", "HQ")
    notify.enqueue("alert", "alert|AP Down", "AP Down", "AP-2 (BR)", "b", "Major", "BR")
    notify.enqueue("recovered", "recovered|D6", "Recovered: Onboarding failures", "SITE-A 40%", "r", "Major", "SITE-A")
    assert notify.flush(T0) == 3 and len(SENT) == 1
    assert "2 new, 1 recovered" in SENT[0] and "AP Down x2 | 2 sites" in SENT[0]
    assert "Recovered (1)" in SENT[0] and "Onboarding failures: SITE-A 40%" in SENT[0]


def test_alert_rules_feed_outbox():
    _reset(window="0")
    db.set_setting("auto_notify", "1")
    db.set_setting("min_severity", "Major")
    config.AGENT_MODE = "off"
    notify.on_alert(1, {"name": "Rogue AP", "severity": "Minor", "status": "Active", "site": "HQ"}, "new")
    assert db.one("SELECT COUNT(*) n FROM outbox")["n"] == 0      # below the minimum severity
    notify.on_alert(2, {"name": "Rogue AP", "severity": "Major", "status": "Active", "site": "HQ",
                        "device": "AP-9"}, "new")
    assert db.one("SELECT line FROM outbox")["line"] == "AP-9 (HQ)"


def _store_licenses():
    stamp = db.now_iso()
    db.executemany("INSERT OR REPLACE INTO device_license(serial, name, mac, tier, has_key, expires_at, updated_at) "
                   "VALUES (?,?,?,?,?,?,?)", [
                       ("SN-LIC", "AP-LIC", None, "ADVANCED_AP", 1, None, stamp),
                       ("SN-NOLIC", "AP-NOLIC", "aa:bb:cc:dd:ee:ff", None, 0, None, stamp),
                       ("SN-EXP", "AP-EXP", None, "FOUNDATION_AP", 1, "2026-01-01T00:00:00Z", stamp)])


def test_license_states():
    _store_licenses()
    assert licensing.info("SN-LIC")["state"] == "licensed"
    assert licensing.info("SN-NOLIC")["state"] == "unlicensed"
    assert licensing.info(name="AA:BB:CC:DD:EE:FF")["state"] == "unlicensed"   # by MAC
    assert licensing.info("SN-EXP")["state"] == "expired"
    assert licensing.info("NOPE")["state"] == "unknown"
    assert licensing._row({"serialNumber": "X", "tier": None, "subscriptionKey": None}, "t")[4] == 0


def _dev(serial: str, status: str) -> dict:
    return {"serialNumber": serial, "deviceName": "AP-" + serial, "siteName": "HQ", "siteId": "1",
            "deviceType": "ACCESS_POINT", "status": status, "ipv4": "10.0.0.1"}


def test_offline_ap_license_verdict():
    _store_licenses()
    lic = licensing.all_states()
    devs = [_dev("SN-LIC", "ONLINE"), _dev("SN-NOLIC", "ONLINE")]
    _, st = detectors.device_signals(devs, {}, T0, lic)
    down = [_dev("SN-LIC", "OFFLINE"), _dev("SN-NOLIC", "OFFLINE")]
    _, st = detectors.device_signals(down, st, T0, lic)
    sig, _ = detectors.device_signals(down, st, T0 + timedelta(minutes=5), lic)
    by = {s["metrics"]["serial"]: s for s in sig if s["detector"] == "D1"}
    assert "real downtime" in by["SN-LIC"]["summary"] and by["SN-LIC"]["title"] == "AP-SN-LIC offline"
    assert "licensing" in by["SN-NOLIC"]["summary"] and by["SN-NOLIC"]["title"].endswith("(no license)")
    assert "license: NONE assigned in Central" in by["SN-NOLIC"]["evidence"]
    f = {"detector": "D1", "site": "HQ", "object": "AP-SN-NOLIC", "metrics": json.dumps(by["SN-NOLIC"]["metrics"])}
    assert sweep.short_line(f) == "AP-SN-NOLIC (HQ, NO LICENSE)"


def test_down_alert_gets_license_line():
    _reset(window="0")
    _store_licenses()
    notify.on_alert(3, {"name": "AP Disconnected", "severity": "Major", "status": "Active", "site": "HQ",
                        "device": "AP-NOLIC"}, "new")
    row = db.one("SELECT * FROM outbox")
    assert row["line"] == "AP-NOLIC (HQ) - no license" and "licensing" in row["full_text"]


def test_greenlake_subscription_dates():
    import asyncio

    from app import greenlake

    stamp = db.now_iso()
    db.executemany("INSERT OR REPLACE INTO device_license(serial, name, mac, tier, has_key, expires_at, updated_at, "
                   "sub_key) VALUES (?,?,?,?,?,?,?,?)", [
                       ("GL-OLD", "AP-OLD", None, "ADVANCED_AP", 1, None, stamp, "KEY-OLD"),
                       ("GL-SOON", "AP-SOON", None, "ADVANCED_AP", 1, None, stamp, "KEY-SOON"),
                       ("GL-OK", "AP-OK", None, "ADVANCED_AP", 1, None, stamp, "KEY-OK"),
                       ("GL-ENDED", "AP-ENDED", None, "ADVANCED_AP", 1, None, stamp, "KEY-ENDED"),
                       ("GL-NOSUB", "AP-NOSUB", None, "ADVANCED_AP", 1, None, stamp, "KEY-UNKNOWN")])
    now = datetime.now(timezone.utc)

    def iso(days: int) -> str:
        return (now + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    pages = [[{"key": "KEY-OLD", "tier": "ADVANCED_AP", "subscriptionStatus": "STARTED", "endTime": iso(-3)},
              {"key": "KEY-SOON", "tier": "ADVANCED_AP", "subscriptionStatus": "STARTED", "endTime": iso(10),
               "quantity": "20", "availableQuantity": "5"}],
             [{"key": "KEY-OK", "tier": "ADVANCED_AP", "subscriptionStatus": "STARTED", "endTime": iso(400)},
              {"key": "KEY-ENDED", "tier": "ADVANCED_AP", "subscriptionStatus": "ENDED", "endTime": iso(50)}]]
    calls = []

    class FakeGL:
        async def subscriptions(self):
            calls.append(1)
            return [x for p in pages for x in p]

        async def close(self):
            pass

    real = greenlake.GreenLakeClient
    greenlake.GreenLakeClient = FakeGL  # type: ignore[assignment]
    try:
        assert asyncio.run(licensing.refresh_subscriptions()) == 4
    finally:
        greenlake.GreenLakeClient = real
    st = licensing.all_states()
    assert st["GL-OLD"]["state"] == "expired"                     # key still assigned, but the end date passed
    assert st["GL-ENDED"]["state"] == "expired" and st["GL-ENDED"]["status"] == "ENDED"
    assert st["GL-SOON"]["state"] == "licensed" and st["GL-SOON"]["expiring"] and st["GL-SOON"]["days_left"] in (9, 10)
    assert st["GL-OK"]["state"] == "licensed" and not st["GL-OK"]["expiring"]
    assert st["GL-NOSUB"]["state"] == "licensed" and not st["GL-NOSUB"]["checked"]
    assert "ended on" in licensing.offline_verdict(st["GL-OLD"])
    assert "renew it" in licensing.offline_verdict(st["GL-SOON"])
    assert "real downtime" in licensing.offline_verdict(st["GL-OK"]) and "until" in licensing.offline_verdict(st["GL-OK"])
    assert "Expiry not checked" in licensing.offline_verdict(st["GL-NOSUB"])
    assert [s["key"] for s in licensing.expiring()] == ["KEY-SOON"]
    assert licensing.short_tag(st["GL-OLD"]) == "license expired"


def test_greenlake_paging():
    import asyncio

    from app import greenlake

    gl = greenlake.GreenLakeClient()
    seen = []

    async def fake_get(path, params=None):
        seen.append(params["offset"])
        n = 200 if params["offset"] < 400 else 13
        return {"items": [{"key": f"K{params['offset'] + i}"} for i in range(n)], "total": 413}

    gl.get = fake_get  # type: ignore[assignment]
    items = asyncio.run(gl.subscriptions())
    asyncio.run(gl.close())
    assert len(items) == 413 and seen == [0, 200, 400]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
