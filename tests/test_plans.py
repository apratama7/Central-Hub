"""Phase 2a.2 tests: plan building, agent guardrails, apply + rollback, expiry, daily summary.
Uses a fake Central client; nothing is sent anywhere.

Run: .venv/bin/python tests/test_plans.py
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
_tmp = Path(tempfile.mkdtemp())
os.environ["DATA_DIR"] = str(_tmp)
os.environ["ENV_FILE"] = ""   # never read the real .env
os.environ["LOG_DIR"] = ""    # console logging only
os.environ["DB_PATH"] = str(_tmp / "p.db")

from app import central, config, db, plans, sweep  # noqa: E402

P = plans.CONFIG_PREFIX
GLOBAL_ID = "1000000000000000001"


class FakeCentral:
    def __init__(self, fail_on: int | None = None):
        self.profiles = {
            f"{P}/wlan-ssids/corp-restricted": {"ssid": "corp-restricted", "mac-authentication": True,
                                                 "personal-security": {"wpa-passphrase": "x" * 20}},
            f"{P}/policies/corp-mobile-deny": {"name": "corp-mobile-deny"},
            f"{P}/policy-groups/corp-mobile-deny": {"name": "corp-mobile-deny", "position": 10},
        }
        self.assign = [{"scope-id": GLOBAL_ID, "scope-type": "GLOBAL", "scope-name": "x", "device-function": "CAMPUS_AP",
                        "profile-type": "policies", "profile-instance": "corp-mobile-deny"}]
        self.calls: list[tuple] = []
        self.fail_on = fail_on

    async def get(self, path, params=None):
        if path == f"{P}/config-assignments":
            return {"config-assignment": self.assign}
        if path.startswith("network-config/v1/"):
            return {"items": [{"scopeId": "S1", "scopeName": "HQ"}], "total": 1} if "sites" in path else {"items": []}
        return self.profiles.get(path, {})

    async def request(self, method, path, params=None, body=None):
        self.calls.append((method, path, body))
        if self.fail_on is not None and len(self.calls) == self.fail_on:
            raise central.CentralError(f"{method} {path} -> 400: boom")
        return {"errorCode": "SUCC_001"}


def run(coro):
    return asyncio.run(coro)


def test_build_update_with_diff_and_redaction():
    c = FakeCentral()
    b = run(plans.build(c, {"action": "update", "profile_type": "wlan-ssids", "name": "corp-restricted",
                            "body": {"mac-authentication": False}}, "admin"))
    s = b["steps"][0]
    assert s["method"] == "PATCH" and s["diff"] == ["~ mac-authentication: true -> false"]
    assert s["rollback"]["body"] == {"mac-authentication": True}
    assert "x" * 20 not in json.dumps(plans.redact(c.profiles[f"{P}/wlan-ssids/corp-restricted"]))


def test_agent_guardrails():
    c = FakeCentral()
    for req, msg in [
        ({"action": "delete", "profile_type": "wlan-ssids", "name": "corp-restricted"}, "may only propose"),
        ({"action": "update", "profile_type": "wlan-ssids", "name": "corp-restricted",
          "body": {"personal-security": {"wpa-passphrase": "newsecret1"}}}, "secrets"),
        ({"action": "update", "profile_type": "system-admin", "name": "x", "body": {"a": 1}}, "may not change"),
        ({"action": "update", "profile_type": "wlan-ssids", "name": "corp-restricted",
          "body": {"mac-authentication": True}}, "no change"),
        ({"action": "assign", "profile_type": "policies", "name": "corp-mobile-deny", "scope": "global"},
         "already assigned"),
    ]:
        try:
            run(plans.build(c, req, "agent"))
            raise AssertionError(f"expected refusal: {req}")
        except plans.PlanError as e:
            assert msg in str(e), (msg, str(e))


def test_unassign_and_policy_group():
    c = FakeCentral()
    b = run(plans.build(c, {"action": "unassign", "profile_type": "policies", "name": "corp-mobile-deny",
                            "scope": "global"}, "agent"))
    s = b["steps"][0]
    assert s["method"] == "DELETE" and s["body"] is None and s["rollback"]["method"] == "POST"
    b = run(plans.build(c, {"action": "update", "profile_type": "policy-groups", "name": "corp-mobile-deny",
                            "body": {"position": 5}}, "agent"))
    assert b["steps"][0]["body"] == {"policy-group": {"policy-group-list": [{"name": "corp-mobile-deny", "position": 5}]}}


def test_apply_ok_disabled_double_and_expired():
    db.conn()
    c = FakeCentral()
    req = {"action": "update", "profile_type": "wlan-ssids", "name": "corp-restricted", "body": {"mac-authentication": False}}
    pid = run(plans.propose(c, req, "agent", 7, "MAC auth rejects new clients"))
    config.PLANS_WRITE_ENABLED = False
    try:
        run(plans.apply(c, pid, "admin"))
        raise AssertionError("write disabled must refuse")
    except plans.PlanError as e:
        assert "disabled" in str(e)
    config.PLANS_WRITE_ENABLED = True
    res = run(plans.apply(c, pid, "admin"))
    assert res["status"] == "applied" and c.calls == [("PATCH", f"{P}/wlan-ssids/corp-restricted", {"mac-authentication": False})]
    assert plans.get(pid)["status"] == "applied"
    try:
        run(plans.apply(c, pid, "admin"))
        raise AssertionError("second apply must refuse")
    except plans.PlanError:
        pass
    pid2 = run(plans.propose(c, req, "agent", 7))
    db.execute("UPDATE plans SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?", (pid2,))
    try:
        run(plans.apply(c, pid2, "admin"))
        raise AssertionError("expired must refuse")
    except plans.PlanError as e:
        assert "expired" in str(e)
    new = run(plans.rebuild(c, pid2, "admin"))
    assert plans.get(pid2)["status"] == "superseded" and plans.get(new)["status"] == "proposed"


def test_apply_failure_rolls_back():
    c = FakeCentral(fail_on=2)  # step 1 ok, step 2 fails -> rollback of step 1 is call 3
    built = {"title": "two steps", "notes": [], "steps": [
        plans._step("assign", "step one", "POST", f"{P}/config-assignments", body={"a": 1},
                    rollback={"method": "DELETE", "path": f"{P}/config-assignments/x", "body": None, "params": {}}),
        plans._step("update", "step two", "PATCH", f"{P}/roles/r", body={"b": 2})]}
    pid = plans.save(built, {"action": "update"}, "admin", None)
    res = run(plans.apply(c, pid, "admin"))
    assert res["status"] == "failed" and res["rollback"] == [{"step": "step one", "rollback": "OK"}]
    assert c.calls[-1][0] == "DELETE" and plans.get(pid)["status"] == "failed"


def test_daily_summary_and_once_per_day():
    config.PROACTIVE_MODE, config.DIGEST_ENABLED, config.DIGEST_HOUR, config.TIMEZONE = "active", True, 8, "Asia/Jakarta"
    db.execute("INSERT INTO findings(fkey, detector, site, object, severity, title, first_seen, last_seen) "
               "VALUES ('D1|K|ap','D1','HQ','ap','Major','AP-01 offline',?,?)", (db.now_iso(), db.now_iso()))
    text = sweep.build_digest(datetime.now(timezone.utc))
    assert "daily summary" in text and "AP-01 offline" in text and "Fix plans" in text
    sent = []
    sweep.notify.broadcast = lambda t, *a: sent.append(t) or 1
    at8 = datetime(2026, 12, 3, 1, 5, tzinfo=timezone.utc)  # 08:05 WIB
    assert sweep.maybe_send_digest(at8) and not sweep.maybe_send_digest(at8) and len(sent) == 1
    assert not sweep.maybe_send_digest(datetime(2026, 12, 3, 3, 0, tzinfo=timezone.utc))  # 10:00 WIB


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
