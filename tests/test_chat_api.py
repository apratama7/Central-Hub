"""Phase 2b tests: chat commands (allowlist, STATUS, PLANS, APPROVE/REJECT/REBUILD) and the read-only API.
Uses a fake Central client; nothing is sent anywhere.

Run: .venv/bin/python tests/test_chat_api.py
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
_tmp = Path(tempfile.mkdtemp())
os.environ["DATA_DIR"] = str(_tmp)
os.environ["ENV_FILE"] = ""   # never read the real .env
os.environ["LOG_DIR"] = ""    # console logging only
os.environ["DB_PATH"] = str(_tmp / "c.db")

from test_plans import FakeCentral  # noqa: E402

from app import central, chat, config, db, plans  # noqa: E402

config.CHAT_APPROVERS = "0800-0000-0001, tg:555"
config.CHAT_APPROVE_MAX_AGE_MINUTES = 15
config.CENTRAL_BASE_URL, config.CENTRAL_CLIENT_ID, config.CENTRAL_CLIENT_SECRET = "https://fake", "id", "secret"
FAKE = FakeCentral()
central.CentralClient = lambda: FAKE  # type: ignore[assignment]
FAKE.close = lambda: asyncio.sleep(0)  # type: ignore[attr-defined]
REQ = {"action": "update", "profile_type": "wlan-ssids", "name": "corp-restricted", "body": {"mac-authentication": False}}


def ask(sender: str, text: str) -> str | None:
    return asyncio.run(chat.handle(sender, text))


def test_allowlist():
    assert chat.approvers() == {"wa:6280000000001", "tg:555"}
    assert ask("wa:6289999999999", "STATUS") is None          # stranger: silent
    assert "Central Hub commands" in ask("wa:6280000000001", "hello")


def test_status_plans_reject():
    db.conn()
    db.execute("INSERT INTO findings(fkey, detector, site, object, severity, title, first_seen, last_seen) "
               "VALUES ('D1|K|ap','D1','HQ','ap','Major','AP-01 offline',?,?)", (db.now_iso(), db.now_iso()))
    pid = asyncio.run(plans.propose(FAKE, REQ, "agent", 1, "test"))
    s = ask("tg:555", "status")
    assert "Open findings: 1 (Major 1)" in s and "plans waiting: 1 (send PLANS)" in s
    assert pid in ask("tg:555", "PLANS") and "mac-authentication: true -> false" in ask("tg:555", "PLANS")
    assert "rejected" in ask("tg:555", f"reject {pid.lower()}")
    assert plans.get(pid)["status"] == "rejected" and plans.get(pid)["decided_by"] == "tg:555"


def test_approve_paths():
    config.CHAT_COMMANDS_ENABLED = True
    pid = asyncio.run(plans.propose(FAKE, REQ, "agent", 1))
    config.PLANS_WRITE_ENABLED = False
    assert "disabled" in ask("wa:6280000000001", f"APPROVE {pid}")
    config.PLANS_WRITE_ENABLED = True
    db.execute("UPDATE plans SET created_at = '2000-01-01T00:00:00Z' WHERE id = ?", (pid,))
    assert "REBUILD" in ask("wa:6280000000001", f"APPROVE {pid}")            # too old for chat
    reply = ask("wa:6280000000001", f"REBUILD {pid}")
    new = reply.split("Reply APPROVE ")[1].strip()
    out = ask("wa:6280000000001", f"APPROVE {new}")
    assert out.startswith(f"✅ Plan {new} applied") and plans.get(new)["decided_by"] == "wa:6280000000001"
    assert "applied, not proposed" in ask("wa:6280000000001", f"APPROVE {new}")
    assert "not found" in ask("wa:6280000000001", "APPROVE P-000000")


def test_api_auth_and_data():
    from fastapi.testclient import TestClient

    from app.main import app

    cl = TestClient(app)
    config.HUB_API_TOKEN = ""
    assert cl.get("/api/v1/findings").status_code == 401                    # disabled without a token
    config.HUB_API_TOKEN = "t" * 32
    assert cl.get("/api/v1/findings", headers={"Authorization": "Bearer wrong"}).status_code == 401
    h = {"Authorization": "Bearer " + "t" * 32}
    r = cl.get("/api/v1/findings", headers=h).json()
    assert r["findings"][0]["title"] == "AP-01 offline"
    f = cl.get(f"/api/v1/findings/{r['findings'][0]['id']}", headers=h).json()
    assert "evidence" in f and "plans" in f
    p = cl.get("/api/v1/plans?status=", headers=h).json()
    assert p["plans"] and "steps" in p["plans"][0] and "wpa-passphrase" not in str(p)
    assert "daily summary" in cl.get("/api/v1/summary", headers=h).json()["text"]


def test_public_guard_and_headers():
    from fastapi.testclient import TestClient

    from app.main import app

    cl = TestClient(app, client=("127.0.0.1", 50000))   # e.g. cloudflared on the same machine
    public, lan = {"cf-connecting-ip": "8.8.8.8"}, {"cf-connecting-ip": "192.168.1.20"}
    assert cl.get("/login", headers=public).status_code == 404
    assert cl.get("/api/v1/summary", headers=public).status_code == 404
    assert cl.get("/healthz", headers=public).status_code == 200
    assert cl.get("/login", headers=lan).status_code == 200
    r = cl.get("/login")
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_safe_next():
    from app.main import _safe_next

    assert _safe_next("/findings") == "/findings"
    for bad in ("//evil.com", "/\\evil.com", "https://evil.com", "/a\nb"):
        assert _safe_next(bad) == "/", bad


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
