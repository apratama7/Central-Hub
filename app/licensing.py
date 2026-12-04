"""Device subscription (license) status from Central's device inventory.

Used to tell apart "AP is down" from "AP has no (or an expired) subscription": a device without a
subscription is not managed by Central and shows up as offline although the hardware may be fine.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from . import central, config, db, greenlake

log = logging.getLogger("central-hub.licensing")

INVENTORY_PATH = "network-monitoring/v1/device-inventory"
_last_refresh = 0.0


def _expiry(item: dict[str, Any]) -> str | None:
    for k, v in item.items():
        lk = k.lower()
        if v and isinstance(v, str) and ("expir" in lk or lk.endswith("enddate") or lk.endswith("endsat")):
            return v
    return None


def _row(item: dict[str, Any], stamp: str) -> tuple | None:
    serial = item.get("serialNumber") or item.get("id")
    if not serial:
        return None
    key = item.get("subscriptionKey") or None
    return (str(serial), item.get("deviceName"), (item.get("macAddress") or "").lower() or None,
            item.get("tier") or None, 1 if key else 0, _expiry(item), stamp, key)


async def refresh(client: central.CentralClient, force: bool = False) -> int:
    """Reload the inventory at most every LICENSE_REFRESH_MINUTES. Returns the number of devices stored."""
    global _last_refresh
    if not force and time.monotonic() - _last_refresh < config.LICENSE_REFRESH_MINUTES * 60 and _last_refresh:
        return 0
    items = await client.paged(INVENTORY_PATH, {"limit": 100})
    stamp = db.now_iso()
    rows = [r for r in (_row(i, stamp) for i in items) if r]
    db.executemany(
        "INSERT INTO device_license(serial, name, mac, tier, has_key, expires_at, updated_at, sub_key) "
        "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(serial) DO UPDATE SET name=excluded.name, mac=excluded.mac, "
        "tier=excluded.tier, has_key=excluded.has_key, expires_at=excluded.expires_at, "
        "updated_at=excluded.updated_at, sub_key=excluded.sub_key", rows)
    _last_refresh = time.monotonic()
    log.info("device inventory refreshed: %s devices, %s without a subscription",
             len(rows), sum(1 for r in rows if not r[3] and not r[4]))
    if greenlake.configured():
        try:
            await refresh_subscriptions()
        except (greenlake.GreenLakeError, httpx.HTTPError) as e:
            log.warning("GreenLake subscriptions failed: %s", e)
    return len(rows)


def _int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


async def refresh_subscriptions() -> int:
    gl = greenlake.GreenLakeClient()
    try:
        items = await gl.subscriptions()
    finally:
        await gl.close()
    stamp = db.now_iso()
    rows = [(s["key"], s.get("tier"), s.get("subscriptionType"), s.get("subscriptionStatus"), s.get("startTime"),
             s.get("endTime"), _int(s.get("quantity")), _int(s.get("availableQuantity")), stamp)
            for s in items if s.get("key")]
    db.executemany(
        "INSERT INTO subscriptions(key, tier, sub_type, status, start_at, end_at, quantity, available, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET tier=excluded.tier, sub_type=excluded.sub_type, "
        "status=excluded.status, start_at=excluded.start_at, end_at=excluded.end_at, quantity=excluded.quantity, "
        "available=excluded.available, updated_at=excluded.updated_at", rows)
    db.execute("DELETE FROM subscriptions WHERE updated_at != ?", (stamp,))
    log.info("GreenLake subscriptions refreshed: %s", len(rows))
    return len(rows)


ENDED_STATUSES = {"ENDED", "CANCELLED", "SUSPENDED", "LOCKED", "EXPIRED"}


def _dt(ts: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")) if ts else None
    except ValueError:
        return None


def _state(row: dict[str, Any] | None, now: datetime | None = None,
           sub: dict[str, Any] | None = None) -> dict[str, Any]:
    """row: device_license row; sub: its GreenLake subscription (by key), when known."""
    if not row:
        return {"state": "unknown", "tier": None, "expires_at": None, "checked": False}
    now = now or datetime.now(timezone.utc)
    exp = (sub or {}).get("end_at") or row.get("expires_at")
    out = {"tier": row.get("tier") or (sub or {}).get("tier"), "expires_at": exp, "checked": sub is not None,
           "status": (sub or {}).get("status")}
    end = _dt(exp)
    if (sub and (sub.get("status") or "").upper() in ENDED_STATUSES) or (end and end < now):
        return {**out, "state": "expired"}
    if not row.get("tier") and not row.get("has_key"):
        return {**out, "state": "unlicensed", "expires_at": None}
    days = (end - now).days if end else None
    return {**out, "state": "licensed", "days_left": days,
            "expiring": days is not None and days <= config.LICENSE_EXPIRY_WARN_DAYS}


def _subs() -> dict[str, dict[str, Any]]:
    return {r["key"]: r for r in db.query("SELECT * FROM subscriptions")}


def info(serial: str | None = None, name: str | None = None) -> dict[str, Any]:
    """License state of one device, looked up by serial, then by name or MAC."""
    row = None
    if serial:
        row = db.one("SELECT * FROM device_license WHERE serial = ?", (serial,))
    if row is None and name:
        row = db.one("SELECT * FROM device_license WHERE serial = ? OR name = ? OR mac = ? LIMIT 1",
                     (name, name, name.lower()))
    sub = db.one("SELECT * FROM subscriptions WHERE key = ?", (row["sub_key"],)) if row and row.get("sub_key") else None
    return _state(row, sub=sub)


def all_states() -> dict[str, dict[str, Any]]:
    """serial -> license state, for the detectors."""
    now, subs = datetime.now(timezone.utc), _subs()
    return {r["serial"]: _state(r, now, subs.get(r.get("sub_key") or "")) for r in db.query("SELECT * FROM device_license")}


def expiring(now: datetime | None = None, days: int | None = None) -> list[dict[str, Any]]:
    """Active subscriptions that end within `days` (default LICENSE_EXPIRY_WARN_DAYS), soonest first."""
    now = now or datetime.now(timezone.utc)
    days = config.LICENSE_EXPIRY_WARN_DAYS if days is None else days
    out = []
    for s in db.query("SELECT * FROM subscriptions ORDER BY end_at"):
        end = _dt(s["end_at"])
        if end and now <= end <= now + timedelta(days=days) and (s["status"] or "").upper() not in ENDED_STATUSES:
            out.append({**s, "days_left": (end - now).days})
    return out


def _date(ts: str | None) -> str:
    d = _dt(ts)
    return d.strftime("%d %b %Y") if d else (ts or "?")


def evidence_line(lic: dict[str, Any]) -> str:
    st = lic.get("state")
    if st == "licensed":
        until = f", until {_date(lic['expires_at'])}" if lic.get("expires_at") else ""
        return f"license: {lic.get('tier') or 'subscription'} assigned{until}"
    if st == "unlicensed":
        return "license: NONE assigned in Central"
    if st == "expired":
        return f"license: EXPIRED {_date(lic.get('expires_at'))}" + (f" ({lic['status']})" if lic.get("status") else "")
    return "license: unknown (device inventory not readable)"


def offline_verdict(lic: dict[str, Any]) -> str:
    """One sentence for an offline device: licensing problem or real downtime."""
    st = lic.get("state")
    if st == "unlicensed":
        return ("Cause is most likely licensing: Central shows no subscription for this device. "
                "Assign one (GreenLake > Subscriptions) before troubleshooting the network.")
    if st == "expired":
        return (f"Cause is most likely licensing: the subscription ended on {_date(lic.get('expires_at'))}"
                + (f" (status {lic['status']})" if lic.get("status") else "") + ". Renew or reassign it in GreenLake.")
    if st == "licensed":
        tier = lic.get("tier") or "subscription assigned"
        if lic.get("checked"):
            soon = (f" It ends in {lic['days_left']} days ({_date(lic['expires_at'])}): renew it."
                    if lic.get("expiring") else "")
            return f"License is fine ({tier}, until {_date(lic.get('expires_at'))}), so this is real downtime.{soon}"
        return (f"License assigned ({tier}), so most likely real downtime. Expiry not checked: set up the "
                "GreenLake API client in Settings to see end dates.")
    return "License status unknown (device inventory not readable)."


def short_tag(lic: dict[str, Any]) -> str:
    return {"unlicensed": "no license", "expired": "license expired"}.get(lic.get("state") or "", "")


DOWN_WORDS = ("down", "disconnect", "offline", "unreachable", "not reachable")


def is_down_alert(a: dict[str, Any]) -> bool:
    return any(w in (a.get("name") or "").lower() for w in DOWN_WORDS)
