"""Device subscription (license) status from Central's device inventory.

Used to tell apart "AP is down" from "AP has no (or an expired) subscription": a device without a
subscription is not managed by Central and shows up as offline although the hardware may be fine.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any

from . import central, config, db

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
    return (str(serial), item.get("deviceName"), (item.get("macAddress") or "").lower() or None,
            item.get("tier") or None, 1 if item.get("subscriptionKey") else 0, _expiry(item), stamp)


async def refresh(client: central.CentralClient, force: bool = False) -> int:
    """Reload the inventory at most every LICENSE_REFRESH_MINUTES. Returns the number of devices stored."""
    global _last_refresh
    if not force and time.monotonic() - _last_refresh < config.LICENSE_REFRESH_MINUTES * 60 and _last_refresh:
        return 0
    items = await client.paged(INVENTORY_PATH, {"limit": 100})
    stamp = db.now_iso()
    rows = [r for r in (_row(i, stamp) for i in items) if r]
    db.executemany(
        "INSERT INTO device_license(serial, name, mac, tier, has_key, expires_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?) ON CONFLICT(serial) DO UPDATE SET name=excluded.name, mac=excluded.mac, "
        "tier=excluded.tier, has_key=excluded.has_key, expires_at=excluded.expires_at, "
        "updated_at=excluded.updated_at", rows)
    _last_refresh = time.monotonic()
    log.info("device inventory refreshed: %s devices, %s without a subscription",
             len(rows), sum(1 for r in rows if not r[3] and not r[4]))
    return len(rows)


def _state(row: dict[str, Any] | None, now: datetime | None = None) -> dict[str, Any]:
    if not row:
        return {"state": "unknown", "tier": None, "expires_at": None}
    now = now or datetime.now(timezone.utc)
    exp = row.get("expires_at")
    if exp:
        try:
            if datetime.fromisoformat(exp.replace("Z", "+00:00")) < now:
                return {"state": "expired", "tier": row.get("tier"), "expires_at": exp}
        except ValueError:
            pass
    if not row.get("tier") and not row.get("has_key"):
        return {"state": "unlicensed", "tier": None, "expires_at": exp}
    return {"state": "licensed", "tier": row.get("tier"), "expires_at": exp}


def info(serial: str | None = None, name: str | None = None) -> dict[str, Any]:
    """License state of one device, looked up by serial, then by name or MAC."""
    row = None
    if serial:
        row = db.one("SELECT * FROM device_license WHERE serial = ?", (serial,))
    if row is None and name:
        row = db.one("SELECT * FROM device_license WHERE serial = ? OR name = ? OR mac = ? LIMIT 1",
                     (name, name, name.lower()))
    return _state(row)


def all_states() -> dict[str, dict[str, Any]]:
    """serial -> license state, for the detectors."""
    now = datetime.now(timezone.utc)
    return {r["serial"]: _state(r, now) for r in db.query("SELECT * FROM device_license")}


def evidence_line(lic: dict[str, Any]) -> str:
    st = lic.get("state")
    if st == "licensed":
        return f"license: {lic.get('tier') or 'subscription'} assigned"
    if st == "unlicensed":
        return "license: NONE assigned in Central"
    if st == "expired":
        return f"license: EXPIRED ({lic.get('expires_at')})"
    return "license: unknown (device inventory not readable)"


def offline_verdict(lic: dict[str, Any]) -> str:
    """One sentence for an offline device: licensing problem or real downtime."""
    st = lic.get("state")
    if st == "unlicensed":
        return ("Cause is most likely licensing: Central shows no subscription for this device. "
                "Assign one (GreenLake > Subscriptions) before troubleshooting the network.")
    if st == "expired":
        return (f"Cause is most likely licensing: the subscription expired on {lic.get('expires_at')}. "
                "Renew or reassign it in GreenLake.")
    if st == "licensed":
        return f"License is fine ({lic.get('tier') or 'subscription assigned'}), so this is real downtime."
    return "License status unknown (device inventory not readable)."


def short_tag(lic: dict[str, Any]) -> str:
    return {"unlicensed": "no license", "expired": "license expired"}.get(lic.get("state") or "", "")


DOWN_WORDS = ("down", "disconnect", "offline", "unreachable", "not reachable")


def is_down_alert(a: dict[str, Any]) -> bool:
    return any(w in (a.get("name") or "").lower() for w in DOWN_WORDS)
