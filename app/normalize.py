"""Turn Central payloads (Classic/New Central webhooks or the REST API) into one format.

Webhook payloads differ between Central versions, so the mapping is tolerant:
unknown fields are kept in the raw column.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any


def _first(d: dict, *keys: str) -> Any:
    for k in keys:
        cur: Any = d
        for part in k.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                cur = None
                break
        if cur not in (None, "", [], {}):
            return cur
    return None


def _iso(value: Any) -> str | None:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
        v = float(value)
        if v > 1e12:  # milidetik
            v /= 1000
        return datetime.fromtimestamp(v, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    s = str(value)
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return s


def _hash(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()[:32]


def _status(raw: dict) -> str | None:
    s = _first(raw, "status", "state", "alertStatus")
    if s is None:
        return None
    s = str(s)
    mapping = {"open": "Active", "active": "Active", "close": "Cleared", "closed": "Cleared",
               "cleared": "Cleared", "resolved": "Cleared", "deferred": "Deferred"}
    return mapping.get(s.lower(), s)


def _severity(raw: dict) -> str | None:
    s = _first(raw, "severity", "alertSeverity", "priority")
    return str(s).capitalize() if s else None


def _new_central_device(raw: dict) -> str | None:
    """New Central webhook: the device is in additionalDetails[] / impactedEntities{}."""
    extra = raw.get("additionalDetails")
    if isinstance(extra, list):
        for d in extra:
            if isinstance(d, dict):
                v = d.get("hostname") or d.get("deviceName") or d.get("name") or d.get("deviceSerial")
                if v:
                    return str(v)
    ent = raw.get("impactedEntities")
    if isinstance(ent, dict):
        for key in ("deviceSerial", "clientMac"):
            vals = ent.get(key)
            if isinstance(vals, list) and vals:
                return ", ".join(map(str, vals[:3])) + (" …" if len(vals) > 3 else "")
    return None


def alert(raw: dict, source: str) -> dict[str, Any]:
    details = raw.get("details") if isinstance(raw.get("details"), dict) else {}
    # New Central webhook: "alertId" = alert id (same for Add and Update), "id" = per-delivery id.
    # REST API alerts have no alertId, so "id" is used.
    ext = _first(raw, "alertId", "id", "alert_id", "key", "nid", "_ce_id")
    name = _first(raw, "name", "alert_type", "alertType", "type_name", "title", "_ce.type")
    created = _iso(_first(raw, "createdAt", "created_at", "timestamp", "timeAt", "time", "_ce.time"))
    device = _first(
        raw, "deviceName", "device_name", "details.name", "details.hostname",
        "details.serial", "serialNumber", "serial", "device_id", "deviceId",
    ) or _new_central_device(raw)
    ids = " ".join(str(raw.get(k, "")) for k in ("id", "alertId", "notes"))
    return {
        "ext_id": str(ext) if ext else "h:" + _hash(name, created, raw.get("description"), device),
        "source": source,
        "name": name or "Unknown alert",
        "severity": _severity(raw),
        "status": _status(raw) or "Active",
        "category": _first(raw, "category", "details.category"),
        "site": _first(raw, "siteName", "site_name", "details.site", "details.site_name", "site"),
        "site_id": _first(raw, "siteId", "site_id"),
        "device_type": _first(raw, "deviceType", "device_type", "details.device_type"),
        "device": str(device) if device else (details.get("macaddr") if details else None),
        "summary": _first(raw, "summary", "description", "text", "message"),
        "created_at": created,
        # Central's "Test" message ({"text": "Hello, World!"}) and sample alerts (id contains SAMPLE)
        "is_test": ("SAMPLE" in ids) or not (name or ext),
        "raw": raw,
    }


def event(raw: dict, site_name: str | None = None) -> dict[str, Any]:
    name = _first(raw, "eventName", "name", "event_type", "type")
    time_at = _iso(_first(raw, "timeAt", "timestamp", "time", "createdAt"))
    source = _first(raw, "sourceName", "deviceName", "source", "serialNumber", "clientMac")
    desc = _first(raw, "description", "summary", "message")
    # In New Central, eventId is the event TYPE (e.g. "55" = DHCP timeout), not a unique id.
    ext = _first(raw, "eventIdentifier", "eventUuid", "id")
    return {
        "ext_id": str(ext) if ext else "h:" + _hash(name, time_at, source, desc),
        "name": name,
        "category": _first(raw, "category", "eventCategory"),
        "site": site_name or _first(raw, "siteName", "site"),
        "source_type": _first(raw, "sourceType", "deviceType"),
        "source": str(source) if source else None,
        "description": desc,
        "time_at": time_at,
        "raw": raw,
    }


def extract_items(payload: Any) -> list[dict]:
    """A webhook may send one object, a list, an object holding a list, or a CloudEvent (New Central/GreenLake)."""
    if isinstance(payload, list):
        return [p for p in payload if isinstance(p, dict)]
    if isinstance(payload, dict) and "specversion" in payload and "data" in payload:
        # CloudEvent: the alert is in "data" (object or array). Keep the event metadata in _ce.
        ce = {k: payload.get(k) for k in ("id", "type", "source", "subject", "time")}
        items = extract_items(payload["data"])
        for i, item in enumerate(items):
            item.setdefault("_ce", ce)
            # Fallback unique id per item when the alert carries no id of its own
            if not any(item.get(k) for k in ("id", "alertId", "alert_id", "key")):
                item["_ce_id"] = f"{ce.get('id')}#{i}" if len(items) > 1 else ce.get("id")
        return items
    if isinstance(payload, dict):
        for key in ("items", "alerts", "notifications", "events", "data"):
            if isinstance(payload.get(key), list):
                return [p for p in payload[key] if isinstance(p, dict)]
        return [payload]
    return []
