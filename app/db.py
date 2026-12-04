"""SQLite storage (stdlib). One connection + a lock; enough for one small server."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from . import config

_lock = threading.RLock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ext_id       TEXT UNIQUE NOT NULL,
    source       TEXT NOT NULL,            -- webhook | poll
    name         TEXT,
    severity     TEXT,
    status       TEXT,
    category     TEXT,
    site         TEXT,
    device_type  TEXT,
    device       TEXT,
    summary      TEXT,
    created_at   TEXT,                     -- ISO UTC from Central
    first_seen   TEXT NOT NULL,            -- ISO UTC, when the hub first saw it
    last_seen    TEXT NOT NULL,
    raw          TEXT
);
CREATE INDEX IF NOT EXISTS ix_alerts_created ON alerts(created_at);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ext_id      TEXT UNIQUE NOT NULL,
    name        TEXT,
    category    TEXT,
    site        TEXT,
    source_type TEXT,
    source      TEXT,
    description TEXT,
    time_at     TEXT,
    raw         TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_time ON events(time_at);

CREATE TABLE IF NOT EXISTS webhook_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    remote_ip   TEXT,
    signature   TEXT,
    headers     TEXT,
    body        TEXT,
    result      TEXT
);

CREATE TABLE IF NOT EXISTS recipients (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    channel  TEXT NOT NULL,                -- telegram | wa_cloud | wa_gateway
    target   TEXT NOT NULL,                -- Telegram chat_id or WhatsApp number
    label    TEXT,
    enabled  INTEGER NOT NULL DEFAULT 1,
    UNIQUE(channel, target)
);

CREATE TABLE IF NOT EXISTS notify_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    sent_at   TEXT NOT NULL,
    channel   TEXT,
    target    TEXT,
    alert_id  INTEGER,
    ok        INTEGER,
    detail    TEXT,
    message   TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    site            TEXT,
    site_id         TEXT,
    status          TEXT NOT NULL DEFAULT 'open',     -- open | resolved
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    last_alert_at   TEXT NOT NULL,
    pending_since   TEXT,                             -- set while waiting for (re)analysis
    analysis_state  TEXT NOT NULL DEFAULT 'pending',  -- pending | running | done | failed | skipped
    analysis_count  INTEGER NOT NULL DEFAULT 0,
    title           TEXT,
    severity        TEXT,
    analysis        TEXT,                             -- JSON from the agent
    tool_log        TEXT,                             -- JSON list of tool calls
    error           TEXT,
    model           TEXT,
    input_tokens    INTEGER DEFAULT 0,
    output_tokens   INTEGER DEFAULT 0,
    duration_ms     INTEGER DEFAULT 0,
    notified_at     TEXT,
    resolved_at     TEXT,
    resolved_notified INTEGER NOT NULL DEFAULT 0,
    mode            TEXT
);
CREATE INDEX IF NOT EXISTS ix_incidents_status ON incidents(status, site);

CREATE TABLE IF NOT EXISTS incident_alerts (
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alert_id    INTEGER NOT NULL UNIQUE REFERENCES alerts(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS ix_incident_alerts_inc ON incident_alerts(incident_id);

CREATE TABLE IF NOT EXISTS config_audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    changed_at TEXT NOT NULL,
    user       TEXT,
    fields     TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- Phase 2: proactive troubleshooting
CREATE TABLE IF NOT EXISTS findings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    fkey            TEXT NOT NULL,                     -- dedup key: detector|site|object
    detector        TEXT NOT NULL,                     -- D1..D9
    site            TEXT,
    site_id         TEXT,
    object          TEXT,                              -- AP name / serial / SSID / "site"
    severity        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open',      -- open | recovered | closed
    title           TEXT,
    summary         TEXT,
    evidence        TEXT,                              -- JSON list of strings
    metrics         TEXT,                              -- JSON dict
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    quiet_sweeps    INTEGER NOT NULL DEFAULT 0,
    hits            INTEGER NOT NULL DEFAULT 1,
    recovered_at    TEXT,
    reopened        INTEGER NOT NULL DEFAULT 0,
    analysis_state  TEXT NOT NULL DEFAULT 'none',      -- none | pending | running | done | failed | skipped
    analysis        TEXT,
    tool_log        TEXT,
    error           TEXT,
    model           TEXT,
    input_tokens    INTEGER DEFAULT 0,
    output_tokens   INTEGER DEFAULT 0,
    duration_ms     INTEGER DEFAULT 0,
    notify_state    TEXT NOT NULL DEFAULT 'none',      -- none | due | sent | skipped
    notified_at     TEXT,
    recovered_notified INTEGER NOT NULL DEFAULT 0,
    feedback        TEXT,                              -- useful | not_useful
    mode            TEXT,
    incident_id     INTEGER
);
CREATE INDEX IF NOT EXISTS ix_findings_key ON findings(fkey, status);
CREATE INDEX IF NOT EXISTS ix_findings_seen ON findings(last_seen);

CREATE TABLE IF NOT EXISTS plans (
    id          TEXT PRIMARY KEY,                   -- P-XXXXXX
    finding_id  INTEGER,
    source      TEXT NOT NULL,                      -- agent | admin
    title       TEXT,
    reason      TEXT,
    request     TEXT NOT NULL,                      -- JSON: what was asked (used to rebuild)
    steps       TEXT NOT NULL,                      -- JSON list of steps (method, path, body, rollback, diff)
    notes       TEXT,                               -- JSON list
    status      TEXT NOT NULL DEFAULT 'proposed',   -- proposed | applying | applied | failed | rejected | superseded
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    decided_by  TEXT,
    decided_at  TEXT,
    result      TEXT,                               -- JSON: per-step results + rollback
    superseded_by TEXT
);
CREATE INDEX IF NOT EXISTS ix_plans_finding ON plans(finding_id);

CREATE TABLE IF NOT EXISTS baselines (
    mkey  TEXT NOT NULL,                 -- metric|site
    how   INTEGER NOT NULL,              -- hour of week 0..167 (UTC)
    n     INTEGER NOT NULL DEFAULT 0,
    mean  REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (mkey, how)
);

CREATE TABLE IF NOT EXISTS device_state (
    serial      TEXT PRIMARY KEY,
    name        TEXT,
    site        TEXT,
    site_id     TEXT,
    dtype       TEXT,
    status      TEXT,
    ipv4        TEXT,
    uptime_ms   INTEGER,
    config_at   TEXT,
    offline_since TEXT,
    updated_at  TEXT
);

-- Subscription (license) per device, from Central's device inventory
CREATE TABLE IF NOT EXISTS device_license (
    serial      TEXT PRIMARY KEY,
    name        TEXT,
    mac         TEXT,
    tier        TEXT,
    has_key     INTEGER NOT NULL DEFAULT 0,
    expires_at  TEXT,
    updated_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_license_name ON device_license(name);

-- Subscriptions from the GreenLake platform API (end dates)
CREATE TABLE IF NOT EXISTS subscriptions (
    key         TEXT PRIMARY KEY,
    tier        TEXT,
    sub_type    TEXT,
    status      TEXT,
    start_at    TEXT,
    end_at      TEXT,
    quantity    INTEGER,
    available   INTEGER,
    updated_at  TEXT
);

-- Pending notifications, sent as one consolidated message per window
CREATE TABLE IF NOT EXISTS outbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    kind        TEXT NOT NULL,          -- alert | finding | incident | recovered
    grp         TEXT NOT NULL,          -- items with the same grp are listed together
    label       TEXT NOT NULL,          -- heading of the group
    severity    TEXT,
    site        TEXT,
    line        TEXT NOT NULL,          -- short line inside the group
    full_text   TEXT NOT NULL,          -- complete message when it is sent alone
    alert_id    INTEGER
);
"""

# Columns added after a table was first released: (table, column, ALTER statement)
MIGRATIONS = [
    ("device_license", "sub_key", "ALTER TABLE device_license ADD COLUMN sub_key TEXT"),
]

DEFAULT_SETTINGS = {
    "auto_notify": "0",
    "min_severity": "Major",
    "notify_cleared": "0",
    "notify_window_minutes": "5",
    "notify_critical_instant": "1",
    "name_filter": "",
    "site_filter": "",
    "last_poll_alerts": "",
    "last_poll_events": "",
    "last_poll_error": "",
    "last_webhook": "",
}

SEVERITY_ORDER = {"critical": 5, "major": 4, "minor": 3, "warning": 2, "info": 1, "informational": 1}


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(config.DB_PATH, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.execute("PRAGMA foreign_keys=ON")
        _conn.executescript(SCHEMA)
        for table, column, ddl in MIGRATIONS:
            cols = {r[1] for r in _conn.execute(f"PRAGMA table_info({table})")}
            if column not in cols:
                _conn.execute(ddl)
        for k, v in DEFAULT_SETTINGS.items():
            _conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?, ?)", (k, v))
        _conn.commit()
    return _conn


def query(sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
    with _lock:
        return [dict(r) for r in conn().execute(sql, params).fetchall()]


def one(sql: str, params: tuple | list = ()) -> dict[str, Any] | None:
    rows = query(sql, params)
    return rows[0] if rows else None


def execute(sql: str, params: tuple | list = ()) -> int:
    with _lock:
        cur = conn().execute(sql, params)
        conn().commit()
        return cur.lastrowid or 0


def executemany(sql: str, rows: list[tuple]) -> None:
    with _lock:
        conn().executemany(sql, rows)
        conn().commit()


# --- settings ---

def get_setting(key: str) -> str:
    row = one("SELECT value FROM settings WHERE key = ?", (key,))
    return row["value"] if row else DEFAULT_SETTINGS.get(key, "")


def set_setting(key: str, value: str) -> None:
    execute(
        "INSERT INTO settings(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


# --- site id -> name (New Central webhooks only carry siteId) ---

def save_site_map(mapping: dict[str, str]) -> None:
    if mapping:
        current = site_map()
        current.update({str(k): v for k, v in mapping.items() if k and v})
        set_setting("site_map", json.dumps(current))


def site_map() -> dict[str, str]:
    try:
        return json.loads(get_setting("site_map") or "{}")
    except json.JSONDecodeError:
        return {}


def resolve_site(a: dict[str, Any]) -> None:
    if not a.get("site") and a.get("site_id"):
        a["site"] = site_map().get(str(a["site_id"]), f"siteId {a['site_id']}")


# --- alerts ---

def upsert_alert(a: dict[str, Any]) -> tuple[int, str]:
    """Store an alert. Returns (row_id, change) with change: new | status_changed | unchanged."""
    ts = now_iso()
    with _lock:
        c = conn()
        old = c.execute("SELECT id, status FROM alerts WHERE ext_id = ?", (a["ext_id"],)).fetchone()
        raw = json.dumps(a.get("raw"), ensure_ascii=False)
        if old is None:
            cur = c.execute(
                """INSERT INTO alerts(ext_id, source, name, severity, status, category, site,
                   device_type, device, summary, created_at, first_seen, last_seen, raw)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (a["ext_id"], a["source"], a.get("name"), a.get("severity"), a.get("status"),
                 a.get("category"), a.get("site"), a.get("device_type"), a.get("device"),
                 a.get("summary"), a.get("created_at"), ts, ts, raw),
            )
            c.commit()
            return cur.lastrowid, "new"
        changed = (a.get("status") or "") != (old["status"] or "")
        c.execute(
            """UPDATE alerts SET status = COALESCE(?, status), severity = COALESCE(?, severity),
               summary = COALESCE(?, summary), last_seen = ?, raw = ? WHERE id = ?""",
            (a.get("status"), a.get("severity"), a.get("summary"), ts, raw, old["id"]),
        )
        c.commit()
        return old["id"], ("status_changed" if changed else "unchanged")


def insert_event(e: dict[str, Any]) -> bool:
    with _lock:
        cur = conn().execute(
            """INSERT OR IGNORE INTO events(ext_id, name, category, site, source_type, source,
               description, time_at, raw) VALUES (?,?,?,?,?,?,?,?,?)""",
            (e["ext_id"], e.get("name"), e.get("category"), e.get("site"), e.get("source_type"),
             e.get("source"), e.get("description"), e.get("time_at"),
             json.dumps(e.get("raw"), ensure_ascii=False)),
        )
        conn().commit()
        return cur.rowcount > 0


def log_webhook(remote_ip: str, signature: str, headers: dict, body: str, result: str) -> None:
    execute(
        "INSERT INTO webhook_log(received_at, remote_ip, signature, headers, body, result) "
        "VALUES (?,?,?,?,?,?)",
        (now_iso(), remote_ip, signature, json.dumps(headers), body[:200_000], result),
    )


def log_notify(channel: str, target: str, alert_id: int | None, ok: bool, detail: str, message: str) -> None:
    execute(
        "INSERT INTO notify_log(sent_at, channel, target, alert_id, ok, detail, message) "
        "VALUES (?,?,?,?,?,?,?)",
        (now_iso(), channel, target, alert_id, int(ok), detail[:1000], message[:4000]),
    )


def purge_old() -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=config.RETENTION_DAYS)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    with _lock:
        c = conn()
        c.execute("DELETE FROM events WHERE time_at < ?", (cutoff,))
        c.execute("DELETE FROM webhook_log WHERE received_at < ?", (cutoff,))
        c.execute("DELETE FROM notify_log WHERE sent_at < ?", (cutoff,))
        c.execute("DELETE FROM incidents WHERE updated_at < ? AND status = 'resolved'", (cutoff,))
        c.execute("DELETE FROM alerts WHERE last_seen < ? AND status != 'Active'", (cutoff,))
        c.execute("DELETE FROM findings WHERE last_seen < ? AND status != 'open'", (cutoff,))
        c.commit()
