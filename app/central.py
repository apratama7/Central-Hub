"""Aruba Central REST API client + background poller for alerts and events."""

from __future__ import annotations

import asyncio
import logging
import ssl
import time
from typing import Any

import httpx

from . import config, db, normalize, notify

log = logging.getLogger("central-hub.central")
FMT = "%Y-%m-%dT%H:%M:%SZ"
MAX_PAGES = 10


class CentralError(Exception):
    pass


def _verify() -> Any:
    """Custom CA bundle > OS trust store (includes corporate SSL-inspection root CAs) > certifi."""
    if config.CENTRAL_CA_BUNDLE:
        return ssl.create_default_context(cafile=config.CENTRAL_CA_BUNDLE)
    try:
        import truststore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return True


class CentralClient:
    def __init__(self) -> None:
        self._token: str | None = None
        self._exp = 0.0
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(30, connect=10), verify=_verify())

    async def close(self) -> None:
        await self._http.aclose()

    async def _token_get(self, force: bool = False) -> str:
        if not force and self._token and time.time() < self._exp - 300:
            return self._token
        r = await self._http.post(
            config.CENTRAL_TOKEN_URL,
            data={
                "grant_type": "client_credentials",
                "client_id": config.CENTRAL_CLIENT_ID,
                "client_secret": config.CENTRAL_CLIENT_SECRET,
            },
        )
        if r.status_code != 200:
            raise CentralError(f"token {r.status_code}: {r.text[:200]}")
        body = r.json()
        self._token = body["access_token"]
        self._exp = time.time() + int(body.get("expires_in", 7199))
        return self._token

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
        url = f"{config.CENTRAL_BASE_URL}/{path.lstrip('/')}"
        for attempt in range(3):
            token = await self._token_get(force=attempt > 0)
            r = await self._http.get(url, params=params, headers={"Authorization": f"Bearer {token}"})
            if r.status_code == 200:
                return r.json() if r.content else {}
            if r.status_code == 401 and attempt == 0:
                continue
            if r.status_code == 429 and attempt < 2:
                await asyncio.sleep(min(int(r.headers.get("Retry-After", "2")), 10))
                continue
            raise CentralError(f"GET {path} -> {r.status_code}: {r.text[:200]}")
        raise CentralError(f"GET {path} failed")

    async def request(self, method: str, path: str, params: dict[str, Any] | None = None, body: Any = None) -> Any:
        """Write call (POST/PATCH/PUT/DELETE). Only used by plans.apply() after a human approved the plan."""
        params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
        url = f"{config.CENTRAL_BASE_URL}/{path.lstrip('/')}"
        for attempt in range(3):
            token = await self._token_get(force=attempt > 0)
            headers = {"Authorization": f"Bearer {token}", "Accept": "*/*" if method == "DELETE" else "application/json"}
            r = await self._http.request(method, url, params=params, json=body, headers=headers)
            if r.status_code in (200, 201, 202, 204):
                if not r.content:
                    return {}
                try:
                    return r.json()
                except ValueError:
                    return {"raw": r.text[:2000]}
            if r.status_code == 401 and attempt == 0:
                continue
            if r.status_code == 429 and attempt < 2:
                await asyncio.sleep(min(int(r.headers.get("Retry-After", "2")), 10))
                continue
            raise CentralError(f"{method} {path} -> {r.status_code}: {r.text[:300]}")
        raise CentralError(f"{method} {path} failed")

    async def paged(self, path: str, params: dict[str, Any], key: str = "items") -> list[dict]:
        out: list[dict] = []
        nxt = None
        for _ in range(MAX_PAGES):
            body = await self.get(path, {**params, "next": nxt})
            out.extend(body.get(key) or [])
            nxt = body.get("next")
            if not nxt:
                break
        return out


async def poll_alerts(client: CentralClient) -> int:
    """Fetch the latest Active and Cleared alerts. Returns the number of new alerts."""
    new = 0
    # The first poll is a baseline: existing alerts are stored without notifications (no spam).
    baseline_done = db.get_setting("alerts_baseline") == "1"
    for status in ("Active", "Cleared"):
        items = await client.paged(
            "network-notifications/v1/alerts",
            {"filter": f"status eq '{status}'", "limit": 100},
        )
        for raw in items:
            a = normalize.alert(raw, "poll")
            db.resolve_site(a)
            row_id, change = db.upsert_alert(a)
            if change == "new":
                new += 1
            if baseline_done:
                from . import incidents  # local import: incidents imports this module

                notify.on_alert(row_id, a, change)
                incidents.on_alert(row_id, a, change)
    db.set_setting("alerts_baseline", "1")
    db.set_setting("last_poll_alerts", db.now_iso())
    return new


async def poll_events(client: CentralClient, window_s: int) -> int:
    sites = await client.paged("network-monitoring/v1/sites-health", {"limit": 100})
    db.save_site_map({str(s.get("id")): s.get("siteName") for s in sites})
    end = time.time()
    start = end - window_s - 120  # 2-minute overlap, deduplicated by ext_id
    added = 0
    for s in sites:
        sid, sname = str(s.get("id")), s.get("siteName")
        try:
            body = await client.get(
                "network-troubleshooting/v1/events",
                {
                    "site-id": sid,
                    "context-type": "SITE",
                    "context-identifier": sid,
                    "start-at": time.strftime(FMT, time.gmtime(start)),
                    "end-at": time.strftime(FMT, time.gmtime(end)),
                    "limit": config.POLL_EVENTS_PER_SITE,
                },
            )
        except CentralError as e:
            log.warning("events site %s: %s", sname, e)
            continue
        for raw in body.get("events") or body.get("items") or []:
            if db.insert_event(normalize.event(raw, sname)):
                added += 1
    db.set_setting("last_poll_events", db.now_iso())
    return added


async def poller_loop(stop: asyncio.Event) -> None:
    """Runs for the app's lifetime; picks up credential/setting changes from the dashboard."""
    client: CentralClient | None = None
    version = -1
    last_alerts = last_events = 0.0
    last_purge = 0.0
    announced_off = False
    try:
        while not stop.is_set():
            now = time.time()
            active = config.POLL_ENABLED and config.central_configured()
            if version != config.VERSION or not active:
                if client:
                    await client.close()
                    client = None
                version = config.VERSION
            if active:
                announced_off = False
                if client is None:
                    client = CentralClient()
                    last_alerts = last_events = 0.0  # poll at once with new settings
                try:
                    if now - last_alerts >= config.POLL_ALERTS_SECONDS:
                        n = await poll_alerts(client)
                        last_alerts = now
                        log.info("poll alerts ok, %d new", n)
                    if now - last_events >= config.POLL_EVENTS_SECONDS:
                        window = int(now - last_events) if last_events else 3600
                        n = await poll_events(client, window)
                        last_events = now
                        log.info("poll events ok, %d new", n)
                    db.set_setting("last_poll_error", "")
                except Exception as e:  # noqa: BLE001 - keep the loop alive
                    log.exception("poll failed")
                    db.set_setting("last_poll_error", f"{db.now_iso()} {e}"[:500])
                    last_alerts = last_events = now  # back off one cycle
            elif not announced_off:
                log.info("Central polling disabled (POLL_ENABLED=0 or credentials empty)")
                announced_off = True
            if now - last_purge > 3600:
                db.purge_old()
                last_purge = now
            try:
                await asyncio.wait_for(stop.wait(), timeout=15)
            except asyncio.TimeoutError:
                pass
    finally:
        if client:
            await client.close()
