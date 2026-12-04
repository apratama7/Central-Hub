"""HPE GreenLake platform API (read-only): subscriptions with their start/end dates and status.

Needs a personal API client created for the "HPE GreenLake platform" service (not the Central one), with read
permission on Subscriptions. Used to tell whether an offline device's subscription has expired.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx

from . import central, config

log = logging.getLogger("central-hub.greenlake")
SUBSCRIPTIONS_PATH = "subscriptions/v1/subscriptions"
PAGE = 200
MAX_PAGES = 25


class GreenLakeError(Exception):
    pass


def configured() -> bool:
    return bool(config.GREENLAKE_CLIENT_ID and config.GREENLAKE_CLIENT_SECRET)


class GreenLakeClient:
    def __init__(self) -> None:
        self._token: str | None = None
        self._exp = 0.0
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(30, connect=10), verify=central._verify())  # noqa: SLF001

    async def close(self) -> None:
        await self._http.aclose()

    async def _token_get(self, force: bool = False) -> str:
        if not force and self._token and time.time() < self._exp - 60:
            return self._token
        r = await self._http.post(config.GREENLAKE_TOKEN_URL, data={
            "grant_type": "client_credentials", "client_id": config.GREENLAKE_CLIENT_ID,
            "client_secret": config.GREENLAKE_CLIENT_SECRET})
        if r.status_code != 200:
            raise GreenLakeError(f"token {r.status_code}: {r.text[:200]}")
        body = r.json()
        self._token = body["access_token"]
        self._exp = time.time() + int(body.get("expires_in", 900))   # GreenLake tokens last 15 min
        return self._token

    async def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{config.GREENLAKE_API_BASE.rstrip('/')}/{path.lstrip('/')}"
        for attempt in range(3):
            token = await self._token_get(force=attempt > 0)
            r = await self._http.get(url, params=params or {}, headers={"Authorization": f"Bearer {token}"})
            if r.status_code == 200:
                return r.json()
            if r.status_code == 401 and attempt == 0:
                continue
            if r.status_code == 429 and attempt < 2:
                await asyncio.sleep(min(int(r.headers.get("ratelimit-reset", "5") or 5), 30))
                continue
            raise GreenLakeError(f"GET {path} -> {r.status_code}: {r.text[:200]}")
        raise GreenLakeError(f"GET {path} failed")

    async def subscriptions(self) -> list[dict[str, Any]]:
        """All subscriptions of the workspace (offset/limit paging, 60 requests/min allowed)."""
        out: list[dict[str, Any]] = []
        for page in range(MAX_PAGES):
            body = await self.get(SUBSCRIPTIONS_PATH, {"limit": PAGE, "offset": page * PAGE})
            items = body.get("items") or []
            out.extend(items)
            if len(items) < PAGE or len(out) >= int(body.get("total") or 0):
                break
        return out
