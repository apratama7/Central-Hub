"""Central Hub: Aruba Central webhook receiver, alert/event dashboard, WhatsApp/Telegram notifications,
proactive troubleshooting and fix plans."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import central, chat, config, db, incidents, logging_setup, normalize, notify, plans, settings_store, sweep

logging_setup.setup()
log = logging.getLogger("central-hub")
VERSION_STR = "1.3.0"

PAGE_SIZE = 50
SEVERITIES = ["Critical", "Major", "Minor", "Warning", "Info"]


# ---------------------------------------------------------------------------
# Lifecycle: poller + notifier flush loop
# ---------------------------------------------------------------------------

async def _flush_loop(stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=config.NOTIFY_FLUSH_SECONDS)
        except asyncio.TimeoutError:
            pass
        try:
            await run_in_threadpool(notify.flush)
        except Exception:  # noqa: BLE001
            log.exception("notification flush failed")


@asynccontextmanager
async def lifespan(app: FastAPI):
    problems = config.startup_problems()
    if problems:
        log.error("Configuration incomplete: %s", "; ".join(problems))
        raise RuntimeError("Configuration incomplete: " + "; ".join(problems))
    db.conn()
    log.info("Central Hub %s starting: data %s, logs %s", VERSION_STR, config.DB_PATH, config.LOG_DIR or "console only")
    settings_store.apply()  # dashboard-saved settings override the env file
    stop = asyncio.Event()
    tasks = [asyncio.create_task(central.poller_loop(stop)), asyncio.create_task(_flush_loop(stop)),
             asyncio.create_task(incidents.loop(stop)), asyncio.create_task(sweep.loop(stop)),
             asyncio.create_task(chat.loop(stop))]
    yield
    log.info("Central Hub stopping")
    stop.set()
    await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(title="Central Hub", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=config.SECRET_KEY or "dev-only-not-used",
    session_cookie="centralhub",
    max_age=12 * 3600,
    same_site="lax",
    https_only=config.COOKIE_SECURE,
)
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
       "connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")


PUBLIC_PATHS = ("/webhook/central/", "/healthz")


def _client_ip(request: Request) -> str | None:
    """The real client IP. uvicorn --proxy-headers already applies X-Forwarded-For from trusted proxies;
    Cloudflare tunnels also send Cf-Connecting-Ip, honoured only when the peer is this machine."""
    host = request.client.host if request.client else None
    cf = request.headers.get("cf-connecting-ip")
    if cf and host in ("127.0.0.1", "::1"):
        return cf.strip()
    return host


def _internal(ip: str | None) -> bool:
    if not ip:
        return True  # unix socket / in-process test client
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # not an IP (e.g. the test client); nothing public can produce this
    return any(addr in net for net in config.dashboard_networks())


@app.middleware("http")
async def _public_path_guard(request: Request, call_next):
    """Requests from outside the internal networks (e.g. through a tunnel or a public reverse proxy) may only
    reach the webhook and the health check. Dashboard and API stay internal however the app is published."""
    if not _internal(_client_ip(request)) and not request.url.path.startswith(PUBLIC_PATHS):
        log.warning("blocked external request to %s from %s", request.url.path, _client_ip(request))
        return Response("Not found", status_code=404, media_type="text/plain")
    return await call_next(request)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    h = response.headers
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("Referrer-Policy", "same-origin")
    h.setdefault("Content-Security-Policy", CSP)
    if request.url.path.startswith(("/api/", "/webhook/")):
        h.setdefault("Cache-Control", "no-store")
    return response


app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.filters["localtime"] = notify.local_time
templates.env.filters["pretty"] = lambda s: json.dumps(json.loads(s), indent=2, ensure_ascii=False) if s else ""


# ---------------------------------------------------------------------------
# Auth + CSRF
# ---------------------------------------------------------------------------

class LoginRequired(Exception):
    pass


@app.exception_handler(LoginRequired)
async def _login_redirect(request: Request, exc: LoginRequired):
    return RedirectResponse(f"/login?next={request.url.path}", status_code=303)


def require_login(request: Request) -> None:
    if not request.session.get("user"):
        raise LoginRequired()


def csrf_token(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(24)
        request.session["csrf"] = tok
    return tok


def check_csrf(request: Request, token: str) -> None:
    if not token or not hmac.compare_digest(token, request.session.get("csrf", "")):
        raise HTTPException(403, "Invalid CSRF token, refresh the page and try again")


def render(request: Request, name: str, **ctx: Any) -> HTMLResponse:
    ctx.update(
        request=request,
        csrf=csrf_token(request),
        user=request.session.get("user"),
        flash=request.session.pop("flash", None),
        channels=notify.CHANNELS,
    )
    return templates.TemplateResponse(request, name, ctx)


def flash(request: Request, msg: str, kind: str = "ok") -> None:
    request.session["flash"] = {"msg": msg, "kind": kind}


def _safe_next(target: str) -> str:
    """Only same-site paths: no scheme, no host, no '//' or backslash tricks (browsers read '\\' as '/')."""
    if not target.startswith("/") or target.startswith("//") or "\\" in target or any(c in target for c in "\r\n\t"):
        return "/"
    return target


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: str = "/"):
    return render(request, "login.html", next=next)


@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...),
                next: str = Form("/"), csrf: str = Form("")):
    check_csrf(request, csrf)
    ok_user = hmac.compare_digest(username.encode(), config.ADMIN_USER.encode())
    ok_pass = await run_in_threadpool(settings_store.check_admin_password, password)
    if not (ok_user and ok_pass):
        await asyncio.sleep(1.5)  # slow down brute force
        flash(request, "Wrong username or password", "err")
        return RedirectResponse("/login", status_code=303)
    request.session.clear()
    request.session["user"] = username
    return RedirectResponse(_safe_next(next), status_code=303)


@app.post("/logout")
async def logout(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------------------------------------------------------------------------
# Webhook from Central
# ---------------------------------------------------------------------------

def _greenlake_secrets() -> list[str]:
    return [s for s in (config.GREENLAKE_WEBHOOK_SECRET, config.GREENLAKE_WEBHOOK_SECRET2) if s]


def _hmac_hex(secret: str, msg: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _sf_value(raw: str) -> str:
    v = raw.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


def _check_rfc9421(body: bytes, request: Request) -> str:
    """New Central: HTTP Message Signatures (RFC 9421) + Content-Digest (RFC 9530).

    Central's documentation does not spell out the signature base or algorithm, so this follows RFC 9421
    with HMAC-SHA256 and the shared secret. The result is recorded in the webhook log; safe in 'log' mode.
    """
    h = request.headers
    sig_input, sig = h.get("signature-input", ""), h.get("signature", "")
    notes = []
    digest = h.get("content-digest", "")
    if digest:
        want = "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"
        notes.append("digest-ok" if hmac.compare_digest(digest.replace(" ", ""), want) else "digest-mismatch")
    try:
        label, params = sig_input.split("=", 1)
        comps = params[params.index("(") + 1: params.index(")")].split()
        got = sig.split(f"{label}=:", 1)[1].rstrip(":")
    except (ValueError, IndexError):
        return "invalid(format) " + " ".join(notes)
    secrets_ = _greenlake_secrets()
    if not secrets_:
        return "no-secret " + " ".join(notes)
    host = h.get("x-forwarded-host") or h.get("host", "")
    scheme = "https"  # Central always posts to an https URL; behind a tunnel/reverse proxy it looks like http
    path, query = request.url.path, request.url.query
    values = {
        "@method": request.method, "@authority": host.lower(), "@scheme": scheme,
        "@path": path, "@query": "?" + query, "@target-uri": f"{scheme}://{host}{path}" + (f"?{query}" if query else ""),
    }
    lines = []
    for c in comps:
        name = _sf_value(c)
        val = values.get(name) if name.startswith("@") else h.get(name)
        if val is None:
            return f"invalid(missing component {name}) " + " ".join(notes)
        lines.append(f'"{name}": {val}')
    lines.append(f'"@signature-params": {params}')
    base = "\n".join(lines).encode()
    keys = []
    for s in secrets_:
        keys.append(s.encode())
        try:
            keys.append(bytes.fromhex(s))
        except ValueError:
            pass
    for k in keys:
        mac = hmac.new(k, base, hashlib.sha256).digest()
        if hmac.compare_digest(base64.b64encode(mac).decode(), got):
            return "valid " + " ".join(notes)
    return "invalid " + " ".join(notes)


def _check_signature(body: bytes, headers, request: Request | None = None) -> str:
    """Check the webhook signature.

    - New Central / GreenLake: header HPE-Webhook-Signature (and ...Signature2) = "sha256=<hex>",
      hex HMAC-SHA256(secret, raw body).
    - Classic Central: base64(HMAC-SHA256(token, body + service + delivery_id + timestamp)).
    """
    if config.WEBHOOK_HMAC_MODE == "off":
        return "skipped"
    if request is not None and headers.get("signature-input") and headers.get("signature"):
        return _check_rfc9421(body, request).strip()
    gl_sigs = [headers.get(h, "") for h in ("hpe-webhook-signature", "hpe-webhook-signature2")]
    gl_sigs = [s.split("=", 1)[1] if s.lower().startswith("sha256=") else s for s in gl_sigs if s]
    if gl_sigs:
        secrets_ = _greenlake_secrets()
        if not secrets_:
            return "no-secret"
        expected = [_hmac_hex(s, body) for s in secrets_]
        ok = any(hmac.compare_digest(e, g.lower()) for e in expected for g in gl_sigs)
        return "valid" if ok else "invalid"
    if not config.WEBHOOK_HMAC_TOKEN:
        return "skipped"
    sig = headers.get("x-central-signature")
    if not sig:
        return "missing"
    msg = body + "".join(
        headers.get(h, "") for h in ("x-central-service", "x-central-delivery-id", "x-central-delivery-timestamp")
    ).encode()
    expected = base64.b64encode(hmac.new(config.WEBHOOK_HMAC_TOKEN.encode(), msg, hashlib.sha256).digest()).decode()
    return "valid" if hmac.compare_digest(expected, sig) else "invalid"


@app.get("/webhook/central/{token}")
async def central_webhook_check(token: str):
    """Opened in a browser / URL validation: confirms the endpoint is up. Alerts still arrive via POST."""
    if not hmac.compare_digest(token, config.WEBHOOK_PATH_TOKEN):
        raise HTTPException(404)
    return {"status": "ready", "message": "Central Hub webhook endpoint is active. Central delivers alerts via HTTP POST."}


@app.options("/webhook/central/{token}")
async def central_webhook_options(token: str):
    """GreenLake sends OPTIONS (WebHook-Request-Origin) to negotiate the rate. It must get a 2xx:
    a 405 counts as a permanent failure and can get the webhook disabled."""
    if not hmac.compare_digest(token, config.WEBHOOK_PATH_TOKEN):
        raise HTTPException(404)
    return Response(status_code=200, headers={
        "Allow": "GET, POST, OPTIONS",
        "WebHook-Allowed-Rate": config.WEBHOOK_ALLOWED_RATE,
        "WebHook-Allowed-Origin": "*",
    })


@app.post("/webhook/central/{token}")
async def central_webhook(token: str, request: Request):
    if not hmac.compare_digest(token, config.WEBHOOK_PATH_TOKEN):
        raise HTTPException(404)
    body = await request.body()
    if len(body) > config.WEBHOOK_MAX_BYTES:
        raise HTTPException(413)
    remote = request.headers.get("x-forwarded-for", request.client.host if request.client else "-")
    sig = _check_signature(body, request.headers, request)
    headers = {k: v for k, v in request.headers.items() if k.lower() not in ("cookie", "authorization")}
    text = body.decode("utf-8", errors="replace")

    try:
        payload = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        await run_in_threadpool(db.log_webhook, remote, sig, headers, text, "rejected: not JSON")
        raise HTTPException(400, "body must be JSON")

    # GreenLake / New Central verification challenge: answer with hex HMAC-SHA256(secret, challengeRequest).
    if isinstance(payload, dict) and str(payload.get("type", "")).endswith("webhooks.verification"):
        challenge = str((payload.get("data") or {}).get("challengeRequest", ""))
        secrets_ = _greenlake_secrets()
        if not secrets_ or not challenge:
            reason = "GREENLAKE_WEBHOOK_SECRET is not set" if not secrets_ else "challengeRequest is empty"
            await run_in_threadpool(db.log_webhook, remote, "challenge", headers, text, f"verification FAILED: {reason}")
            raise HTTPException(503, reason)
        await run_in_threadpool(db.log_webhook, remote, "challenge", headers, text, "verification answered")
        return {"verification": _hmac_hex(secrets_[0], challenge.encode("utf-8"))}

    # The challenge above is unsigned by design; regular events must pass the check in enforce mode.
    if config.WEBHOOK_HMAC_MODE == "enforce" and not (sig.startswith("valid") and "mismatch" not in sig):
        await run_in_threadpool(db.log_webhook, remote, sig, headers, text, "rejected: signature")
        raise HTTPException(401, "invalid signature")

    def _store() -> str:
        results = []
        for item in normalize.extract_items(payload):
            a = normalize.alert(item, "webhook")
            if a["is_test"]:
                results.append("test/sample message from Central (not stored as an alert)")
                continue
            db.resolve_site(a)
            row_id, change = db.upsert_alert(a)
            notify.on_alert(row_id, a, change)
            incidents.on_alert(row_id, a, change)
            results.append(f"#{row_id} {change}")
        db.set_setting("last_webhook", db.now_iso())
        result = ", ".join(results) or "no items"
        db.log_webhook(remote, sig, headers, text, result)
        return result

    result = await run_in_threadpool(_store)
    return {"received": True, "result": result}


@app.get("/healthz")
async def healthz():
    return {"status": "ok", "version": VERSION_STR}


# ---------------------------------------------------------------------------
# Read-only API for the aruba-central MCP server (phase 2b). Bearer HUB_API_TOKEN.
# ---------------------------------------------------------------------------

def _api_auth(request: Request) -> None:
    tok = config.HUB_API_TOKEN
    got = request.headers.get("authorization", "")
    if len(tok) < 24 or not got.startswith("Bearer ") or not hmac.compare_digest(got[7:].encode(), tok.encode()):
        raise HTTPException(401, "invalid or missing API token")


def _finding_api(r: dict, full: bool = False) -> dict:
    a = json.loads(r.get("analysis") or "{}")
    out = {k: r.get(k) for k in ("id", "detector", "site", "object", "severity", "status", "title", "summary",
                                 "first_seen", "last_seen", "recovered_at", "hits", "reopened", "analysis_state",
                                 "notified_at", "feedback", "incident_id")}
    out["likely_cause"] = a.get("root_cause")
    out["confidence"] = a.get("confidence")
    if full:
        out["evidence"] = json.loads(r.get("evidence") or "[]")
        out["metrics"] = json.loads(r.get("metrics") or "{}")
        out["analysis"] = a
        out["plans"] = [{k: p[k] for k in ("id", "title", "status", "created_at", "expires_at")}
                        for p in db.query("SELECT * FROM plans WHERE finding_id = ? ORDER BY created_at DESC", (r["id"],))]
    if config.PUBLIC_BASE_URL:
        out["url"] = f"{config.PUBLIC_BASE_URL}/findings/{r['id']}"
    return out


@app.get("/api/v1/findings")
async def api_findings(request: Request, status: str = "open", severity: str = "", limit: int = 20):
    _api_auth(request)
    where, params = _where({"status": status, "severity": severity}, {"status": "status", "severity": "severity"}, [])
    rows = db.query(f"SELECT * FROM findings{where} ORDER BY last_seen DESC LIMIT ?", params + [max(1, min(limit, 100))])
    return {"findings": [_finding_api(r) for r in rows], "proactive": _proactive_status()}


@app.get("/api/v1/findings/{fid}")
async def api_finding(request: Request, fid: int):
    _api_auth(request)
    r = db.one("SELECT * FROM findings WHERE id = ?", (fid,))
    if not r:
        raise HTTPException(404, "finding not found")
    return _finding_api(r, full=True)


@app.get("/api/v1/plans")
async def api_plans(request: Request, status: str = "proposed", limit: int = 20):
    _api_auth(request)
    where, params = ("WHERE status = ?", [status]) if status else ("", [])
    rows = db.query(f"SELECT * FROM plans {where} ORDER BY created_at DESC LIMIT ?", params + [max(1, min(limit, 100))])
    out = []
    for p in rows:
        v = plans.view(p)
        out.append({k: v[k] for k in ("id", "finding_id", "source", "title", "reason", "status", "created_at",
                                      "expires_at", "decided_by", "decided_at", "is_expired")}
                   | {"steps": [{"description": s["description"], "request": s["request"], "diff": s["diff"]}
                                for s in v["steps_view"]]})
    return {"plans": out, "write_enabled": config.PLANS_WRITE_ENABLED}


@app.get("/api/v1/summary")
async def api_summary(request: Request):
    _api_auth(request)
    from datetime import datetime, timezone

    return {"text": await run_in_threadpool(sweep.build_digest, datetime.now(timezone.utc))}


@app.get("/api/v1/status")
async def api_status(request: Request, site: str = ""):
    """The rule-based STATUS report (same as the chat command), optionally for one site."""
    _api_auth(request)
    from . import report

    return {"text": await run_in_threadpool(report.build_status, None, site[:80] or None)}


# ---------------------------------------------------------------------------
# Dashboard: alerts
# ---------------------------------------------------------------------------

def _where(filters: dict[str, str], mapping: dict[str, str], search_cols: list[str]) -> tuple[str, list]:
    clauses, params = [], []
    for key, col in mapping.items():
        if filters.get(key):
            clauses.append(f"{col} = ?")
            params.append(filters[key])
    if filters.get("q"):
        clauses.append("(" + " OR ".join(f"{c} LIKE ?" for c in search_cols) + ")")
        params += [f"%{filters['q']}%"] * len(search_cols)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


@app.get("/", response_class=HTMLResponse)
async def alerts_page(request: Request, status: str = "Active", severity: str = "", site: str = "",
                      source: str = "", q: str = "", page: int = 1):
    require_login(request)
    f = {"status": status, "severity": severity, "site": site, "source": source, "q": q}
    where, params = _where(
        f, {"status": "status", "severity": "severity", "site": "site", "source": "source"},
        ["name", "summary", "device", "site"],
    )
    page = max(page, 1)
    rows = db.query(
        f"SELECT * FROM alerts{where} ORDER BY COALESCE(created_at, first_seen) DESC LIMIT ? OFFSET ?",
        params + [PAGE_SIZE, (page - 1) * PAGE_SIZE],
    )
    total = db.one(f"SELECT COUNT(*) n FROM alerts{where}", params)["n"]
    stats = db.query("SELECT severity, COUNT(*) n FROM alerts WHERE status='Active' GROUP BY severity")
    sites = [r["site"] for r in db.query("SELECT DISTINCT site FROM alerts WHERE site IS NOT NULL ORDER BY site")]
    return render(
        request, "alerts.html", rows=rows, total=total, page=page, page_size=PAGE_SIZE, f=f,
        stats={s["severity"]: s["n"] for s in stats}, sites=sites, severities=SEVERITIES,
        status_info={k: db.get_setting(k) for k in ("last_webhook", "last_poll_alerts", "last_poll_events", "last_poll_error")},
        poll_on=config.POLL_ENABLED and config.central_configured(),
    )


@app.get("/alerts/{alert_id}", response_class=HTMLResponse)
async def alert_detail(request: Request, alert_id: int):
    require_login(request)
    a = db.one("SELECT * FROM alerts WHERE id = ?", (alert_id,))
    if not a:
        raise HTTPException(404)
    return render(
        request, "alert_detail.html", a=a,
        message=notify.format_alert(alert_id, a),
        recipients=db.query("SELECT * FROM recipients WHERE enabled = 1 ORDER BY channel, label"),
        logs=db.query("SELECT * FROM notify_log WHERE alert_id = ? ORDER BY id DESC LIMIT 20", (alert_id,)),
        ready={c: notify.channel_ready(c) for c in notify.CHANNELS},
    )


@app.post("/alerts/{alert_id}/notify")
async def alert_notify(request: Request, alert_id: int, csrf: str = Form(""), message: str = Form(...),
                       recipient_ids: list[int] = Form(default=[]), adhoc_channel: str = Form(""),
                       adhoc_target: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    targets = []
    if recipient_ids:
        marks = ",".join("?" * len(recipient_ids))
        targets = [(r["channel"], r["target"]) for r in
                   db.query(f"SELECT channel, target FROM recipients WHERE id IN ({marks})", recipient_ids)]
    if adhoc_channel in notify.CHANNELS and adhoc_target.strip():
        targets.append((adhoc_channel, adhoc_target.strip()))
    if not targets:
        flash(request, "Select at least one recipient", "err")
        return RedirectResponse(f"/alerts/{alert_id}", status_code=303)
    results = [await run_in_threadpool(notify.send, c, t, message, alert_id) for c, t in targets]
    ok = sum(1 for r in results if r[0])
    flash(request, f"Sent {ok}/{len(targets)}" + ("" if ok == len(targets) else " — see the log below"),
          "ok" if ok == len(targets) else "err")
    return RedirectResponse(f"/alerts/{alert_id}", status_code=303)


# ---------------------------------------------------------------------------
# Incidents (AI agent, phase 1)
# ---------------------------------------------------------------------------

def _agent_status() -> dict[str, Any]:
    from . import agent as agent_mod

    return {
        "mode": config.AGENT_MODE,
        "enabled": config.agent_enabled(),
        "key_set": bool(config.ANTHROPIC_API_KEY),
        "model": config.AGENT_MODEL,
        "budget": config.AGENT_MONTHLY_TOKEN_BUDGET,
        "used": config.AGENT_MONTHLY_TOKEN_BUDGET - agent_mod.budget_left(),
        "window": config.AGENT_WINDOW_SECONDS,
    }


@app.get("/incidents", response_class=HTMLResponse)
async def incidents_page(request: Request, status: str = "", page: int = 1):
    require_login(request)
    where, params = ("WHERE i.status = ?", [status]) if status in ("open", "resolved") else ("", [])
    page = max(page, 1)
    rows = db.query(
        f"SELECT i.*, (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.id) AS n_alerts "
        f"FROM incidents i {where} ORDER BY i.id DESC LIMIT ? OFFSET ?",
        params + [PAGE_SIZE, (page - 1) * PAGE_SIZE])
    total = db.one(f"SELECT COUNT(*) n FROM incidents i {where}", params)["n"]
    for r in rows:
        r["a"] = json.loads(r["analysis"] or "{}")
    return render(request, "incidents.html", rows=rows, total=total, page=page, page_size=PAGE_SIZE,
                  f={"status": status}, agent=_agent_status())


@app.get("/incidents/{inc_id}", response_class=HTMLResponse)
async def incident_detail(request: Request, inc_id: int):
    require_login(request)
    inc = db.one("SELECT * FROM incidents WHERE id = ?", (inc_id,))
    if not inc:
        raise HTTPException(404)
    return render(request, "incident_detail.html", inc=inc, a=json.loads(inc["analysis"] or "{}"),
                  tools=json.loads(inc["tool_log"] or "[]"), alerts=incidents.incident_alerts(inc_id),
                  agent=_agent_status(), ready={c: notify.channel_ready(c) for c in notify.CHANNELS})


@app.post("/incidents/{inc_id}/reanalyze")
async def incident_reanalyze(request: Request, inc_id: int, csrf: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    if not config.agent_enabled():
        flash(request, "The AI agent is not enabled (AGENT_MODE / ANTHROPIC_API_KEY)", "err")
    else:
        await run_in_threadpool(incidents.reanalyze, inc_id)
        flash(request, "Re-analysis queued; refresh in a minute")
    return RedirectResponse(f"/incidents/{inc_id}", status_code=303)


@app.post("/incidents/{inc_id}/send")
async def incident_send(request: Request, inc_id: int, csrf: str = Form(""), message: str = Form(...)):
    require_login(request)
    check_csrf(request, csrf)
    sent = await run_in_threadpool(notify.broadcast, message)
    flash(request, f"Sent to {sent} recipient(s)" if sent else "Nothing sent: no enabled recipients or channel errors",
          "ok" if sent else "err")
    return RedirectResponse(f"/incidents/{inc_id}", status_code=303)


# ---------------------------------------------------------------------------
# Findings (proactive troubleshooting, phase 2)
# ---------------------------------------------------------------------------

def _proactive_status() -> dict[str, Any]:
    try:
        stats = json.loads(db.get_setting("last_sweep_stats") or "{}")
    except json.JSONDecodeError:
        stats = {}
    return {"mode": config.PROACTIVE_MODE, "on": config.proactive_on(), "ai": config.PROACTIVE_AI,
            "agent": config.agent_enabled(), "min_sev": config.PROACTIVE_MIN_SEVERITY,
            "interval": config.SWEEP_SECONDS, "last": db.get_setting("last_sweep"),
            "error": db.get_setting("last_sweep_error"), "stats": stats}


@app.get("/findings", response_class=HTMLResponse)
async def findings_page(request: Request, status: str = "open", severity: str = "", detector: str = "",
                        page: int = 1):
    require_login(request)
    f = {"status": status, "severity": severity, "detector": detector}
    where, params = _where(f, {"status": "status", "severity": "severity", "detector": "detector"}, [])
    page = max(page, 1)
    rows = db.query(f"SELECT * FROM findings{where} ORDER BY last_seen DESC LIMIT ? OFFSET ?",
                    params + [PAGE_SIZE, (page - 1) * PAGE_SIZE])
    total = db.one(f"SELECT COUNT(*) n FROM findings{where}", params)["n"]
    for r in rows:
        r["a"] = json.loads(r["analysis"] or "{}")
    counts = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) n FROM findings GROUP BY status")}
    fb = {r["feedback"]: r["n"] for r in db.query(
        "SELECT feedback, COUNT(*) n FROM findings WHERE feedback IS NOT NULL GROUP BY feedback")}
    return render(request, "findings.html", rows=rows, total=total, page=page, page_size=PAGE_SIZE, f=f,
                  counts=counts, feedback=fb, pro=_proactive_status())


@app.get("/findings/{fid}", response_class=HTMLResponse)
async def finding_detail(request: Request, fid: int):
    require_login(request)
    row = db.one("SELECT * FROM findings WHERE id = ?", (fid,))
    if not row:
        raise HTTPException(404)
    related = db.query(
        "SELECT id, detector, object, severity, status, title, first_seen FROM findings WHERE site IS ? AND id != ? "
        "AND first_seen >= strftime('%Y-%m-%dT%H:%M:%SZ', ?, '-2 hours') "
        "AND first_seen <= strftime('%Y-%m-%dT%H:%M:%SZ', ?, '+2 hours') ORDER BY first_seen DESC LIMIT 20",
        (row["site"], fid, row["first_seen"], row["last_seen"]))
    fplans = [plans.view(p) for p in db.query("SELECT * FROM plans WHERE finding_id = ? ORDER BY created_at DESC",
                                                (fid,))]
    return render(request, "finding_detail.html", fd=row, a=json.loads(row["analysis"] or "{}"),
                  evidence=json.loads(row["evidence"] or "[]"), metrics=json.loads(row["metrics"] or "{}"),
                  tools=json.loads(row["tool_log"] or "[]"), related=related, pro=_proactive_status(),
                  message=sweep.format_finding(row), plans=fplans, write_on=config.PLANS_WRITE_ENABLED)


@app.get("/findings-summary", response_class=HTMLResponse)
async def findings_summary(request: Request):
    require_login(request)
    from datetime import datetime, timezone

    text = await run_in_threadpool(sweep.build_digest, datetime.now(timezone.utc))
    return render(request, "summary.html", text=text, pro=_proactive_status(), hour=config.DIGEST_HOUR,
                  enabled=config.DIGEST_ENABLED)


@app.post("/findings-summary/send")
async def findings_summary_send(request: Request, csrf: str = Form(""), message: str = Form(...)):
    require_login(request)
    check_csrf(request, csrf)
    sent = await run_in_threadpool(notify.broadcast, message)
    flash(request, f"Summary sent to {sent} recipient(s)" if sent else "Nothing sent: no enabled recipients",
          "ok" if sent else "err")
    return RedirectResponse("/findings-summary", status_code=303)


@app.get("/plans", response_class=HTMLResponse)
async def plans_page(request: Request, status: str = ""):
    require_login(request)
    where, params = ("WHERE p.status = ?", [status]) if status else ("", [])
    rows = db.query(f"SELECT p.*, f.title AS finding_title, f.site AS site FROM plans p "
                    f"LEFT JOIN findings f ON f.id = p.finding_id {where} ORDER BY p.created_at DESC LIMIT 100", params)
    for r in rows:
        r["is_expired"] = plans.expired(r)
    return render(request, "plans.html", rows=rows, f={"status": status}, write_on=config.PLANS_WRITE_ENABLED,
                  plans_on=config.PLANS_ENABLED, ttl=config.PLAN_TTL_MINUTES)


@app.get("/plans/{pid}", response_class=HTMLResponse)
async def plan_detail(request: Request, pid: str):
    require_login(request)
    p = plans.get(pid)
    if not p:
        raise HTTPException(404)
    fd = db.one("SELECT id, title, site, status FROM findings WHERE id = ?", (p["finding_id"],)) if p["finding_id"] else None
    return render(request, "plan_detail.html", p=plans.view(p), fd=fd, write_on=config.PLANS_WRITE_ENABLED,
                  ttl=config.PLAN_TTL_MINUTES)


@app.post("/plans/{pid}/action")
async def plan_action(request: Request, pid: str, csrf: str = Form(""), action: str = Form(...),
                      confirm_id: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    user = request.session.get("user", "?")
    target = f"/plans/{pid}"
    if action == "reject":
        await run_in_threadpool(plans.reject, pid, user)
        flash(request, f"Plan {pid} rejected")
        return RedirectResponse(target, status_code=303)
    if not config.central_configured():
        flash(request, "Central API is not configured", "err")
        return RedirectResponse(target, status_code=303)
    c = central.CentralClient()
    try:
        if action == "rebuild":
            new = await plans.rebuild(c, pid, user)
            flash(request, f"Rebuilt against the current config as {new}. Review the new diff before approving.")
            target = f"/plans/{new}"
        elif action == "approve":
            if confirm_id.strip().upper() != pid:
                raise plans.PlanError(f"type the plan id {pid} to confirm")
            res = await plans.apply(c, pid, user)
            ok = res["status"] == "applied"
            flash(request, f"Plan {pid} applied. The next sweeps will show whether the finding recovers." if ok else
                  f"Plan {pid} failed; completed steps were rolled back where possible. See the result below.",
                  "ok" if ok else "err")
    except (plans.PlanError, central.CentralError) as e:
        flash(request, str(e)[:300], "err")
    finally:
        await c.close()
    return RedirectResponse(target, status_code=303)


@app.post("/findings/{fid}/action")
async def finding_action(request: Request, fid: int, csrf: str = Form(""), action: str = Form(...),
                         message: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    if action in ("useful", "not_useful"):
        db.execute("UPDATE findings SET feedback = ? WHERE id = ?", (action, fid))
        flash(request, "Thanks, feedback saved")
    elif action == "clear_feedback":
        db.execute("UPDATE findings SET feedback = NULL WHERE id = ?", (fid,))
    elif action == "close":
        db.execute("UPDATE findings SET status = 'closed', recovered_at = COALESCE(recovered_at, ?) WHERE id = ?",
                   (db.now_iso(), fid))
        flash(request, "Finding closed")
    elif action == "reanalyze":
        if not config.agent_enabled():
            flash(request, "The AI agent is not enabled (AGENT_MODE / ANTHROPIC_API_KEY)", "err")
        else:
            await run_in_threadpool(sweep.reanalyze, fid)
            flash(request, "Analysis queued; refresh in a minute")
    elif action == "send" and message.strip():
        sent = await run_in_threadpool(notify.broadcast, message)
        if sent:
            db.execute("UPDATE findings SET notified_at = COALESCE(notified_at, ?), notify_state = 'sent' WHERE id = ?",
                       (db.now_iso(), fid))
        flash(request, f"Sent to {sent} recipient(s)" if sent else "Nothing sent: no enabled recipients or channel "
              "errors", "ok" if sent else "err")
    return RedirectResponse(f"/findings/{fid}", status_code=303)


# ---------------------------------------------------------------------------
# Settings (keys, passwords, agent options) - managed from the dashboard
# ---------------------------------------------------------------------------

def _tunnel_host() -> str | None:
    import httpx as _httpx

    try:
        r = _httpx.get(os.environ.get("CLOUDFLARED_METRICS_URL", "http://127.0.0.1:20241") + "/quicktunnel", timeout=2)
        host = r.json().get("hostname")
        return f"https://{host}" if host else None
    except Exception:  # noqa: BLE001 - tunnel optional
        return None


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request):
    require_login(request)
    tunnel = await run_in_threadpool(_tunnel_host)
    path = f"/webhook/central/{config.WEBHOOK_PATH_TOKEN}"
    sections: dict[str, list] = {k: [] for k in settings_store.SECTIONS}
    for item in settings_store.view():
        sections[item["f"].section].append(item)
    return render(
        request, "settings.html", sections=sections, section_names=settings_store.SECTIONS,
        webhook_url=(tunnel + path) if tunnel else None, webhook_path=path,
        audit=db.query("SELECT * FROM config_audit ORDER BY id DESC LIMIT 15"),
        test_result=request.session.pop("test_result", None),
    )


@app.post("/settings/save")
async def settings_save(request: Request):
    require_login(request)
    form = await request.form()
    check_csrf(request, str(form.get("csrf", "")))
    section = str(form.get("section", ""))
    fields = [f for f in settings_store.FIELDS if f.section == section]
    changes, clear, errors = {}, set(), []
    for f in fields:
        if f.kind == "bool":
            value = "1" if form.get(f.name) else "0"
        else:
            value = str(form.get(f.name, ""))
        if form.get("clear_" + f.name):
            clear.add(f.name)
            continue
        if f.kind == "secret" and not value.strip():
            continue
        err = settings_store.validate(f, value)
        if err:
            errors.append(err)
        changes[f.name] = value
    if errors:
        flash(request, " · ".join(errors), "err")
        return RedirectResponse(f"/settings#{section}", status_code=303)
    changed = await run_in_threadpool(settings_store.save, changes, clear, request.session.get("user", "?"))
    flash(request, f"Saved: {', '.join(changed)}. Applied immediately." if changed else "Nothing changed")
    return RedirectResponse(f"/settings#{section}", status_code=303)


@app.post("/settings/password")
async def settings_password(request: Request, csrf: str = Form(""), current: str = Form(...),
                            new: str = Form(...), confirm: str = Form(...)):
    require_login(request)
    check_csrf(request, csrf)
    if not await run_in_threadpool(settings_store.check_admin_password, current):
        await asyncio.sleep(1.5)
        flash(request, "Current password is wrong", "err")
    elif new != confirm:
        flash(request, "New passwords do not match", "err")
    elif len(new) < 10:
        flash(request, "New password must be at least 10 characters", "err")
    else:
        await run_in_threadpool(settings_store.set_admin_password, new, request.session.get("user", "?"))
        flash(request, "Admin password changed")
    return RedirectResponse("/settings#general", status_code=303)


@app.post("/settings/test")
async def settings_test(request: Request, csrf: str = Form(""), target: str = Form(...)):
    require_login(request)
    check_csrf(request, csrf)
    ok, msg = False, "unknown test"
    if target == "central":
        if not config.central_configured():
            msg = "Fill in base URL, client ID and client secret first"
        else:
            c = central.CentralClient()
            try:
                body = await c.get("network-monitoring/v1/sites-health", {"limit": 100})
                sites = [s.get("siteName") for s in body.get("items") or []]
                ok, msg = True, f"Connected. {len(sites)} site(s): {', '.join(sites[:8])}"
            except Exception as e:  # noqa: BLE001
                msg = f"Failed: {str(e)[:200]}"
            finally:
                await c.close()
    elif target == "greenlake":
        from . import greenlake, licensing

        if not greenlake.configured():
            msg = "Fill in the GreenLake client ID and secret first"
        else:
            try:
                n = await licensing.refresh_subscriptions()
                soon = await run_in_threadpool(licensing.expiring)
                ok, msg = True, (f"Connected. {n} subscription(s) read"
                                 + (f", {len(soon)} ending within {config.LICENSE_EXPIRY_WARN_DAYS} days" if soon else "")
                                 + ".")
            except Exception as e:  # noqa: BLE001
                msg = f"Failed: {str(e)[:200]}"
    elif target == "anthropic":
        import anthropic

        if not config.ANTHROPIC_API_KEY:
            msg = "Enter the Anthropic API key first"
        else:
            client = anthropic.AsyncAnthropic(api_key=config.ANTHROPIC_API_KEY, timeout=20.0, max_retries=1)
            try:
                m = await client.models.retrieve(config.AGENT_MODEL)
                ok, msg = True, f"Key works. Model available: {m.display_name} ({m.id})"
            except anthropic.AuthenticationError:
                msg = "Key rejected by Anthropic (authentication error)"
            except anthropic.NotFoundError:
                msg = f"Key works, but model {config.AGENT_MODEL} is not available to it"
            except anthropic.APIConnectionError:
                msg = "Cannot reach api.anthropic.com from this server"
            except anthropic.APIStatusError as e:
                msg = f"Anthropic API error {e.status_code}"
            finally:
                await client.close()
    request.session["test_result"] = {"target": target, "ok": ok, "msg": msg}
    anchor = {"anthropic": "agent", "greenlake": "central"}.get(target, target)
    return RedirectResponse(f"/settings#{anchor}", status_code=303)


# ---------------------------------------------------------------------------
# Events + webhook log
# ---------------------------------------------------------------------------

@app.get("/events", response_class=HTMLResponse)
async def events_page(request: Request, site: str = "", q: str = "", page: int = 1):
    require_login(request)
    f = {"site": site, "q": q}
    where, params = _where(f, {"site": "site"}, ["name", "description", "source", "category"])
    page = max(page, 1)
    rows = db.query(f"SELECT * FROM events{where} ORDER BY time_at DESC LIMIT ? OFFSET ?",
                    params + [PAGE_SIZE, (page - 1) * PAGE_SIZE])
    total = db.one(f"SELECT COUNT(*) n FROM events{where}", params)["n"]
    sites = [r["site"] for r in db.query("SELECT DISTINCT site FROM events WHERE site IS NOT NULL ORDER BY site")]
    return render(request, "events.html", rows=rows, total=total, page=page, page_size=PAGE_SIZE, f=f, sites=sites,
                  poll_on=config.POLL_ENABLED and config.central_configured())


@app.get("/webhooks", response_class=HTMLResponse)
async def webhooks_page(request: Request):
    require_login(request)
    rows = db.query("SELECT * FROM webhook_log ORDER BY id DESC LIMIT 50")
    url = f"{config.PUBLIC_BASE_URL or '<PUBLIC_BASE_URL>'}/webhook/central/<WEBHOOK_PATH_TOKEN>"
    return render(request, "webhooks.html", rows=rows, webhook_url=url, hmac_mode=config.WEBHOOK_HMAC_MODE)


# ---------------------------------------------------------------------------
# Notifications: recipients, rules, WhatsApp QR, test
# ---------------------------------------------------------------------------

NOTIFY_WINDOWS = [("0", "Send right away (merge only what arrives together)"), ("5", "Every 5 minutes"),
                  ("10", "Every 10 minutes"), ("15", "Every 15 minutes"), ("30", "Every 30 minutes"),
                  ("60", "Every hour")]


@app.get("/notifications", response_class=HTMLResponse)
async def notifications_page(request: Request):
    require_login(request)
    return render(
        request, "notifications.html",
        recipients=db.query("SELECT * FROM recipients ORDER BY channel, label"),
        settings={k: db.get_setting(k) for k in ("auto_notify", "min_severity", "notify_cleared", "name_filter",
                                                 "site_filter", "notify_window_minutes", "notify_critical_instant")},
        windows=NOTIFY_WINDOWS,
        severities=SEVERITIES,
        ready={c: notify.channel_ready(c) for c in notify.CHANNELS},
        wa_template=config.WA_CLOUD_TEMPLATE,
        logs=db.query("SELECT * FROM notify_log ORDER BY id DESC LIMIT 30"),
    )


@app.post("/notifications/rules")
async def save_rules(request: Request, csrf: str = Form(""), auto_notify: str = Form("0"),
                     min_severity: str = Form("Major"), notify_cleared: str = Form("0"),
                     name_filter: str = Form(""), site_filter: str = Form(""),
                     notify_window_minutes: str = Form("5"), notify_critical_instant: str = Form("0")):
    require_login(request)
    check_csrf(request, csrf)
    db.set_setting("auto_notify", "1" if auto_notify == "1" else "0")
    db.set_setting("min_severity", min_severity if min_severity in SEVERITIES else "Major")
    db.set_setting("notify_cleared", "1" if notify_cleared == "1" else "0")
    db.set_setting("name_filter", name_filter.strip())
    db.set_setting("site_filter", site_filter.strip())
    if notify_window_minutes in dict(NOTIFY_WINDOWS):
        db.set_setting("notify_window_minutes", notify_window_minutes)
    db.set_setting("notify_critical_instant", "1" if notify_critical_instant == "1" else "0")
    flash(request, "Notification rules saved")
    return RedirectResponse("/notifications", status_code=303)


@app.post("/notifications/recipients")
async def add_recipient(request: Request, csrf: str = Form(""), channel: str = Form(...),
                        target: str = Form(...), label: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    target = target.strip()
    if channel not in notify.CHANNELS or not target:
        flash(request, "Invalid channel / target", "err")
        return RedirectResponse("/notifications", status_code=303)
    if channel.startswith("wa_"):
        target = notify.normalize_phone(target)
        if not 8 <= len(target) <= 15:
            flash(request, "Invalid WhatsApp number", "err")
            return RedirectResponse("/notifications", status_code=303)
    db.execute("INSERT OR IGNORE INTO recipients(channel, target, label) VALUES (?,?,?)",
               (channel, target, label.strip() or target))
    flash(request, f"Recipient {target} added")
    return RedirectResponse("/notifications", status_code=303)


@app.post("/notifications/recipients/{rid}/toggle")
async def toggle_recipient(request: Request, rid: int, csrf: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    db.execute("UPDATE recipients SET enabled = 1 - enabled WHERE id = ?", (rid,))
    return RedirectResponse("/notifications", status_code=303)


@app.post("/notifications/recipients/{rid}/delete")
async def delete_recipient(request: Request, rid: int, csrf: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    db.execute("DELETE FROM recipients WHERE id = ?", (rid,))
    flash(request, "Recipient deleted")
    return RedirectResponse("/notifications", status_code=303)


@app.post("/notifications/test")
async def test_notify(request: Request, csrf: str = Form(""), channel: str = Form(...), target: str = Form(...)):
    require_login(request)
    check_csrf(request, csrf)
    ok, detail = await run_in_threadpool(
        notify.send, channel, target, "✅ Test notification from Central Hub. If you received this, the channel is ready.")
    flash(request, "Test sent" if ok else f"Test failed: {detail}", "ok" if ok else "err")
    return RedirectResponse("/notifications", status_code=303)


@app.get("/notifications/telegram-chats")
async def telegram_chats(request: Request):
    require_login(request)
    try:
        return {"chats": await run_in_threadpool(notify.telegram_updates)}
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"error": str(e)}, status_code=502)


@app.get("/notifications/wa/status")
async def wa_status(request: Request):
    require_login(request)
    return await run_in_threadpool(notify.gateway_call, "GET", "/status")


@app.post("/notifications/wa/logout")
async def wa_logout(request: Request, csrf: str = Form("")):
    require_login(request)
    check_csrf(request, csrf)
    res = await run_in_threadpool(notify.gateway_call, "POST", "/logout")
    flash(request, "WhatsApp logout: " + str(res.get("state", res)))
    return RedirectResponse("/notifications", status_code=303)
