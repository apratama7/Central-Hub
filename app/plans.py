"""Phase 2a.2: remediation plans (plan -> human approval -> apply), same model as the MCP write mode.

A plan is built from a request {action, profile_type, name, body, scope, device_function} against the
CURRENT config in Central, stored with its steps, diff and rollback, and expires after PLAN_TTL_MINUTES.
Nothing is written until an admin approves it in the dashboard and PLANS_WRITE_ENABLED is on.
Steps run in order; when one fails, the steps already done are rolled back where possible.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from . import central, config, db

log = logging.getLogger("central-hub.plans")
FMT = "%Y-%m-%dT%H:%M:%SZ"
CONFIG_PREFIX = "network-config/v1alpha1"
PROFILE_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
NAME_RE = re.compile(r"^[A-Za-z0-9 _.\-]{1,64}$")
SECRET_KEY_RE = re.compile(r"pass|psk|secret|shared-key|private-key|^key$", re.I)
DEVICE_FUNCTIONS = ("CAMPUS_AP", "ACCESS_SWITCH", "AGGREGATION_SWITCH", "CORE_SWITCH", "BRANCH_GW",
                    "MOBILITY_GW", "VPNC", "MICROBRANCH_AP", "BRIDGE", "SERVICE_PERSONA")
# What the agent may propose: small, reversible changes to these profile types. No create/delete.
AGENT_ACTIONS = ("update", "assign", "unassign")
AGENT_PROFILE_TYPES = ("wlan-ssids", "roles", "policies", "policy-groups", "layer2-vlan", "aliases",
                       "net-services", "server-groups", "auth-servers")


class PlanError(Exception):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def redact(obj: Any, key: str = "") -> Any:
    if isinstance(obj, dict):
        return {k: redact(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, key) for v in obj]
    if key and SECRET_KEY_RE.search(key) and isinstance(obj, str) and obj and key not in ("passphrase-format",
                                                                                         "password-policy"):
        return f"<redacted, {len(obj)} chars>"
    return obj


def has_secret(obj: Any, key: str = "") -> bool:
    if isinstance(obj, dict):
        return any(has_secret(v, k) for k, v in obj.items())
    if isinstance(obj, list):
        return any(has_secret(v, key) for v in obj)
    return bool(key and SECRET_KEY_RE.search(key) and key not in ("passphrase-format", "password-policy"))


def _q(s: Any) -> str:
    return quote(str(s), safe="")


def profile_path(profile_type: str, name: str | None = None) -> str:
    if not PROFILE_TYPE_RE.match(profile_type or ""):
        raise PlanError(f"invalid profile_type {profile_type!r}")
    path = f"{CONFIG_PREFIX}/{profile_type}"
    if name is not None:
        if not NAME_RE.match(name):
            raise PlanError(f"invalid profile name {name!r} (letters, digits, space, _ . -, max 64)")
        path += "/" + _q(name)
    return path


def diff(old: Any, new: Any, path: str = "") -> list[str]:
    out: list[str] = []
    if isinstance(old, dict) and isinstance(new, dict):
        for k in sorted(set(old) | set(new)):
            if k == "uuid" or k not in new:
                continue
            p = f"{path}.{k}" if path else k
            if k not in old:
                out.append(f"+ {p} = {json.dumps(redact(new[k], k), ensure_ascii=False)}")
            elif old[k] != new[k]:
                if isinstance(old[k], dict) and isinstance(new[k], dict):
                    out += diff(old[k], new[k], p)
                else:
                    out.append(f"~ {p}: {json.dumps(redact(old[k], k), ensure_ascii=False)} -> "
                               f"{json.dumps(redact(new[k], k), ensure_ascii=False)}")
    return out


def _step(action: str, desc: str, method: str, path: str, *, body: Any = None, params: dict | None = None,
          rollback: dict | None = None) -> dict:
    return {"action": action, "description": desc, "method": method, "path": path, "body": body,
            "params": params or {}, "rollback": rollback}


async def get_profile(c: central.CentralClient, profile_type: str, name: str) -> dict | None:
    try:
        data = await c.get(profile_path(profile_type, name))
        return data or None  # Central answers 200 {} for a profile that does not exist
    except central.CentralError as e:
        s = str(e).lower()
        if " 404" in s or "not found" in s or "not exist" in s:
            return None
        raise


async def assignments(c: central.CentralClient) -> list[dict]:
    return (await c.get(f"{CONFIG_PREFIX}/config-assignments")).get("config-assignment", [])


async def _scope_list(c: central.CentralClient, path: str) -> list[dict]:
    items, offset = [], 0
    for _ in range(10):
        body = await c.get(path, {"limit": 100, "offset": offset})
        batch = body.get("items") or []
        items += batch
        offset += len(batch)
        if not batch or offset >= int(body.get("total") or 0):
            break
    return items


async def resolve_scope(c: central.CentralClient, scope: str) -> dict:
    s = (scope or "").strip()
    if not s:
        raise PlanError("scope is required: 'global', a site name, a device group name or a scope id")
    glob = {a["scope-id"] for a in await assignments(c) if a.get("scope-type") == "GLOBAL"}
    cands = [{"id": g, "name": "Global", "type": "GLOBAL"} for g in glob]
    if s.lower() == "global":
        if not cands:
            raise PlanError("GLOBAL scope id unknown (nothing assigned to global yet); use the scope id")
        return cands[0]
    cands += [{"id": x.get("scopeId") or x.get("id"), "name": x.get("scopeName"), "type": "SITE"}
              for x in await _scope_list(c, "network-config/v1/sites")]
    cands += [{"id": x.get("scopeId") or x.get("id"), "name": x.get("scopeName"), "type": "DEVICE_COLLECTION"}
              for x in await _scope_list(c, "network-config/v1/device-groups")]
    for item in cands:
        if s == str(item["id"]) or s.lower() == str(item["name"] or "").lower():
            return item
    raise PlanError(f"scope '{s}' not found")


def _assignment_step(op: str, scope: dict, device_function: str, profile_type: str, name: str) -> dict:
    body = {"config-assignment": [{"scope-id": str(scope["id"]), "device-function": device_function,
                                   "profile-type": profile_type, "profile-instance": str(name)}]}
    desc = (f"{'Assign' if op == 'assign' else 'Unassign'} {profile_type}/{name} "
            f"{'to' if op == 'assign' else 'from'} {scope['type']} '{scope['name']}' ({device_function})")
    # Unassign = DELETE .../config-assignments/{scope}/{function}/{type}/{instance} WITHOUT a body.
    unassign = f"{CONFIG_PREFIX}/config-assignments/" + "/".join(
        _q(x) for x in (scope["id"], device_function, profile_type, name) if str(x) != "")
    if op == "assign":
        return _step(op, desc, "POST", f"{CONFIG_PREFIX}/config-assignments", body=body,
                     rollback={"method": "DELETE", "path": unassign, "body": None, "params": {}})
    return _step(op, desc, "DELETE", unassign,
                 rollback={"method": "POST", "path": f"{CONFIG_PREFIX}/config-assignments", "body": body, "params": {}})


def _has_list(body: dict) -> bool:
    return any(isinstance(v, list) or (isinstance(v, dict) and _has_list(v)) for v in body.values())


async def build(c: central.CentralClient, req: dict, source: str) -> dict:
    """Validate a request against the current config and return {title, steps, notes}. Writes nothing."""
    action = req.get("action")
    ptype, name = (req.get("profile_type") or "").strip(), (req.get("name") or "").strip()
    body, scope = req.get("body"), (req.get("scope") or "").strip()
    func = (req.get("device_function") or "CAMPUS_AP").strip()
    if action not in ("create", "update", "delete", "assign", "unassign"):
        raise PlanError(f"unknown action {action!r}")
    if func not in DEVICE_FUNCTIONS:
        raise PlanError(f"device_function must be one of {', '.join(DEVICE_FUNCTIONS)}")
    if body is not None and not isinstance(body, dict):
        raise PlanError("body must be a JSON object")
    if source == "agent":
        if action not in AGENT_ACTIONS:
            raise PlanError(f"the agent may only propose {', '.join(AGENT_ACTIONS)}")
        if ptype not in AGENT_PROFILE_TYPES:
            raise PlanError(f"the agent may not change profile type {ptype!r}")
        if body and has_secret(body):
            raise PlanError("plans proposed by the agent may not set passphrases or secrets")
    path = profile_path(ptype, name)
    steps: list[dict] = []
    notes: list[str] = []

    if ptype == "policy-groups":
        # Single-instance profile: one global ordered list; change one entry, the others stay as they are.
        if action not in ("create", "update", "delete"):
            raise PlanError("policy-groups is assigned once at Global; assign the 'policies' profile instead")
        current = await get_profile(c, ptype, name)
        group = profile_path(ptype)
        pos = (body or {}).get("position")
        if action == "create":
            if current is not None:
                raise PlanError(f"'{name}' is already in the policy group (position {current.get('position')})")
            if await get_profile(c, "policies", name) is None:
                raise PlanError(f"policies/{name} does not exist")
            if not isinstance(pos, int) or not 1 <= pos <= 2000:
                raise PlanError("body.position (1-2000) is required; lower runs first, sys_allow_all is 1999")
            steps.append(_step("create", f"Add '{name}' to the policy group at position {pos}", "PATCH", group,
                               body={"policy-group": {"policy-group-list": [{"name": name, "position": pos}]}},
                               rollback={"method": "DELETE", "path": path, "params": {}, "body": None}))
        elif action == "update":
            if current is None or not isinstance(pos, int) or pos == current.get("position"):
                raise PlanError("entry must exist and body.position must differ from the current one")
            s = _step("update", f"Move '{name}' in the policy group to position {pos}", "PATCH", group,
                      body={"policy-group": {"policy-group-list": [{"name": name, "position": pos}]}},
                      rollback={"method": "PATCH", "path": group, "params": {}, "body": {"policy-group": {
                          "policy-group-list": [{"name": name, "position": current.get("position")}]}}})
            s["diff"] = [f"~ position: {current.get('position')} -> {pos}"]
            steps.append(s)
        else:
            if current is None or name.startswith("sys_"):
                raise PlanError("entry not found, or a system entry")
            steps.append(_step("delete", f"Remove '{name}' from the policy group", "DELETE", path,
                               rollback={"method": "PATCH", "path": group, "params": {},
                                         "body": {"policy-group": {"policy-group-list": [dict(current)]}}}))
        notes.append("The policy group is one GLOBAL list for every device; only this entry is sent.")
        return {"title": f"{action} {ptype}/{name}", "steps": steps, "notes": notes}

    if action in ("create", "update", "delete"):
        current = await get_profile(c, ptype, name)
        if action == "create":
            if current is not None:
                raise PlanError(f"{ptype}/{name} already exists; use update")
            if not body:
                raise PlanError("body is required for create")
            steps.append(_step("create", f"Create {ptype}/{name}", "POST", path, body=body,
                               rollback={"method": "DELETE", "path": path, "params": {}, "body": None}))
            if scope:
                steps.append(_assignment_step("assign", await resolve_scope(c, scope), func, ptype, name))
        elif action == "update":
            if current is None:
                raise PlanError(f"{ptype}/{name} not found")
            if not body:
                raise PlanError("body (only the fields to change) is required for update")
            d = diff(current, body)
            if not d:
                raise PlanError("no change compared with the current config")
            s = _step("update", f"Update {ptype}/{name} ({len(d)} field(s))", "PATCH", path, body=body,
                      rollback={"method": "PATCH", "path": path, "params": {},
                                "body": {k: current[k] for k in body if k in current}})
            s["diff"] = d
            steps.append(s)
            if _has_list(body):
                notes.append("The body holds a list: Central merges list items by key (e.g. position); fields not "
                             "named in an item keep their old value. Check the profile after applying.")
        else:
            if current is None:
                raise PlanError(f"{ptype}/{name} not found")
            if ptype == "role-gpids" and await get_profile(c, "roles", name) is not None:
                raise PlanError(f"delete roles/{name} first; its gpid goes with it")
            for a in await assignments(c):
                if a.get("profile-type") == ptype and a.get("profile-instance") == name:
                    sc = {"id": a["scope-id"], "name": a.get("scope-name"), "type": a.get("scope-type")}
                    steps.append(_assignment_step("unassign", sc, a["device-function"], ptype, name))
            s = _step("delete", f"Delete {ptype}/{name}", "DELETE", path)
            s["backup"] = current
            steps.append(s)
            notes.append("A delete cannot be rolled back automatically; the old config is kept in the plan result.")
    else:
        sc = await resolve_scope(c, scope)
        exists = any(a.get("profile-type") == ptype and a.get("profile-instance") == name
                     and str(a.get("scope-id")) == str(sc["id"]) and a.get("device-function") == func
                     for a in await assignments(c))
        if action == "assign" and exists:
            raise PlanError("already assigned to that scope")
        if action == "unassign" and not exists:
            raise PlanError("no such assignment at that scope")
        steps.append(_assignment_step(action, sc, func, ptype, name))
    return {"title": f"{action} {ptype}/{name}", "steps": steps, "notes": notes}


# ---------------------------------------------------------------------------
# Storage + lifecycle
# ---------------------------------------------------------------------------

def save(built: dict, req: dict, source: str, finding_id: int | None, reason: str = "") -> str:
    pid = "P-" + secrets.token_hex(3).upper()
    now = _now()
    db.execute(
        "INSERT INTO plans(id, finding_id, source, title, reason, request, steps, notes, status, created_at, expires_at) "
        "VALUES (?,?,?,?,?,?,?,?, 'proposed', ?, ?)",
        (pid, finding_id, source, built["title"], reason[:500], json.dumps(req, ensure_ascii=False),
         json.dumps(built["steps"], ensure_ascii=False), json.dumps(built["notes"], ensure_ascii=False),
         now.strftime(FMT), (now + timedelta(minutes=config.PLAN_TTL_MINUTES)).strftime(FMT)))
    log.info("plan %s proposed by %s: %s", pid, source, built["title"])
    return pid


async def propose(c: central.CentralClient, req: dict, source: str, finding_id: int | None, reason: str = "") -> str:
    return save(await build(c, req, source), req, source, finding_id, reason)


def get(pid: str) -> dict | None:
    return db.one("SELECT * FROM plans WHERE id = ?", (pid,))


def expired(p: dict) -> bool:
    return p["expires_at"] < _now().strftime(FMT)


def view(p: dict) -> dict:
    """Plan for display: steps with diff or redacted body, never secrets."""
    steps = []
    for i, s in enumerate(json.loads(p["steps"])):
        steps.append({"no": i + 1, "action": s["action"], "description": s["description"],
                      "request": f"{s['method']} /{s['path']}", "diff": s.get("diff") or [],
                      "body": json.dumps(redact(s["body"]), indent=2, ensure_ascii=False)
                      if s.get("body") is not None and not s.get("diff") else "",
                      "rollback": bool(s.get("rollback"))})
    return {**p, "steps_view": steps, "notes_list": json.loads(p["notes"] or "[]"),
            "result_view": json.loads(p["result"] or "{}"), "is_expired": expired(p)}


def reject(pid: str, user: str) -> None:
    db.execute("UPDATE plans SET status = 'rejected', decided_by = ?, decided_at = ? WHERE id = ? AND status = 'proposed'",
               (user, _now().strftime(FMT), pid))


async def rebuild(c: central.CentralClient, pid: str, user: str) -> str:
    p = get(pid)
    if not p or p["status"] not in ("proposed", "failed"):
        raise PlanError("only a proposed or failed plan can be rebuilt")
    new = await propose(c, json.loads(p["request"]), p["source"], p["finding_id"], p["reason"] or "")
    db.execute("UPDATE plans SET status = 'superseded', superseded_by = ?, decided_by = ?, decided_at = ? WHERE id = ?",
               (new, user, _now().strftime(FMT), pid))
    return new


async def apply(c: central.CentralClient, pid: str, user: str) -> dict:
    """Run an approved plan. Raises PlanError when it may not run; returns the result otherwise."""
    if not config.PLANS_WRITE_ENABLED:
        raise PlanError("Applying plans is disabled (Settings -> Proactive troubleshooting -> Allow applying plans)")
    p = get(pid)
    if not p:
        raise PlanError("plan not found")
    if p["status"] != "proposed":
        raise PlanError(f"plan is {p['status']}, not proposed")
    if expired(p):
        raise PlanError(f"plan expired ({config.PLAN_TTL_MINUTES} min); rebuild it against the current config first")
    # claim it atomically so a double click cannot apply twice
    with db._lock:  # noqa: SLF001
        cur = db.conn().execute("UPDATE plans SET status = 'applying', decided_by = ?, decided_at = ? "
                                "WHERE id = ? AND status = 'proposed'", (user, _now().strftime(FMT), pid))
        db.conn().commit()
        if cur.rowcount != 1:
            raise PlanError("plan is already being applied")
    steps = json.loads(p["steps"])
    done: list[dict] = []
    results: list[dict] = []
    rolled: list[dict] = []
    status = "applied"
    for i, s in enumerate(steps):
        try:
            resp = await c.request(s["method"], s["path"], s.get("params"), s.get("body"))
            done.append(s)
            results.append({"no": i + 1, "step": s["description"], "status": "OK",
                            "response": redact(resp) if resp else None})
        except central.CentralError as e:
            status = "failed"
            results.append({"no": i + 1, "step": s["description"], "status": "FAILED", "error": str(e)[:600]})
            for prev in reversed(done):
                rb = prev.get("rollback")
                if not rb:
                    rolled.append({"step": prev["description"], "rollback": "not available, check manually"})
                    continue
                try:
                    await c.request(rb["method"], rb["path"], rb.get("params"), rb.get("body"))
                    rolled.append({"step": prev["description"], "rollback": "OK"})
                except central.CentralError as re_:
                    rolled.append({"step": prev["description"], "rollback": f"FAILED: {str(re_)[:300]}"})
            break
    backup = next((s.get("backup") for s in steps if s.get("backup")), None)
    result = {"results": results, "rollback": rolled, "backup": redact(backup) if backup else None}
    db.execute("UPDATE plans SET status = ?, result = ? WHERE id = ?",
               (status, json.dumps(result, ensure_ascii=False, default=str), pid))
    db.execute("INSERT INTO config_audit(changed_at, user, fields) VALUES (?, ?, ?)",
               (_now().strftime(FMT), user, f"plan {pid} {status}: {p['title']}"))
    log.info("plan %s %s by %s", pid, status, user)
    return {"status": status, **result}
