"""iDRAC Hub — one web UI for many Dell iDRACs."""
import asyncio
import base64
import json
import os
import re
import secrets
import shlex
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import consolecheck, db, devices, vendors, discovery, firmware, inventory, ipmi, kvmproxy, legacyweb, net, poller, ssh, updates, vnccheck
from . import auth, crypto
from .crypto import decrypt, encrypt
from .redfish import RedfishClient, RedfishError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(ROOT, "static")
NOVNC = os.environ.get("NOVNC_DIR", os.path.join(ROOT, "vendor", "novnc"))


@asynccontextmanager
async def lifespan(app):
    loop = asyncio.get_running_loop()

    def _quiet(lp, ctx):   # Windows logs a traceback every time a browser drops a connection - harmless
        if isinstance(ctx.get("exception"), (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        lp.default_exception_handler(ctx)
    loop.set_exception_handler(_quiet)
    auth.migrate_legacy()
    task = asyncio.create_task(poller.loop())
    yield
    task.cancel()
    try:
        kvmproxy.save()
    except Exception:
        pass
    for c in list(poller.clients.values()):
        await c.close()


app = FastAPI(title="iDRAC Hub", lifespan=lifespan)


REQUESTS = __import__("collections").deque(maxlen=400)   # every request the hub served, for diagnostics
_QUIET = ("/static/", "/novnc/", "/xterm/", "/api/dashboard", "/api/version", "/api/auth/state")


@app.middleware("http")
async def no_stale_files(request: Request, call_next):
    t0 = time.time()
    try:
        resp = await call_next(request)
    except Exception as e:
        REQUESTS.append(f"{time.strftime('%H:%M:%S')} {request.method} {kvmproxy.redact(str(request.url.path))} -> EXCEPTION {e!r}")
        raise
    p = request.url.path
    if not p.startswith(_QUIET) or resp.status_code >= 400:
        q = kvmproxy.redact(request.url.query)[:160]
        why = getattr(request.state, "err", None)
        REQUESTS.append(f"{time.strftime('%H:%M:%S')} {request.method} {p}{'?' + q if q else ''} -> {resp.status_code} "
                        f"{int((time.time() - t0) * 1000)}ms from {request.client.host if request.client else '?'}"
                        + (f"  [{kvmproxy.redact(str(why))[:300]}]" if why else ""))
    # Browsers must re-check the UI files every time (cheap: they get 304 Not Modified when unchanged)
    if request.url.path.startswith(("/static/", "/novnc/")) or request.url.path in ("/",) \
            or request.url.path.startswith("/console/"):
        resp.headers["Cache-Control"] = "no-cache"
    return resp


_CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
        "frame-ancestors 'none'")


@app.middleware("http")
async def security(request: Request, call_next):
    ip = _client_ip(request)
    if not auth.ip_allowed(ip):
        return JSONResponse({"detail": "This address isn't allowed to use the Hub."}, status_code=403)
    # who's asking - set here so every handler (and the threads FastAPI runs them in) inherits it for the audit log
    db.current_ip.set(ip)
    try:
        sess, _ = _session(request) if request.url.path.startswith(("/api/", "/kvm/", "/console/")) else (None, None)
    except Exception:
        sess = None
    db.current_user.set(sess["user"]["username"] if sess else None)
    # Cross-site request forgery: anything that changes state must come from the Hub's own pages
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        src = request.headers.get("origin") or request.headers.get("referer") or ""
        host = request.headers.get("host", "")
        if not src or src.split("://", 1)[-1].split("/", 1)[0] != host:
            return JSONResponse({"detail": "Request blocked: it didn't come from the Hub's own page."}, status_code=403)
    resp = await call_next(request)
    p = request.url.path
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    resp.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    if not p.startswith("/kvm/"):
        resp.headers.setdefault("X-Frame-Options", "DENY")
    if p == "/" or p.startswith(("/console/", "/terminal/")):
        resp.headers["Content-Security-Policy"] = _CSP
    if p.startswith("/api/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


def _page(name):
    with open(os.path.join(STATIC, name), encoding="utf-8") as f:
        html = f.read()
    v = updates.asset_version()
    html = html.replace("/static/app.js", f"/static/app.js?v={v}").replace("/static/style.css", f"/static/style.css?v={v}")
    return HTMLResponse(html, headers={"Cache-Control": "no-cache"})
app.mount("/static", StaticFiles(directory=STATIC), name="static")
app.mount("/xterm", StaticFiles(directory=os.path.join(ROOT, "vendor", "xterm")), name="xterm")
if os.path.isdir(NOVNC):
    app.mount("/novnc", StaticFiles(directory=NOVNC), name="novnc")


# ---------------------------------------------------------------- auth
# Who may do what. Anything not listed: GET = viewer, other methods = operator.
_ADMIN = [("*", "/api/users*"), ("*", "/api/security"), ("PUT", "/api/settings"), ("POST", "/api/update/run"),
          ("POST", "/api/update/auto"), ("POST", "/api/firmware/catalog"), ("POST", "/api/servers"),
          ("PUT", "/api/servers/{sid}"), ("DELETE", "/api/servers/{sid}"), ("POST", "/api/servers/test"),
          ("POST", "/api/diagnose"), ("GET", "/api/log"), ("GET", "/api/audit"), ("GET", "/api/audit/export"),
          ("POST", "/api/servers/{sid}/redfish"), ("GET", "/api/hub"), ("DELETE", "/api/scans/{scan_id}"),
          ("POST", "/api/servers/{sid}/terminal")]
# These also need a fresh password + 2FA confirmation ("sudo mode", 10 minutes)
_SUDO = [("POST", "/api/users*"), ("PUT", "/api/users*"), ("DELETE", "/api/users*"), ("PUT", "/api/security"),
         ("PUT", "/api/settings"), ("POST", "/api/update/run"), ("POST", "/api/servers"), ("PUT", "/api/servers/{sid}"),
         ("DELETE", "/api/servers/{sid}"), ("POST", "/api/servers/{sid}/redfish"), ("POST", "/api/auth/recovery"),
         ("POST", "/api/auth/2fa/reset"), ("POST", "/api/firmware/catalog"), ("POST", "/api/servers/{sid}/terminal")]
# GETs that hand out live access to a server (console tickets, VNC passwords) need operator
_OPERATOR_GET = ("/api/servers/{sid}/kvm-url", "/api/servers/{sid}/console.jnlp", "/api/servers/{sid}/vnc",
                 "/kvm/", "/api/servers/{sid}/kvm-diagnostics")


def _route_path(request):
    r = request.scope.get("route")
    return getattr(r, "path", request.url.path)


def _match(rules, method, path):
    """Exact route templates; a trailing * also matches everything below it."""
    return any((m == "*" or m == method) and
               (path.startswith(p[:-1]) if p.endswith("*") else path == p) for m, p in rules)


def _cookie_name(request):
    return "__Host-hub" if request.url.scheme == "https" else "hub_session"


def _client_ip(conn):
    return conn.client.host if conn.client else "?"


def _session(conn):
    tok = conn.cookies.get("__Host-hub") or conn.cookies.get("hub_session")
    return auth.session_for(tok), tok


def needed_role(method, path):
    if _match(_ADMIN, method, path):
        return "admin"
    if method in ("GET", "HEAD"):
        return "operator" if any(path == p or path.startswith(p) and p.endswith("/") or path.startswith(p + ".")
                                 for p in _OPERATOR_GET) else "viewer"
    return "operator"


def require_auth(request: Request):
    s, _ = _session(request)
    if not s:
        raise HTTPException(401, "Not logged in")
    u = s["user"]
    db.current_user.set(u["username"])
    db.current_ip.set(_client_ip(request))
    request.state.session = s
    path, method = _route_path(request), request.method
    need = needed_role(method, path)
    if auth.RANK[u["role"]] < auth.RANK[need]:
        raise HTTPException(403, f"Your account ({u['role']}) can't do this - it needs {need}.")
    if _match(_SUDO, method, path) and (s["sudo_until"] or 0) < time.time():
        raise HTTPException(403, "Confirm your password and 2FA code to continue.", headers={"X-Hub-Auth": "sudo"})
    return s


def require_sudo(request: Request):
    """For checks made inside a handler (e.g. raw command actions)."""
    s = getattr(request.state, "session", None)
    if not s or (s["sudo_until"] or 0) < time.time():
        raise HTTPException(403, "Confirm your password and 2FA code to continue.", headers={"X-Hub-Auth": "sudo"})


def ws_session(ws, need="operator"):
    """WebSockets skip HTTP middleware: check address, origin, session and role here."""
    ip = _client_ip(ws)
    if not auth.ip_allowed(ip):
        return None
    origin = ws.headers.get("origin")
    if origin and origin.split("://", 1)[-1] != ws.headers.get("host"):
        return None
    s, _ = _session(ws)
    if not s or auth.RANK[s["user"]["role"]] < auth.RANK[need]:
        return None
    db.current_user.set(s["user"]["username"])
    db.current_ip.set(ip)
    return s


def _set_cookie(request, resp, tok):
    resp.set_cookie(_cookie_name(request), tok, httponly=True, samesite="strict", path="/",
                    secure=request.url.scheme == "https")    # session cookie: gone when the browser closes


class LoginIn(BaseModel):
    username: str = ""
    password: str = ""


class StepIn(BaseModel):
    ticket: str
    code: str = ""
    new_password: str = ""


class PasswordIn(BaseModel):
    password: str
    new_password: str | None = None


class SudoIn(BaseModel):
    password: str
    code: str


def _auth_fail(e: "auth.AuthError"):
    raise HTTPException(e.status, str(e), headers={"X-Hub-Auth": e.code})


@app.get("/api/auth/state")
def auth_state(request: Request):
    s, _ = _session(request)
    return {"setup_needed": not auth.any_users(), "logged_in": bool(s),
            "user": auth.public_user(s["user"]) if s else None,
            "sudo_until": s["sudo_until"] if s else 0, "idle_s": auth.idle_s()}


@app.post("/api/auth/setup")
def auth_setup(body: LoginIn, request: Request):
    """First run only: create the first admin, who then enrols 2FA."""
    if auth.any_users():
        raise HTTPException(400, "Already set up")
    try:
        uid = auth.create_user(body.username or "admin", body.password, "admin")
        db.audit(None, "user_created", f"first admin {body.username!r} from {_client_ip(request)}", user=body.username)
        return auth.enrol_start(auth.user_by_id(uid))
    except auth.AuthError as e:
        _auth_fail(e)


@app.post("/api/auth/login")
async def auth_login(body: LoginIn, request: Request):
    try:
        return await asyncio.to_thread(auth.login_password, body.username, body.password, _client_ip(request))
    except auth.AuthError as e:
        _auth_fail(e)


@app.post("/api/auth/change")
async def auth_change_at_login(body: StepIn, request: Request):
    try:
        return await asyncio.to_thread(auth.change_on_login, body.ticket, body.new_password, _client_ip(request))
    except auth.AuthError as e:
        _auth_fail(e)


@app.post("/api/auth/enrol")
async def auth_enrol(body: StepIn, request: Request, resp: Response):
    try:
        u, codes = await asyncio.to_thread(auth.enrol_finish, body.ticket, body.code, _client_ip(request))
    except auth.AuthError as e:
        _auth_fail(e)
    _set_cookie(request, resp, auth.finish_login(u, _client_ip(request), request.headers.get("user-agent")))
    return {"ok": True, "recovery_codes": codes}


@app.post("/api/auth/totp")
async def auth_totp(body: StepIn, request: Request, resp: Response):
    try:
        u = await asyncio.to_thread(auth.login_totp, body.ticket, body.code, _client_ip(request))
    except auth.AuthError as e:
        _auth_fail(e)
    _set_cookie(request, resp, auth.finish_login(u, _client_ip(request), request.headers.get("user-agent")))
    return {"ok": True, "recovery_left": len(json.loads(auth.user_by_id(u["id"])["recovery"] or "[]"))}


@app.post("/api/auth/logout")
def auth_logout(request: Request, resp: Response):
    s, tok = _session(request)
    if s:
        auth.end_session(tok)
        db.audit(None, "logout", s["user"]["username"], user=s["user"]["username"])
    resp.delete_cookie(_cookie_name(request), path="/")
    return {"ok": True}


@app.post("/api/auth/sudo")
async def auth_sudo(body: SudoIn, request: Request, s=Depends(require_auth)):
    try:
        await asyncio.to_thread(auth.sudo, s, body.password, body.code, _client_ip(request))
    except auth.AuthError as e:
        _auth_fail(e)
    return {"ok": True, "sudo_until": time.time() + auth.SUDO_S}


@app.post("/api/auth/password")
async def auth_change(body: PasswordIn, request: Request, s=Depends(require_auth)):
    u = s["user"]
    ok, _ = await asyncio.to_thread(auth.verify_pw, body.password, u["pw_hash"])
    if not ok:
        auth.fail(u["username"], _client_ip(request), "wrong current password (change password)")
        raise HTTPException(401, "Current password is wrong")
    p = auth.password_problem(body.new_password or "", u["username"])
    if p:
        raise HTTPException(400, p)
    db.execute("UPDATE users SET pw_hash=?, pw_changed=?, must_change=0 WHERE id=?",
               (auth.hash_pw(body.new_password), time.time(), u["id"]))
    _, tok = _session(request)
    auth.end_user_sessions(u["id"], keep_token=tok)
    db.audit(None, "password_changed", u["username"])
    return {"ok": True}


@app.get("/api/auth/sessions")
def auth_sessions(request: Request, s=Depends(require_auth)):
    _, tok = _session(request)
    return {"sessions": auth.list_sessions(s["user"]["id"], tok)}


@app.delete("/api/auth/sessions/{short}")
def auth_session_revoke(short: str, s=Depends(require_auth)):
    if not auth.revoke_session(s["user"]["id"], short):
        raise HTTPException(404, "No such session")
    db.audit(None, "session_revoked", s["user"]["username"])
    return {"ok": True}


@app.post("/api/auth/recovery")
def auth_new_recovery(s=Depends(require_auth)):
    codes, hashes = auth.new_recovery_codes()
    db.execute("UPDATE users SET recovery=? WHERE id=?", (json.dumps(hashes), s["user"]["id"]))
    db.audit(None, "recovery_codes_regenerated", s["user"]["username"])
    return {"recovery_codes": codes}


@app.post("/api/auth/2fa/reset")
def auth_2fa_reset(s=Depends(require_auth)):
    """Move 2FA to a new phone: returns a fresh secret; the old one keeps working until the new one is confirmed."""
    return auth.enrol_start(s["user"])


@app.post("/api/auth/2fa/confirm")
async def auth_2fa_confirm(body: StepIn, request: Request, s=Depends(require_auth)):
    try:
        u, codes = await asyncio.to_thread(auth.enrol_finish, body.ticket, body.code, _client_ip(request))
    except auth.AuthError as e:
        _auth_fail(e)
    if u["id"] != s["user"]["id"]:
        raise HTTPException(403, "Not your enrolment")
    _, tok = _session(request)
    auth.end_user_sessions(u["id"], keep_token=tok)
    return {"ok": True, "recovery_codes": codes}


# ---- user management (admin)
class UserIn(BaseModel):
    username: str = ""
    role: str = "viewer"
    password: str | None = None
    disabled: bool | None = None


def _temp_password():
    words = ["amber", "basin", "cedar", "delta", "ember", "fjord", "grove", "harbor", "indigo", "juniper", "kestrel",
             "lumen", "maple", "nimbus", "orbit", "pebble", "quartz", "raven", "summit", "tundra", "umber", "vessel",
             "willow", "xenon", "yarrow", "zephyr"]
    return "-".join(secrets.choice(words) for _ in range(3)) + "-" + str(secrets.randbelow(90) + 10)


@app.get("/api/users", dependencies=[Depends(require_auth)])
def users_list():
    out = []
    for u in db.q("SELECT * FROM users ORDER BY username"):
        pu = auth.public_user(u)
        pu["locked_s"] = auth.locked_for("u:" + u["username"].lower())
        out.append(pu)
    return {"users": out, "roles": list(auth.ROLES)}


@app.post("/api/users", dependencies=[Depends(require_auth)])
def users_add(body: UserIn):
    temp = body.password or _temp_password()
    try:
        uid = auth.create_user(body.username, temp, body.role, must_change=True, check=bool(body.password))
    except auth.AuthError as e:
        _auth_fail(e)
    db.audit(None, "user_created", f"{body.username} ({body.role})")
    return {"ok": True, "id": uid, "temp_password": None if body.password else temp}


@app.put("/api/users/{uid}", dependencies=[Depends(require_auth)])
def users_edit(uid: int, body: UserIn, request: Request):
    u = auth.user_by_id(uid) or (_ for _ in ()).throw(HTTPException(404, "No such user"))
    me = request.state.session["user"]
    if body.role and body.role != u["role"]:
        if body.role not in auth.ROLES:
            raise HTTPException(400, "Unknown role")
        if u["role"] == "admin" and not auth.admins_left(excluding=uid):
            raise HTTPException(400, "There must always be at least one admin.")
        db.execute("UPDATE users SET role=? WHERE id=?", (body.role, uid))
        auth.end_user_sessions(uid, keep_token=None if uid != me["id"] else _session(request)[1])
        db.audit(None, "user_role", f"{u['username']}: {u['role']} -> {body.role}")
    if body.disabled is not None and bool(body.disabled) != bool(u["disabled"]):
        if body.disabled and uid == me["id"]:
            raise HTTPException(400, "You can't disable your own account.")
        if body.disabled and u["role"] == "admin" and not auth.admins_left(excluding=uid):
            raise HTTPException(400, "There must always be at least one admin.")
        db.execute("UPDATE users SET disabled=? WHERE id=?", (1 if body.disabled else 0, uid))
        if body.disabled:
            auth.end_user_sessions(uid)
        db.audit(None, "user_disabled" if body.disabled else "user_enabled", u["username"])
    return {"ok": True}


@app.post("/api/users/{uid}/reset", dependencies=[Depends(require_auth)])
def users_reset(uid: int, request: Request):
    """New temporary password + 2FA re-enrolment at next sign-in; signs the user out everywhere."""
    u = auth.user_by_id(uid) or (_ for _ in ()).throw(HTTPException(404, "No such user"))
    if uid == request.state.session["user"]["id"]:
        raise HTTPException(400, "Use 'My account' to change your own password or 2FA.")
    temp = _temp_password()
    db.execute("UPDATE users SET pw_hash=?, must_change=1, totp_on=0, totp_enc='', recovery='[]', pw_changed=? WHERE id=?",
               (auth.hash_pw(temp), time.time(), uid))
    auth.end_user_sessions(uid)
    auth.clear_fail("u:" + u["username"].lower())
    db.audit(None, "user_reset", f"{u['username']}: new temporary password, 2FA re-enrolment")
    return {"ok": True, "temp_password": temp}


@app.post("/api/users/{uid}/unlock", dependencies=[Depends(require_auth)])
def users_unlock(uid: int):
    u = auth.user_by_id(uid) or (_ for _ in ()).throw(HTTPException(404, "No such user"))
    auth.clear_fail("u:" + u["username"].lower())
    db.audit(None, "user_unlocked", u["username"])
    return {"ok": True}


@app.delete("/api/users/{uid}", dependencies=[Depends(require_auth)])
def users_delete(uid: int, request: Request):
    u = auth.user_by_id(uid) or (_ for _ in ()).throw(HTTPException(404, "No such user"))
    if uid == request.state.session["user"]["id"]:
        raise HTTPException(400, "You can't delete your own account.")
    if u["role"] == "admin" and not auth.admins_left(excluding=uid):
        raise HTTPException(400, "There must always be at least one admin.")
    auth.end_user_sessions(uid)
    db.execute("DELETE FROM users WHERE id=?", (uid,))
    db.audit(None, "user_deleted", u["username"])
    return {"ok": True}


# ---- security settings (admin)
class SecurityIn(BaseModel):
    idle_min: int | None = None
    absolute_h: int | None = None
    allow: list[str] | None = None


@app.get("/api/security", dependencies=[Depends(require_auth)])
def security_get(request: Request):
    return {"idle_min": auth.idle_s() // 60, "absolute_h": auth.absolute_s() // 3600,
            "allow": json.loads(db.get_setting("sec:allow") or "[]"), "your_ip": _client_ip(request),
            "key_protection": "DPAPI (machine-bound)" if os.path.exists(crypto.DPAPI_PATH) else
            ("environment variable" if os.environ.get("IDRAC_HUB_KEY") else "key file (owner-only permissions)")}


@app.put("/api/security", dependencies=[Depends(require_auth)])
def security_put(body: SecurityIn, request: Request):
    import ipaddress
    if body.idle_min is not None:
        if not 5 <= body.idle_min <= 480:
            raise HTTPException(400, "Idle timeout: 5-480 minutes")
        db.set_setting("sec:idle_s", body.idle_min * 60)
    if body.absolute_h is not None:
        if not 1 <= body.absolute_h <= 72:
            raise HTTPException(400, "Maximum session length: 1-72 hours")
        db.set_setting("sec:absolute_s", body.absolute_h * 3600)
    if body.allow is not None:
        nets = []
        for n in body.allow:
            n = n.strip()
            if not n:
                continue
            try:
                nets.append(str(ipaddress.ip_network(n, strict=False)))
            except ValueError:
                raise HTTPException(400, f"Not a valid address or range: {n}")
        me = _client_ip(request)
        try:
            mine = ipaddress.ip_address(me)
            if nets and not mine.is_loopback and not any(mine in ipaddress.ip_network(n) for n in nets):
                raise HTTPException(400, f"That list doesn't include your own address ({me}) - you'd lock yourself out.")
        except ValueError:
            pass
        db.set_setting("sec:allow", json.dumps(nets))
    db.audit(None, "security_settings", body.model_dump_json(exclude_none=True))
    return security_get(request)


# ---------------------------------------------------------------- servers
class ServerIn(BaseModel):
    name: str = ""
    host: str
    port: int = 443
    username: str = "root"
    password: str | None = None   # omit on edit to keep existing
    group_name: str = ""
    notes: str = ""
    ssh_port: int = 22
    vnc_port: int = 5901
    protocol: str = "auto"      # auto | redfish | ipmi
    ipmi_port: int = 623
    kind: str = "bmc"           # bmc | amt | switch | router | unifi
    settings: dict = {}         # per-kind options; SNMP secrets are split out and encrypted


def _check_server_in(body):
    import ipaddress
    h = body.host.strip()
    if not h or len(h) > 253 or any(ch in h for ch in " /\\@?#<>\"'"):
        raise HTTPException(400, "Enter an IP address or host name")
    try:
        ipaddress.ip_address(h)
    except ValueError:
        if not all(part and len(part) < 64 and part.replace("-", "").isalnum() for part in h.split(".")):
            raise HTTPException(400, "Enter an IP address or host name")
    for name, v in (("port", body.port), ("SSH port", body.ssh_port), ("VNC port", body.vnc_port), ("IPMI port", body.ipmi_port)):
        if not 1 <= int(v) <= 65535:
            raise HTTPException(400, f"Bad {name}")
    if body.protocol not in ("auto", "redfish", "ipmi"):
        raise HTTPException(400, "Protocol must be auto, redfish or ipmi")
    if body.kind not in devices.KINDS:
        raise HTTPException(400, "Unknown device type")
    allowed = {"snmp_version", "snmp_port", "snmp_user", "snmp_auth_proto", "snmp_priv_proto", "term", "term_port",
               "unifi_site", "amt_tls", "amt_port", *devices.SECRET_KEYS}
    bad = set(body.settings) - allowed
    if bad:
        raise HTTPException(400, f"Unknown settings: {', '.join(sorted(bad))}")
    for k, v in body.settings.items():
        if isinstance(v, str) and (len(v) > 200 or not v.isprintable()):
            raise HTTPException(400, f"Bad value for {k}")
    if str(body.settings.get("snmp_version") or "2c") not in ("1", "2c", "3"):
        raise HTTPException(400, "SNMP version must be 1, 2c or 3")
    body.host = h


def public(row):
    out = _public(row)
    out["kind"] = devices.kind(row)
    out["settings"] = devices.public_settings(row)
    return out


def _public(row):
    return {k: v for k, v in row.items() if not k.endswith("_enc")} | {
        "fan_policy": json.loads(row.get("fan_policy") or "{}"),
        "has_vnc_password": bool(row.get("vnc_password_enc")),
    }


def get_row(sid):
    row = poller.server_row(sid)
    if not row:
        raise HTTPException(404, "No such server")
    return row


@app.post("/api/servers/test", dependencies=[Depends(require_auth)])
async def test_server(body: ServerIn):
    pw = body.password
    _check_server_in(body)
    if body.kind != "bmc":
        row = {"id": -1, "host": body.host, "port": body.port, "username": body.username,
               "password_enc": encrypt(pw or ""), "kind": body.kind, "ssh_port": body.ssh_port}
        row["settings"], row["secrets_enc"] = devices.split(body.settings)
        try:
            d = await poller.device_summary(row)
        except Exception as e:
            return {"ok": False, "error": str(e) or e.__class__.__name__,
                    "steps": await net.diagnose(body.host, body.port, body.username, pw or "", body.ssh_port)
                    if body.kind == "unifi" else []}
        finally:
            from . import netdev, unifi
            netdev.counters.pop(-1, None)
            c = unifi._clients.pop(-1, None)
            if c:
                await c[1].close()
        return {"ok": True, "protocol": d.get("protocol"), "model": d.get("model"), "vendor_name": devices.KINDS[body.kind],
                "bmc": d.get("bmc_name") or d.get("sys_name") or "", "bmc_fw": d.get("bmc_fw") or "",
                "service_tag": d.get("service_tag") or d.get("location") or "", "power": d.get("power_state"),
                "note": (f"{d.get('ports_up')}/{d.get('ports_total')} ports up" if d.get("ports_total") is not None else
                         f"{d.get('online')}/{d.get('total')} UniFi devices online" if d.get("total") is not None else None)}
    if pw is None:
        raise HTTPException(400, "Password required")
    rf_err = None
    if body.protocol != "ipmi":
        c = RedfishClient(body.host, body.username, pw, body.port)
        try:
            await c.ids()
            s = await c.get(c.system_uri)
            v, bmc, fw = await c.detect(system=s)
            return {"ok": True, "protocol": "redfish", "model": s.get("Model"), "service_tag": s.get("SKU") or s.get("SerialNumber"),
                    "power": s.get("PowerState"), "vendor": v, "vendor_name": vendors.info(v)["name"], "bmc": bmc, "bmc_fw": fw}
        except Exception as e:
            rf_err = str(e) if isinstance(e, RedfishError) else net.describe(e)
        finally:
            await c.close()
    if body.protocol != "redfish":
        try:
            d = await ipmi.summary(body.host, body.username, pw, body.ipmi_port)
            return {"ok": True, "protocol": "ipmi", "model": d.get("model"), "service_tag": d.get("serial"),
                    "power": d.get("power_state"), "vendor": d["vendor"], "vendor_name": vendors.info(d["vendor"])["name"],
                    "bmc": d["bmc_name"], "bmc_fw": d.get("bmc_fw"),
                    "note": f"No Redfish ({rf_err}) - will use IPMI" if rf_err else None}
        except Exception as e:
            ipmi_err = str(e)
    else:
        ipmi_err = None
    steps = await net.diagnose(body.host, body.port, body.username, pw, body.ssh_port)
    return {"ok": False, "error": " / ".join(x for x in (f"Redfish: {rf_err}" if rf_err else "",
                                                        f"IPMI: {ipmi_err}" if ipmi_err else "") if x), "steps": steps}


class DiagIn(BaseModel):
    host: str
    port: int = 443
    username: str | None = None
    password: str | None = None
    server_id: int | None = None


@app.post("/api/diagnose", dependencies=[Depends(require_auth)])
async def diagnose(body: DiagIn):
    host, port, user, pw, sshp = body.host, body.port, body.username, body.password, 22
    if body.server_id:
        row = get_row(body.server_id)
        host, port, sshp = row["host"], row["port"], row["ssh_port"]
        user, pw = row["username"], decrypt(row["password_enc"])
    return {"steps": await net.diagnose(host, port, user, pw, sshp), "hub": net.hub_info()}


@app.get("/api/hub", dependencies=[Depends(require_auth)])
async def hub():
    return net.hub_info()


@app.get("/api/log", dependencies=[Depends(require_auth)])
def hub_log(lines: int = 200):
    path = os.environ.get("IDRAC_HUB_LOG") or os.path.join(db.DATA_DIR, "hub.log")
    if not os.path.exists(path):
        return {"text": "(no log file - the hub is running in a console window, so output goes there)"}
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - 200_000))
        text = f.read().decode(errors="replace")
    return {"text": "\n".join(text.splitlines()[-lines:])}


@app.get("/api/servers", dependencies=[Depends(require_auth)])
def list_servers():
    return [public(r) for r in db.q("SELECT * FROM servers ORDER BY group_name, name")]


@app.post("/api/servers", dependencies=[Depends(require_auth)])
def add_server(body: ServerIn):
    if not body.password and body.kind not in ("switch", "router"):
        raise HTTPException(400, "Password required")
    _check_server_in(body)
    if db.q("SELECT id FROM servers WHERE host=? AND port=?", (body.host, body.port), one=True):
        raise HTTPException(409, f"{body.host} is already saved")
    sid = db.execute(
        "INSERT INTO servers(name,host,port,username,password_enc,group_name,notes,ssh_port,vnc_port,protocol,ipmi_port,"
        "kind,settings,secrets_enc,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (body.name or body.host, body.host, body.port, body.username, encrypt(body.password or ""), body.group_name,
         body.notes, body.ssh_port, body.vnc_port, body.protocol, body.ipmi_port, body.kind,
         *devices.split(body.settings), time.time()))
    db.audit(sid, "add", body.host)
    poller.wake()
    return {"id": sid}


@app.put("/api/servers/{sid}", dependencies=[Depends(require_auth)])
async def edit_server(sid: int, body: ServerIn):
    row = get_row(sid)
    _check_server_in(body)
    pw_enc = encrypt(body.password) if body.password else row["password_enc"]
    settings_json, secrets_enc = devices.split(body.settings, row)
    db.execute("UPDATE servers SET name=?,host=?,port=?,username=?,password_enc=?,group_name=?,notes=?,"
               "ssh_port=?,vnc_port=?,protocol=?,ipmi_port=?,kind=?,settings=?,secrets_enc=? WHERE id=?",
               (body.name or body.host, body.host, body.port, body.username, pw_enc, body.group_name, body.notes,
                body.ssh_port, body.vnc_port, body.protocol, body.ipmi_port, body.kind, settings_json, secrets_enc, sid))
    poller.proto_seen.pop(sid, None)
    db.audit(sid, "edit", body.host + (" (new password)" if body.password else ""))
    await poller.drop_client(sid)
    poller.wake()
    return {"ok": True}


@app.delete("/api/servers/{sid}", dependencies=[Depends(require_auth)])
async def delete_server(sid: int):
    row = get_row(sid)
    if poller.fan_state.get(sid, {}).get("pct") is not None:
        try:
            await ipmi.fan_release(poller.vendor_of(row), *poller.creds(row))
        except Exception:
            pass
    db.execute("DELETE FROM servers WHERE id=?", (sid,))
    db.execute("DELETE FROM settings WHERE key IN (?,?)", (f"inv:{sid}", f"fw:{sid}"))
    await poller.drop_client(sid)
    db.audit(sid, "delete", row["host"])
    return {"ok": True}


# ---------------------------------------------------------------- dashboard / detail
@app.get("/api/dashboard", dependencies=[Depends(require_auth)])
def dashboard():
    out = []
    for r in db.q("SELECT * FROM servers ORDER BY group_name, name"):
        s = poller.status.get(r["id"], {})
        d = s.get("data") or {}
        out.append({
            "server": public(r), "ok": s.get("ok"), "error": s.get("error"), "updated": s.get("updated"),
            "issues": s.get("issues", []), "cpu_temp": s.get("cpu_temp"), "inlet": s.get("inlet"),
            "power_state": d.get("power_state"), "health": d.get("health"), "model": d.get("model"),
            "service_tag": d.get("service_tag"), "watts": (d.get("power") or {}).get("watts"),
            "fans": d.get("fans", []), "idrac_fw": d.get("idrac_fw"),
            "kind": devices.kind(r),
            "net": {k: d.get(k) for k in ("ports_up", "ports_total", "poe_used_w", "poe_budget_w", "throughput_bps",
                                         "uptime_s", "cpu", "mem", "online", "total", "clients", "wan", "power_detail",
                                         "sys_name", "amt_version")} if devices.kind(r) != "bmc" else None,
            "vendor": d.get("vendor") or r.get("vendor") or None, "bmc_name": d.get("bmc_name"),
            "bmc_fw": d.get("bmc_fw"), "protocol": d.get("protocol"),
            "fan_policy_state": s.get("fan_policy_state"),
            "raid": (inventory.cached(r["id"]) or {}).get("raid_summary"),
            "updates": (json.loads(db.get_setting(f"fw:{r['id']}") or "null") or {}).get("updates"),
            "spark": [h["cpu"] for h in list(poller.history.get(r["id"], []))[-40:]],
        })
    return {"servers": out, "poll_interval": int(db.get_setting("poll_interval", "30"))}


@app.get("/api/servers/{sid}", dependencies=[Depends(require_auth)])
def server_detail(sid: int):
    row = get_row(sid)
    st = poller.status.get(sid) or {}
    sysinv = (inventory.cached(sid) or {}).get("system") or {}
    # Right after a Hub restart the live status is still empty - fall back to the saved inventory
    fw = (st.get("data") or {}).get("idrac_fw") or sysinv.get("idrac_fw") or db.get_setting(f"fwhint:{sid}")
    if (st.get("data") or {}).get("idrac_fw"):
        db.set_setting(f"fwhint:{sid}", st["data"]["idrac_fw"]) if db.get_setting(f"fwhint:{sid}") != st["data"]["idrac_fw"] else None
    v = poller.vendor_of(row)
    vi = vendors.info(v)
    d = st.get("data") or {}
    return {"server": public(row), "status": st or None, "idrac_fw": fw if v in ("dell", "other") else None,
            "vendor": v, "vendor_name": vi["name"], "bmc_name": d.get("bmc_name") or vi["bmc"],
            "protocol": d.get("protocol"),
            "caps": {"fan": bool(vi["fan"]) and d.get("protocol") != "none", "fan_note": vendors.fan_note(v),
                     "screenshot": vi["screenshot"], "console": vi["console"], "dell": v == "dell",
                     "console_url": vendors.console_url(v, row["host"], row["port"]),
                     "redfish": d.get("protocol") == "redfish"},
            "history": list(poller.history.get(sid, []))}


@app.post("/api/servers/{sid}/refresh", dependencies=[Depends(require_auth)])
async def refresh(sid: int):
    await poller.poll_one(get_row(sid))
    return poller.status.get(sid)


# ---------------------------------------------------------------- actions
FAN_HELP_IDRAC9 = ("This iDRAC rejected the raw fan command. Dell blocked manual IPMI fan control on iDRAC9 "
                   "3.34.34.34 and later — use the Thermal settings (minimum fan speed / offset / profile) "
                   "instead, or downgrade iDRAC firmware.")


async def do_action(row, action: str, p: dict):
    sid = row["id"]
    host, user, pw = poller.creds(row)
    data = (poller.status.get(sid) or {}).get("data") or {}
    vendor = poller.vendor_of(row)
    v = vendors.info(vendor)
    use_ipmi = data.get("protocol") == "ipmi" or row.get("protocol") == "ipmi"
    iport = row.get("ipmi_port") or 623

    async def ipmi_op(**o):
        return (await ipmi.ops(host, user, pw, [o], iport))[0]
    try:
        if use_ipmi and action in ("power", "identify", "boot_once", "idrac_reset", "clear_sel"):
            if action == "power":
                st = ipmi.IPMI_POWER.get(p["reset_type"])
                if not st:
                    raise HTTPException(400, f"{p['reset_type']} isn't available over IPMI")
                await ipmi_op(op="power", state=st); return f"Power action {p['reset_type']} sent (IPMI)"
            if action == "identify":
                await ipmi_op(op="identify", on=bool(p.get("on", True)), duration=None if p.get("on", True) else 0)
                return f"Identify LED {'on' if p.get('on', True) else 'off'}"
            if action == "boot_once":
                await ipmi_op(op="bootdev", dev=ipmi.IPMI_BOOT.get(p["target"], "default")); return f"Next boot: {p['target']} (once)"
            if action == "idrac_reset":
                await ipmi_op(op="reset_bmc"); return f"{v['bmc']} restarting (takes a few minutes)"
            if action == "clear_sel":
                await ipmi_op(op="clear_sel"); return "System event log cleared"
        c = await poller.client_for(row)
        if action == "power":
            await c.reset(p["reset_type"]); return f"Power action {p['reset_type']} sent"
        if action == "identify":
            await c.identify(bool(p.get("on", True))); return f"Identify LED {'on' if p.get('on', True) else 'off'}"
        if action == "boot_once":
            await c.boot_once(p["target"]); return f"Next boot: {p['target']} (once)"
        if action == "idrac_reset":
            await c.reset_idrac(); return f"{v['bmc']} restarting (takes ~2-4 min)"
        if action == "clear_sel":
            await c.clear_sel(); return "System event log cleared"
        if action in ("fan_manual", "fan_auto") and not v["fan"]:
            raise HTTPException(400, vendors.fan_note(vendor))
        if action == "fan_manual":
            try:
                return await ipmi.fan_set(vendor, host, user, pw, int(p["percent"]))
            except ipmi.IPMIError as e:
                if vendor == "dell" and ("privilege" in str(e).lower() or "0xd4" in str(e).lower()):
                    raise HTTPException(400, FAN_HELP_IDRAC9)
                raise
        if action == "fan_auto":
            msg = await ipmi.fan_release(vendor, host, user, pw)
            poller.fan_state.pop(sid, None)
            return msg
        if action in ("pcie_cooling", "thermal", "racadm") and vendor != "dell":
            raise HTTPException(400, "That's a Dell iDRAC feature.")
        if action == "pcie_cooling":
            return await ipmi.pcie_cooling_response(host, user, pw, bool(p.get("enabled")))
        if action == "thermal":
            if p.get("via") == "racadm":
                outs = []
                for k, val in p["attributes"].items():
                    name = k.split(".")[-1]
                    if not name.replace("_", "").isalnum():
                        raise HTTPException(400, f"Bad attribute name {k}")
                    out = await ssh.run(host, row["ssh_port"], user, pw,
                                        f"racadm set System.ThermalSettings.{name} {shlex.quote(str(val))}")
                    outs.append(f"{name}: {out.strip()}")
                    if "ERROR" in out.upper():
                        raise HTTPException(400, "\n".join(outs))
                return "Applied via racadm:\n" + "\n".join(outs)
            await c.set_attributes(p["attributes"], "System.Embedded.1"); return "Thermal settings applied"
        if action == "ipmi":
            return await ipmi.run(host, user, pw, p["args"])
        if action == "racadm":
            cmd = p["command"].strip()
            if not cmd.startswith("racadm"):
                cmd = "racadm " + cmd
            return await ssh.run(host, row["ssh_port"], user, pw, cmd)
        if action == "ssh":
            return await ssh.run(host, row["ssh_port"], user, pw, p["command"])
        if action == "media_insert":
            await c.insert_media(p["url"]); return f"Virtual media mounted: {p['url']}"
        if action == "media_eject":
            await c.eject_media(); return "Virtual media ejected"
        raise HTTPException(400, f"Unknown action {action}")
    finally:
        poller.wake()


class ActionIn(BaseModel):
    action: str
    params: dict = {}


RAW_ACTIONS = ("racadm", "ipmi", "ssh")   # free-form commands: admins only, with a fresh password + 2FA check


def _check_raw(request, action):
    if action in RAW_ACTIONS:
        if request.state.session["user"]["role"] != "admin":
            raise HTTPException(403, "Raw commands need an admin account.")
        require_sudo(request)


@app.post("/api/servers/{sid}/action", dependencies=[Depends(require_auth)])
async def server_action(sid: int, body: ActionIn, request: Request):
    _check_raw(request, body.action)
    row = get_row(sid)
    try:
        msg = await do_action(row, body.action, body.params)
        db.audit(sid, body.action, json.dumps(body.params)[:300])
        return {"ok": True, "output": msg}
    except HTTPException as e:
        db.audit(sid, body.action, e.detail, ok=False)
        raise
    except (RedfishError, ipmi.IPMIError, ssh.SSHError, KeyError, ValueError) as e:
        db.audit(sid, body.action, str(e), ok=False)
        raise HTTPException(400, str(e))


class BulkIn(BaseModel):
    ids: list[int]
    action: str
    params: dict = {}


@app.post("/api/bulk", dependencies=[Depends(require_auth)])
async def bulk(body: BulkIn, request: Request):
    _check_raw(request, body.action)

    async def one(sid):
        row = poller.server_row(sid) or {"name": f"#{sid}"}
        try:
            row = get_row(sid)
            out = await do_action(row, body.action, body.params)
            db.audit(sid, "bulk:" + body.action, json.dumps(body.params)[:300])
            return {"id": sid, "name": row["name"], "ok": True, "output": out}
        except HTTPException as e:
            return {"id": sid, "name": row["name"], "ok": False, "output": e.detail}
        except Exception as e:
            return {"id": sid, "name": row["name"], "ok": False, "output": str(e)}
    return {"results": await asyncio.gather(*(one(i) for i in body.ids))}


class RedfishIn(BaseModel):
    method: str = "GET"
    path: str
    body: dict | None = None


@app.post("/api/servers/{sid}/redfish", dependencies=[Depends(require_auth)])
async def redfish_raw(sid: int, body: RedfishIn):
    c = await poller.client_for(get_row(sid))
    if body.method.upper() not in ("GET", "POST", "PATCH", "DELETE"):
        raise HTTPException(400, "Bad method")
    try:
        r = await c.request(body.method.upper(), body.path, body.body if body.method.upper() != "GET" else None)
        if body.method.upper() != "GET":
            db.audit(sid, "redfish " + body.method.upper(), body.path)
        return {"ok": True, "result": r}
    except RedfishError as e:
        return {"ok": False, "error": str(e), "result": e.body}


@app.get("/api/servers/{sid}/logs", dependencies=[Depends(require_auth)])
async def logs(sid: int, kind: str = "sel"):
    c = await poller.client_for(get_row(sid))
    try:
        return await (c.lc_log(100) if kind == "lc" else c.sel(200))
    except RedfishError as e:
        raise HTTPException(400, str(e))


_registry_cache: dict[int, dict] = {}


def parse_racadm_group(text):
    """'racadm get System.ThermalSettings' -> ({attr: value}, {attr: readonly})"""
    cur, ro = {}, {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("[") or "=" not in line:
            continue
        readonly = line.startswith("#")
        k, v = line.lstrip("#").split("=", 1)
        k, v = k.strip(), v.strip()
        if not k or " " in k:
            continue
        key = f"ThermalSettings.1.{k}"
        cur[key] = int(v) if v.isdigit() else v
        ro[key] = readonly
    return cur, ro


RACADM_THERMAL_HELP = {
    "ThermalSettings.1.FanSpeedOffset": "Extra fan speed on top of Dell's algorithm. e.g. Off, Low, Medium, High, Max",
    "ThermalSettings.1.MinimumFanSpeed": "Minimum fan speed in % (255 = Dell default / off)",
    "ThermalSettings.1.ThermalProfile": "e.g. Default Thermal Profile Settings, Maximum Performance, Minimum Power",
    "ThermalSettings.1.ThirdPartyPCIFanResponse": "Enabled / Disabled - extra cooling for non-Dell PCIe cards",
}


@app.get("/api/servers/{sid}/thermal", dependencies=[Depends(require_auth)])
async def thermal_settings(sid: int):
    """Thermal settings: iDRAC9 via Redfish attributes; iDRAC7/8 via racadm over SSH."""
    row = get_row(sid)
    c = await poller.client_for(row)
    try:
        attrs = await c.attributes("System.Embedded.1")
    except RedfishError as e_rf:
        host, user, pw = poller.creds(row)
        try:
            out = await ssh.run(host, row["ssh_port"], user, pw, "racadm get System.ThermalSettings")
        except ssh.SSHError as e_ssh:
            raise HTTPException(400, f"Thermal settings not available. Redfish: {e_rf}. racadm/SSH: {e_ssh}")
        cur, ro = parse_racadm_group(out)
        if not cur:
            raise HTTPException(400, f"racadm didn't return thermal settings: {out[:300]}")
        meta = {k: {"label": k.split(".")[-1], "readonly": ro.get(k), "help": RACADM_THERMAL_HELP.get(k)} for k in cur}
        return {"current": cur, "meta": meta, "via": "racadm"}
    cur = {k: v for k, v in attrs.items() if k.startswith("ThermalSettings.")}
    meta = _registry_cache.get(sid)
    if meta is None:
        meta = {}
        try:
            reg = await c.get("/redfish/v1/Registries/ManagerAttributeRegistry")
            uri = reg["Location"][0]["Uri"]
            full = await c.get(uri)
            for a in full.get("RegistryEntries", {}).get("Attributes", []):
                name = a.get("AttributeName", "")
                if "ThermalSettings" in name:
                    key = f"ThermalSettings.1.{name.split('.')[-1]}" if "." in name else name
                    meta[key] = {"label": a.get("DisplayName"), "type": a.get("Type"),
                                 "readonly": a.get("ReadOnly"), "help": a.get("HelpText"),
                                 "values": [v.get("ValueDisplayName") or v.get("ValueName")
                                            for v in a.get("Value", [])],
                                 "min": a.get("LowerBound"), "max": a.get("UpperBound")}
        except Exception:
            pass
        _registry_cache[sid] = meta
    return {"current": cur, "meta": meta, "via": "redfish"}


@app.get("/api/servers/{sid}/attributes", dependencies=[Depends(require_auth)])
async def attributes(sid: int, which: str = "iDRAC.Embedded.1"):
    c = await poller.client_for(get_row(sid))
    try:
        return await c.attributes(which)
    except RedfishError as e:
        raise HTTPException(400, str(e))


class FanPolicyIn(BaseModel):
    mode: str = "auto"            # auto | static | curve
    percent: int = 30
    curve: list[list[float]] = [[40, 15], [50, 20], [60, 30], [70, 50]]
    failsafe_c: float = 80
    min_pct: int = 5


@app.put("/api/servers/{sid}/fan-policy", dependencies=[Depends(require_auth)])
async def set_fan_policy(sid: int, body: FanPolicyIn):
    row = get_row(sid)
    if body.mode not in ("auto", "static", "curve"):
        raise HTTPException(400, "mode must be auto, static or curve")
    if body.failsafe_c > 95:
        raise HTTPException(400, "Failsafe above 95°C is not allowed")
    db.execute("UPDATE servers SET fan_policy=? WHERE id=?", (json.dumps(body.model_dump()), sid))
    db.audit(sid, "fan_policy", body.model_dump_json())
    await poller.poll_one(get_row(sid))
    return {"ok": True, "state": poller.fan_state.get(sid)}


# ---------------------------------------------------------------- screen
@app.get("/api/servers/{sid}/screenshot", dependencies=[Depends(require_auth)])
async def screenshot(sid: int):
    """Screen preview: iDRAC9 via Redfish, iDRAC7/8 via the web UI's console preview."""
    row = get_row(sid)
    c = await poller.client_for(row)
    errors = []
    try:
        data = base64.b64decode(await c.screenshot_b64())
    except Exception as e:
        errors.append(f"Redfish: {e}")
        host, user, pw = poller.creds(row)
        try:
            data = await legacyweb.screenshot(sid, host, row["port"], user, pw)
        except legacyweb.LegacyError as e2:
            raise HTTPException(400, f"No preview: {e2}")
        except Exception as e2:
            raise HTTPException(400, f"No preview ({'; '.join(errors)}; web: {net.describe(e2)})")
    mt = "image/png" if data[:4] == b"\x89PNG" else "image/jpeg"
    return Response(data, media_type=mt, headers={"Cache-Control": "no-store"})


@app.get("/api/servers/{sid}/kvm-url", dependencies=[Depends(require_auth)])
async def kvm_url(sid: int):
    row = get_row(sid)
    c = await poller.client_for(row)
    try:
        url = await c.kvm_launch_url()
        db.audit(sid, "kvm_launch", "")
        return {"url": url, "auto_login": True}
    except Exception as e:
        return {"url": f"{c.base}/console", "auto_login": False, "error": str(e)}


async def enable_vnc(row, current=None):
    """Turn on the iDRAC's built-in VNC server with a fresh password (Redfish on iDRAC9, racadm otherwise).
    Only changes what isn't right already - iDRAC7 racadm over SSH is slow."""
    sid = row["id"]
    vpw = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
    c = await poller.client_for(row)
    attrs = {"VNCServer.1.Enable": "Enabled", "VNCServer.1.Password": vpw,
             "VNCServer.1.Port": row["vnc_port"], "VNCServer.1.SSLEncryptionBitLength": "Disabled",
             "VNCServer.1.Timeout": 300}
    how = "Redfish"
    try:
        await c.set_attributes(attrs, "iDRAC.Embedded.1")
    except RedfishError as e1:
        host, user, pw = poller.creds(row)
        try:
            if current is None:
                current = parse_vnc_settings((await ssh.run_many(host, row["ssh_port"], user, pw,
                                                                 ["racadm get iDRAC.VNCServer"], timeout=60))
                                             ["racadm get iDRAC.VNCServer"])
            cmds = []
            if (current.get("enable") or "").lower() not in ("1", "enabled"):
                cmds.append("racadm set iDRAC.VNCServer.Enable 1")
            cmds.append(f"racadm set iDRAC.VNCServer.Password {vpw}")
            if str(current.get("port") or "") != str(row["vnc_port"]):
                cmds.append(f"racadm set iDRAC.VNCServer.Port {int(row['vnc_port'])}")
            if (current.get("ssl") or "").lower() not in ("0", "disabled"):
                cmds.append("racadm set iDRAC.VNCServer.SSLEncryptionBitLength 0")
            if (current.get("timeout") or "") != "300":
                cmds.append("racadm set iDRAC.VNCServer.Timeout 300")   # idle VNC sessions lock the iDRAC console
            cmds.append("racadm get iDRAC.VNCServer")
            out = await ssh.run_many(host, row["ssh_port"], user, pw, cmds, timeout=60)
            ssl_cmd = "racadm set iDRAC.VNCServer.SSLEncryptionBitLength 0"
            if ssl_cmd in out and "ERROR" in out[ssl_cmd].upper():   # some firmware wants the word
                out.update(await ssh.run_many(host, row["ssh_port"], user, pw,
                                              ["racadm set iDRAC.VNCServer.SSLEncryptionBitLength Disabled",
                                               "racadm get iDRAC.VNCServer"], timeout=60))
        except (ssh.SSHError, asyncio.TimeoutError) as e2:
            raise HTTPException(400, f"Couldn't turn on the iDRAC's VNC server. Redfish: {e1}. racadm/SSH: {e2}")
        bad = [f"{c_}: {o}" for c_, o in out.items() if "ERROR" in o.upper() and "SSLEncryption" not in c_
               and "Timeout" not in c_ and not c_.startswith("racadm get")]
        readback = parse_vnc_settings(out.get("racadm get iDRAC.VNCServer", ""))
        if readback.get("ssl") and readback["ssl"].lower() not in ("0", "disabled"):
            bad.append(f"VNC encryption is still '{readback['ssl']}' - browsers can't use encrypted VNC. "
                       "Turn it off in the iDRAC web UI: iDRAC Settings > Services > VNC Server > SSL Encryption = Disabled")
        if bad:
            msg = "\n".join(bad)
            if "licen" in msg.lower():
                raise HTTPException(400, "The iDRAC refused to turn on VNC because of its licence. "
                                         "The virtual console needs an iDRAC Enterprise (or Datacenter) licence.")
            raise HTTPException(400, f"The iDRAC refused the VNC settings:\n{msg}")
        how = f"racadm ({ssh.mode(host) or 'ssh'})"
    db.execute("UPDATE servers SET vnc_password_enc=? WHERE id=?", (encrypt(vpw), sid))
    db.audit(sid, "vnc_enable", how)
    return how


def parse_vnc_settings(text):
    d = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.lstrip("#").split("=", 1)
            d[k.strip().lower()] = v.strip()
    return {"enable": d.get("enable"), "port": d.get("port"), "ssl": d.get("sslencryptionbitlength"),
            "timeout": d.get("timeout"), "raw": text.strip()[:600]}


async def vnc_banner(host, port, timeout=4):
    """True if something on host:port speaks VNC (sends 'RFB xxx.yyy')."""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        try:
            data = await asyncio.wait_for(r.read(12), timeout)
        finally:
            w.close()
        return data.startswith(b"RFB ")
    except Exception:
        return False


@app.post("/api/servers/{sid}/vnc/enable", dependencies=[Depends(require_auth)])
async def vnc_enable(sid: int):
    return {"ok": True, "via": await enable_vnc(get_row(sid))}


class PrepareIn(BaseModel):
    repair: bool = False


@app.post("/api/servers/{sid}/console/prepare", dependencies=[Depends(require_auth)])
async def console_prepare(sid: int, body: PrepareIn):
    t0 = time.time()
    try:
        r = await asyncio.wait_for(_console_prepare(sid, body), 150)
        kvmproxy.log(sid, f"VNC prepare: ok={r.get('ok')} reason={r.get('reason')} {int(time.time() - t0)}s "
                          f"{str(r.get('message') or '')[:200]} steps={[ (x.get('step') or x.get('name'), x.get('ok')) for x in (r.get('steps') or []) if isinstance(x, dict)][:12]}")
        kvmproxy.save(sid)
        return r
    except asyncio.TimeoutError:
        kvmproxy.log(sid, "VNC prepare: TIMED OUT after 150 s")
        kvmproxy.save(sid)
        return {"ok": False, "reason": "timeout", "steps": [],
                "message": "The iDRAC took too long to answer (over 2½ minutes). Older iDRACs can be very slow right "
                           "after a reset or while busy - wait a minute and try again, or use Check console."}


async def _console_prepare(sid: int, body: PrepareIn):
    """Get everything ready for the embedded console; fixes what it can and explains what it can't."""
    row = get_row(sid)
    steps = []
    inv = inventory.cached(sid) or {}
    lic = inv.get("license") or {}
    current = None
    if not lic.get("level") or body.repair or not row["vnc_password_enc"]:
        try:
            host, user, pw = poller.creds(row)
            cmds = (["racadm license view"] if not lic.get("level") else []) + ["racadm get iDRAC.VNCServer"]
            out = await ssh.run_many(host, row["ssh_port"], user, pw, cmds, timeout=45)
            if "racadm license view" in out:
                lic = inventory.normalise({"license": out["racadm license view"]})["license"]
            v = parse_vnc_settings(out.get("racadm get iDRAC.VNCServer", ""))
            current = v if v.get("enable") is not None else None
        except Exception:
            pass
    if lic.get("level"):
        steps.append(f"Licence: {lic.get('name')}")
        if lic.get("console") is False:
            return {"ok": False, "reason": "license", "license": lic, "steps": steps,
                    "message": f"This iDRAC has an {lic.get('level')} licence. Dell only allows the remote console "
                               "(and its VNC server) with an Enterprise or Datacenter licence on rack/tower servers. "
                               "You can install a 30-day trial licence from Dell, or upgrade the licence."}
    if row["vnc_password_enc"] and not body.repair:
        pr = await vnccheck.probe(row["host"], row["vnc_port"], decrypt(row["vnc_password_enc"]))
        if pr["ok"]:
            steps.append(f"VNC ready on port {row['vnc_port']} ({pr['detail']})")
            return {"ok": True, "steps": steps, "license": lic}
        steps.append(f"VNC check: {pr['detail']}")
    steps.append("Setting up the iDRAC's VNC server…")
    how = await enable_vnc(get_row(sid), current)
    steps.append(f"VNC enabled via {how}")
    row = get_row(sid)
    pr = {"detail": "no answer"}
    for _ in range(10):
        pr = await vnccheck.probe(row["host"], row["vnc_port"], decrypt(row["vnc_password_enc"]))
        if pr["ok"]:
            steps.append(f"VNC ready on port {row['vnc_port']} ({pr['detail']})")
            return {"ok": True, "steps": steps, "license": lic}
        if pr["stage"] in ("security",):
            break
        await asyncio.sleep(1.5)
    return {"ok": False, "reason": "vnc", "steps": steps, "license": lic,
            "message": f"VNC was set up but the check failed: {pr['detail']}. "
                       + ("Check that no firewall blocks port " + str(row['vnc_port']) + " between this server and the iDRAC."
                          if pr.get("stage") == "connect" else "Use 'Check console' for the full picture.")}


@app.post("/api/servers/{sid}/console/check", dependencies=[Depends(require_auth)])
async def console_check(sid: int):
    try:
        return await asyncio.wait_for(_console_check(sid), 170)
    except asyncio.TimeoutError:
        return {"report": [{"step": "Check", "ok": False, "detail": "timed out after 170 s - the iDRAC isn't answering SSH/VNC in time"}]}


async def _console_check(sid: int):
    """Step-by-step report of everything the console and preview depend on, with timings."""
    row = get_row(sid)
    host, user, pw = poller.creds(row)
    rep = []
    t0 = time.time()

    def add(step, ok, detail, since=None):
        ms = round((time.time() - since) * 1000) if since else None
        rep.append({"step": step, "ok": ok, "detail": detail, "ms": ms})

    st = poller.status.get(sid) or {}
    d = st.get("data") or {}
    add("iDRAC API (Redfish)", bool(st.get("ok")), f"{d.get('model') or ''} · iDRAC firmware {d.get('idrac_fw') or '?'}"
        if st.get("ok") else (st.get("error") or "not polled yet"))
    out = {}
    t = time.time()
    try:
        out = await ssh.run_many(host, row["ssh_port"], user, pw,
                                 ["racadm getversion", "racadm license view", "racadm get iDRAC.VNCServer",
                                  "racadm get iDRAC.VirtualConsole"], timeout=60)
        add("SSH + racadm", not out["racadm getversion"].startswith("ERROR"),
            f"SSH method: {ssh.mode(host) or '?'} · " +
            (" · ".join(re.sub(r"\s*=\s*", " ", l.strip()) for l in out["racadm getversion"].splitlines() if "=" in l)[:200]
             or out["racadm getversion"][:200]), t)
    except (ssh.SSHError, asyncio.TimeoutError) as e:
        add("SSH + racadm", False, str(e) or "timed out", t)
    if out:
        lic = inventory.normalise({"license": out.get("racadm license view", "")})["license"]
        add("Licence", lic.get("console") is not False, lic.get("name") or "couldn't read the licence: "
            + out.get("racadm license view", "")[:150])
        v = parse_vnc_settings(out.get("racadm get iDRAC.VNCServer", ""))
        if v.get("enable") is None:
            add("iDRAC VNC settings", False, "couldn't read: " + v["raw"][:200])
        else:
            okv = v["enable"].lower() in ("1", "enabled") and (v.get("ssl") or "0").lower() in ("0", "disabled")
            add("iDRAC VNC settings", okv, f"Enable={v['enable']} Port={v['port']} SSL encryption={v['ssl']} "
                                           f"Timeout={v['timeout']}" + ("" if okv else " — Repair fixes this"))
        vc = {}
        for line in out.get("racadm get iDRAC.VirtualConsole", "").splitlines():
            if "=" in line:
                k, val = line.lstrip("#").split("=", 1)
                vc[k.strip()] = val.strip()
        if vc:
            keep = ["Enable", "PluginType", "MaxSessions", "ActiveSessions", "AccessPrivilege", "AttachState",
                    "EncryptEnable", "LocalVideo", "Timeout"]
            add("iDRAC virtual console settings", (vc.get("Enable", "Enabled").lower() in ("1", "enabled")),
                " ".join(f"{k}={vc[k]}" for k in keep if k in vc) or str(vc)[:200])
    vpw = decrypt(row["vnc_password_enc"]) if row["vnc_password_enc"] else None
    t = time.time()
    pr = await vnccheck.probe(row["host"], row["vnc_port"], vpw, want_frame=True)
    add(f"VNC: login + picture (simple request)", pr["ok"] and pr["stage"] in ("auth", "frame"),
        (pr["detail"] if pr.get("stage") != "frame" or not pr["ok"] else "password accepted · " + pr["detail"])
        + (" · the Hub hasn't set a VNC password yet (Open console does that)" if not vpw else ""), t)
    if vpw and pr.get("stage") == "frame":
        t = time.time()
        pr2 = await vnccheck.probe(row["host"], row["vnc_port"], vpw, want_frame=True, novnc_style=True)
        add("VNC: picture as the browser console asks", pr2["ok"], pr2["detail"], t)
        vc_active = 0
        try:
            vc_active = int(re.search(r"ActiveSessions\s*=\s*(\d+)", out.get("racadm get iDRAC.VirtualConsole", "")).group(1))
        except Exception:
            pass
        if not pr["ok"] and not pr2["ok"] and vc_active:
            add("Diagnosis", False, f"The iDRAC's own Virtual Console has {vc_active} session(s) open. On iDRAC7/8 the "
                "VNC server and the Virtual Console share the video capture, so VNC gets no picture while it's open. "
                "Close the iDRAC's Virtual Console window (or wait for it to time out) and try again.")
        elif not pr["ok"] and not pr2["ok"]:
            add("Diagnosis", False, "The iDRAC's VNC server logs in fine but produces no video at all. That's the "
                "iDRAC's video capture, not the Hub: restart the iDRAC (Power & boot > Restart iDRAC - the server "
                "keeps running), wait ~3 minutes and try again. If the server's own screen is off/asleep, "
                "a key press from the console normally wakes it.")
        elif pr["ok"] and not pr2["ok"]:
            add("Diagnosis", False, "The iDRAC sends a picture to a simple request but not to the browser console's "
                "request - a compatibility problem in the Hub. Send this report so it can be fixed.")
    t = time.time()
    try:
        await asyncio.wait_for(screenshot(sid), 45)
        add("Screen preview", True, "working", t)
    except HTTPException as e:
        add("Screen preview", False, e.detail, t)
    except asyncio.TimeoutError:
        add("Screen preview", False, "timed out", t)
    rep.append({"step": "Total", "ok": True, "detail": f"{round(time.time() - t0)} s", "ms": None})
    return {"report": rep, "host": row["host"], "name": row["name"]}


@app.get("/api/servers/{sid}/console.jnlp", dependencies=[Depends(require_auth)])
async def console_jnlp(sid: int):
    """Dell's own Java console for iDRAC7/8, exactly what the iDRAC's 'Launch' button downloads."""
    row = get_row(sid)
    host, user, pw = poller.creds(row)
    try:
        text = await legacyweb.jnlp(sid, host, row["port"], user, pw, f"{row['name']} ({host})")
    except legacyweb.LegacyError as e:
        raise HTTPException(400, str(e))
    db.audit(sid, "java_console", "launcher downloaded")
    fname = re.sub(r"[^A-Za-z0-9_-]+", "-", row["name"]).strip("-") or "idrac"
    return Response(text, media_type="application/x-java-jnlp-file",
                    headers={"Content-Disposition": f'attachment; filename="{fname}-console.jnlp"',
                             "Cache-Control": "no-store"})


@app.post("/api/servers/{sid}/vnc/disable", dependencies=[Depends(require_auth)])
async def vnc_disable(sid: int):
    """Turn the iDRAC's VNC server off so its own Virtual Console is usable again."""
    row = get_row(sid)
    c = await poller.client_for(row)
    try:
        await c.set_attributes({"VNCServer.1.Enable": "Disabled"}, "iDRAC.Embedded.1")
        how = "Redfish"
    except RedfishError:
        host, user, pw = poller.creds(row)
        try:
            out = await ssh.run(host, row["ssh_port"], user, pw, "racadm set iDRAC.VNCServer.Enable 0", timeout=60)
        except (ssh.SSHError, asyncio.TimeoutError) as e:
            raise HTTPException(400, f"Couldn't turn VNC off: {e}")
        if "ERROR" in out.upper():
            raise HTTPException(400, f"The iDRAC refused: {out}")
        how = "racadm"
    db.execute("UPDATE servers SET vnc_password_enc='' WHERE id=?", (sid,))
    db.audit(sid, "vnc_disable", how)
    return {"ok": True, "via": how}


@app.post("/api/servers/{sid}/console/plugin-java", dependencies=[Depends(require_auth)])
async def plugin_java(sid: int):
    """Set the iDRAC7/8 virtual console plug-in to Java so the launcher can be downloaded."""
    row = get_row(sid)
    host, user, pw = poller.creds(row)
    try:
        out = await ssh.run(host, row["ssh_port"], user, pw, "racadm set iDRAC.VirtualConsole.PluginType 1", timeout=60)
    except (ssh.SSHError, asyncio.TimeoutError) as e:
        raise HTTPException(400, str(e))
    if "ERROR" in out.upper():
        raise HTTPException(400, out)
    return {"ok": True}


@app.get("/api/servers/{sid}/vnc", dependencies=[Depends(require_auth)])
def vnc_info(sid: int):
    row = get_row(sid)
    return {"port": row["vnc_port"], "password": decrypt(row["vnc_password_enc"]) if row["vnc_password_enc"] else None,
            "novnc": os.path.isdir(NOVNC)}


# ---------------------------------------------------------------- inventory / firmware
@app.get("/api/servers/{sid}/inventory", dependencies=[Depends(require_auth)])
async def get_inventory(sid: int, refresh: bool = False):
    row = get_row(sid)
    inv = inventory.cached(sid)
    if refresh or not inv:
        try:
            inv = await inventory.collect(row)
        except Exception as e:
            msg = str(e) or e.__class__.__name__
            if inv:
                inv = dict(inv, refresh_error=msg)
            else:
                raise HTTPException(400, f"Couldn't read the hardware inventory: {msg}. Dell iDRACs use racadm over SSH "
                                         "(with Redfish as a fallback); other BMCs use Redfish.")
    fw = db.get_setting(f"fw:{sid}")
    return {"inventory": inv, "firmware_check": json.loads(fw) if fw else None, "running": inventory.is_running(sid)}


@app.post("/api/servers/{sid}/firmware-check", dependencies=[Depends(require_auth)])
async def firmware_check(sid: int, download: bool = False):
    row = get_row(sid)
    inv = inventory.cached(sid)
    if not inv:
        try:
            inv = await inventory.collect(row)
        except ssh.SSHError as e:
            raise HTTPException(400, f"Need the inventory first and SSH failed: {e}")
    try:
        res = await firmware.check(inv, force_download=download)
    except RuntimeError as e:
        raise HTTPException(400, str(e))
    db.set_setting(f"fw:{sid}", json.dumps(res))
    return res


@app.get("/api/servers/{sid}/host-ips", dependencies=[Depends(require_auth)])
async def host_ips(sid: int):
    """Match the server's NIC MAC addresses to IPs this hub has seen (ARP table + last network scan)."""
    inv = inventory.cached(sid) or {}
    macs = {(n.get("mac") or "").upper().replace("-", ":"): n.get("fqdd") for n in inv.get("nics", []) if n.get("mac")}
    seen = await asyncio.to_thread(discovery.arp_table)
    for r in discovery.state.get("results", []):
        if r.get("mac"):
            seen.setdefault(r["ip"], r["mac"])
    out = []
    for ip, mac in seen.items():
        if mac.upper() in macs:
            name = next((r.get("name") or r.get("hostname") for r in discovery.state.get("results", []) if r["ip"] == ip), None)
            out.append({"ip": ip, "mac": mac.upper(), "nic": macs[mac.upper()], "name": name})
    return {"ips": sorted(out, key=lambda x: x["ip"]), "macs": list(macs)}


@app.get("/api/firmware/status", dependencies=[Depends(require_auth)])
def firmware_status():
    return {"catalog": firmware.catalog_info(), "state": firmware.state}


@app.post("/api/firmware/catalog", dependencies=[Depends(require_auth)])
async def upload_catalog(request: Request):
    data = await request.body()
    if len(data) > 200_000_000:
        raise HTTPException(400, "Too big")
    try:
        firmware.save_uploaded(data)
    except Exception as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "catalog": firmware.catalog_info()}


@app.websocket("/ws/vnc/{sid}")
async def vnc_ws(ws: WebSocket, sid: int):
    """WebSocket <-> TCP bridge so noVNC in the browser can reach the iDRAC VNC server."""
    if not ws_session(ws, "operator"):
        await ws.close(code=4401)
        return
    row = poller.server_row(sid)
    if not row:
        await ws.close(code=4404)
        return
    sub = "binary" if "binary" in ws.scope.get("subprotocols", []) else None
    await ws.accept(subprotocol=sub)
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(row["host"], row["vnc_port"]), 8)
    except Exception as e:
        await ws.close(code=4502, reason=f"Cannot reach VNC on {row['host']}:{row['vnc_port']}"[:120])
        return
    db.audit(sid, "vnc_session", "opened")

    async def to_tcp():
        while True:
            msg = await ws.receive()
            if msg["type"] == "websocket.disconnect":
                break
            data = msg.get("bytes") or (msg.get("text") or "").encode()
            writer.write(data)
            await writer.drain()

    async def to_ws():
        while True:
            data = await reader.read(65536)
            if not data:
                break
            await ws.send_bytes(data)

    tasks = [asyncio.create_task(to_tcp()), asyncio.create_task(to_ws())]
    await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for t in tasks:
        t.cancel()
    writer.close()
    try:
        await ws.close()
    except Exception:
        pass


# ---------------------------------------------------------------- switches, routers, UniFi, vPro
class DevActIn(BaseModel):
    action: str
    params: dict = {}


@app.post("/api/servers/{sid}/device-action", dependencies=[Depends(require_auth)])
async def device_action(sid: int, body: DevActIn, request: Request):
    from . import amt, netdev, unifi
    row = get_row(sid)
    k, a, p = devices.kind(row), body.action, body.params
    if a in ("port_disable", "poe_off"):
        require_sudo(request)          # can cut off a link (or your own uplink) - confirm it's you
    try:
        if k in ("switch", "router"):
            if a in ("port_enable", "port_disable"):
                msg = await netdev.set_port(row, int(p["index"]), a == "port_enable")
            elif a == "poe_cycle":
                msg = await netdev.poe_cycle(row, str(p["key"]))
            elif a in ("poe_on", "poe_off"):
                msg = await netdev.poe_set(row, str(p["key"]), a == "poe_on")
            else:
                raise HTTPException(400, "Unknown action")
        elif k == "unifi":
            if a not in ("poe_cycle", "restart", "locate", "unlocate", "port_disable", "port_enable", "poe_off", "poe_auto"):
                raise HTTPException(400, "Unknown action")
            msg = await unifi.action(row, a, str(p["mac"]), p.get("port"))
        elif k == "amt":
            if a != "power":
                raise HTTPException(400, "Unknown action")
            msg = await amt.power(row, p.get("state", ""))
        else:
            raise HTTPException(400, "Use the server actions for BMCs")
    except HTTPException:
        raise
    except Exception as e:
        db.audit(sid, a, f"{p} - FAILED: {e}", ok=False)
        raise HTTPException(400, str(e) or e.__class__.__name__)
    db.audit(sid, a, f"{p}: {msg}")
    poller.wake()
    return {"ok": True, "message": msg}


@app.get("/api/servers/{sid}/net/{what}", dependencies=[Depends(require_auth)])
async def net_table(sid: int, what: str):
    from . import netdev
    row = get_row(sid)
    if devices.kind(row) not in ("switch", "router"):
        raise HTTPException(400, "Not a switch or router")
    if what not in ("vlans", "lldp", "macs", "routes", "arp", "ips"):
        raise HTTPException(404, "Unknown table")
    try:
        return await asyncio.wait_for(netdev.details(row, what), 90)
    except asyncio.TimeoutError:
        raise HTTPException(504, "The device took too long to answer")
    except Exception as e:
        raise HTTPException(400, str(e) or e.__class__.__name__)


@app.get("/api/servers/{sid}/amt/log", dependencies=[Depends(require_auth)])
async def amt_log(sid: int):
    from . import amt
    row = get_row(sid)
    if devices.kind(row) != "amt":
        raise HTTPException(400, "Not an AMT device")
    try:
        return {"entries": await amt.event_log(row)}
    except Exception as e:
        raise HTTPException(400, str(e))


# ---------------------------------------------------------------- SSH / Telnet terminal
TERM_TICKETS: dict = {}


class TermIn(BaseModel):
    proto: str = "ssh"       # ssh | telnet
    port: int | None = None
    username: str | None = None     # SSH: defaults to the saved login
    password: str | None = None


@app.post("/api/servers/{sid}/terminal", dependencies=[Depends(require_auth)])
def terminal_ticket(sid: int, body: TermIn, request: Request):
    """Admin + fresh 2FA confirmation -> a 60-second, single-use ticket for the terminal WebSocket."""
    row = get_row(sid)
    if body.proto not in ("ssh", "telnet"):
        raise HTTPException(400, "Protocol must be ssh or telnet")
    dproto, dport = devices.term_default(row)
    port = body.port or (dport if body.proto == dproto else (23 if body.proto == "telnet" else row["ssh_port"]))
    if not 1 <= port <= 65535:
        raise HTTPException(400, "Bad port")
    now = time.time()
    for k in [k for k, v in TERM_TICKETS.items() if v["exp"] < now]:
        TERM_TICKETS.pop(k, None)
    t = secrets.token_urlsafe(24)
    TERM_TICKETS[t] = {"sid": sid, "user": request.state.session["user"]["id"], "proto": body.proto, "port": port,
                       "username": body.username, "password": body.password, "exp": now + 60}
    return {"ticket": t, "proto": body.proto, "port": port, "host": row["host"]}


@app.get("/terminal/{sid}")
def terminal_page(sid: int, request: Request):
    s, _ = _session(request)
    if not s or s["user"]["role"] != "admin":
        return RedirectResponse("/#/login", status_code=302)
    return _page("terminal.html")


@app.websocket("/ws/term/{sid}")
async def terminal_ws(ws: WebSocket, sid: int, ticket: str = "", cols: int = 120, rows: int = 36):
    from . import terminal
    s = ws_session(ws, "admin")
    tk = TERM_TICKETS.pop(ticket, None)
    if not s or not tk or tk["sid"] != sid or tk["user"] != s["user"]["id"] or tk["exp"] < time.time():
        await ws.close(code=4401)
        return
    row = poller.server_row(sid)
    if not row:
        await ws.close(code=4404)
        return
    await ws.accept()
    host, user, pw = poller.creds(row)
    user, pw = tk["username"] or user, tk["password"] or pw
    cols, rows = max(20, min(cols, 500)), max(5, min(rows, 200))
    db.audit(sid, "terminal_open", f"{tk['proto']} {host}:{tk['port']}" + (f" as {user}" if tk["proto"] == "ssh" else ""))
    t0 = time.time()
    try:
        if tk["proto"] == "ssh":
            how = await terminal.ssh_session(ws, host, tk["port"], user, pw, cols, rows)
        else:
            how = await terminal.telnet_session(ws, host, tk["port"], cols, rows)
    except Exception as e:
        how = f"error {e!r}"
    db.audit(sid, "terminal_closed", f"{tk['proto']} {host}:{tk['port']} after {int(time.time() - t0)}s ({how})")
    try:
        await ws.close()
    except Exception:
        pass


# ---------------------------------------------------------------- discovery / network scanner
class ScanIn(BaseModel):
    targets: str = ""            # CIDRs, ranges (10.0.0.1-50), single IPs, comma/space separated
    local: bool = False          # every subnet on the Hub's network interfaces
    private: list[str] = []      # "192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8": two-stage sweep
    exclude: str = ""
    profile: str = "standard"    # quick | standard | deep
    snmp: list[str] = ["public"]
    probes: bool = True          # banners, TLS, SMB, SNMP, mDNS, UPnP


@app.get("/api/discovery/subnets", dependencies=[Depends(require_auth)])
def subnets():
    return {"local": discovery.local_subnets(), "private": discovery.PRIVATE,
            "profiles": {k: len(v) for k, v in __import__("app.probes", fromlist=["x"]).PROFILES.items()}}


@app.post("/api/discovery/scan", dependencies=[Depends(require_auth)])
async def start_scan(body: ScanIn, request: Request):
    if discovery.state["running"]:
        raise HTTPException(409, "A scan is already running")
    if body.profile not in ("quick", "standard", "deep"):
        raise HTTPException(400, "Unknown profile")
    if any(p not in discovery.PRIVATE for p in body.private):
        raise HTTPException(400, "Unknown private range")
    if any(len(c) > 64 or not c.isprintable() for c in body.snmp):
        raise HTTPException(400, "Bad SNMP community")
    opts = body.model_dump()
    try:
        direct, sweeps, _ = discovery.plan_targets(opts)
        n = len(discovery.expand(direct)) if direct else 0
        discovery.excluded(opts)
    except ValueError as e:
        raise HTTPException(400, f"Couldn't read the addresses: {e}")
    if not n and not sweeps:
        raise HTTPException(400, "Choose at least one network, range or address.")
    user = request.state.session["user"]["username"]
    db.audit(None, "scan_started", f"{body.profile}: {body.targets or ''} local={body.local} private={body.private}")
    # keep a reference: un-referenced asyncio tasks can be garbage-collected mid-run
    app.state.scan_task = asyncio.create_task(discovery.scan(opts, user))
    await asyncio.sleep(0.1)
    return {"ok": True, "scan_id": discovery.state.get("scan_id")}


@app.post("/api/discovery/cancel", dependencies=[Depends(require_auth)])
def cancel_scan():
    discovery.CANCEL["flag"] = True
    return {"ok": True}


def _mark_saved(results):
    known = {r["host"] for r in db.q("SELECT host FROM servers")}
    return [dict(r, saved=r["ip"] in known) for r in results]


@app.get("/api/discovery/status", dependencies=[Depends(require_auth)])
def scan_status(full: bool = True):
    st = dict(discovery.state)
    st["results"] = _mark_saved(st["results"]) if full else []
    st["found"] = len(discovery.state["results"])
    return st


def _scan_row(scan_id, with_results=True):
    r = db.q("SELECT * FROM scans WHERE id=?", (scan_id,), one=True)
    if not r:
        raise HTTPException(404, "No such scan")
    for k in ("summary", "notes"):
        r[k] = json.loads(r[k]) if r.get(k) else None
    r["results"] = json.loads(r["results"] or "[]") if with_results else None
    return r


@app.get("/api/scans", dependencies=[Depends(require_auth)])
def scans_list():
    rows = db.q("SELECT id, started, finished, user, targets, profile, status, summary FROM scans ORDER BY id DESC")
    for r in rows:
        r["summary"] = json.loads(r["summary"]) if r.get("summary") else None
    return {"scans": rows}


@app.get("/api/scans/{scan_id}", dependencies=[Depends(require_auth)])
def scan_get(scan_id: int):
    r = _scan_row(scan_id)
    r["results"] = _mark_saved(r["results"])
    return r


@app.delete("/api/scans/{scan_id}", dependencies=[Depends(require_auth)])
def scan_delete(scan_id: int):
    _scan_row(scan_id, False)
    db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    db.audit(None, "scan_deleted", str(scan_id))
    return {"ok": True}


@app.get("/api/scans/{scan_id}/export", dependencies=[Depends(require_auth)])
def scan_export(scan_id: int, fmt: str = "html"):
    from . import reports
    r = _scan_row(scan_id)
    stamp = time.strftime("%Y%m%d-%H%M", time.localtime(r["started"] or 0))
    if fmt == "csv":
        body, mt, ext = reports.to_csv(r), "text/csv", "csv"
    elif fmt == "json":
        body, mt, ext = reports.to_json(r), "application/json", "json"
    elif fmt == "html":
        body, mt, ext = reports.to_html(r), "text/html", "html"
    else:
        raise HTTPException(400, "fmt must be csv, json or html")
    db.audit(None, "scan_exported", f"#{scan_id} as {ext}")
    return Response(body, media_type=mt + "; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="network-scan-{stamp}.{ext}"',
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"})


@app.get("/api/scans/compare/{a}/{b}", dependencies=[Depends(require_auth)])
def scan_compare(a: int, b: int):
    A, B = _scan_row(a), _scan_row(b)
    if (A["started"] or 0) > (B["started"] or 0):
        A, B = B, A
    return {"older": {k: A[k] for k in ("id", "started", "targets")}, "newer": {k: B[k] for k in ("id", "started", "targets")},
            **discovery.compare(A["results"], B["results"])}


# ---------------------------------------------------------------- settings / audit
@app.get("/api/settings", dependencies=[Depends(require_auth)])
def get_settings():
    return {"poll_interval": int(db.get_setting("poll_interval", "30"))}


@app.put("/api/settings", dependencies=[Depends(require_auth)])
def put_settings(body: dict):
    if "poll_interval" in body:
        db.set_setting("poll_interval", max(10, min(3600, int(body["poll_interval"]))))
    poller.wake()
    return get_settings()


@app.get("/api/audit", dependencies=[Depends(require_auth)])
def audit_log(limit: int = 300):
    return db.q("SELECT a.*, s.name FROM audit a LEFT JOIN servers s ON s.id=a.server_id "
                "ORDER BY a.id DESC LIMIT ?", (min(limit, 5000),))


@app.get("/api/audit/export", dependencies=[Depends(require_auth)])
def audit_export():
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time", "user", "address", "server", "action", "detail", "ok"])
    for r in db.q("SELECT a.*, s.name FROM audit a LEFT JOIN servers s ON s.id=a.server_id ORDER BY a.id DESC"):
        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])), r.get("user") or "", r.get("ip") or "",
                    r.get("name") or (r["server_id"] or ""), r["action"],
                    # neutralise spreadsheet formulas in user-controlled text
                    ("'" + r["detail"]) if (r["detail"] or "")[:1] in "=+-@" else r["detail"], "yes" if r["ok"] else "no"])
    db.audit(None, "audit_exported", "")
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="bmc-hub-activity-{time.strftime("%Y%m%d")}.csv"'})


# ---------------------------------------------------------------- pages
@app.get("/")
def index():
    return _page("index.html")


@app.get("/console/{sid}")
def console_page(sid: int, request: Request):
    s, _ = _session(request)
    if not s or auth.RANK[s["user"]["role"]] < auth.RANK["operator"]:
        return RedirectResponse("/#/login", status_code=302)
    kvmproxy.log(sid, "VNC fallback console window opened (not Dell's viewer)")
    return _page("console.html")


# ---------------------------------------------------------------- updates
@app.get("/api/version")
def version():
    return {"current": updates.current(), "asset": updates.asset_version()}


@app.get("/api/update", dependencies=[Depends(require_auth)])
async def update_status(refresh: bool = False):
    cur, lat = updates.current(), await updates.latest(force=refresh)
    return {"current": cur, "latest": lat, "config": updates.config(),
            "available": bool(lat.get("sha") and lat["sha"] != cur.get("sha")),
            "windows": os.name == "nt", "auto": updates.auto_enabled() if os.name == "nt" else None,
            "log": updates.log_tail()}


@app.post("/api/update/run", dependencies=[Depends(require_auth)])
def update_run():
    try:
        updates.run_now()
    except RuntimeError as e:
        raise HTTPException(400, str(e))
    db.audit(None, "update", "started from web UI")
    return {"ok": True}


@app.post("/api/update/auto", dependencies=[Depends(require_auth)])
def update_auto(body: dict):
    try:
        updates.set_auto(bool(body.get("enabled")))
    except RuntimeError as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "auto": updates.auto_enabled()}


@app.exception_handler(RedfishError)
async def rf_err(request, exc):
    request.state.err = str(exc)
    return JSONResponse({"detail": str(exc)}, status_code=400)


@app.exception_handler(HTTPException)
async def http_err(request, exc):
    request.state.err = exc.detail
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))


# ---------------------------------------------------------------- Dell HTML5 console (iDRAC7/8) through the Hub
KVM_COOKIE = "hub_kvm"


def _hub_addr(request):
    host = request.url.hostname or "localhost"
    port = request.url.port or (443 if request.url.scheme == "https" else 80)
    return host, port


@app.get("/api/servers/{sid}/console/readiness", dependencies=[Depends(require_auth)])
async def console_readiness(sid: int, force: bool = False):
    """Can Dell's remote console work here (licence, KVM port)? Cached 10 min; force=1 re-checks."""
    row = get_row(sid)
    st = poller.status.get(sid) or {}
    fw = ((st.get("data") or {}).get("idrac_fw") or ((inventory.cached(sid) or {}).get("system") or {}).get("idrac_fw")
          or db.get_setting(f"fwhint:{sid}") or "")
    legacy = bool(re.match(r"[12]\.", fw))
    try:
        r = await asyncio.wait_for(consolecheck.readiness(sid, row, poller.creds(row), legacy, force), 170)
    except asyncio.TimeoutError:
        return {"verdict": "unknown", "message": "The iDRAC took too long to answer the check.", "notes": []}
    kvmproxy.log(sid, f"readiness: {r.get('verdict')} - {r.get('message')} | licence={r.get('licence')} "
                      f"port={r.get('kvm_port')}:{r.get('port_state')} notes={r.get('notes')}"[:900])
    if r.get("kvm_port"):
        kvmproxy.kvm_port[sid] = r["kvm_port"]
    return r


@app.post("/api/servers/{sid}/kvm-event", dependencies=[Depends(require_auth)])
async def kvm_event(sid: int, request: Request):
    d = await request.json()
    kvmproxy.log(sid, f"console tab: {str(d.get('msg', ''))[:300]}")
    kvmproxy.save(sid)
    return {"ok": True}


@app.get("/api/servers/{sid}/kvm-log", dependencies=[Depends(require_auth)])
def kvm_log(sid: int):
    return {"lines": list(kvmproxy.trace.get(sid, []))}


@app.get("/kvm/{sid}/launch", dependencies=[Depends(require_auth)])
async def kvm_launch(sid: int, request: Request):
    row = get_row(sid)
    host, port = _hub_addr(request)
    kvmproxy.log(sid, f"launch requested from {request.client.host if request.client else '?'} (hub address {host}:{port})")
    try:
        url = await kvmproxy.start(sid, row, poller.creds(row), host, port)
    except Exception as e:
        kvmproxy.log(sid, f"launch FAILED: {e!r}")
        kvmproxy.save(sid)
        if not isinstance(e, legacyweb.LegacyError):
            e = legacyweb.LegacyError(net.describe(e))
        return HTMLResponse(f"""<!doctype html><meta charset=utf-8><link rel=stylesheet href="/static/style.css">
<div class="center"><div class="panel" style="max-width:560px"><h2>Couldn't open the Dell console</h2>
<p>{e}</p><p class="muted">The Hub uses the iDRAC's own HTML5 console (iDRAC7/8 firmware 2.30 or newer).</p>
<p><a href="/console/{sid}">Try the VNC console instead</a></p></div></div>""", status_code=400)
    db.audit(sid, "html5_console", "opened through the Hub")
    kvmproxy.log(sid, "launch OK - viewer page next")
    kvmproxy.save(sid)
    resp = RedirectResponse(url, status_code=302)
    # Chrome may still hold viewer scripts from an earlier (broken) attempt and never ask the Hub for them -
    # clear this site's HTTP cache so every launch loads Dell's files fresh through the Hub.
    resp.headers["Clear-Site-Data"] = '"cache"'
    resp.set_cookie(KVM_COOKIE, str(sid), httponly=True, samesite="strict", secure=request.url.scheme == "https")
    return resp


async def _kvm_http(sid, request: Request, path: str):
    row = get_row(sid)
    qs = request.url.query
    body = await request.body() if request.method in ("POST", "PUT") else None
    try:
        status_code, headers, content = await kvmproxy.proxy_http(
            sid, row, poller.creds(row), "/" + path + (f"?{qs}" if qs else ""), request.method, body, dict(request.headers))
    except Exception as e:
        kvmproxy.log(sid, kvmproxy.redact(f"FAILED {request.method} /{path[:120]}: {net.describe(e)}"))
        return Response(f"iDRAC unreachable: {net.describe(e)}", status_code=502)
    return Response(content, status_code=status_code, headers=headers)


@app.api_route("/kvm/{sid}/{path:path}", methods=["GET", "POST"], dependencies=[Depends(require_auth)])
async def kvm_files(sid: int, path: str, request: Request):
    if path == "__hublog":   # browser-side diagnostics from the injected script
        try:
            kvmproxy.browser_events(sid, json.loads(await request.body() or b"[]"))
            kvmproxy.save(sid)
        except Exception:
            pass
        return Response(status_code=204)
    return await _kvm_http(sid, request, path)


def _diag_extra(sid, row):
    st = poller.status.get(sid) or {}
    d = st.get("data") or {}
    return {"server": {"name": row["name"], "port": row["port"]}, "model": d.get("model"), "idrac_fw": d.get("idrac_fw"),
            "idrac_model": d.get("idrac_model"), "inventory_system": (inventory.cached(sid) or {}).get("system", {}),
            "hub_version": updates.current(), "license": (inventory.cached(sid) or {}).get("license"),
            "hub": net.hub_info(), "hub_requests": list(REQUESTS)[-250:], "hub_log_tail": _hub_log_tail()}


def _hub_log_tail(n=300):
    p = os.environ.get("IDRAC_HUB_LOG")
    if not p or not os.path.exists(p):
        return []
    try:
        with open(p, "rb") as f:
            f.seek(max(0, os.path.getsize(p) - 200_000))
            lines = f.read().decode("utf-8", "replace").splitlines()[-n:]
        return [kvmproxy.redact(l) for l in lines]
    except Exception as e:
        return [f"couldn't read hub log: {e}"]


@app.get("/api/servers/{sid}/kvm-diagnostics.txt", dependencies=[Depends(require_auth)])
def kvm_diagnostics_text(sid: int):
    row = get_row(sid)
    return Response(kvmproxy.summary_text(sid, _diag_extra(sid, row)), media_type="text/plain; charset=utf-8")


@app.get("/api/servers/{sid}/kvm-diagnostics.zip", dependencies=[Depends(require_auth)])
def kvm_diagnostics(sid: int):
    row = get_row(sid)
    extra = _diag_extra(sid, row)
    data = kvmproxy.bundle(sid, extra)
    fname = re.sub(r"[^A-Za-z0-9_-]+", "-", row["name"]).strip("-") or "idrac"
    return Response(data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="console-diagnostics-{fname}.zip"'})


@app.websocket("/")
async def kvm_ws_root(ws: WebSocket):
    await _kvm_ws(ws)


@app.websocket("/{path:path}")
async def kvm_ws_any(ws: WebSocket, path: str):
    await _kvm_ws(ws)


async def _kvm_ws(ws: WebSocket):
    """The Dell viewer's KVM socket: it was told the KVM is on the Hub, so relay it to the iDRAC's :5900."""
    if not ws_session(ws, "operator"):
        await ws.close(code=4401)
        return
    try:
        sid = int(ws.cookies.get(KVM_COOKIE, ""))
    except ValueError:
        await ws.close(code=4404)
        return
    row = poller.server_row(sid)
    if not row:
        await ws.close(code=4404)
        return
    qs = ws.scope.get("query_string", b"").decode()
    await kvmproxy.relay_ws(ws, sid, row, poller.creds(row), ws.scope.get("path", "/") + (f"?{qs}" if qs else ""))


@app.api_route("/{path:path}", methods=["GET", "POST"], include_in_schema=False)
async def kvm_fallback(path: str, request: Request):
    """Files the Dell viewer asks for by absolute path (/js/..., /images/...) while a console is open."""
    sid = request.cookies.get(KVM_COOKIE)
    sess, _ = _session(request)
    if sid and sid.isdigit() and sess and auth.RANK[sess["user"]["role"]] >= auth.RANK["operator"] \
            and poller.server_row(int(sid)) \
            and not path.startswith(("api/", "static/", "novnc/", "ws/")):
        return await _kvm_http(int(sid), request, path)
    raise HTTPException(404, "Not found")
