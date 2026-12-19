"""Dell's own iDRAC7/8 HTML5 virtual console, served through the Hub - no Java, no downloads, no login.

How it fits together (the iDRAC 8 recipe follows Rust Drac by Karubits, MIT licence,
https://github.com/karubits/rustdrac):
  1. The Hub logs in to the iDRAC web UI (/data/login -> ST1/ST2 + session cookie) and reads the
     per-login aimSession id and virtual-media privilege (/session?getSsnVar=aimSession,accessVirtualMedia).
  2. The browser loads Dell's viewer page through the Hub at /kvm/<id>/virtualconsolehtml5.html, so it's
     same-origin with the Hub. Every request it makes is relayed to the iDRAC with the session cookie.
  3. A small script injected into the page stands in for the iDRAC web UI window that normally opens the
     viewer (window.opener.top.localeObj) and for the "accept the certificate of port 5900" popup.
  4. The viewer is told the KVM lives at <hub host>:<hub port>, so its wss:// socket comes to the Hub,
     which relays it to wss://<idrac>:5900 (TLS to the iDRAC, the Hub's own certificate to the browser).
"""
import asyncio
import json
import re
import time
from urllib.parse import quote

from . import legacyweb
from .net import SSL_CTX

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "content-encoding", "content-length", "set-cookie",
       "strict-transport-security", "content-security-policy", "x-frame-options"}

_locale_cache: dict = {}
from collections import deque
trace: dict = {}       # sid -> recent requests/sockets, for "Console log"


capture: dict = {}     # sid -> {"files": [...], "frames": [...], "browser": [...], "started": ts}
TEXT_TYPES = ("html", "javascript", "json", "xml", "css", "text/plain", "ecmascript")
_SECRET = re.compile(r"((?:ST1|ST2|TokenKey|aimSession|VCSID2?|passwd|password|user)=)[^&\s\"'<>]+", re.I)
_TEMPCRED = re.compile(r'("(?:tempUser|tempPass)"\s*:\s*"|setRPCredential user:|pass(?:word)?:\s*)[^"\s]*', re.I)


def redact(text):
    return _TEMPCRED.sub(r"\1<redacted>", _SECRET.sub(r"\1<redacted>", text))


import base64 as _b64
import os as _os


def _cap_dir():
    from .db import DATA_DIR
    d = _os.path.join(DATA_DIR, "console_capture")
    _os.makedirs(d, exist_ok=True)
    return d


def _cap_path(sid):
    return _os.path.join(_cap_dir(), f"{sid}.json")


def _cap(sid):
    if sid not in capture:          # pick up a capture saved before a restart
        try:
            with open(_cap_path(sid)) as f:
                c = json.load(f)
            for x in c.get("files", []):
                if x.get("body_b64") is not None:
                    x["body"] = _b64.b64decode(x.pop("body_b64"))
            capture[sid] = c
            trace.setdefault(sid, deque(c.get("trace", []), maxlen=300))
        except Exception:
            capture[sid] = {"files": [], "frames": [], "browser": [], "started": time.time()}
    return capture[sid]


_dirty: set = set()


def save(sid=None):
    """Write captures to data/console_capture so they survive Hub restarts and updates."""
    for k in ([sid] if sid is not None else list(_dirty)):
        c = capture.get(k)
        if not c:
            continue
        out = dict(c, trace=list(trace.get(k, [])),
                   files=[{kk: vv for kk, vv in x.items() if kk != "body"} |
                          ({"body_b64": _b64.b64encode(x["body"]).decode()} if x.get("body") is not None else {})
                          for x in c["files"]])
        tmp = _cap_path(k) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(out, f)
        _os.replace(tmp, _cap_path(k))
        _dirty.discard(k)


def log(sid, msg):
    _cap(sid)
    _dirty.add(sid)
    trace.setdefault(sid, deque(maxlen=300)).append(f"{time.strftime('%H:%M:%S')} [pid {_os.getpid()}] {msg}")
    print(f"[kvm {sid}] {msg}", flush=True)
active: dict = {}      # sid -> number of open KVM sockets
kvm_port: dict = {}    # sid -> the iDRAC's virtual console port (read at launch)


DIAG_JS = r"""<script>(function () {
  // iDRAC Hub diagnostics: record what Dell's viewer does in the browser and send it to the Hub.
  var q = [], url = location.pathname.replace(/[^/]*$/, "__hublog");
  function send(type, msg) { try { q.push({ t: Date.now(), type: type, msg: String(msg).slice(0, 4000) }); } catch (e) {} }
  // Dell's viewer loads prototype.js, which adds Array/String toJSON methods that break JSON.stringify -
  // take them off just while we serialise.
  var realStringify = JSON.stringify, realFetch = window.fetch;
  function toJSON(v) {
    var saved = [], protos = [Array.prototype, String.prototype, Object.prototype, Number.prototype, Boolean.prototype, Date.prototype];
    protos.forEach(function (p) { if (Object.prototype.hasOwnProperty.call(p, "toJSON")) { saved.push([p, p.toJSON]); delete p.toJSON; } });
    try { return realStringify(v); } finally { saved.forEach(function (x) { x[0].toJSON = x[1]; }); }
  }
  function flush() {
    if (!q.length) return;
    try { var b = toJSON(q.splice(0, q.length));
      realFetch.call(window, url, { method: "POST", body: b, keepalive: true, headers: { "Content-Type": "application/json" } }); } catch (e) {} }
  setInterval(flush, 1000); window.addEventListener("pagehide", flush);
  window.__hubLog = send;
  send("page", location.pathname + " UA=" + navigator.userAgent);
  window.addEventListener("error", function (e) {
    if (e.target && e.target !== window && (e.target.src || e.target.href)) { send("resource-failed", e.target.tagName + " " + (e.target.src || e.target.href)); return; }
    send("js-error", (e.message || e) + " @ " + (e.filename || "") + ":" + (e.lineno || "") + ":" + (e.colno || "") + (e.error && e.error.stack ? "\n" + e.error.stack : ""));
  }, true);
  window.addEventListener("unhandledrejection", function (e) { send("promise-rejected", e.reason && (e.reason.stack || e.reason)); });
  ["log", "info", "warn", "error", "debug"].forEach(function (k) { var o = console[k]; console[k] = function () {
    try { var parts = [];   // plain loop: prototype.js replaces Array.prototype.map with one that breaks on 'arguments'
      for (var i = 0; i < arguments.length; i++) { var a = arguments[i];
        try { parts.push(typeof a === "object" ? toJSON(a) : String(a)); } catch (e) { parts.push(String(a)); } }
      send("console." + k, parts.join(" ")); } catch (e) {}
    return o.apply(console, arguments); }; });
  var RealWS = window.WebSocket;
  function HubWS(u, p) {
    send("ws-create", u + " protocols=" + JSON.stringify(p));
    var w = p === undefined ? new RealWS(u) : new RealWS(u, p), n = { in: 0, out: 0 };
    w.addEventListener("open", function () { send("ws-open", u + " protocol=" + w.protocol); });
    w.addEventListener("error", function () { send("ws-error", u + " readyState=" + w.readyState); });
    w.addEventListener("close", function (e) { send("ws-close", u + " code=" + e.code + " reason=" + e.reason + " clean=" + e.wasClean + " msgs in/out=" + n.in + "/" + n.out); });
    w.addEventListener("message", function () { n.in++; });
    var s0 = w.send.bind(w); w.send = function (d) { n.out++; return s0(d); };
    return w;
  }
  HubWS.prototype = RealWS.prototype; ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (k) { HubWS[k] = RealWS[k]; });
  window.WebSocket = HubWS;
  window.addEventListener("message", function (e) { send("postMessage-received", e.origin + " " + (typeof e.data === "string" ? e.data : JSON.stringify(e.data)).slice(0, 300)); });
  var realClose = window.close;
  window.close = function () {
    send("window-close", "the viewer tried to close this window\n" + (new Error().stack || "")); flush();
    if (window.__hubBanner) return;
    var d = window.__hubBanner = document.createElement("div");
    d.style.cssText = "position:fixed;top:40px;left:20px;right:20px;z-index:99999;background:#3a1d1d;color:#fff;padding:14px;font:14px sans-serif;border-radius:8px;white-space:pre-wrap";
    d.textContent = "Dell's viewer couldn't connect. Working out why...";
    (document.body || document.documentElement).appendChild(d);
    // show the Hub's own findings (port refused, diagnosis from the iDRAC's settings) right here
    var m = /\/kvm\/(\d+)\//.exec(location.pathname), tries = 0;
    function poll() {
      if (!m) return;
      realFetch.call(window, "/api/servers/" + m[1] + "/kvm-log").then(function (r) { return r.text(); }).then(function (t) {
        var lines = JSON.parse(t).lines || [], pick = [], start = 0;
        for (var k = 0; k < lines.length; k++) if (lines[k].indexOf("new console session") >= 0) start = k;
        for (var i = start; i < lines.length; i++) if (/DIAGNOSIS|FAILED|unreachable/.test(lines[i])) pick.push(lines[i].replace(/^\S+ \[pid \d+\] /, ""));
        var diag = null; for (var j = pick.length - 1; j >= 0; j--) if (/DIAGNOSIS/.test(pick[j])) { diag = pick[j]; break; }
        d.textContent = "Dell's viewer couldn't connect.\n\n" + (diag || (pick.length ? pick[pick.length - 1] + "\n\nChecking the iDRAC's settings..." : "Checking the iDRAC's settings...")) +
          "\n\nFull details: 'Download diagnostics' on the Hub's Console tab.";
        if (!diag && ++tries < 15) setTimeout(poll, 5000);
      }).catch(function () { if (++tries < 15) setTimeout(poll, 5000); });
    }
    setTimeout(poll, 1500);
  };
  var realOpen = window.open;
  window.__hubRealOpen = realOpen;
  window.open = function (u, n) { send("window-open", u + " name=" + n); return realOpen.apply(window, arguments); };
  var XO = XMLHttpRequest.prototype.open, XS = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (m, u) { this.__hub = m + " " + u; return XO.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function () { var x = this; x.addEventListener("loadend", function () {
    if (x.status >= 400 || x.status === 0) send("xhr-failed", x.__hub + " -> " + x.status); }); return XS.apply(this, arguments); };
  setTimeout(function () { send("snapshot-5s", "title=" + document.title + " text=" + (document.body ? document.body.innerText.slice(0, 500) : "")); }, 5000);
  setTimeout(function () { var c = document.querySelectorAll("canvas"); var dims = []; for (var i = 0; i < c.length; i++) dims.push(c[i].width + "x" + c[i].height); send("snapshot-15s", "canvases=" + dims.join(",") + " text=" + (document.body ? document.body.innerText.slice(0, 500) : "")); }, 15000);
})();</script>"""


def _shim(locale):
    """Stand-ins for the iDRAC web UI that normally opens the viewer (adapted from Rust Drac)."""
    return DIAG_JS + """<script>(function () {
  if (window.opener && window.opener.top && window.opener.top.localeObj) return;
  var main = { localeObj: %s, lang: "en", htmlViewerWindow: null, activeXWindow: null };
  main.top = main;
  try { Object.defineProperty(window, "opener", { value: main, configurable: true }); } catch (e) { window.opener = main; }
  // The viewer first opens https://<kvm host>:<kvm port>/ in a popup so the user can accept that port's
  // certificate, and waits for it to answer. The Hub's certificate is already accepted, so answer for it.
  var realOpen = window.__hubRealOpen || window.open;
  var log = window.__hubLog || function () {};
  window.open = function (url) {
    log("window-open", url);
    var t; try { t = new URL(url, location.href); } catch (e) { return realOpen.apply(window, arguments); }
    // Dell's viewer opens <kvm host:port>/ or /index.html and polls it with postMessage("Hello") until it gets a
    // message back whose origin is exactly that host:port; only then does it open the KVM WebSocket.
    // No real window is needed (the Hub's certificate is already accepted), so answer every popup the viewer opens.
    var m = /^[a-z]+:\\/\\/[^\\/?#]+/i.exec(String(url));
    var origin = m ? m[0] : t.origin;
    log("cert-check", "answered the viewer's popup " + t.pathname + " for " + origin);
    console.log("[iDRAC Hub] answered the viewer's certificate check for " + origin);
    var popup = { closed: false, location: { href: url }, document: {}, focus: function () {},
      close: function () { popup.closed = true; },
      postMessage: function () {
        if (popup.answered) return; popup.answered = true;
        setTimeout(function () {
          window.dispatchEvent(new MessageEvent("message", { data: "accepted", origin: origin }));
          if (origin !== t.origin) window.dispatchEvent(new MessageEvent("message", { data: "accepted", origin: t.origin }));
        }, 0);
      } };
    setTimeout(function () { try { popup.postMessage("x", "*"); } catch (e) {} }, 300);
    return popup;
  };
  window.__idracHub = true;
})();</script>""" % json.dumps(locale)


async def start(sid, row, creds, hub_host, hub_port):
    """Log in, read the KVM session vars and return the viewer URL (relative to the Hub)."""
    host, user, pw = creds
    s = legacyweb.session(sid, host, row["port"], user, pw)
    await s.ensure()
    if not s.st1 or not s.st2:
        raise legacyweb.LegacyError("the iDRAC login didn't return ST1/ST2 tokens - this doesn't look like an iDRAC7/8")
    r = await s.request("GET", "/session?getSsnVar=aimSession,accessVirtualMedia")
    try:
        vars_ = r.json().get("getSsnVar", {})
    except ValueError:
        raise legacyweb.LegacyError(f"couldn't read the console session id from the iDRAC (HTTP {r.status_code})")
    aim = vars_.get("aimSession")
    if aim is None:
        raise legacyweb.LegacyError("the iDRAC didn't give a console session id (aimSession)")
    vm = "true" if str(vars_.get("accessVirtualMedia")) == "1" else "false"
    kvm_port[sid] = 5900
    try:   # the iDRAC's virtual console port can be changed from Dell's default 5900
        pr = await s.request("GET", "/data?get=kvmPort")
        m = re.search(r"<kvmPort>\s*(\d+)\s*</kvmPort>", pr.text)
        if m:
            kvm_port[sid] = int(m.group(1))
    except Exception as e:
        log(sid, f"couldn't read the KVM port ({e.__class__.__name__}) - assuming 5900")
    if sid not in _locale_cache:
        try:
            lr = await s.request("GET", "/locale/locale_en.json")
            _locale_cache[sid] = lr.json().get("localeString", {})
        except Exception:
            _locale_cache[sid] = {}
    capture[sid] = {"files": [], "frames": [], "browser": [], "started": time.time()}
    old = list(trace.get(sid, []))[-20:]       # keep what led up to this launch (clicks, launch request)
    trace[sid] = deque(old + ["---- new console session ----"], maxlen=300)
    log(sid, f"console start: KVM port {kvm_port[sid]}, aimSession=<redacted> vmPriv={vm} locale={len(_locale_cache.get(sid) or {})} strings (aim={'set' if aim else 'empty'})")
    title = f"{row['name']}, User: {user}"
    q = (f"ipAddr={quote(hub_host)}&kvmPort={hub_port}&vmPriv={vm}&title={quote(title)}&lang=en"
         f"&aimSession={quote(str(aim))}&ST2={s.st2}&TokenName=ST1&TokenKey={s.st1}")
    return f"/kvm/{sid}/virtualconsolehtml5.html?{q}"


async def proxy_http(sid, row, creds, path_qs, method, body, req_headers):
    """Relay one browser request for the viewer's files/data to the iDRAC."""
    host, user, pw = creds
    s = legacyweb.session(sid, host, row["port"], user, pw)
    s.on_retry = lambda m: log(sid, redact("slow iDRAC: " + m))
    fwd = {k: v for k, v in req_headers.items() if k.lower() in ("accept", "content-type", "x-requested-with")}
    fwd["Accept-Encoding"] = "gzip, deflate"   # iDRAC 8 only serves gzip-compressed static files
    status, rh, content = await s.request_raw(method, path_qs, content=body or None, headers=fwd)
    ct = rh.get("content-type", "")
    log(sid, redact(f"{method} {path_qs[:160]} -> {status} {ct} {len(content)}B"
                    f"{' enc=' + rh['content-encoding'] if rh.get('content-encoding') else ''}"))
    cap = _cap(sid)
    if len(cap["files"]) < 400:
        keep = any(t in ct.lower() for t in TEXT_TYPES) or path_qs.split("?")[0].rsplit(".", 1)[-1].lower() in ("js", "html", "htm", "css", "json", "xml")
        cap["files"].append({"t": time.time(), "method": method, "path": redact(path_qs), "status": status, "type": ct,
                             "encoding": rh.get("content-encoding"), "size": len(content),
                             "body": content if keep and len(content) < 3_000_000 else None})
    headers = {k: v for k, v in rh.items() if k.lower() not in HOP}
    if path_qs.split("?")[0].endswith("virtualconsolehtml5.html") and b"<head" in content[:4000].lower():
        shim = _shim(_locale_cache.get(sid, {})).encode()
        content = re.sub(rb"(<head[^>]*>)", lambda m: m.group(1) + shim, content, count=1, flags=re.I)
    headers["Cache-Control"] = "no-store"
    return status, headers, content


def _frame(sid, direction, data):
    b = data if isinstance(data, (bytes, bytearray)) else data.encode()
    _cap(sid)["frames"].append({"t": time.time(), "dir": direction, "kind": "binary" if isinstance(data, (bytes, bytearray)) else "text",
                                "size": len(b), "head": bytes(b[:96]).hex()})


def browser_events(sid, events):
    cap = _cap(sid)
    for e in events[:200]:
        msg = redact(str(e.get("msg", "")))
        cap["browser"].append({"t": e.get("t"), "type": e.get("type"), "msg": msg})
        if e.get("type") not in ("console.debug",):
            log(sid, f"browser {e.get('type')}: {msg[:300]}")


def bundle(sid, extra):
    """Zip of everything about the last console attempt (secrets removed)."""
    import io
    import zipfile
    save(sid) if sid in capture else None
    cap = _cap(sid)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", "iDRAC Hub console diagnostics. Session tokens and passwords are redacted.\n"
                                 "trace.txt - hub log; browser.json - what Dell's viewer did in the browser;\n"
                                 "requests.json - every file the viewer loaded; files/ - the text files themselves;\n"
                                 "kvm_frames.json - first frames of the KVM connection (sizes + first bytes).\n")
        lines = list(trace.get(sid, []))
        z.writestr("trace.txt", "\n".join(lines) if lines else
                   "NO CONSOLE ATTEMPT RECORDED for this server yet. Open the remote console first, wait ~20 s, then download again.")
        z.writestr("hub_requests.txt", "\n".join(extra.pop("hub_requests", []) or ["(none)"]))
        z.writestr("hub_log_tail.txt", "\n".join(extra.pop("hub_log_tail", []) or ["(no log file)"]))
        z.writestr("browser.json", json.dumps(cap["browser"], indent=1))
        z.writestr("kvm_frames.json", json.dumps(cap["frames"], indent=1))
        z.writestr("info.json", json.dumps(extra, indent=1, default=str))
        reqs = []
        for i, f in enumerate(cap["files"]):
            name = None
            if f.get("body") is not None:
                base = re.sub(r"[^A-Za-z0-9._-]+", "_", f["path"].split("?")[0].strip("/"))[-80:] or "index"
                name = f"files/{i:03d}_{base}"
                body = f["body"]
                try:
                    body = redact(body.decode("utf-8")).encode()
                except UnicodeDecodeError:
                    pass
                z.writestr(name, body)
            reqs.append({k: v for k, v in f.items() if k != "body"} | {"saved_as": name})
        z.writestr("requests.json", json.dumps(reqs, indent=1))
    return buf.getvalue()


def summary_text(sid, extra):
    """Plain-text version of the diagnostics (no viewer files) to copy & paste."""
    cap = _cap(sid)
    reqs = extra.pop("hub_requests", [])
    extra.pop("hub_log_tail", None)
    out = ["== iDRAC Hub console diagnostics ==", json.dumps(extra, default=str)[:1500], "", "== hub trace =="]
    out += list(trace.get(sid, []))[-120:] or ["NO CONSOLE ATTEMPT RECORDED for this server"]
    out += ["", "== requests the hub received (newest last) =="] + reqs[-80:]
    out += ["", "== browser (Dell viewer) =="]
    out += [f"{time.strftime('%H:%M:%S', time.localtime((e.get('t') or 0) / 1000))} {e.get('type')}: {e.get('msg', '')[:600]}"
            for e in cap["browser"][-150:]]
    out += ["", "== KVM frames (first bytes) =="]
    out += [f"{f['dir']} {f['kind']} {f['size']}B {f['head'][:64]}" for f in cap["frames"][:30]]
    return "\n".join(out)


async def _explain_kvm_refused(sid, row, creds, port, err):
    """The iDRAC's KVM port didn't answer - collect the iDRAC's own view (Redfish, web API, racadm) so the
    reason is in the diagnostics, and only state a diagnosis the evidence supports."""
    from . import poller, ssh
    host, user, pw = creds
    found = {}

    # 1. Redfish attributes (iDRAC7/8 2.40+)
    try:
        c = await poller.client_for(row)
        attrs = await asyncio.wait_for(c.attributes(), 40)
        keep = {k: v for k, v in attrs.items()
                if k.split(".")[0] in ("VirtualConsole", "VNCServer", "Lockdown", "RFS", "VirtualMedia")
                or "licen" in k.lower()}
        found.update(keep)
        log(sid, "Redfish attributes: " + (json.dumps(keep)[:1200] if keep else f"none of interest ({len(attrs)} attributes read)"))
    except Exception as e:
        log(sid, f"Redfish attributes not readable: {e!r}"[:300])

    # 2. the web API the iDRAC's own pages use (unknown keys are simply left out of the reply)
    try:
        s = legacyweb.session(sid, host, row["port"], user, pw)
        r = await s.request("GET", "/data?get=kvmEnabled,kvmPort,kvmMaxSessions,kvmActiveSessions,vncEnabled,"
                                   "vncPort,vcPluginType,licenseType,license,racLicense")
        log(sid, "iDRAC web data: " + redact(re.sub(r"\s+", " ", r.text))[:800])
        for k, v in re.findall(r"<(\w+)>([^<]*)</\1>", r.text):
            found.setdefault("web." + k, v)
    except Exception as e:
        log(sid, f"iDRAC web data not readable: {e!r}"[:300])

    # 3. racadm over SSH
    try:
        out = await ssh.run(host, row.get("ssh_port") or 22, user, pw, "racadm get iDRAC.VirtualConsole", timeout=40)
        lines = [l.strip() for l in out.splitlines() if "=" in l]
        log(sid, "racadm iDRAC.VirtualConsole: " + (" | ".join(lines)[:900] if lines else
                 f"NO SETTINGS RETURNED - raw reply: {out.strip()[:300]!r}"))
        for l in lines:
            k, _, v = l.partition("=")
            found.setdefault("VirtualConsole.1." + k.strip().lstrip("#").split(".")[-1], v.strip())
    except Exception as e:
        log(sid, f"racadm not readable over SSH: {e!r}"[:300])

    def val(*keys):
        for k in keys:
            for fk, fv in found.items():
                if fk.lower() == k.lower():
                    return str(fv)
        return None

    enable = val("VirtualConsole.1.Enable", "web.kvmEnabled")
    vport = val("VirtualConsole.1.Port", "web.kvmPort")
    vnc = val("VNCServer.1.Enable", "web.vncEnabled")
    active = val("VirtualConsole.1.ActiveSessions", "web.kvmActiveSessions")
    if enable is not None and enable.lower() in ("disabled", "0", "false"):
        log(sid, "DIAGNOSIS: Virtual Console is DISABLED on this iDRAC - enable it in the iDRAC web page "
                 "(iDRAC Settings > Virtual Console > Enabled)")
    elif vport and vport.isdigit() and int(vport) != port:
        log(sid, f"DIAGNOSIS: the iDRAC's console port is {vport}, not {port} - the Hub will use that next time")
        kvm_port[sid] = int(vport)
    elif vnc and vnc.lower() in ("enabled", "1", "true"):
        log(sid, "DIAGNOSIS: the iDRAC's VNC server is ON - on iDRAC7/8 it can lock out the Virtual Console. "
                 "Turn VNC off (Console tab > Fallback > Turn VNC off) and try again")
    elif enable is None:
        log(sid, f"DIAGNOSIS UNKNOWN: this iDRAC wouldn't report its Virtual Console settings. Port {port} is closed on "
                 f"{host}. Most likely: Virtual Console needs an iDRAC Enterprise licence (Express has none), or it's "
                 f"disabled - check the iDRAC web page: Overview > Licenses, and iDRAC Settings > Virtual Console")
    else:
        log(sid, f"DIAGNOSIS: Virtual Console reports enabled (port {vport or port}, active sessions {active}) yet {host}:{port} "
                 f"refuses connections - the console service on the iDRAC is stuck, or something between the Hub and "
                 f"{host} blocks port {port}")
    save(sid)


async def relay_ws(ws, sid, row, creds, path_qs):
    """Browser WebSocket <-> wss://<idrac>:5900 (the iDRAC 7/8 KVM)."""
    try:
        from websockets.asyncio.client import connect
        hdr_kw = "additional_headers"
    except ImportError:   # websockets < 13
        from websockets import connect
        hdr_kw = "extra_headers"
    host, user, pw = creds
    s = legacyweb.session(sid, host, row["port"], user, pw)
    sub = ws.scope.get("subprotocols") or []
    port = kvm_port.get(sid, 5900)
    url = f"wss://{host}:{port}{path_qs or '/'}"
    kw = {hdr_kw: {"Origin": f"https://{host}", "Cookie": s.cookie()}}
    try:
        try:   # never go through a system proxy to reach the iDRAC (websockets >= 15 uses one by default)
            conn = connect(url, ssl=SSL_CTX, subprotocols=sub or None, max_size=None, compression=None,
                           open_timeout=15, proxy=None, **kw)
        except TypeError:
            conn = connect(url, ssl=SSL_CTX, subprotocols=sub or None, max_size=None, compression=None,
                           open_timeout=15, **kw)
        upstream = await asyncio.wait_for(conn, 20)
    except Exception as e:
        log(sid, f"KVM socket {url} subprotocols={sub} FAILED: {e!r}")
        await ws.accept(subprotocol=sub[0] if sub else None)
        await ws.close(code=1011, reason=f"iDRAC KVM port {port} unreachable: {e.__class__.__name__}"[:120])
        asyncio.create_task(_explain_kvm_refused(sid, row, creds, port, e))
        return
    # Chrome refuses the socket unless the server echoes one of the subprotocols it asked for
    chosen = upstream.subprotocol or (sub[0] if sub else None)
    await ws.accept(subprotocol=chosen)
    log(sid, f"KVM socket {url} open (browser asked {sub}, iDRAC chose {upstream.subprotocol}, sent {chosen})")
    counts = {"up": 0, "down": 0}
    s.busy += 1
    active[sid] = active.get(sid, 0) + 1
    try:
        async def up():
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    break
                data = msg.get("bytes") if msg.get("bytes") is not None else msg.get("text")
                if data is None:
                    continue
                if counts["up"] < 40:
                    _frame(sid, "browser->iDRAC", data)
                await upstream.send(data)
                counts["up"] += 1

        async def down():
            async for m in upstream:
                if counts["down"] < 40:
                    _frame(sid, "iDRAC->browser", m)
                counts["down"] += 1
                if isinstance(m, (bytes, bytearray)):
                    await ws.send_bytes(bytes(m))
                else:
                    await ws.send_text(m)
        tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in tasks:
            t.cancel()
    finally:
        log(sid, f"KVM socket closed: {counts['up']} msgs browser->iDRAC, {counts['down']} iDRAC->browser"
                 f"{' (iDRAC closed: ' + str(getattr(upstream, 'close_code', '')) + ' ' + str(getattr(upstream, 'close_reason', '') or '') + ')' if getattr(upstream, 'close_code', None) else ''}")
        s.busy -= 1
        s.last = time.time()
        active[sid] = max(0, active.get(sid, 1) - 1)
        try:
            await upstream.close()
        except Exception:
            pass
        try:
            await ws.close()
        except Exception:
            pass
