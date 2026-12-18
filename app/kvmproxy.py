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


def log(sid, msg):
    trace.setdefault(sid, deque(maxlen=300)).append(f"{time.strftime('%H:%M:%S')} {msg}")
    print(f"[kvm {sid}] {msg}", flush=True)
active: dict = {}      # sid -> number of open KVM sockets


def _shim(locale):
    """Stand-ins for the iDRAC web UI that normally opens the viewer (adapted from Rust Drac)."""
    return """<script>(function () {
  if (window.opener && window.opener.top && window.opener.top.localeObj) return;
  var main = { localeObj: %s, htmlViewerWindow: null, activeXWindow: null };
  main.top = main;
  try { Object.defineProperty(window, "opener", { value: main, configurable: true }); } catch (e) { window.opener = main; }
  // The viewer first opens https://<kvm host>:<kvm port>/ in a popup so the user can accept that port's
  // certificate, and waits for it to answer. The Hub's certificate is already accepted, so answer for it.
  var realOpen = window.open;
  window.open = function (url) {
    var t; try { t = new URL(url, location.href); } catch (e) { return realOpen.apply(window, arguments); }
    var isCertCheck = (t.pathname === "/" || t.pathname === "") && !/\\.html?$/i.test(t.pathname);
    if (/\\/(index|login|start|default)\\.html?$/i.test(t.pathname)) {   // the iDRAC main UI: not here
      console.log("[iDRAC Hub] viewer asked to open " + t.pathname + " - ignored");
      return { closed: false, focus: function () {}, close: function () {}, postMessage: function () {}, location: { href: url }, document: {} };
    }
    if (!isCertCheck) return realOpen.apply(window, arguments);
    var popup = { closed: false, location: { href: url }, focus: function () {}, close: function () { popup.closed = true; },
      postMessage: function () {
        if (popup.answered) return; popup.answered = true;
        setTimeout(function () { window.dispatchEvent(new MessageEvent("message", { data: "accepted", origin: t.origin })); }, 0);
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
    if sid not in _locale_cache:
        try:
            lr = await s.request("GET", "/locale/locale_en.json")
            _locale_cache[sid] = lr.json().get("localeString", {})
        except Exception:
            _locale_cache[sid] = {}
    log(sid, f"console start: aimSession={aim} vmPriv={vm} locale={len(_locale_cache.get(sid) or {})} strings")
    title = f"{row['name']}, User: {user}"
    q = (f"ipAddr={quote(hub_host)}&kvmPort={hub_port}&vmPriv={vm}&title={quote(title)}&lang=en"
         f"&aimSession={quote(str(aim))}&ST2={s.st2}&TokenName=ST1&TokenKey={s.st1}")
    return f"/kvm/{sid}/virtualconsolehtml5.html?{q}"


async def proxy_http(sid, row, creds, path_qs, method, body, req_headers):
    """Relay one browser request for the viewer's files/data to the iDRAC."""
    host, user, pw = creds
    s = legacyweb.session(sid, host, row["port"], user, pw)
    fwd = {k: v for k, v in req_headers.items() if k.lower() in ("accept", "content-type", "x-requested-with")}
    fwd["Accept-Encoding"] = "gzip, deflate"   # iDRAC 8 only serves gzip-compressed static files
    status, rh, content = await s.request_raw(method, path_qs, content=body or None, headers=fwd)
    log(sid, f"{method} {path_qs[:140]} -> {status} {rh.get('content-type', '')} {len(content)}B"
             f"{' enc=' + rh['content-encoding'] if rh.get('content-encoding') else ''}")
    headers = {k: v for k, v in rh.items() if k.lower() not in HOP}
    if path_qs.split("?")[0].endswith("virtualconsolehtml5.html") and b"<head" in content[:4000].lower():
        shim = _shim(_locale_cache.get(sid, {})).encode()
        content = re.sub(rb"(<head[^>]*>)", lambda m: m.group(1) + shim, content, count=1, flags=re.I)
    headers["Cache-Control"] = "no-store"
    return status, headers, content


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
    url = f"wss://{host}:5900{path_qs or '/'}"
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
        await ws.close(code=1011, reason=f"iDRAC KVM port 5900 unreachable: {e.__class__.__name__}"[:120])
        return
    await ws.accept(subprotocol=upstream.subprotocol)
    log(sid, f"KVM socket {url} open (subprotocol {upstream.subprotocol})")
    counts = {"up": 0, "down": 0}
    s.busy += 1
    active[sid] = active.get(sid, 0) + 1
    try:
        async def up():
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    break
                if msg.get("bytes") is not None:
                    await upstream.send(msg["bytes"])
                elif msg.get("text") is not None:
                    await upstream.send(msg["text"])
                counts["up"] += 1

        async def down():
            async for m in upstream:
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
