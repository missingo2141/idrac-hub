"""Shared network helpers: a TLS context that works with old BMC firmware, and step-by-step diagnostics."""
import asyncio
import platform
import socket
import ssl
import sys
import time

import httpx


def bmc_ssl_context() -> ssl.SSLContext:
    """iDRACs use self-signed certs and (on older firmware) TLS 1.0/1.1, weak ciphers and no secure
    renegotiation. Python 3.12+ ships OpenSSL 3, which refuses all of that by default."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, AttributeError):
        pass
    for ciphers in ("ALL:@SECLEVEL=0", "ALL"):
        try:
            ctx.set_ciphers(ciphers)
            break
        except ssl.SSLError:
            continue
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return ctx


SSL_CTX = bmc_ssl_context()


def http_client(timeout, keepalive=False) -> httpx.AsyncClient:
    """No keep-alive by default: iDRAC8 (and some other BMCs) send bodies that don't match their
    Content-Length, so a reused connection reads garbage ("illegal status line ... ur HTTP/1.1")."""
    limits = httpx.Limits(max_keepalive_connections=None if keepalive else 0, max_connections=8)
    return httpx.AsyncClient(verify=SSL_CTX, timeout=timeout, trust_env=False, limits=limits,
                             headers={} if keepalive else {"Connection": "close"})


def describe(e: BaseException) -> str:
    """Readable error, including the root cause httpx tends to hide."""
    parts, seen = [], set()
    cur = e
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        msg = str(cur).strip()
        name = type(cur).__name__
        if isinstance(cur, (asyncio.TimeoutError, TimeoutError)) or name.endswith("Timeout"):
            msg = msg or "timed out"
        if isinstance(cur, ConnectionRefusedError):
            msg = "connection refused (port closed)"
        if getattr(cur, "winerror", None) in (10060,):
            msg = "timed out (no reply)"
        if getattr(cur, "winerror", None) in (10061,):
            msg = "connection refused (port closed)"
        if getattr(cur, "winerror", None) in (10065, 10051):
            msg = "no route to host - is the iDRAC network reachable from this server?"
        if msg and msg not in parts:
            parts.append(f"{msg}")
        nxt = cur.__cause__
        if nxt is None and (isinstance(cur, httpx.HTTPError) or not str(cur).strip()):
            nxt = cur.__context__  # httpx wraps the real socket/TLS error this way
        cur = nxt
    return " <- ".join(parts) or type(e).__name__


def hub_info():
    ips = []
    try:
        import psutil
        for iface, addrs in psutil.net_if_addrs().items():
            for a in addrs:
                if a.family == socket.AF_INET and not a.address.startswith("127."):
                    ips.append(f"{iface}: {a.address}/{a.netmask}")
    except Exception:
        pass
    others = []
    try:
        import psutil
        me = psutil.Process()
        fam = {me.pid} | {p.pid for p in me.parents()}
        for p in psutil.process_iter(["pid", "cmdline", "create_time"]):
            c = " ".join(p.info["cmdline"] or [])
            if "serve.py" in c and p.info["pid"] not in fam:
                others.append({"pid": p.info["pid"], "started": p.info["create_time"], "cmd": c[:200]})
    except Exception:
        pass
    import os
    return {"pid": os.getpid(), "started": os.environ.get("IDRAC_HUB_STARTED"), "other_hub_processes": others,
            "platform": platform.platform(), "python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION,
            "loop": _loop_name(), "interfaces": ips}


def _loop_name():
    try:
        return type(asyncio.get_running_loop()).__name__
    except RuntimeError:
        return "n/a"


async def _timed(coro, timeout):
    t = time.perf_counter()
    r = await asyncio.wait_for(coro, timeout)
    return r, round((time.perf_counter() - t) * 1000)


async def diagnose(host: str, port: int = 443, username: str | None = None, password: str | None = None,
                   ssh_port: int = 22):
    steps = []

    def add(step, ok, detail, ms=None):
        steps.append({"step": step, "ok": ok, "detail": detail, "ms": ms})

    # 1. name / address
    try:
        infos, ms = await _timed(asyncio.get_running_loop().getaddrinfo(host, port, family=socket.AF_INET), 5)
        ip = infos[0][4][0]
        add("Resolve address", True, ip, ms)
    except Exception as e:
        add("Resolve address", False, describe(e))
        return steps
    # 2. TCP
    try:
        (_, w), ms = await _timed(asyncio.open_connection(ip, port), 5)
        w.close()
        add(f"TCP connect {ip}:{port}", True, "port open", ms)
    except Exception as e:
        add(f"TCP connect {ip}:{port}", False, describe(e) +
            " — check this server is on (or routed to) the iDRAC network and nothing blocks it")
        tcp_ok = False
    else:
        tcp_ok = True
    # 3. TLS
    if tcp_ok:
        try:
            (r, w), ms = await _timed(asyncio.open_connection(ip, port, ssl=SSL_CTX, server_hostname=None), 8)
            so = w.get_extra_info("ssl_object")
            add("TLS handshake", True, f"{so.version()} {so.cipher()[0]}" if so else "ok", ms)
            w.close()
        except Exception as e:
            add("TLS handshake", False, describe(e))
    # 4. Redfish root
    if tcp_ok:
        base = f"https://{host}" + ("" if port == 443 else f":{port}")
        async with http_client(httpx.Timeout(15, connect=6)) as c:
            try:
                r, ms = await _timed(c.get(base + "/redfish/v1"), 15)
                if r.status_code == 200:
                    try:
                        j = r.json()
                    except ValueError:
                        add("Redfish service", False, "HTTPS works but /redfish/v1 isn't Redfish - not an iDRAC, "
                            "or very old iDRAC firmware (update to iDRAC7/8 2.40+ or use iDRAC9)", ms)
                        j = None
                if r.status_code == 200 and j is not None:
                    add("Redfish service", True, f"{j.get('Vendor') or ''} {j.get('Product') or j.get('Name') or ''} "
                                                 f"(Redfish {j.get('RedfishVersion')})".strip(), ms)
                elif r.status_code != 200:
                    add("Redfish service", False, f"HTTP {r.status_code} — Redfish may be disabled "
                        "(iDRAC Settings > Services > Redfish) or firmware too old", ms)
            except Exception as e:
                add("Redfish service", False, describe(e))
            # 5. login
            if username and password:
                try:
                    r, ms = await _timed(c.post(base + "/redfish/v1/SessionService/Sessions",
                                                json={"UserName": username, "Password": password}), 20)
                    if r.status_code in (200, 201):
                        add("Login", True, f"session created as {username}", ms)
                        tok, loc = r.headers.get("X-Auth-Token"), r.headers.get("Location")
                        if tok and loc:
                            try:
                                await c.delete(loc if loc.startswith("http") else base + loc,
                                               headers={"X-Auth-Token": tok})
                            except Exception:
                                pass
                    elif r.status_code == 401:
                        add("Login", False, "401 — wrong username or password (or account locked out "
                                            "after failed attempts; iDRAC blocks the IP for a few minutes)", ms)
                    else:
                        txt = r.text[:300]
                        add("Login", False, f"HTTP {r.status_code}: {txt}", ms)
                except Exception as e:
                    add("Login", False, describe(e))
    # 6. SSH
    try:
        (_, w), ms = await _timed(asyncio.open_connection(ip, ssh_port), 4)
        w.close()
        add(f"SSH port {ssh_port} (racadm)", True, "open", ms)
    except Exception as e:
        add(f"SSH port {ssh_port} (racadm)", False, describe(e) + " (only needed for racadm/VNC fallback)")
    # 7. IPMI ping
    try:
        from .discovery import RMCP_PING, _RMCP
        loop = asyncio.get_running_loop()
        proto = _RMCP()
        tr, _ = await loop.create_datagram_endpoint(lambda: proto, local_addr=("0.0.0.0", 0), family=socket.AF_INET)
        t = time.perf_counter()
        for _ in range(3):
            tr.sendto(RMCP_PING, (ip, 623))
            await asyncio.sleep(0.5)
            if proto.replies:
                break
        tr.close()
        ok = ip in proto.replies
        add("IPMI (UDP 623)", ok, "responds" if ok else "no reply — enable IPMI over LAN for fan control",
            round((time.perf_counter() - t) * 1000))
    except Exception as e:
        add("IPMI (UDP 623)", False, describe(e))
    return steps
