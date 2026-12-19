"""iDRAC7/8 web-UI API (pre-Redfish), used for the console screen preview on older iDRACs.

Login:   POST /data/login  user=..&password=..   -> XML with <authResult> and forwardUrl '...ST1=..,ST2=..'
Preview: GET  /data?get=consolepreview[auto <ms>]  then  GET /capconsole/scapture0.png?<ms>
Logout:  GET  /data/logout
The web session is reused for a couple of minutes (iDRAC8 logins are slow and sessions are limited),
then logged out so it doesn't hold one of the iDRAC's few web sessions.
"""
import asyncio
import re
import time

import httpx

from .net import SSL_CTX

AUTH_ERRORS = {
    "1": "wrong username or password", "2": "wrong username or password",
    "5": "all iDRAC web sessions are in use - log out of the iDRAC web page or wait a few minutes",
    "6": "the iDRAC asked for a second login step (two-factor / smart card) - not supported",
    "7": "this account is locked out for a few minutes after too many failed logins",
    "8": "the iDRAC is blocking this IP after failed logins - wait a few minutes",
}


BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"


def _decode(raw, headers):
    """Undo whatever compression the iDRAC really used, whatever its headers claim."""
    import zlib
    data = raw
    for _ in range(3):   # some files come gzip'd twice
        if data[:2] == b"\x1f\x8b":
            try:
                data = zlib.decompress(data, 16 + zlib.MAX_WBITS)
                continue
            except zlib.error:
                break
        enc = (headers.get("content-encoding") or "").lower()
        if "deflate" in enc and data is raw:
            for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
                try:
                    data = zlib.decompress(data, wbits)
                    break
                except zlib.error:
                    pass
        break
    return data


class LegacyError(Exception):
    pass


class _Relogin(Exception):
    pass


class _Session:
    def __init__(self, host, port, user, password):
        self.base = f"https://{host}" + ("" if port == 443 else f":{port}")
        self.user, self.password = user, password
        self.client = None
        self.st2 = None
        self.last = 0
        self.on_retry = None   # callback for retry notes (console diagnostics)
        self.busy = 0          # open KVM consoles using this web session (don't log it out under them)
        self.lock = asyncio.Lock()
        self.gate = asyncio.Semaphore(3)   # old iDRAC web servers stall when a browser fetches many files at once

    async def ensure(self):
        """Logged-in web session (re-login when old)."""
        async with self.lock:
            if not self.client or time.time() - self.last > 240:
                await self._login()
            self.last = time.time()

    def cookie(self):
        return "; ".join(f"{k}={v}" for k, v in self.client.cookies.items()) if self.client else ""

    async def request(self, method, path, content=None, headers=None):
        """Raw request to the iDRAC web server with this session's cookie + ST2 token."""
        await self.ensure()
        h = dict(self._h())
        h.update(headers or {})
        r = await self.client.request(method, self.base + path, content=content, headers=h)
        if r.status_code in (401, 403) or (r.headers.get("content-type", "").startswith("text/xml")
                                           and "<authResult>" in r.text[:400]):
            async with self.lock:
                await self._login()
            r = await self.client.request(method, self.base + path, content=content, headers=dict(self._h(), **(headers or {})))
        self.last = time.time()
        return r

    async def request_raw(self, method, path, content=None, headers=None):
        """Like request(), but returns (status, headers, body) with the body decoded by us: iDRAC7/8 label
        compression inconsistently (gzip files sent as 'deflate', double labels...), which breaks httpx."""
        await self.ensure()
        relogged, tries = False, 0
        while True:
            h = dict(self._h())
            h.update(headers or {})
            req = self.client.build_request(method, self.base + path, content=content, headers=h)
            try:
                async with self.gate:
                    r = await self.client.send(req, stream=True)
                    try:
                        raw = b"".join([c async for c in r.aiter_raw()])
                    finally:
                        await r.aclose()
            except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError,
                    httpx.ReadError, httpx.PoolTimeout) as e:
                tries += 1
                if tries >= 4:
                    raise
                if self.on_retry:
                    self.on_retry(f"{method} {path[:80]}: {e.__class__.__name__} - retry {tries}/3")
                await asyncio.sleep(1.5 * tries)
                continue
            if r.status_code == 503 and tries < 3:      # iDRAC busy
                tries += 1
                if self.on_retry:
                    self.on_retry(f"{method} {path[:80]}: iDRAC busy (503) - retry {tries}/3")
                await asyncio.sleep(1.5 * tries)
                continue
            relogin = r.status_code in (401, 403) or (r.headers.get("content-type", "").startswith("text/xml")
                                                      and b"<authResult>" in _decode(raw, r.headers)[:400])
            if relogin and not relogged:
                relogged = True
                async with self.lock:
                    await self._login()
                continue
            break
        self.last = time.time()
        return r.status_code, r.headers, _decode(raw, r.headers)

    async def _login(self):
        if self.client:
            await self.close()
        # Behave like the browser the iDRAC web UI expects. iDRAC8 answers 404 to requests without
        # browser-style Accept / Accept-Encoding headers (the same quirk Spotify's 'moob' tool works around).
        self.client = httpx.AsyncClient(verify=SSL_CTX, trust_env=False, timeout=httpx.Timeout(30, connect=15),
                                        limits=httpx.Limits(max_keepalive_connections=0),
                                        headers={"Connection": "close", "User-Agent": BROWSER_UA,
                                                 "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                                                 "Accept-Language": "en-US,en;q=0.8",
                                                 "Accept-Encoding": "gzip, deflate"})
        try:
            await self.client.get(self.base + "/login.html")            # sets the initial cookies
            r = await self.client.post(self.base + "/data/login", data={"user": self.user, "password": self.password},
                                       headers={"Referer": self.base + "/login.html"})
        except httpx.HTTPError as e:
            raise LegacyError(f"iDRAC web login failed: {e.__class__.__name__}")
        if r.status_code == 404:
            raise LegacyError("not an iDRAC7/8 web interface")
        res = re.search(r"<authResult>\s*(\d+)\s*</authResult>", r.text)
        if not res:
            raise LegacyError(f"unexpected login reply (HTTP {r.status_code})")
        if res.group(1) != "0":
            raise LegacyError("iDRAC web login refused: " + AUTH_ERRORS.get(res.group(1), f"code {res.group(1)}"))
        m = re.search(r"ST2=([0-9a-fA-F]+)", r.text)
        self.st2 = m.group(1) if m else None
        m1 = re.search(r"ST1=([0-9a-fA-F]+)", r.text)
        self.st1 = m1.group(1) if m1 else None
        fwd = re.search(r"<forwardUrl>([^<]+)</forwardUrl>", r.text)
        self.index_url = None
        if fwd:   # open the page the login forwards to - that's what activates the web session
            url = fwd.group(1).replace("defaultCred", "index")
            self.index_url = self.base + "/" + url.lstrip("/")
            try:
                idx = await self.client.get(self.index_url)
                if not self.st2:
                    t = re.search(r'var TOKEN_VALUE = "([0-9a-fA-F]+)"', idx.text)
                    self.st2 = t.group(1) if t else None
            except httpx.HTTPError:
                pass
        self.last = time.time()

    def _h(self):
        h = {"ST2": self.st2} if self.st2 else {}
        if getattr(self, "index_url", None):
            h["Referer"] = self.index_url
        return h

    async def screenshot(self):
        async with self.lock:
            for attempt in range(2):
                if not self.client or time.time() - self.last > 240:
                    await self._login()
                ts = int(time.time())
                try:
                    said, last = "", None
                    for mode in ("auto", "manual"):
                        r = await self.client.get(f"{self.base}/data?get=consolepreview[{mode}%20{ts}]", headers=self._h())
                        if (r.status_code in (401, 403) or "<authResult>" in r.text) and attempt == 0:
                            raise _Relogin()
                        said = re.sub(r"\s+", " ", r.text)[:120]
                        for i in range(5):
                            await asyncio.sleep(1.0 if i < 3 else 2.0)
                            img = await self.client.get(f"{self.base}/capconsole/scapture0.png?{int(time.time())}",
                                                        headers=dict(self._h(), Accept="image/webp,image/*,*/*;q=0.8"))
                            if img.content[:4] == b"\x89PNG" or img.content[:3] == b"\xff\xd8\xff":
                                self.last = time.time()
                                return img.content
                            last = f"HTTP {img.status_code} {len(img.content)} bytes"
                    raise LegacyError("the iDRAC made no preview image - usually the server's screen is off/asleep or "
                                      f"has no video signal (preview request HTTP {r.status_code} '{said}', image {last})")
                except _Relogin:
                    self.client = None
                    continue
                except httpx.HTTPError as e:
                    if attempt == 0:
                        self.client = None
                        continue
                    raise LegacyError(f"preview failed: {e.__class__.__name__}")
            raise LegacyError("preview failed")

    async def jnlp(self, title):
        """The Java console launcher the iDRAC's own 'Launch' button downloads (viewer.jnlp)."""
        from urllib.parse import quote
        async with self.lock:
            for attempt in range(2):
                if not self.client or time.time() - self.last > 240 or attempt:
                    await self._login()
                host = self.base.split("://", 1)[1]
                param = f"{host.split(':')[0]}@0@{quote(title)}@{int(time.time() * 1000)}" + \
                        (f"@ST1={self.st1}" if self.st1 else "")
                try:
                    r = await self.client.get(f"{self.base}/viewer.jnlp({param})", headers=self._h())
                except httpx.HTTPError as e:
                    if attempt == 0:
                        continue
                    raise LegacyError(f"couldn't download the console launcher: {e.__class__.__name__}")
                text = r.text
                if r.status_code == 200 and "<jnlp" in text:
                    self.last = time.time()
                    return text
                if attempt == 0:
                    continue
                hint = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", text))[:160]
                raise LegacyError(f"the iDRAC didn't hand out a Java launcher (HTTP {r.status_code}: {hint}). "
                                  "Its console plug-in may be set to HTML5 - use 'Switch iDRAC console to Java'.")

    async def close(self):
        c, self.client = self.client, None
        if c:
            try:
                await c.get(self.base + "/data/logout", headers=self._h())
            except Exception:
                pass
            await c.aclose()


_sessions: dict = {}


async def screenshot(sid, host, port, user, password):
    s = _sessions.get(sid)
    if not s or (s.user, s.password) != (user, password) or not s.base.endswith(host + ("" if port == 443 else f":{port}")):
        if s:
            await s.close()
        s = _sessions[sid] = _Session(host, port, user, password)
    return await s.screenshot()


async def jnlp(sid, host, port, user, password, title):
    s = _sessions.get(sid)
    if not s or (s.user, s.password) != (user, password) or not s.base.endswith(host + ("" if port == 443 else f":{port}")):
        if s:
            await s.close()
        s = _sessions[sid] = _Session(host, port, user, password)
    return await s.jnlp(title)


def session(sid, host, port, user, password):
    s = _sessions.get(sid)
    if not s or (s.user, s.password) != (user, password) or not s.base.endswith(host + ("" if port == 443 else f":{port}")):
        s = _sessions[sid] = _Session(host, port, user, password)
    return s


async def cleanup(max_idle=120):
    for sid, s in list(_sessions.items()):
        if s.client and time.time() - s.last > max_idle and not s.lock.locked() and not s.busy:
            await s.close()
