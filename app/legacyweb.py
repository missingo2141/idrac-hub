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


class LegacyError(Exception):
    pass


class _Session:
    def __init__(self, host, port, user, password):
        self.base = f"https://{host}" + ("" if port == 443 else f":{port}")
        self.user, self.password = user, password
        self.client = None
        self.st2 = None
        self.last = 0
        self.lock = asyncio.Lock()

    async def _login(self):
        if self.client:
            await self.close()
        self.client = httpx.AsyncClient(verify=SSL_CTX, trust_env=False, timeout=httpx.Timeout(25, connect=8),
                                        limits=httpx.Limits(max_keepalive_connections=0),
                                        headers={"Connection": "close"})
        try:
            r = await self.client.post(self.base + "/data/login", data={"user": self.user, "password": self.password})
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
        self.last = time.time()

    def _h(self):
        return {"ST2": self.st2} if self.st2 else {}

    async def screenshot(self):
        async with self.lock:
            for attempt in range(2):
                if not self.client or time.time() - self.last > 240:
                    await self._login()
                ts = int(time.time() * 1000)
                try:
                    r = await self.client.get(f"{self.base}/data?get=consolepreview[auto%20{ts}]", headers=self._h())
                    if (r.status_code in (401, 403) or "<authResult>" in r.text) and attempt == 0:
                        self.client = None
                        continue
                    said = re.sub(r"\s+", " ", r.text)[:160]
                    last = None
                    for i in range(8):
                        await asyncio.sleep(1.0 if i < 4 else 2.0)
                        for path in (f"/capconsole/scapture0.png?{ts}", f"/capconsole/scapture0.png"):
                            img = await self.client.get(self.base + path, headers=self._h())
                            if img.content[:4] == b"\x89PNG" or img.content[:3] == b"\xff\xd8\xff":
                                self.last = time.time()
                                return img.content
                            last = f"HTTP {img.status_code} {img.headers.get('content-type', '')} {len(img.content)} bytes"
                    raise LegacyError("the iDRAC didn't produce a preview image (it needs the server powered on with "
                                      f"video, and a licence that includes the console). iDRAC replied: preview request "
                                      f"HTTP {r.status_code} '{said}', image {last}")
                except httpx.HTTPError as e:
                    if attempt == 0:
                        self.client = None
                        continue
                    raise LegacyError(f"preview failed: {e.__class__.__name__}")
            raise LegacyError("preview failed")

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


async def cleanup(max_idle=120):
    for sid, s in list(_sessions.items()):
        if s.client and time.time() - s.last > max_idle and not s.lock.locked():
            await s.close()
