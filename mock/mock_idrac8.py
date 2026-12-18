"""Misbehaving iDRAC8-style front for mock_idrac.py, to reproduce real iDRAC8 quirks:
- Redfish root says only "Root Service" / 1.0.0 (no Vendor / Product)
- Content-Length one-off-short on some replies -> garbage on a reused keep-alive connection
- HTTP 503 when more than 2 requests are in flight
python mock/mock_idrac8.py 127.0.0.5 127.0.0.2   (listen ip, backend ip)
"""
import asyncio
import json
import ssl
import sys

import httpx

LISTEN, BACKEND = sys.argv[1], sys.argv[2]
inflight = 0


async def handle(reader, writer):
    global inflight
    client = httpx.AsyncClient(verify=False, trust_env=False)
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            lines = head.decode().split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            hdrs = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
            body = await reader.readexactly(int(hdrs.get("content-length", "0"))) if hdrs.get("content-length") else b""
            inflight += 1
            try:
                if inflight > 2:
                    status, out, extra = 503, b'{"error":"busy"}', {}
                elif path == "/data/login" and method == "POST":
                    ok = b"password=calvin" in body
                    xml = ("<?xml version='1.0' encoding='UTF-8'?><root><status>ok</status><authResult>0</authResult>"
                           "<forwardUrl>index.html?ST1=aaa111,ST2=bbb222</forwardUrl></root>") if ok else \
                          "<?xml version='1.0' encoding='UTF-8'?><root><status>ok</status><authResult>1</authResult></root>"
                    status, out, extra = 200, xml.encode(), ({"Set-Cookie": "-http-session-=s3ss10n; path=/; secure; HttpOnly"} if ok else {})
                elif path.startswith("/session?getSsnVar") or path.startswith("/locale/") or \
                        path.startswith("/virtualconsolehtml5.html") or path.startswith("/js/") or path.startswith("/images/"):
                    authed = "-http-session-=s3ss10n" in hdrs.get("cookie", "")
                    gz = "gzip" in hdrs.get("accept-encoding", "")
                    if not authed:
                        status, out, extra = 401, b"<root><authResult>1</authResult></root>", {}
                    elif path.startswith("/session"):
                        status, out, extra = 200, b'{"getSsnVar":{"aimSession":"7","accessVirtualMedia":"1"}}', {}
                    elif not gz and not path.startswith("/session"):
                        status, out, extra = 404, b"<html>404</html>", {}     # iDRAC8 quirk
                    elif path.startswith("/locale/"):
                        status, out, extra = 200, b'{"localeString":{"vc_title":"Virtual Console (fake iDRAC8)"}}', {}
                    elif path.startswith("/virtualconsolehtml5.html"):
                        status, out, extra = 200, (b'<!doctype html><html><head><title>viewer</title><script src="js/viewer.js"></script></head>'
                                                   b'<body><img src="/images/logo.png"><div id="s">loading</div></body></html>'), {}
                    elif path.startswith("/images/"):
                        import sys as _s; _s.path.insert(0, "/home/claude/idrac-hub")
                        from mock.mock_idrac import _png
                        status, out, extra = 200, _png(), {}
                    else:
                        status, out, extra = 200, open("/home/claude/idrac-hub/mock/fake_viewer.js", "rb").read(), {}
                    if status == 200 and gz and not path.startswith("/session"):
                        import gzip as _gz
                        out = _gz.compress(out)
                        extra = dict(extra, **{"Content-Encoding": "deflate" if path.startswith("/js/") else "gzip"})  # iDRAC7 mislabels
                elif path.startswith("/viewer.jnlp("):
                    authed = "-http-session-=s3ss10n" in hdrs.get("cookie", "")
                    if not authed or "ST1=aaa111" not in path:
                        status, out, extra = 200, b"<html><body>Session expired</body></html>", {}
                    else:
                        status, out, extra = 200, (f'<?xml version="1.0" encoding="UTF-8"?><jnlp codebase="https://{LISTEN}:443" spec="1.0+">'
                            '<information><title>Virtual Console Client</title><vendor>Dell Inc.</vendor></information>'
                            '<application-desc main-class="com.avocent.idrac.kvm.Main"><argument>ip=' + LISTEN + '</argument>'
                            '<argument>vm=1</argument><argument>user=1234567</argument><argument>passwd=7654321</argument>'
                            '<argument>kmport=5900</argument><argument>vport=5900</argument></application-desc></jnlp>').encode(), {}
                elif path.startswith("/data?get=consolepreview") or path.startswith("/capconsole/") or path == "/data/logout":
                    authed = "-http-session-=s3ss10n" in hdrs.get("cookie", "") and hdrs.get("st2") == "bbb222"
                    if path == "/data/logout":
                        status, out, extra = 200, b"<root><status>ok</status></root>", {}
                    elif not authed:
                        status, out, extra = 401, b"<root><authResult>1</authResult></root>", {}
                    elif path.startswith("/data"):
                        status, out, extra = 200, b"<root><status>ok</status></root>", {}
                    else:
                        import base64, sys as _s
                        _s.path.insert(0, "/home/claude/idrac-hub")
                        from mock.mock_idrac import _png
                        status, out, extra = 200, _png(), {}
                elif path.endswith("System.Embedded.1/Attributes"):
                    status, out, extra = 404, b'{"error":{"@Message.ExtendedInfo":[{"Message":"The resource at the URI Attributes was not found."}]}}', {}
                elif path == "/redfish/v1":
                    status, out, extra = 200, json.dumps({"@odata.id": "/redfish/v1", "Id": "RootService",
                                                          "Name": "Root Service", "RedfishVersion": "1.0.0"}).encode(), {}
                else:
                    fw = {k: v for k, v in hdrs.items() if k in ("x-auth-token", "authorization", "content-type")}
                    r = await client.request(method, f"https://{BACKEND}{path}", content=body, headers=fw)
                    status, out = r.status_code, r.content
                    extra = {k: v for k, v in r.headers.items() if k.lower() in ("x-auth-token", "location")}
                if path.startswith("/redfish/v1/Managers/iDRAC.Embedded.1/Attributes") or "ExportServerScreenShot" in path or "GetKVMSession" in path:
                    status, out, extra = 404, b'{"error":{"@Message.ExtendedInfo":[{"Message":"not supported on iDRAC8 2.30"}]}}', {}
                await asyncio.sleep(0.05)
            finally:
                inflight -= 1
            short = 2 if path.endswith("/Sessions") and method == "POST" else 0  # the iDRAC8 bug
            ctype = "application/javascript" if path.startswith("/js/") else "text/html" if path.startswith("/virtualconsole") else "image/png" if path.startswith("/images/") or out[:4] == b"\x89PNG" else "application/x-java-jnlp-file" if b"<jnlp" in out[:200] else "text/xml" if out[:1] == b"<" else "application/json"
            resp = f"HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {len(out) - short}\r\n"
            resp += "".join(f"{k}: {v}\r\n" for k, v in extra.items()) + "\r\n"
            writer.write(resp.encode() + out)
            await writer.drain()
            if hdrs.get("connection", "").lower() == "close":
                break
    except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
        pass
    finally:
        await client.aclose()
        writer.close()


async def main():
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(sys.argv[3] if len(sys.argv) > 3 else "/tmp/mk.crt", sys.argv[4] if len(sys.argv) > 4 else "/tmp/mk.key")
    srv = await asyncio.start_server(handle, LISTEN, 443, ssl=ctx)
    async with srv:
        await srv.serve_forever()

asyncio.run(main())
