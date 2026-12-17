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
                await asyncio.sleep(0.05)
            finally:
                inflight -= 1
            short = 2 if path.endswith("/Sessions") and method == "POST" else 0  # the iDRAC8 bug
            resp = f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(out) - short}\r\n"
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
