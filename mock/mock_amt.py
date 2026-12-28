"""Mock Intel AMT 16.1 (WS-Management over HTTP digest auth on :16992).  python mock/mock_amt.py <ip>
login: admin / Amt-pass-123!"""
import base64
import hashlib
import re
import secrets
import struct
import sys
import time

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import Response

app = FastAPI()
USER, PW, REALM = "admin", "Amt-pass-123!", "Digest:4A3F0000000000000000000000000000"
NONCES = set()
STATE = {"power": 2}
LOG = []
HDR = {"Server": "Intel(R) Active Management Technology 16.1.27"}


def challenge():
    n = secrets.token_hex(16)
    NONCES.add(n)
    return Response(status_code=401, headers={**HDR, "WWW-Authenticate": f'Digest realm="{REALM}", nonce="{n}", stale="false", qop="auth"'})


def check(req, method="POST"):
    a = req.headers.get("authorization", "")
    if not a.startswith("Digest "):
        return False
    f = dict(re.findall(r'(\w+)="?([^",]*)"?', a[7:]))
    if f.get("username") != USER or f.get("nonce") not in NONCES:
        return False
    ha1 = hashlib.md5(f"{USER}:{REALM}:{PW}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{f.get('uri')}".encode()).hexdigest()
    exp = hashlib.md5(f"{ha1}:{f['nonce']}:{f.get('nc')}:{f.get('cnonce')}:{f.get('qop')}:{ha2}".encode()).hexdigest()
    return exp == f.get("response")


def env(body):
    return ('<?xml version="1.0" encoding="UTF-8"?><a:Envelope xmlns:a="http://www.w3.org/2003/05/soap-envelope" '
            'xmlns:g="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">'
            f'<a:Header/><a:Body>{body}</a:Body></a:Envelope>')


def items(cls, rows):
    return "".join(f'<h:{cls} xmlns:h="x">' + "".join(f"<h:{k}>{v}</h:{k}>" for k, v in r.items()) + f"</h:{cls}>" for r in rows)


DATA = {
    "CIM_SoftwareIdentity": [{"InstanceID": "Flash", "VersionString": "16.1.27"}, {"InstanceID": "AMT", "VersionString": "16.1.27"}],
    "CIM_AssociatedPowerManagementService": lambda: [{"PowerState": STATE["power"]}],
    "CIM_Chassis": [{"Manufacturer": "Dell Inc.", "Model": "OptiPlex 7010", "SerialNumber": "8XK2LZ3", "Version": ""}],
    "CIM_BIOSElement": [{"Version": "1.9.1", "ReleaseDate": "2025-05-01"}],
    "CIM_Chip": [{"ElementName": "Managed System Processor Chip", "Version": "13th Gen Intel(R) Core(TM) i7-13700"}],
    "CIM_PhysicalMemory": [{"BankLabel": "DIMM1", "Capacity": 17179869184, "Speed": 4800, "Manufacturer": "SK Hynix", "PartNumber": "HMCG78AGBUA081N", "SerialNumber": "1"},
                           {"BankLabel": "DIMM2", "Capacity": 17179869184, "Speed": 4800, "Manufacturer": "SK Hynix", "PartNumber": "HMCG78AGBUA081N", "SerialNumber": "2"}],
    "AMT_EthernetPortSettings": [{"ElementName": "Intel(r) AMT Ethernet Port Settings", "MACAddress": "a4-bb-6d-11-22-33",
                                  "IPAddress": "10.0.20.45", "DHCPEnabled": "true", "LinkIsUp": "true"}],
}


@app.get("/")
async def index(req: Request):
    if not check(req, "GET"):
        return challenge()
    return Response("<html><title>Intel(R) Active Management Technology</title></html>", headers=HDR)


@app.get("/_log")
def getlog():
    return LOG


@app.post("/wsman")
async def wsman(req: Request):
    if not check(req):
        return challenge()
    x = (await req.body()).decode()
    action = re.search(r"<a:Action>([^<]+)</a:Action>", x).group(1)
    uri = re.search(r"<w:ResourceURI>([^<]+)</w:ResourceURI>", x).group(1)
    cls = uri.rsplit("/", 1)[1]
    if action.endswith("/Enumerate"):
        return Response(env(f"<g:EnumerateResponse><g:EnumerationContext>ctx-{cls}</g:EnumerationContext></g:EnumerateResponse>"),
                        media_type="application/soap+xml", headers=HDR)
    if action.endswith("/Pull"):
        rows = DATA.get(cls, [])
        rows = rows() if callable(rows) else rows
        return Response(env(f"<g:PullResponse><g:Items>{items(cls, rows)}</g:Items><g:EndOfSequence/></g:PullResponse>"),
                        media_type="application/soap+xml", headers=HDR)
    if action.endswith("/Get") and cls == "AMT_GeneralSettings":
        return Response(env(items(cls, [{"HostName": "reception-pc", "DomainName": "bramley.local"}])), media_type="application/soap+xml", headers=HDR)
    if action.endswith("RequestPowerStateChange"):
        ps = int(re.search(r"<p:PowerState>(\d+)</p:PowerState>", x).group(1))
        LOG.append({"power": ps})
        STATE["power"] = {2: 2, 8: 8, 6: 8, 12: 8, 10: 2, 5: 2, 14: 2}.get(ps, STATE["power"])
        return Response(env(f'<g:RequestPowerStateChange_OUTPUT xmlns:g="{uri}"><g:ReturnValue>0</g:ReturnValue></g:RequestPowerStateChange_OUTPUT>'),
                        media_type="application/soap+xml", headers=HDR)
    if action.endswith("PositionToFirstRecord"):
        return Response(env(f'<g:PositionToFirstRecord_OUTPUT xmlns:g="{uri}"><g:IterationIdentifier>1</g:IterationIdentifier><g:ReturnValue>0</g:ReturnValue></g:PositionToFirstRecord_OUTPUT>'),
                        media_type="application/soap+xml", headers=HDR)
    if action.endswith("GetRecords"):
        recs = []
        for ts, st, sev in ((int(time.time()) - 3600, 0x0f, 0x02), (int(time.time()) - 60, 0x1d, 0x01)):
            b = struct.pack("<I", ts) + bytes([0x00, 0xff, st, 0x6f, 0x01, 0x68, sev, 0x00, 0x22, 0x00]) + bytes(7)
            recs.append(base64.b64encode(b).decode())
        return Response(env(f'<g:GetRecords_OUTPUT xmlns:g="{uri}">' + "".join(f"<g:RecordArray>{r}</g:RecordArray>" for r in recs)
                            + "<g:NoMoreRecords>true</g:NoMoreRecords><g:ReturnValue>0</g:ReturnValue></g:GetRecords_OUTPUT>"),
                        media_type="application/soap+xml", headers=HDR)
    return Response(env('<a:Fault><a:Code><a:Value>a:Sender</a:Value></a:Code><a:Reason><a:Text>Not supported</a:Text></a:Reason></a:Fault>'),
                    status_code=400, media_type="application/soap+xml", headers=HDR)


if __name__ == "__main__":
    uvicorn.run(app, host=sys.argv[1], port=16992, log_level="warning")
