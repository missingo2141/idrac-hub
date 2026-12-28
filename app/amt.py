"""Intel vPro / AMT over WS-Management (HTTP digest auth on 16992, or TLS on 16993).

AMT must be provisioned (MEBx / Intel EMA / MeshCommander) and the network interface enabled. Use the AMT
admin account (usually 'admin')."""
import base64
import re
import struct
import time
import uuid
import xml.etree.ElementTree as ET

import httpx

from . import devices
from .net import SSL_CTX

CIM = "http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/"
AMT = "http://intel.com/wbem/wscim/1/amt-schema/1/"
IPS = "http://intel.com/wbem/wscim/1/ips-schema/1/"
ADDR = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
WSMAN = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
ENUM = "http://schemas.xmlsoap.org/ws/2004/09/enumeration"
TRANSFER = "http://schemas.xmlsoap.org/ws/2004/09/transfer"

POWER = {1: "Other", 2: "On", 3: "Sleep (light)", 4: "Sleep (deep)", 5: "Power cycle (soft)", 6: "Off (hard)",
         7: "Hibernate", 8: "Off (soft)", 9: "Power cycle (hard)", 10: "Bus reset", 12: "Off (soft, graceful)",
         13: "Off (hard, graceful)"}
ACTIONS = {"on": 2, "off": 8, "off_hard": 6, "reset": 10, "cycle": 5, "graceful_off": 12, "graceful_reset": 14,
           "sleep": 4, "hibernate": 7}


class AMTError(Exception):
    pass


def _strip(tag):
    return tag.split("}", 1)[-1]


def _flat(el):
    """element -> {child: text or [texts]}"""
    out = {}
    for ch in el:
        k, v = _strip(ch.tag), (ch.text or "").strip()
        if len(ch):
            v = _flat(ch)
        if k in out:
            out[k] = out[k] if isinstance(out[k], list) else [out[k]]
            out[k].append(v)
        else:
            out[k] = v
    return out


class Client:
    def __init__(self, host, user, password, tls=False, port=None):
        self.url = f"{'https' if tls else 'http'}://{host}:{port or (16993 if tls else 16992)}/wsman"
        self.http = httpx.AsyncClient(verify=SSL_CTX, trust_env=False, timeout=httpx.Timeout(20, connect=6),
                                      auth=httpx.DigestAuth(user, password))

    def _env(self, action, uri, body="", selectors=None, extra_hdr=""):
        sel = ""
        if selectors:
            sel = "<w:SelectorSet>" + "".join(f'<w:Selector Name="{k}">{v}</w:Selector>' for k, v in selectors.items()) + "</w:SelectorSet>"
        return (f'<?xml version="1.0" encoding="utf-8"?><Envelope xmlns="http://www.w3.org/2003/05/soap-envelope" '
                f'xmlns:a="{ADDR}" xmlns:w="{WSMAN}" xmlns:e="{ENUM}"><Header>'
                f'<a:Action>{action}</a:Action><a:To>/wsman</a:To><w:ResourceURI>{uri}</w:ResourceURI>'
                f'<a:MessageID>uuid:{uuid.uuid4()}</a:MessageID><a:ReplyTo><a:Address>{ADDR}/role/anonymous</a:Address></a:ReplyTo>'
                f'<w:OperationTimeout>PT60S</w:OperationTimeout>{sel}{extra_hdr}</Header><Body>{body}</Body></Envelope>')

    async def _post(self, xml):
        try:
            r = await self.http.post(self.url, content=xml.encode(), headers={"Content-Type": "application/soap+xml; charset=utf-8"})
        except httpx.ConnectError:
            raise AMTError(f"Can't reach AMT at {self.url} - is AMT provisioned with network access enabled?")
        if r.status_code == 401:
            raise AMTError("AMT login refused - check the AMT admin user and password")
        if r.status_code >= 400 and "Fault" not in r.text:
            raise AMTError(f"AMT answered HTTP {r.status_code}")
        root = ET.fromstring(r.content)
        body = next(el for el in root if _strip(el.tag) == "Body")
        fault = next((el for el in body.iter() if _strip(el.tag) == "Fault"), None)
        if fault is not None:
            txt = " ".join(t.strip() for t in fault.itertext() if t.strip())
            raise AMTError(f"AMT fault: {txt[:200]}")
        return body

    async def get(self, cls, selectors=None):
        uri = (AMT if cls.startswith("AMT_") else IPS if cls.startswith("IPS_") else CIM) + cls
        body = await self._post(self._env(f"{TRANSFER}/Get", uri, selectors=selectors))
        return _flat(body[0]) if len(body) else {}

    async def enum(self, cls, limit=200):
        uri = (AMT if cls.startswith("AMT_") else IPS if cls.startswith("IPS_") else CIM) + cls
        body = await self._post(self._env(f"{ENUM}/Enumerate", uri, "<e:Enumerate/>"))
        ctx = next((el.text for el in body.iter() if _strip(el.tag) == "EnumerationContext"), None)
        out = []
        while ctx and len(out) < limit:
            b = await self._post(self._env(f"{ENUM}/Pull", uri, f"<e:Pull><e:EnumerationContext>{ctx}</e:EnumerationContext>"
                                                               f"<e:MaxElements>50</e:MaxElements></e:Pull>"))
            items = next((el for el in b.iter() if _strip(el.tag) == "Items"), None)
            if items is not None:
                out += [_flat(i) for i in items]
            if any(_strip(el.tag) == "EndOfSequence" for el in b.iter()):
                break
            ctx = next((el.text for el in b.iter() if _strip(el.tag) == "EnumerationContext"), None)
        return out

    async def invoke(self, cls, method, inner, selectors):
        uri = (AMT if cls.startswith("AMT_") else IPS if cls.startswith("IPS_") else CIM) + cls
        body = await self._post(self._env(f"{uri}/{method}", uri,
                                          f'<p:{method}_INPUT xmlns:p="{uri}">{inner}</p:{method}_INPUT>', selectors))
        out = _flat(body[0]) if len(body) else {}
        rv = out.get("ReturnValue")
        if rv not in (None, "0"):
            raise AMTError(f"{method} returned {rv}")
        return out

    async def close(self):
        await self.http.aclose()


def client_for(row):
    from .crypto import decrypt
    st = devices.settings(row)
    tls = bool(st.get("amt_tls"))
    return Client(row["host"], row["username"], decrypt(row["password_enc"]), tls,
                  int(st.get("amt_port") or (16993 if tls else 16992)))


async def _safe(coro, default=None):
    try:
        return await coro
    except AMTError:
        return default


async def summary(row):
    c = client_for(row)
    try:
        sw = await c.enum("CIM_SoftwareIdentity")
        ver = next((s.get("VersionString") for s in sw if s.get("InstanceID") == "AMT"), None)
        pw = await _safe(c.enum("CIM_AssociatedPowerManagementService"), [])
        ps = int(pw[0]["PowerState"]) if pw and str(pw[0].get("PowerState", "")).isdigit() else None
        gs = await _safe(c.get("AMT_GeneralSettings"), {})
        ch = (await _safe(c.enum("CIM_Chassis"), [])) or [{}]
        bios = (await _safe(c.enum("CIM_BIOSElement"), [])) or [{}]
        chips = await _safe(c.enum("CIM_Chip"), [])
        mem = await _safe(c.enum("CIM_PhysicalMemory"), [])
        eth = await _safe(c.enum("AMT_EthernetPortSettings"), [])
    finally:
        await c.close()
    cpus = [x.get("Version") for x in chips if "Processor" in (x.get("ElementName") or "") and x.get("Version")]
    dimms = [{"slot": m.get("BankLabel") or m.get("ElementName"), "size": f"{int(m['Capacity']) // 2**30} GB" if str(m.get("Capacity", "")).isdigit() else None,
              "speed": f"{m.get('Speed')} MT/s" if m.get("Speed") not in (None, "", "0") else None, "manufacturer": m.get("Manufacturer"),
              "part": (m.get("PartNumber") or "").strip() or None, "serial": m.get("SerialNumber"), "health": "OK"}
             for m in mem if str(m.get("Capacity", "0")) not in ("0", "")]
    nics = [{"name": e.get("ElementName"), "mac": (e.get("MACAddress") or "").replace("-", ":").upper() or None,
             "ip": e.get("IPAddress") if e.get("IPAddress") not in (None, "", "0.0.0.0") else None,
             "dhcp": e.get("DHCPEnabled") == "true", "link": "Up" if e.get("LinkIsUp") == "true" else "Down"} for e in eth]
    state = POWER.get(ps, str(ps) if ps else "Unknown")
    on = ps == 2
    return {"kind": "amt", "model": " ".join(x for x in (ch[0].get("Manufacturer"), ch[0].get("Model")) if x) or None,
            "manufacturer": ch[0].get("Manufacturer"), "service_tag": ch[0].get("SerialNumber"), "serial": ch[0].get("SerialNumber"),
            "bios": bios[0].get("Version"), "hostname": ".".join(x for x in (gs.get("HostName"), gs.get("DomainName")) if x) or None,
            "amt_version": ver, "bmc_name": f"Intel AMT {ver or ''}".strip(), "bmc_fw": ver, "power_state": "On" if on else "Off",
            "power_detail": state, "cpus": cpus, "memory": dimms, "nics": nics,
            "mem_gib": round(sum(int(m["Capacity"]) for m in mem if str(m.get("Capacity", "")).isdigit()) / 2**30) or None,
            "temps": [], "fans": [], "power": {"watts": None}, "issues": [], "health": "OK", "protocol": "wsman",
            "vendor": "intel"}


async def power(row, what):
    if what not in ACTIONS:
        raise AMTError("Unknown power action")
    c = client_for(row)
    try:
        inner = (f"<p:PowerState>{ACTIONS[what]}</p:PowerState><p:ManagedElement><a:Address>{ADDR}/role/anonymous</a:Address>"
                 f"<a:ReferenceParameters><w:ResourceURI>{CIM}CIM_ComputerSystem</w:ResourceURI><w:SelectorSet>"
                 f'<w:Selector Name="CreationClassName">CIM_ComputerSystem</w:Selector><w:Selector Name="Name">ManagedSystem</w:Selector>'
                 f"</w:SelectorSet></a:ReferenceParameters></p:ManagedElement>")
        await c.invoke("CIM_PowerManagementService", "RequestPowerStateChange", inner,
                       {"CreationClassName": "CIM_PowerManagementService", "Name": "Intel(r) AMT Power Management Service",
                        "SystemCreationClassName": "CIM_ComputerSystem", "SystemName": "Intel(r) AMT"})
    finally:
        await c.close()
    return {"on": "Powering on", "off": "Powering off", "off_hard": "Hard power off", "reset": "Resetting",
            "cycle": "Power cycling", "graceful_off": "Graceful shutdown requested", "graceful_reset": "Graceful restart requested",
            "sleep": "Sleep requested", "hibernate": "Hibernate requested"}[what]


SENSOR = {0x01: "Temperature", 0x02: "Voltage", 0x04: "Fan", 0x05: "Chassis intrusion", 0x07: "Processor",
          0x08: "Power supply", 0x0c: "Memory", 0x0f: "BIOS / POST", 0x10: "Event logging", 0x12: "System event",
          0x13: "Critical interrupt", 0x1d: "System boot", 0x1e: "Boot error", 0x1f: "OS boot", 0x23: "Watchdog",
          0x25: "Entity presence", 0x28: "Management subsystem"}
SEV = {0x01: "Info", 0x02: "OK", 0x04: "Warning", 0x08: "Warning", 0x10: "Critical", 0x20: "Critical"}


async def event_log(row, top=60):
    c = client_for(row)
    try:
        sel = {"CreationClassName": "AMT_MessageLog", "Name": "Intel(r) AMT:MessageLog 1"}
        p = await c.invoke("AMT_MessageLog", "PositionToFirstRecord", "", sel)
        it = p.get("IterationIdentifier")
        r = await c.invoke("AMT_MessageLog", "GetRecords", f"<p:IterationIdentifier>{it}</p:IterationIdentifier>"
                                                           f"<p:MaxReadRecords>{top}</p:MaxReadRecords>", sel)
    finally:
        await c.close()
    recs = r.get("RecordArray") or []
    recs = recs if isinstance(recs, list) else [recs]
    out = []
    for b64 in recs:
        try:
            b = base64.b64decode(b64)
            ts = struct.unpack("<I", b[0:4])[0]
            sensor_type, sev = b[6], b[10]
            out.append({"created": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)), "severity": SEV.get(sev, "Info"),
                        "message": f"{SENSOR.get(sensor_type, f'Sensor type 0x{sensor_type:02x}')}: event 0x{b[7]:02x}/0x{b[8]:02x}"
                                   f" (entity {b[12]}, instance {b[13]})", "code": f"{b[6]:02x}{b[7]:02x}{b[8]:02x}"})
        except Exception:
            continue
    return out[::-1]


def detect_header(server_header):
    m = re.search(r"Intel\(R\) Active Management Technology ([\d.]+)", server_header or "")
    return m.group(1) if m else None
