"""Can Dell's remote console work on this iDRAC?  Checked up front so the Console tab can say so before
anyone clicks: the licence (Express has no remote console) and, on iDRAC7/8, whether the KVM port is open.

Licence sources, in order: the hardware inventory (racadm over SSH), then WS-Management (DCIM_License...),
which works on iDRAC7/8 even when SSH doesn't."""
import asyncio
import json
import re
import time
import uuid

import httpx

from . import db, inventory, legacyweb
from .net import SSL_CTX

CACHE_S = 600


def _level(name):
    low = (name or "").lower()
    return ("Datacenter" if "datacenter" in low else "Enterprise" if "enterprise" in low else
            "Express" if "express" in low else "Basic" if "basic" in low else None)


def _console_ok(level, name):
    if level is None:
        return None
    return level in ("Enterprise", "Datacenter") or "blade" in (name or "").lower()


WSMAN_URIS = [
    "http://schemas.dell.com/wbem/wscim/1/cim-schema/2/DCIM_License",
    "http://schemas.dell.com/wbem/wscim/1/cim-schema/2/DCIM_LicenseView",
    "http://schemas.dell.com/wbem/wscim/1/cim-schema/2/DCIM_LicensableDevice",
]


def _enum_body(url, uri):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:wsen="http://schemas.xmlsoap.org/ws/2004/09/enumeration">
<s:Header><wsa:To>{url}</wsa:To><wsman:ResourceURI s:mustUnderstand="true">{uri}</wsman:ResourceURI>
<wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
<wsa:Action s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</wsa:Action>
<wsa:MessageID>uuid:{uuid.uuid4()}</wsa:MessageID><wsman:MaxEnvelopeSize>512000</wsman:MaxEnvelopeSize>
<wsman:OperationTimeout>PT60S</wsman:OperationTimeout></s:Header>
<s:Body><wsen:Enumerate><wsman:OptimizeEnumeration/><wsman:MaxElements>50</wsman:MaxElements></wsen:Enumerate></s:Body></s:Envelope>"""


def parse_wsman_items(xml):
    """Each <...:Items> child becomes a dict of its simple fields."""
    items = []
    m = re.search(r"<(?:\w+:)?Items>(.*)</(?:\w+:)?Items>", xml, re.S)
    if not m:
        return items
    for im in re.finditer(r"<(\w+:)?(DCIM_\w+)[^>]*>(.*?)</\1?\2>", m.group(1), re.S):
        fields = {k: v.strip() for _, k, v in re.findall(r"<(\w+:)?(\w+)[^>]*>([^<]*)</\1?\2>", im.group(3))}
        items.append(fields)
    return items


async def wsman_licences(host, port, user, pw):
    url = f"https://{host}" + ("" if port == 443 else f":{port}") + "/wsman"
    notes = []
    async with httpx.AsyncClient(verify=SSL_CTX, trust_env=False, timeout=httpx.Timeout(45, connect=10),
                                 auth=(user, pw)) as c:
        for uri in WSMAN_URIS:
            try:
                r = await c.post(url, content=_enum_body(url, uri),
                                 headers={"Content-Type": "application/soap+xml;charset=UTF-8"})
            except Exception as e:
                notes.append(f"{uri.rsplit('/', 1)[-1]}: {e.__class__.__name__}")
                continue
            if r.status_code == 401:
                notes.append("WS-Man login refused (401)")
                break
            items = parse_wsman_items(r.text) if r.status_code == 200 else []
            lic = []
            for it in items:
                name = it.get("LicenseDescription") or it.get("LicenseName") or it.get("Description")
                if name and ("licen" in name.lower() or _level(name)):
                    lic.append({"name": name, "status": it.get("LicensePrimaryStatus") or it.get("LicenseStatus"),
                                "expiry": it.get("LicenseEndDate") or it.get("ExpirationDate") or None})
            notes.append(f"{uri.rsplit('/', 1)[-1]}: HTTP {r.status_code}, {len(items)} items, {len(lic)} licences")
            if lic:
                return lic, notes
    return [], notes


async def port_state(host, port, timeout=5):
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        w.close()
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except (asyncio.TimeoutError, OSError) as e:
        return "timeout" if isinstance(e, asyncio.TimeoutError) else f"error: {e.__class__.__name__}"


async def readiness(sid, row, creds, legacy, force=False):
    key = f"cready:{sid}"
    if not force:
        try:
            c = json.loads(db.get_setting(key) or "null")
            if c and time.time() - c.get("checked", 0) < CACHE_S:
                return c
        except ValueError:
            pass
    host, user, pw = creds
    out = {"checked": time.time(), "legacy": legacy, "notes": []}

    # licence
    lic = (inventory.cached(sid) or {}).get("license") or {}
    if lic.get("name"):
        out["licence"] = {"name": lic["name"], "level": lic.get("level"), "expired": lic.get("expired"),
                          "source": "inventory"}
    else:
        try:
            lics, notes = await asyncio.wait_for(wsman_licences(host, row["port"], user, pw), 120)
            out["notes"] += notes
            if lics:
                good = sorted(lics, key=lambda l: ("evaluation" in l["name"].lower(), _level(l["name"]) is None))
                n = good[0]["name"]
                out["licence"] = {"name": n, "level": _level(n), "expiry": good[0].get("expiry"),
                                  "all": [l["name"] for l in lics], "source": "WS-Management"}
        except Exception as e:
            out["notes"].append(f"WS-Man: {e.__class__.__name__}")
    L = out.get("licence") or {}
    lic_ok = _console_ok(L.get("level"), L.get("name"))

    # KVM port (iDRAC7/8 only: iDRAC9's HTML5 console runs on the web port)
    if legacy:
        kport = 5900
        try:
            s = legacyweb.session(sid, host, row["port"], user, pw)
            r = await asyncio.wait_for(s.request("GET", "/data?get=kvmPort"), 40)
            m = re.search(r"<kvmPort>\s*(\d+)\s*</kvmPort>", r.text)
            if m:
                kport = int(m.group(1))
        except Exception as e:
            out["notes"].append(f"KVM port not readable ({e.__class__.__name__}), assuming 5900")
        out["kvm_port"] = kport
        out["port_state"] = await port_state(host, kport)

    ps = out.get("port_state")
    if lic_ok is False:
        out["verdict"] = "no_license"
        out["message"] = (f"This iDRAC has an {L.get('level') or L.get('name')} licence ({L.get('name')}). Dell's remote console "
                          f"needs an iDRAC Enterprise licence, so it can't work here. Screen preview, power, fans, logs and "
                          f"everything else in the Hub still work.")
    elif ps == "refused":
        out["verdict"] = "port_closed"
        out["message"] = (f"The iDRAC's console port ({out['kvm_port']}) is closed, so the remote console can't connect. "
                          + ("" if L.get("name") else "The licence couldn't be read - the usual reason is an Express licence "
                             "(no remote console); otherwise Virtual Console is disabled in the iDRAC's settings. ")
                          + "Check the iDRAC web page: Overview > Server > Licenses, and iDRAC Settings > Virtual Console.")
    elif ps and ps != "open":
        out["verdict"] = "unreachable"
        out["message"] = f"The iDRAC's console port ({out['kvm_port']}) didn't answer ({ps}) - it may be busy or a firewall is in the way."
    elif lic_ok is None and not L.get("name"):
        out["verdict"] = "unknown"
        out["message"] = "Licence couldn't be read; the console port is open, so it should work."
    else:
        out["verdict"] = "ok"
        out["message"] = (f"Licence: {L.get('name')}" if L.get("name") else "Console port open") + \
                         (" (expired trial - may still work)" if L.get("expired") else "")
    db.set_setting(key, json.dumps(out))
    return out
