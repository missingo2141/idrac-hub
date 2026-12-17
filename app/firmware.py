"""'What needs updating': compare installed firmware with Dell's update catalog.

The catalog (downloads.dell.com/catalog/Catalog.xml.gz, the same one Dell's own update tools use) is
downloaded weekly into data/. Components are matched to the server by its SystemID (from racadm
hwinventory), then to each installed item by PCI IDs (NICs, RAID, HBAs), drive model, or name
(BIOS, iDRAC, CPLD, PSU, backplane).
"""
import asyncio
import gzip
import json
import os
import re
import time
import xml.etree.ElementTree as ET

import httpx

from .db import DATA_DIR

CATALOG_URL = "https://downloads.dell.com/catalog/Catalog.xml.gz"
CAT_PATH = os.path.join(DATA_DIR, "dell_catalog.xml.gz")
CACHE_DIR = os.path.join(DATA_DIR, "catalog_cache")
MAX_AGE = 7 * 86400
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
_lock = asyncio.Lock()
state = {"status": None, "error": None}


def catalog_info():
    if not os.path.exists(CAT_PATH):
        return {"present": False}
    st = os.stat(CAT_PATH)
    return {"present": True, "downloaded": st.st_mtime, "size": st.st_size,
            "stale": time.time() - st.st_mtime > MAX_AGE}


async def download():
    tmp = CAT_PATH + ".part"
    state.update(status="Downloading Dell catalog…", error=None)
    async with httpx.AsyncClient(timeout=httpx.Timeout(120, connect=20), follow_redirects=True,
                                 headers={"User-Agent": UA, "Accept": "*/*"}) as c:
        async with c.stream("GET", CATALOG_URL) as r:
            if r.status_code != 200:
                raise RuntimeError(f"downloads.dell.com said HTTP {r.status_code}")
            with open(tmp, "wb") as f:
                async for chunk in r.aiter_bytes(1 << 16):
                    f.write(chunk)
    with gzip.open(tmp, "rb") as g:   # sanity check
        if b"Manifest" not in g.read(4096).replace(b"\x00", b""):
            raise RuntimeError("Downloaded file doesn't look like a Dell catalog")
    os.replace(tmp, CAT_PATH)
    if os.path.isdir(CACHE_DIR):
        for f in os.listdir(CACHE_DIR):
            os.remove(os.path.join(CACHE_DIR, f))


def system_keys(system_id, model):
    keys = set()
    sid = (system_id or "").strip()
    if sid:
        keys.add(sid.upper())
        if sid.isdigit():
            keys.add(f"{int(sid):04X}")       # racadm reports decimal, the catalog uses hex
        keys.add(sid.upper().lstrip("0X").zfill(4))
    names = set()
    if model:
        last = model.replace("PowerEdge", "").replace("Dell Storage", "").replace("Dell EMC", "").strip().split()
        if last:
            names.add(last[-1].upper())
    return keys, names


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _text(el, path):
    for child in el.iter():
        if _local(child.tag) == path:
            for d in child.iter():
                if _local(d.tag) == "Display" and (d.text or "").strip():
                    return d.text.strip()
    return None


def build_for(keys, names):
    """Stream the catalog and keep firmware/BIOS packages for this system."""
    out, base = [], "downloads.dell.com"
    with gzip.open(CAT_PATH, "rb") as g:
        for ev, el in ET.iterparse(g, events=("start", "end")):
            tag = _local(el.tag)
            if ev == "start":
                if tag == "Manifest":
                    base = el.get("baseLocation") or base
                continue
            if tag != "SoftwareComponent":
                continue
            ctype = None
            for c in el:
                if _local(c.tag) == "ComponentType":
                    ctype = c.get("value")
                    break
            if ctype in ("FRMW", "BIOS"):
                match = False
                for m in el.iter():
                    if _local(m.tag) == "Model":
                        mid = (m.get("systemID") or "").upper()
                        disp = (_text(m, "Model") or "").upper()
                        if (mid and mid in keys) or (disp and disp in names):
                            match = True
                            break
                if match:
                    devs = []
                    for d in el.iter():
                        if _local(d.tag) == "Device":
                            pci = None
                            for p in d:
                                if _local(p.tag) == "PCIInfo":
                                    pci = {k: (p.get(a) or "").lower() for k, a in (
                                        ("vendor", "vendorID"), ("device", "deviceID"),
                                        ("subvendor", "subVendorID"), ("subdevice", "subDeviceID"))}
                            devs.append({"id": d.get("componentID"), "pci": pci,
                                         "name": next((x.text.strip() for x in d
                                                       if _local(x.tag) == "Display" and x.text), None)})
                    crit = None
                    for c in el:
                        if _local(c.tag) == "Criticality":
                            crit = next((x.text.strip() for x in c if _local(x.tag) == "Display" and x.text), None) \
                                or {"0": "Optional", "1": "Recommended", "2": "Urgent"}.get(c.get("value"), c.get("value"))
                    name = next((x.text.strip() for n in el if _local(n.tag) == "Name"
                                 for x in n if _local(x.tag) == "Display" and x.text), None)
                    out.append({"type": ctype, "name": name, "version": el.get("vendorVersion") or el.get("dellVersion"),
                                "path": el.get("path"), "date": el.get("releaseDate") or el.get("dateTime"),
                                "package": el.get("packageType"), "criticality": crit,
                                "url": f"https://{base}/{el.get('path')}" if el.get("path") else None,
                                "devices": devs})
            el.clear()
    return out


def vkey(v):
    parts = re.findall(r"\d+|[A-Za-z]+", v or "")
    return tuple((0, int(p)) if p.isdigit() else (1, p.upper()) for p in parts)


def _pci_match(inst, cat):
    if not inst or not cat or not cat.get("vendor") or not cat.get("device"):
        return False
    norm = lambda x: (x or "").lower().lstrip("0") or "0"
    if norm(inst["vendor"]) != norm(cat["vendor"]) or norm(inst["device"]) != norm(cat["device"]):
        return False
    for k in ("subvendor", "subdevice"):
        if cat.get(k) and inst.get(k) and norm(inst[k]) != norm(cat[k]):
            return False
    return True


def compare(inv, comps):
    pdisk_models = {p["fqdd"]: (p.get("model") or "").strip() for p in inv.get("storage", {}).get("pdisks", [])}
    rows = []
    for f in inv.get("firmware", []):
        fq, name = f.get("fqdd") or "", f.get("name") or ""
        if (f.get("type") or "").upper() in ("APAC", "DRVR", "APP"):
            continue
        cands, how = [], None
        if fq.startswith("BIOS"):
            cands, how = [c for c in comps if c["type"] == "BIOS"], "BIOS"
        elif fq.startswith("iDRAC"):
            cands, how = [c for c in comps if c["type"] == "FRMW" and "idrac" in (c["name"] or "").lower()
                          and "service module" not in (c["name"] or "").lower()], "name"
        elif f.get("pci"):
            cands, how = [c for c in comps if any(_pci_match(f["pci"], d.get("pci")) for d in c["devices"])], "PCI ID"
        elif fq.startswith("Disk."):
            model = pdisk_models.get(fq) or ""
            if model:
                cands = [c for c in comps if model.upper() in (c["name"] or "").upper()
                         or any(model.upper() in (d.get("name") or "").upper() for d in c["devices"])]
                how = "drive model"
        else:
            kw = ("cpld" if "CPLD" in fq.upper() else "power supply" if fq.startswith("PSU") else
                  "backplane" if "Enclosure" in fq else None)
            if kw:
                cands, how = [c for c in comps if kw in (c["name"] or "").lower()], "name"
                if fq.startswith("PSU"):   # narrow down by wattage (750W, 1100W ...)
                    psu = next((p for p in inv.get("psus", []) if p.get("slot") == fq), None)
                    w = re.search(r"(\d{3,4})\s*W", (psu or {}).get("watts") or (psu or {}).get("model") or "")
                    if w:
                        narrowed = [c for c in cands if re.search(rf"\b{w.group(1)}\s*W", c["name"] or "", re.I)]
                        if narrowed:
                            cands = narrowed
        row = {"name": name, "fqdd": fq, "installed": f["version"], "latest": None, "status": "unknown",
               "criticality": None, "date": None, "url": None, "package": None, "match": how}
        if cands:
            families = {re.sub(r"(?i)\s*version\s.*$|,\s*v?\d[\w.\-]*\s*$", "", c["name"] or "") for c in cands}
            best = max(cands, key=lambda c: vkey(c["version"]))
            if how == "name" and fq.startswith("PSU") and len(families) > 1:
                row.update(status="check", package="Several power-supply models in the catalog - check manually")
            else:
                newer = vkey(best["version"]) > vkey(f["version"])
                row.update(latest=best["version"], status="update" if newer else "current",
                           criticality=best["criticality"] if newer else None, date=best["date"],
                           url=best["url"], package=best["name"])
        else:
            row["status"] = "not-found"
        rows.append(row)
    order = {"update": 0, "check": 1, "unknown": 2, "not-found": 3, "current": 4}
    rows.sort(key=lambda r: (order.get(r["status"], 9), r["name"] or ""))
    return rows


async def check(inv, force_download=False):
    async with _lock:
        info = catalog_info()
        if force_download or not info["present"] or info.get("stale"):
            try:
                await download()
            except Exception as e:
                if not catalog_info()["present"]:
                    state.update(status=None, error=f"Couldn't download the Dell catalog: {e}")
                    raise RuntimeError(state["error"] + " — you can upload Catalog.xml.gz manually in Settings.")
        sysinfo = inv.get("system", {})
        keys, names = system_keys(sysinfo.get("system_id"), sysinfo.get("model"))
        os.makedirs(CACHE_DIR, exist_ok=True)
        ck = os.path.join(CACHE_DIR, re.sub(r"\W", "_", "-".join(sorted(keys | names)) or "none") + ".json")
        if os.path.exists(ck) and os.path.getmtime(ck) >= os.path.getmtime(CAT_PATH):
            with open(ck) as f:
                comps = json.load(f)
        else:
            state.update(status="Reading Dell catalog for this model (first time takes a minute)…")
            comps = await asyncio.to_thread(build_for, keys, names)
            with open(ck, "w") as f:
                json.dump(comps, f)
        state.update(status=None, error=None)
        rows = compare(inv, comps)
        return {"rows": rows, "catalog": catalog_info(), "system_keys": sorted(keys | names),
                "catalog_components": len(comps), "checked": time.time(),
                "updates": sum(1 for r in rows if r["status"] == "update")}


def save_uploaded(data: bytes):
    if data[:2] != b"\x1f\x8b":
        data = gzip.compress(data)
    with gzip.open(__import__("io").BytesIO(data)) as g:
        if b"Manifest" not in g.read(4096).replace(b"\x00", b""):
            raise ValueError("That isn't a Dell Catalog.xml / Catalog.xml.gz")
    with open(CAT_PATH, "wb") as f:
        f.write(data)
    if os.path.isdir(CACHE_DIR):
        for x in os.listdir(CACHE_DIR):
            os.remove(os.path.join(CACHE_DIR, x))
