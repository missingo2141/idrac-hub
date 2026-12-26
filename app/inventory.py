"""Full server inventory via racadm over SSH (same commands on iDRAC7, 8 and 9).

Collected: system info, iDRAC network settings, licence, CPUs, memory, PSUs, NICs, PCIe devices,
RAID controllers / virtual disks / physical disks / batteries, and the firmware list.
Results are cached in the database because hwinventory can take a minute on older iDRACs.
"""
import asyncio
import json
import re
import time

from . import db, ssh

COMMANDS = {
    "sysinfo": "racadm getsysinfo",
    "hw": "racadm hwinventory",
    "sw": "racadm swinventory",
    "ctrl": "racadm storage get controllers -o",
    "vdisk": "racadm storage get vdisks -o",
    "pdisk": "racadm storage get pdisks -o",
    "battery": "racadm storage get batteries -o",
    "license": "racadm license view",
    "nic": "racadm get iDRAC.NIC",
    "ipv4": "racadm get iDRAC.IPv4",
}

_running: dict = {}


# ------------------------------------------------------------------ parsers
def _kv(line):
    if "=" not in line:
        return None
    k, v = line.split("=", 1)
    k, v = k.strip().lstrip("#").strip(), v.strip()
    return (k, v) if k else None


def parse_instances(text):
    """hwinventory: '[InstanceID: X]' followed by 'Key = Value' lines."""
    out, cur = [], None
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"\[InstanceID:\s*(.+?)\]", s)
        if m:
            cur = {"_id": m.group(1).strip()}
            out.append(cur)
            continue
        if cur is not None:
            kv = _kv(s)
            if kv:
                cur.setdefault(kv[0], kv[1])
    return out


def parse_storage(text):
    """storage get ... -o: an unindented FQDD line, then indented 'Key = Value' lines."""
    out, cur = [], None
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("ERROR"):
            continue
        if not line[:1].isspace() and "=" not in line:
            cur = {"_id": line.strip()}
            out.append(cur)
            continue
        kv = _kv(line)
        if kv and cur is not None:
            cur.setdefault(kv[0], kv[1])
    return out


def parse_blocks(text, sep=r"^-{5,}"):
    """swinventory: blocks of 'Key = Value' separated by dashed lines."""
    out, cur = [], {}
    for line in text.splitlines():
        if re.match(sep, line.strip()):
            if cur:
                out.append(cur)
            cur = {}
            continue
        kv = _kv(line)
        if kv:
            cur[kv[0]] = kv[1]
    if cur:
        out.append(cur)
    return out


def parse_sections(text):
    """getsysinfo: 'Section name:' headers followed by 'Key = Value' lines."""
    out, sec = {}, "General"
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.endswith(":") and "=" not in s:
            sec = s[:-1].strip()
            out.setdefault(sec, {})
            continue
        kv = _kv(s)
        if kv:
            out.setdefault(sec, {})[kv[0]] = kv[1]
        elif sec.lower().startswith("embedded nic mac"):
            parts = s.split()
            if len(parts) >= 2:
                out.setdefault(sec, {})[parts[0]] = parts[-1]
    return out


def parse_flat(text):
    d = {}
    for line in text.splitlines():
        kv = _kv(line.strip())
        if kv and not kv[0].startswith("["):
            d[kv[0]] = kv[1]
    return d


def _g(d, *keys, default=None):
    for k in keys:
        for kk in d:
            if kk.lower() == k.lower() and d[kk] not in ("", "Not Applicable", "NA", "N/A", "[Not Applicable]"):
                return d[kk]
    return default


def _health(v):
    v = (v or "").strip().lower()
    if v in ("ok", "online", "ready", "healthy", "enabled", "up"):
        return "OK"
    if v in ("", "unknown", "not applicable", "none"):
        return "Unknown"
    if any(w in v for w in ("crit", "fail", "error", "offline", "degraded", "missing", "foreign", "predict")):
        return "Critical" if any(w in v for w in ("crit", "fail", "error", "offline", "missing")) else "Warning"
    if any(w in v for w in ("warn", "non-critical", "rebuild", "background")):
        return "Warning"
    return "OK"


# ------------------------------------------------------------------ normalise
def normalise(raw):
    errors = {k: v[7:] for k, v in raw.items() if isinstance(v, str) and v.startswith("ERROR: ")}
    hw = parse_instances(raw.get("hw", ""))
    by_type = {}
    for b in hw:
        by_type.setdefault((_g(b, "Device Type") or "Other").lower(), []).append(b)
    sysinfo = parse_sections(raw.get("sysinfo", ""))
    sysb = (by_type.get("system") or [{}])[0]
    si = sysinfo.get("System Information", {})
    rac = sysinfo.get("RAC Information", {})
    v4 = sysinfo.get("IPv4 settings", {})
    common = sysinfo.get("Common settings", {})

    system = {
        "model": _g(sysb, "Model") or _g(si, "System Model"),
        "service_tag": _g(sysb, "ServiceTag") or _g(si, "Service Tag"),
        "express_code": _g(si, "Express Svc Code"),
        "system_id": _g(sysb, "SystemID"),
        "bios": _g(sysb, "BIOSVersionString") or _g(si, "System BIOS Version"),
        "lc_version": _g(sysb, "LifecycleControllerVersion"),
        "idrac_fw": _g(rac, "Firmware Version"),
        "idrac_build": _g(rac, "Firmware Build"),
        "host_name": _g(si, "Host Name"),
        "os_name": _g(si, "OS Name"),
        "os_version": _g(si, "OS Version"),
        "power": _g(si, "Power Status"),
        "memory_total": _g(sysb, "SysMemTotalSize"),
        "chassis": _g(sysb, "ChassisServiceTag"),
        "asset_tag": _g(sysb, "AssetTag"),
        "manufactured": _g(sysb, "ManufacturingDate"),
    }

    # licence
    lic_txt = raw.get("license", "")
    blocks = re.split(r"License #\d+", lic_txt)[1:]
    lics = []
    for b in blocks:
        d = re.search(r"License Description\s*=\s*(.+)", b)
        e = re.search(r"Expiration\s*=\s*(.+)", b)
        st = re.search(r"Status\s*=\s*(.+)", b)
        if d:
            lics.append({"name": d.group(1).strip(), "expiry": e.group(1).strip() if e else None,
                         "status": st.group(1).strip() if st else None})
    def _expired(l):
        m = re.match(r"(\d{4})-(\d{2})-(\d{2})", l.get("expiry") or "")
        return bool(m) and time.strftime("%Y-%m-%d") > m.group(0)
    best = sorted(lics, key=lambda l: (_expired(l), "evaluation" in l["name"].lower()))
    descs = [l["name"] for l in best] or re.findall(r"License Description\s*=\s*(.+)", lic_txt)
    lic_name = descs[0].strip() if descs else None
    lic_level = None
    if lic_name:
        low = lic_name.lower()
        lic_level = ("Datacenter" if "datacenter" in low else "Enterprise" if "enterprise" in low else
                     "Express" if "express" in low else "Basic" if "basic" in low else lic_name)
    license = {"name": lic_name, "level": lic_level,
               "console": None if lic_level is None else lic_level in ("Enterprise", "Datacenter") or
               ("blade" in (lic_name or "").lower()),
               "expiry": (best[0]["expiry"] if lics else (re.findall(r"Expiration\s*=\s*(.+)", lic_txt) or [None])[0]),
               "all": lics, "expired": bool(lics) and _expired(best[0])}
    if license["expired"]:
        license["console"] = None    # only an expired trial: may or may not still allow the console - warn, don't block

    # iDRAC network
    nic = parse_flat(raw.get("nic", ""))
    ip4 = parse_flat(raw.get("ipv4", ""))
    idrac_net = {
        "ip": _g(v4, "Current IP Address") or _g(ip4, "Address"),
        "netmask": _g(v4, "Current IP Netmask") or _g(ip4, "Netmask"),
        "gateway": _g(v4, "Current IP Gateway") or _g(ip4, "Gateway"),
        "dhcp": _g(v4, "DHCP Enabled") or _g(ip4, "DHCPEnable"),
        "dns1": _g(v4, "Current DNS Server 1") or _g(ip4, "DNS1"),
        "dns2": _g(v4, "Current DNS Server 2") or _g(ip4, "DNS2"),
        "mac": _g(rac, "MAC Address") or _g(nic, "MACAddress"),
        "dns_name": _g(common, "DNS RAC Name") or _g(nic, "DNSRacName"),
        "domain": _g(common, "Current DNS Domain") or _g(nic, "DNSDomainName"),
        "vlan": _g(nic, "VLanEnable"), "vlan_id": _g(nic, "VLanID"),
        "nic_selection": _g(nic, "Selection"), "speed": _g(nic, "Speed"), "duplex": _g(nic, "Duplex"),
    }

    cpus = [{
        "slot": b["_id"], "model": _g(b, "Model"), "cores": _g(b, "NumberOfProcessorCores"),
        "threads": _g(b, "NumberOfEnabledThreads"), "speed": _g(b, "CurrentClockSpeed", "MaxClockSpeed"),
        "health": _health(_g(b, "PrimaryStatus", "CPUStatus")),
    } for b in by_type.get("cpu", [])]

    dimms = [{
        "slot": b["_id"].replace("DIMM.Socket.", ""), "size": _g(b, "Size"), "speed": _g(b, "CurrentOperatingSpeed", "Speed"),
        "type": _g(b, "MemoryType", "Model"), "manufacturer": _g(b, "Manufacturer"), "part": _g(b, "PartNumber"),
        "serial": _g(b, "SerialNumber"), "rank": _g(b, "Rank"), "health": _health(_g(b, "PrimaryStatus")),
    } for b in by_type.get("memory", [])]

    psus = [{
        "slot": b["_id"], "model": _g(b, "Model", "DeviceDescription"), "watts": _g(b, "TotalOutputPower"),
        "firmware": _g(b, "FirmwareVersion"), "part": _g(b, "PartNumber"), "serial": _g(b, "SerialNumber"),
        "health": _health(_g(b, "PrimaryStatus")), "redundancy": _g(b, "RedundancyStatus"),
    } for b in by_type.get("powersupply", [])]

    host_macs = sysinfo.get("Embedded NIC MAC Addresses", {})
    nics = [{
        "fqdd": b["_id"], "name": _g(b, "ProductName", "DeviceDescription"), "mac": _g(b, "CurrentMACAddress", "PermanentMACAddress"),
        "link": _g(b, "LinkStatus"), "speed": _g(b, "LinkSpeed"), "duplex": _g(b, "LinkDuplex"),
        "firmware": _g(b, "FamilyVersion", "FirmwareVersion"), "vendor": _g(b, "VendorName"),
        "pci": _pci(b),
    } for b in by_type.get("nic", [])]
    if not nics and host_macs:
        nics = [{"fqdd": k, "mac": v} for k, v in host_macs.items()]

    pcie = [{
        "fqdd": b["_id"], "name": _g(b, "Description", "DeviceDescription"), "manufacturer": _g(b, "Manufacturer"),
        "slot": _g(b, "SlotType", "SlotLength"), "pci": _pci(b),
    } for b in by_type.get("pcidevice", [])]

    # storage
    ctrls = [{
        "fqdd": c["_id"], "name": _g(c, "Name", "DeviceDescription"), "firmware": _g(c, "FirmwareVersion"),
        "cache": _g(c, "CacheMemorySize"), "status": _g(c, "Status"), "health": _health(_g(c, "RollupStatus", "Status")),
        "patrol": _g(c, "PatrolReadState"), "mode": _g(c, "CurrentControllerMode", "PersonalityMode"),
    } for c in parse_storage(raw.get("ctrl", ""))]
    vdisks = [{
        "fqdd": v["_id"], "name": _g(v, "Name"), "layout": _g(v, "Layout"), "size": _g(v, "Size"),
        "state": _g(v, "State"), "status": _g(v, "Status"), "media": _g(v, "MediaType"),
        "write": _g(v, "WritePolicy"), "read": _g(v, "ReadPolicy"), "stripe": _g(v, "StripeSize"),
        "redundancy": _g(v, "RemainingRedundancy"), "bad_blocks": _g(v, "BadBlocksFound"),
        "operation": _g(v, "OperationalState"), "progress": _g(v, "OperationProgress"),
        "health": _health(_g(v, "RollupStatus", "Status")) if (_g(v, "State") or "").lower() == "online"
        else _health(_g(v, "State")),
    } for v in parse_storage(raw.get("vdisk", ""))]
    for v in vdisks:
        st = (v["state"] or "").lower()
        if st in ("degraded", "partially degraded") and str(v["redundancy"]) == "0":
            v["health"] = "Critical"   # one more drive failure loses the array
        elif st in ("failed", "offline"):
            v["health"] = "Critical"
    pdisks = []
    for p in parse_storage(raw.get("pdisk", "")):
        state = _g(p, "State") or ""
        fp = (_g(p, "FailurePredicted") or "").upper() == "YES"
        h = _health(_g(p, "RollupStatus", "Status"))
        if fp and h == "OK":
            h = "Warning"
        if state.lower() in ("failed", "offline", "blocked", "missing"):
            h = "Critical"
        pdisks.append({
            "fqdd": p["_id"], "slot": (re.match(r"Disk\.(?:Bay|Direct)\.([\w-]+)", p["_id"]) or [None, p["_id"]])[1],
            "name": _g(p, "Name"), "state": state, "size": _g(p, "Size"), "media": _g(p, "MediaType"),
            "bus": _g(p, "BusProtocol"), "manufacturer": _g(p, "Manufacturer"), "model": _g(p, "ProductId", "Model"),
            "serial": _g(p, "SerialNumber"), "firmware": _g(p, "Revision"), "speed": _g(p, "NegotiatedSpeed"),
            "rpm": _g(p, "RaidNominalMediumRotationRate"), "hotspare": _g(p, "Hotspare"),
            "failure_predicted": fp, "endurance": _g(p, "RemainingRatedWriteEndurance"),
            "progress": _g(p, "OperationProgress"), "operation": _g(p, "OperationState", "OperationName"),
            "health": h,
        })
    batteries = [{"fqdd": b["_id"], "name": _g(b, "Name"), "state": _g(b, "State"),
                  "health": _health(_g(b, "RollupStatus", "Status"))} for b in parse_storage(raw.get("battery", ""))]

    # firmware (current versions only)
    firmware, seen = [], set()
    for b in parse_blocks(raw.get("sw", "")):
        ver = _g(b, "Current Version")
        if not ver:
            continue
        key = (_g(b, "FQDD"), ver)
        if key in seen:
            continue
        seen.add(key)
        firmware.append({"name": _g(b, "ElementName"), "fqdd": _g(b, "FQDD"), "version": ver,
                         "type": _g(b, "ComponentType"), "installed": _g(b, "InstallationDate"),
                         "updateable": _g(b, "Updateable")})
    pci_by_fqdd = {}
    for b in hw:
        pci = _pci(b)
        if pci:
            pci_by_fqdd[b["_id"]] = pci
    for f in firmware:
        fq = f.get("fqdd") or ""
        f["pci"] = pci_by_fqdd.get(fq) or next((v for k, v in pci_by_fqdd.items() if fq.startswith(k) or k.startswith(fq)), None)

    issues = []
    for v in vdisks:
        if v["health"] != "OK":
            issues.append({"severity": "Critical" if v["health"] == "Critical" else "Warning",
                           "text": f"RAID {v['name'] or v['fqdd']} ({v['layout']}) is {v['state'] or v['status']}"})
    for p in pdisks:
        if p["health"] != "OK" and p["health"] != "Unknown":
            why = "predicted to fail" if p["failure_predicted"] else (p["state"] or "problem")
            issues.append({"severity": p["health"], "text": f"Disk {p['slot']} ({p['model'] or ''} {p['size'] or ''}) {why}"})
    for b in batteries:
        if b["health"] != "OK" and b["health"] != "Unknown":
            issues.append({"severity": "Warning", "text": f"RAID battery {b['state']}"})
    for ps in psus:
        if ps["health"] not in ("OK", "Unknown"):
            issues.append({"severity": ps["health"], "text": f"Power supply {ps['slot']} {ps['health']}"
                                                            + (f" (redundancy {ps['redundancy']})" if ps["redundancy"] else "")})
    for d in dimms:
        if d["health"] != "OK" and d["health"] != "Unknown":
            issues.append({"severity": d["health"], "text": f"Memory {d['slot']} {d['health']}"})

    return {
        "collected": time.time(), "errors": errors, "system": system, "license": license, "idrac_net": idrac_net,
        "cpus": cpus, "memory": dimms, "psus": psus, "nics": nics, "pcie": pcie,
        "storage": {"controllers": ctrls, "vdisks": vdisks, "pdisks": pdisks, "batteries": batteries},
        "firmware": firmware, "issues": issues,
        "raid_summary": _raid_summary(vdisks, pdisks),
    }


def _pci(b):
    ids = [_g(b, "PCIVendorID"), _g(b, "PCIDeviceID"), _g(b, "PCISubVendorID"), _g(b, "PCISubDeviceID")]
    if not ids[0] or not ids[1]:
        return None
    return {"vendor": ids[0].lower().replace("0x", ""), "device": ids[1].lower().replace("0x", ""),
            "subvendor": (ids[2] or "").lower().replace("0x", ""), "subdevice": (ids[3] or "").lower().replace("0x", "")}


def _raid_summary(vdisks, pdisks):
    if not vdisks and not pdisks:
        return None
    bad_v = [v for v in vdisks if v["health"] != "OK"]
    bad_p = [p for p in pdisks if p["health"] not in ("OK", "Unknown")]
    worst = "Critical" if any(x["health"] == "Critical" for x in bad_v + bad_p) else "Warning" if bad_v or bad_p else "OK"
    return {"health": worst, "vdisks": len(vdisks), "pdisks": len(pdisks),
            "text": f"{len(vdisks)} virtual disk{'s' if len(vdisks) != 1 else ''}, {len(pdisks)} drive{'s' if len(pdisks) != 1 else ''}"
                    + ("" if worst == "OK" else f" — {len(bad_v)} array / {len(bad_p)} drive problem(s)")}


# ------------------------------------------------------------------ collect + cache
def cached(sid):
    row = db.q("SELECT value FROM settings WHERE key=?", (f"inv:{sid}",), one=True)
    try:
        return json.loads(row["value"]) if row else None
    except Exception:
        return None


async def collect(row, sections=None):
    """Run the racadm commands (one SSH login) and cache the normalised result."""
    sid = row["id"]
    if sid in _running:
        return await _running[sid]
    from .crypto import decrypt

    from . import poller

    async def racadm():
        cmds = COMMANDS if not sections else {k: COMMANDS[k] for k in sections}
        out = await ssh.run_many(row["host"], row["ssh_port"], row["username"], decrypt(row["password_enc"]),
                                 cmds.values(), timeout=180, background=True)
        raw = {k: out.get(c, "") for k, c in cmds.items()}
        if all(v.startswith("ERROR: ") for v in raw.values()):
            raise ssh.SSHError(next(iter(raw.values()))[7:])
        inv = normalise(raw)
        inv["source"] = "racadm"
        return inv

    async def redfish():
        from . import rfinventory
        c = await poller.client_for(row)
        return await asyncio.wait_for(rfinventory.collect(c), 240)

    async def ipmi_fru():
        from . import ipmi
        host, user, pw = poller.creds(row)
        fru = (await ipmi.ops(host, user, pw, [{"op": "fru"}], row.get("ipmi_port") or 623))[0]
        d = (poller.status.get(sid) or {}).get("data") or {}
        return {"collected": time.time(), "source": "ipmi", "errors": [], "license": None, "idrac_net": {},
                "system": {"model": d.get("model"), "manufacturer": d.get("manufacturer"), "serial": d.get("serial"),
                           "service_tag": d.get("service_tag"), "bmc": d.get("bmc_name"), "bmc_fw": d.get("bmc_fw")},
                "cpus": [], "memory": [], "psus": [], "nics": [], "pcie": [], "firmware": [],
                "fru": {k: {kk: str(vv) for kk, vv in (v or {}).items()} for k, v in fru.items()},
                "storage": {"controllers": [], "vdisks": [], "pdisks": [], "batteries": []}, "issues": [],
                "raid_summary": None}

    async def work():
        d = (poller.status.get(sid) or {}).get("data") or {}
        vendor = d.get("vendor") or row.get("vendor") or ""
        proto = d.get("protocol") or row.get("protocol") or "auto"
        order = ([ipmi_fru] if proto == "ipmi" else
                 [racadm, redfish] if vendor in ("dell", "") else [redfish])
        last = None
        for fn in order:
            try:
                inv = await fn()
                if last:
                    inv.setdefault("errors", []).append(f"{order[0].__name__} failed ({last}); used {fn.__name__}")
                db.set_setting(f"inv:{sid}", json.dumps(inv))
                return inv
            except Exception as e:
                last = e
        raise last

    task = asyncio.ensure_future(work())
    _running[sid] = task
    try:
        return await task
    finally:
        _running.pop(sid, None)


def is_running(sid):
    return sid in _running
