"""Hardware inventory over standard Redfish, for any vendor (HPE, Lenovo, Supermicro, Fujitsu, Cisco, ...) and for
Dell iDRAC9 when SSH/racadm isn't available. Produces the same structure as inventory.normalise()."""
import asyncio
import time


def _h(x):
    st = (x or {}).get("Status") or {}
    h = st.get("HealthRollup") or st.get("Health")
    return "OK" if h in (None, "", "OK") else ("Critical" if h == "Critical" else "Warning")


def _absent(x):
    return ((x or {}).get("Status") or {}).get("State") in ("Absent", "Disabled") and not (x or {}).get("CapacityMiB")


def _gib(b):
    if not b:
        return None
    return f"{b / 1e12:.2f} TB" if b >= 1e12 else f"{b / 1e9:.0f} GB"


async def _members(c, uri):
    """Every member of a collection, expanded when the BMC supports $expand (fewer round trips)."""
    if not uri:
        return []
    col = await c._safe(c.get(uri + "?$expand=.($levels=1)"))
    items = (col or {}).get("Members", [])
    if items and all(len(m) > 2 for m in items):
        return items
    col = col if items else await c._safe(c.get(uri))
    links = [m.get("@odata.id") for m in (col or {}).get("Members", []) if m.get("@odata.id")]
    res = await asyncio.gather(*(c._safe(c.get(u)) for u in links))
    return [r for r in res if r]


async def _link(c, d, key):
    v = (d or {}).get(key)
    return v.get("@odata.id") if isinstance(v, dict) else None


async def collect(c):
    from . import vendors
    t0 = time.time()
    errors = []
    await c.ids()
    sysd = await c._safe(c.get(c.system_uri)) or {}
    mgr = await c._safe(c.get(c.manager_uri)) or {}
    vendor, bmc_name, bmc_fw = await c.detect(mgr, sysd)
    S = c.system_uri

    cpus_r, mem_r, eth_r, stor_r, pcie_r, mgr_eth_r = await asyncio.gather(
        _members(c, S + "/Processors"), _members(c, S + "/Memory"), _members(c, S + "/EthernetInterfaces"),
        _members(c, S + "/Storage"), _members(c, S + "/PCIeDevices"), _members(c, c.manager_uri + "/EthernetInterfaces"))
    if not pcie_r and c.chassis_uri:
        pcie_r = await _members(c, c.chassis_uri + "/PCIeDevices")

    system = {
        "model": sysd.get("Model"), "manufacturer": sysd.get("Manufacturer"),
        "service_tag": sysd.get("SKU") or sysd.get("SerialNumber"), "serial": sysd.get("SerialNumber"),
        "bios": sysd.get("BiosVersion"), "host_name": sysd.get("HostName"), "power": sysd.get("PowerState"),
        "memory_total": f"{(sysd.get('MemorySummary') or {}).get('TotalSystemMemoryGiB')} GiB"
        if (sysd.get("MemorySummary") or {}).get("TotalSystemMemoryGiB") else None,
        "asset_tag": sysd.get("AssetTag"), "uuid": sysd.get("UUID"),
        "bmc": bmc_name, "bmc_fw": bmc_fw, "vendor": vendor,
        "idrac_fw": bmc_fw if vendor == "dell" else None,
    }

    cpus = [{"slot": x.get("Socket") or x.get("Id"), "model": (x.get("Model") or "").strip(),
             "cores": x.get("TotalCores"), "threads": x.get("TotalThreads"),
             "speed": f"{x['MaxSpeedMHz']} MHz" if x.get("MaxSpeedMHz") else None, "health": _h(x)}
            for x in cpus_r if not _absent(x) and (x.get("ProcessorType") in (None, "CPU"))]

    memory = [{"slot": x.get("DeviceLocator") or x.get("Name") or x.get("Id"),
               "size": f"{x['CapacityMiB'] // 1024} GB" if x.get("CapacityMiB") else None,
               "speed": f"{x.get('OperatingSpeedMhz') or x.get('AllowedSpeedsMHz', [None])[0]} MT/s"
               if x.get("OperatingSpeedMhz") or x.get("AllowedSpeedsMHz") else None,
               "type": x.get("MemoryDeviceType") or x.get("MemoryType"), "manufacturer": x.get("Manufacturer"),
               "part": (x.get("PartNumber") or "").strip() or None, "serial": x.get("SerialNumber"),
               "rank": x.get("RankCount"), "health": _h(x)}
              for x in mem_r if not _absent(x) and x.get("CapacityMiB")]

    psus = []
    if c.chassis_uri:
        pw = await c._safe(c.get(c.chassis_uri + "/Power")) or {}
        rows = pw.get("PowerSupplies") or await _members(c, c.chassis_uri + "/PowerSubsystem/PowerSupplies")
        red = ((pw.get("Redundancy") or [{}])[0] or {}).get("Mode")
        for x in rows:
            if ((x.get("Status") or {}).get("State")) == "Absent":
                continue
            psus.append({"slot": x.get("Name") or x.get("MemberId") or x.get("Id"), "model": x.get("Model"),
                         "watts": x.get("PowerCapacityWatts") or (x.get("PowerCapacityWatts") or None),
                         "firmware": x.get("FirmwareVersion"), "part": x.get("PartNumber"),
                         "serial": x.get("SerialNumber"), "health": _h(x), "redundancy": red})

    nics = [{"fqdd": x.get("Id"), "name": x.get("Name") or x.get("Description"),
             "mac": x.get("MACAddress") or x.get("PermanentMACAddress"),
             "link": x.get("LinkStatus") or ("Up" if (x.get("Status") or {}).get("State") == "Enabled" else None),
             "speed": f"{x['SpeedMbps']} Mbps" if x.get("SpeedMbps") else None,
             "ips": [a.get("Address") for a in x.get("IPv4Addresses") or [] if a.get("Address")]}
            for x in eth_r]

    pcie = [{"fqdd": x.get("Id"), "name": x.get("Name") or x.get("Model"), "manufacturer": x.get("Manufacturer"),
             "slot": ((x.get("Slot") or {}).get("Location") or {}).get("PartLocation", {}).get("ServiceLabel")
             if isinstance(x.get("Slot"), dict) else None,
             "firmware": x.get("FirmwareVersion")} for x in pcie_r]

    # storage
    ctrls, vdisks, pdisks = [], [], []
    for st in stor_r:
        sc = st.get("StorageControllers") or []
        for x in sc:
            ctrls.append({"fqdd": st.get("Id"), "name": x.get("Name") or st.get("Name"), "firmware": x.get("FirmwareVersion"),
                          "model": x.get("Model"), "health": _h(x), "status": (x.get("Status") or {}).get("State")})
        if not sc:
            ctrls.append({"fqdd": st.get("Id"), "name": st.get("Name"), "health": _h(st)})
        drv_links = [d.get("@odata.id") for d in st.get("Drives", []) if d.get("@odata.id")]
        drives = await asyncio.gather(*(c._safe(c.get(u)) for u in drv_links))
        for d in [d for d in drives if d]:
            fp = bool(d.get("FailurePredicted"))
            h = _h(d)
            if fp and h == "OK":
                h = "Warning"
            pdisks.append({"fqdd": d.get("Id"), "slot": ((d.get("PhysicalLocation") or {}).get("PartLocation") or {})
                           .get("LocationOrdinalValue", d.get("Id")), "name": d.get("Name"),
                           "state": (d.get("Status") or {}).get("State"), "size": _gib(d.get("CapacityBytes")),
                           "media": d.get("MediaType"), "bus": d.get("Protocol"), "manufacturer": d.get("Manufacturer"),
                           "model": d.get("Model"), "serial": d.get("SerialNumber"), "firmware": d.get("Revision"),
                           "speed": f"{d['NegotiatedSpeedGbs']} Gb/s" if d.get("NegotiatedSpeedGbs") else None,
                           "rpm": d.get("RotationSpeedRPM"), "hotspare": d.get("HotspareType"),
                           "failure_predicted": fp, "endurance": d.get("PredictedMediaLifeLeftPercent"), "health": h})
        vol = await _link(c, st, "Volumes")
        for v in await _members(c, vol) if vol else []:
            state = (v.get("Status") or {}).get("State")
            h = _h(v)
            vdisks.append({"fqdd": v.get("Id"), "name": v.get("Name"), "layout": v.get("RAIDType") or v.get("VolumeType"),
                           "size": _gib(v.get("CapacityBytes")), "state": "Online" if state == "Enabled" else state,
                           "status": (v.get("Status") or {}).get("Health"), "health": h,
                           "operation": ", ".join(o.get("OperationName", "") for o in v.get("Operations") or []) or None})

    # BMC network
    m0 = next((x for x in mgr_eth_r if (x.get("IPv4Addresses") or [{}])[0].get("Address") not in (None, "0.0.0.0")),
              mgr_eth_r[0] if mgr_eth_r else {})
    a0 = (m0.get("IPv4Addresses") or [{}])[0]
    ns = m0.get("NameServers") or m0.get("StaticNameServers") or []
    idrac_net = {"ip": a0.get("Address"), "netmask": a0.get("SubnetMask"), "gateway": a0.get("Gateway"),
                 "dhcp": a0.get("AddressOrigin"), "dns1": ns[0] if ns else None, "dns2": ns[1] if len(ns) > 1 else None,
                 "mac": m0.get("MACAddress") or m0.get("PermanentMACAddress"), "dns_name": m0.get("HostName"),
                 "domain": (m0.get("FQDN") or "").partition(".")[2] or None,
                 "vlan": (m0.get("VLAN") or {}).get("VLANEnable"), "vlan_id": (m0.get("VLAN") or {}).get("VLANId"),
                 "speed": f"{m0['SpeedMbps']} Mbps" if m0.get("SpeedMbps") else None}

    # firmware
    fw_items = await _members(c, "/redfish/v1/UpdateService/FirmwareInventory")
    firmware, seen = [], set()
    for f in fw_items:
        ver = f.get("Version")
        if not ver or (f.get("Name"), ver) in seen:
            continue
        seen.add((f.get("Name"), ver))
        firmware.append({"name": f.get("Name"), "fqdd": f.get("Id"), "version": ver, "updateable": f.get("Updateable"),
                         "type": (f.get("Oem") or {}).get("Hpe", {}).get("DeviceClass") if vendor == "hpe" else None})

    # licence (HPE iLO / Lenovo XCC / Redfish LicenseService)
    lic = None
    for u in ("/redfish/v1/LicenseService/Licenses", c.manager_uri + "/LicenseService"):
        for x in await _members(c, u):
            name = x.get("LicenseString") and x.get("Name") or x.get("LicenseType") or x.get("Name") or x.get("Description")
            if name:
                lic = {"name": f"{bmc_name} {x.get('LicenseType') or ''} {x.get('License') or ''}".strip()
                       if vendor == "hpe" else str(name), "level": None, "console": None, "expiry": x.get("ExpirationDate")}
                break
        if lic:
            break

    issues = []
    for v in vdisks:
        if v["health"] != "OK":
            issues.append({"severity": v["health"], "text": f"RAID {v['name'] or v['fqdd']} ({v['layout']}) is {v['state']}"})
    for p in pdisks:
        if p["health"] != "OK":
            issues.append({"severity": p["health"], "text": f"Disk {p['slot']} ({p['model'] or ''} {p['size'] or ''}) "
                                                            f"{'predicted to fail' if p['failure_predicted'] else p['state'] or 'problem'}"})
    for ps in psus:
        if ps["health"] != "OK":
            issues.append({"severity": ps["health"], "text": f"Power supply {ps['slot']} {ps['health']}"})
    for d in memory:
        if d["health"] != "OK":
            issues.append({"severity": d["health"], "text": f"Memory {d['slot']} {d['health']}"})
    for x in cpus:
        if x["health"] != "OK":
            issues.append({"severity": x["health"], "text": f"CPU {x['slot']} {x['health']}"})

    from .inventory import _raid_summary
    return {"collected": time.time(), "source": "redfish", "took_s": round(time.time() - t0, 1), "errors": errors,
            "system": system, "license": lic, "idrac_net": idrac_net, "cpus": cpus, "memory": memory, "psus": psus,
            "nics": nics, "pcie": pcie,
            "storage": {"controllers": ctrls, "vdisks": vdisks, "pdisks": pdisks, "batteries": []},
            "firmware": firmware, "issues": issues, "raid_summary": _raid_summary(vdisks, pdisks)}
