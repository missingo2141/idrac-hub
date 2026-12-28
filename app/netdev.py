"""Switches and routers over standard MIBs (IF-MIB, BRIDGE/Q-BRIDGE, POWER-ETHERNET, LLDP, IP-MIB, HOST-RESOURCES,
ENTITY-SENSOR) - works across Cisco, HPE/Aruba, Juniper, Netgear, TP-Link, MikroTik, Ubiquiti, Dell, Ruckus, Fortinet..."""
import asyncio
import time

from . import snmp
from .snmp import mac, num, text

SYS = "1.3.6.1.2.1.1"
IF = "1.3.6.1.2.1.2.2.1"
IFX = "1.3.6.1.2.1.31.1.1.1"
PETH_PORT = "1.3.6.1.2.1.105.1.1.1"
PETH_MAIN = "1.3.6.1.2.1.105.1.3.1.1"
HR_CPU = "1.3.6.1.2.1.25.3.3.1.2"
HR_STOR = "1.3.6.1.2.1.25.2.3.1"
ENT_SENSOR = "1.3.6.1.2.1.99.1.1.1"
ENT_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"
CISCO_CPU = "1.3.6.1.4.1.9.9.109.1.1.1.1.8"
BASEPORT_IF = "1.3.6.1.2.1.17.1.4.1.2"
Q_PVID = "1.3.6.1.2.1.17.7.1.4.5.1.1"
Q_VLAN_NAME = "1.3.6.1.2.1.17.7.1.4.3.1.1"
Q_FDB = "1.3.6.1.2.1.17.7.1.2.2.1.2"
D_FDB = "1.3.6.1.2.1.17.4.3.1.2"
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"
LLDP_LOC_PORT = "1.0.8802.1.1.2.1.3.7.1"
IP_ADDR = "1.3.6.1.2.1.4.20.1"
IP_ROUTE = "1.3.6.1.2.1.4.21.1"
IP_CIDR = "1.3.6.1.2.1.4.24.4.1"
ARP = "1.3.6.1.2.1.4.22.1"

OPER = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}
POE_DET = {1: "disabled", 2: "searching", 3: "delivering", 4: "fault", 5: "test", 6: "other fault"}
PHYSICAL = {6, 62, 69, 117, 7, 26, 71}         # ethernet-ish ifTypes
counters: dict = {}                              # sid -> {ifIndex: (t, in, out)}


def _table(rows, *cols):
    """walk results of several columns -> {index: {col: value}}"""
    out = {}
    for name, items in zip(cols, rows):
        for idx, v in items:
            out.setdefault(idx, {})[name] = v
    return out


async def _safe(coro, default=None):
    try:
        return await coro
    except Exception:
        return default if default is not None else []


async def summary(row, kind="switch"):
    c = snmp.Client(row)
    sysv = await c.get(*(f"{SYS}.{i}.0" for i in (1, 2, 3, 4, 5, 6)))
    if not sysv:
        raise snmp.SNMPError("No answer to SNMP - check the address, SNMP version and community / user")
    g = lambda i: sysv.get(f"{SYS}.{i}.0")
    descr = text(g(1)) if g(1) is not None else ""
    uptime = num(g(3))
    cols = await asyncio.gather(*(_safe(c.walk(f"{IF}.{i}")) for i in (2, 3, 5, 7, 8, 14, 20)),
                                *(_safe(c.walk(f"{IFX}.{i}")) for i in (1, 6, 10, 15, 18)))
    t = _table(cols, "descr", "type", "speed", "admin", "oper", "inerr", "outerr", "name", "hcin", "hcout", "hspeed", "alias")
    if not t:   # some devices only answer non-bulk walks
        cols = await asyncio.gather(*(_safe(c.walk(f"{IF}.{i}")) for i in (2, 3, 5, 7, 8, 10, 16)))
        t = _table(cols, "descr", "type", "speed", "admin", "oper", "in32", "out32")
    now = time.time()
    prev = counters.setdefault(row["id"], {})
    ports = []
    for idx in sorted(t, key=lambda x: int(x) if x.isdigit() else 0):
        r = t[idx]
        name = text(r["name"]) if "name" in r else (text(r["descr"]) if "descr" in r else idx)
        ib = num(r.get("hcin")) if "hcin" in r else num(r.get("in32"))
        ob = num(r.get("hcout")) if "hcout" in r else num(r.get("out32"))
        rin = rout = None
        if idx in prev and ib is not None and ob is not None:
            dt = now - prev[idx][0]
            if dt > 1 and ib >= prev[idx][1] and ob >= prev[idx][2]:
                rin, rout = int((ib - prev[idx][1]) * 8 / dt), int((ob - prev[idx][2]) * 8 / dt)
        if ib is not None and ob is not None:
            prev[idx] = (now, ib, ob)
        hs = num(r.get("hspeed"))
        sp = hs * 1_000_000 if hs else num(r.get("speed"))
        ports.append({"index": int(idx) if idx.isdigit() else idx, "name": name, "descr": text(r["descr"]) if "descr" in r else "",
                      "alias": text(r["alias"]) if "alias" in r else "", "type": num(r.get("type")),
                      "admin": "up" if num(r.get("admin")) == 1 else "down" if num(r.get("admin")) == 2 else "testing",
                      "oper": OPER.get(num(r.get("oper")), "?"), "speed": sp, "in_bps": rin, "out_bps": rout,
                      "in_errors": num(r.get("inerr")), "out_errors": num(r.get("outerr")),
                      "physical": num(r.get("type")) in PHYSICAL})

    # PoE (RFC 3621): per-port status, and the PSE budget
    poe_admin, poe_det, poe_cls = await asyncio.gather(_safe(c.walk(f"{PETH_PORT}.3")), _safe(c.walk(f"{PETH_PORT}.6")),
                                                        _safe(c.walk(f"{PETH_PORT}.10")))
    poe_ports = {}
    for idx, v in poe_det:
        grp, _, port = idx.partition(".")
        poe_ports[idx] = {"group": int(grp), "port": int(port), "status": POE_DET.get(num(v), "?")}
    for idx, v in poe_admin:
        poe_ports.setdefault(idx, {"group": int(idx.split(".")[0]), "port": int(idx.split(".")[1])})["enabled"] = num(v) == 1
    for idx, v in poe_cls:
        if idx in poe_ports:
            poe_ports[idx]["class"] = max(0, (num(v) or 1) - 1)
    # map PoE port N to the Nth physical ethernet port (the common convention; vendors rarely publish the map)
    phys = [p for p in ports if p["physical"]]
    for (k, pp), port in zip(sorted(poe_ports.items(), key=lambda kv: (kv[1]["group"], kv[1]["port"])), phys):
        port["poe"] = dict(pp, key=k)
    pse = await _safe(c.walk(PETH_MAIN))
    pse_t = {}
    for idx, v in pse:
        col, _, grp = idx.partition(".")
        pse_t.setdefault(grp, {})[col] = num(v)
    poe_budget = sum((x.get("2") or 0) for x in pse_t.values()) or None
    poe_used = sum((x.get("4") or 0) for x in pse_t.values()) if pse_t else None

    # health: CPU, memory, temperatures
    cpu_rows = await _safe(c.walk(HR_CPU)) or await _safe(c.walk(CISCO_CPU))
    cpu = round(sum(num(v) or 0 for _, v in cpu_rows) / len(cpu_rows)) if cpu_rows else None
    mem = None
    stor = await _safe(c.walk(HR_STOR))
    if stor:
        st = {}
        for idx, v in stor:
            col, _, i = idx.partition(".")
            st.setdefault(i, {})[col] = v
        for i, x in st.items():
            if str(x.get("2", "")).endswith("1.3.6.1.2.1.25.2.1.2") and num(x.get("5")):
                mem = round(num(x.get("6")) / num(x.get("5")) * 100)
                break
    temps = []
    sens = await _safe(c.walk(ENT_SENSOR))
    if sens:
        st = {}
        for idx, v in sens:
            col, _, i = idx.partition(".")
            st.setdefault(i, {})[col] = num(v)
        names = {i: text(v) for i, v in await _safe(c.walk(ENT_NAME))}
        for i, x in st.items():
            if x.get("1") == 8 and x.get("4") is not None:        # celsius
                val = x["4"] / (10 ** (x.get("3") or 0))
                if -20 < val < 150:
                    temps.append({"name": names.get(i, f"Sensor {i}"), "c": round(val, 1), "health": "OK" if x.get("5") in (None, 1) else "Warning"})

    up = [p for p in ports if p["physical"] and p["oper"] == "up"]
    issues = []
    for p in ports:
        if p["physical"] and p["admin"] == "up" and p["oper"] != "up" and p.get("alias"):
            issues.append({"severity": "Warning", "text": f"Port {p['name']} ({p['alias']}) is down"})
        if (p["in_errors"] or 0) > 1000 and p["oper"] == "up":
            issues.append({"severity": "Warning", "text": f"Port {p['name']}: {p['in_errors']:,} receive errors"})
        if (p.get("poe") or {}).get("status") in ("fault", "other fault"):
            issues.append({"severity": "Warning", "text": f"PoE fault on port {p['name']}"})
    if cpu is not None and cpu > 90:
        issues.append({"severity": "Warning", "text": f"CPU at {cpu}%"})
    for x in temps:
        if x["health"] != "OK":
            issues.append({"severity": "Warning", "text": f"{x['name']} {x['c']}°C"})
    return {"kind": kind, "model": descr.splitlines()[0][:120] if descr else None, "descr": descr,
            "sys_name": text(g(5)) if g(5) is not None else None, "location": text(g(6)) if g(6) is not None else None,
            "contact": text(g(4)) if g(4) is not None else None, "object_id": str(g(2)) if g(2) is not None else None,
            "uptime_s": uptime // 100 if uptime else None, "ports": ports,
            "ports_up": len(up), "ports_total": len([p for p in ports if p["physical"]]),
            "poe_budget_w": poe_budget, "poe_used_w": poe_used, "cpu": cpu, "mem": mem,
            "throughput_bps": sum((p["in_bps"] or 0) + (p["out_bps"] or 0) for p in ports if p["physical"]),
            "temps": temps, "fans": [], "power": {"watts": poe_used}, "issues": issues,
            "health": "Warning" if issues else "OK", "power_state": "On", "protocol": "snmp"}


async def details(row, what):
    """On-demand tables: vlans, lldp, macs, routes, arp, ips"""
    c = snmp.Client(row, timeout=4)
    ifname = {i: text(v) for i, v in await _safe(c.walk(f"{IFX}.1"))} or {i: text(v) for i, v in await _safe(c.walk(f"{IF}.2"))}
    bp = {i: str(num(v)) for i, v in await _safe(c.walk(BASEPORT_IF))}
    if what == "vlans":
        names = {i: text(v) for i, v in await _safe(c.walk(Q_VLAN_NAME))}
        pvid = [(bp.get(i, i), num(v)) for i, v in await _safe(c.walk(Q_PVID))]
        per = {}
        for ifi, vl in pvid:
            per.setdefault(vl, []).append(ifname.get(ifi, ifi))
        return {"vlans": [{"id": int(v), "name": names.get(v, ""), "untagged_ports": per.get(int(v), [])}
                          for v in sorted(names, key=lambda x: int(x))] or
                         [{"id": v, "name": "", "untagged_ports": p} for v, p in sorted(per.items())]}
    if what == "lldp":
        rows = await asyncio.gather(*(_safe(c.walk(f"{LLDP_REM}.{i}")) for i in (5, 7, 8, 9, 10)))
        loc = {i: text(v) for i, v in await _safe(c.walk(f"{LLDP_LOC_PORT}.4"))} or \
              {i: text(v) for i, v in await _safe(c.walk(f"{LLDP_LOC_PORT}.3"))}
        t = {}
        for col, items in zip(("chassis", "port_id", "port_desc", "sys_name", "sys_desc"), rows):
            for idx, v in items:
                parts = idx.split(".")
                key = ".".join(parts[1:3]) if len(parts) >= 3 else idx
                t.setdefault(key, {"local": loc.get(parts[1], parts[1]) if len(parts) > 1 else "?"})[col] = \
                    (mac(v) or text(v)) if col == "chassis" else text(v)
        return {"neighbors": sorted(t.values(), key=lambda x: x["local"])}
    if what == "macs":
        rows = await _safe(c.walk(Q_FDB, 4000))
        out = []
        for idx, v in rows:
            p = idx.split(".")
            if len(p) >= 7:
                out.append({"vlan": int(p[0]), "mac": ":".join(f"{int(x):02X}" for x in p[1:7]),
                            "port": ifname.get(bp.get(str(num(v)), ""), bp.get(str(num(v)), str(num(v))))})
        if not out:
            for idx, v in await _safe(c.walk(D_FDB, 4000)):
                p = idx.split(".")
                if len(p) == 6:
                    out.append({"vlan": None, "mac": ":".join(f"{int(x):02X}" for x in p),
                                "port": ifname.get(bp.get(str(num(v)), ""), str(num(v)))})
        return {"macs": out}
    if what == "ips":
        rows = await asyncio.gather(*(_safe(c.walk(f"{IP_ADDR}.{i}")) for i in (2, 3)))
        t = _table(rows, "if", "mask")
        return {"ips": [{"ip": ip, "mask": x["mask"].prettyPrint() if "mask" in x else None,
                         "interface": ifname.get(str(num(x.get("if"))), str(num(x.get("if"))))} for ip, x in sorted(t.items())]}
    if what == "routes":
        rows = await asyncio.gather(*(_safe(c.walk(f"{IP_ROUTE}.{i}", 3000)) for i in (2, 7, 8, 11, 9)))
        t = _table(rows, "if", "next", "type", "mask", "proto")
        out = [{"dest": d, "mask": x["mask"].prettyPrint() if "mask" in x else None,
                "next_hop": x["next"].prettyPrint() if "next" in x else None,
                "interface": ifname.get(str(num(x.get("if"))), str(num(x.get("if")))),
                "type": {3: "direct", 4: "indirect"}.get(num(x.get("type")), num(x.get("type"))),
                "proto": {1: "other", 2: "local", 3: "static", 8: "rip", 13: "ospf", 14: "bgp"}.get(num(x.get("proto")), num(x.get("proto")))}
               for d, x in t.items()]
        return {"routes": sorted(out, key=lambda r: tuple(int(p) for p in r["dest"].split(".") if p.isdigit()))}
    if what == "arp":
        rows = await _safe(c.walk(f"{ARP}.2", 4000))
        out = []
        for idx, v in rows:
            ifi, _, ip = idx.partition(".")
            out.append({"ip": ip, "mac": mac(v), "interface": ifname.get(ifi, ifi)})
        return {"arp": sorted(out, key=lambda r: tuple(int(p) for p in r["ip"].split(".")))}
    raise ValueError("unknown table")


async def set_port(row, if_index, up: bool):
    c = snmp.Client(row, write=True)
    await c.set_int(f"{IF}.7.{int(if_index)}", 1 if up else 2)
    return f"Port {if_index} {'enabled' if up else 'disabled'}"


async def poe_cycle(row, key, off_s=5):
    c = snmp.Client(row, write=True)
    await c.set_int(f"{PETH_PORT}.3.{key}", 2)
    await asyncio.sleep(off_s)
    await c.set_int(f"{PETH_PORT}.3.{key}", 1)
    return f"PoE port {key} power-cycled ({off_s}s off)"


async def poe_set(row, key, on: bool):
    c = snmp.Client(row, write=True)
    await c.set_int(f"{PETH_PORT}.3.{key}", 1 if on else 2)
    return f"PoE {'on' if on else 'off'} for port {key}"
