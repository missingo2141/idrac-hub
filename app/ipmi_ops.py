"""Standard IPMI 2.0 operations for any vendor's BMC, run in a fresh process (python -m app.ipmi_ops < job.json).

Used for controllers without Redfish (older Supermicro, HPE iLO 3, IBM/Lenovo IMM, generic boards) and as a
fallback when Redfish is switched off. Same isolation reason as ipmi_raw: pyghmi's session cache isn't safe to
share inside the Hub.

stdin:  {"host":..., "user":..., "ops": [{"op": "summary"} | {"op": "power", "state": "on"} | ...]}
        password from IPMI_PASSWORD
stdout: {"ok": true, "results": [...]} or {"ok": false, "error": ..., "kind": ...}
"""
import json
import os
import sys
import time

HEALTH = {0: "OK", 1: "Warning", 2: "Critical", 4: "Critical"}


def _device_id(c):
    r = c.raw_command(netfn=0x06, command=0x01)
    d = r.get("data") or []
    if r.get("error") or len(d) < 11:
        return {}
    mfr = d[6] | (d[7] << 8) | (d[8] << 16)
    return {"manufacturer_id": mfr, "product_id": d[9] | (d[10] << 8), "fw": f"{d[2] & 0x7f}.{d[3]:02x}",
            "ipmi_version": f"{d[4] & 0x0f}.{d[4] >> 4}"}


def _watts(c):
    try:   # DCMI power reading (most server BMCs)
        r = c.raw_command(netfn=0x2c, command=0x02, data=(0xdc, 0x01, 0x00, 0x00))
        d = r.get("data") or []
        if not r.get("error") and len(d) >= 3:
            return d[1] | (d[2] << 8)
    except Exception:
        pass
    return None


def _fru(c):
    try:
        for name, data in c.get_inventory():
            if data and (name.lower().startswith("system") or "Product name" in data or "Board model" in data):
                return {"manufacturer": data.get("Manufacturer") or data.get("Board manufacturer"),
                        "model": data.get("Product name") or data.get("Model") or data.get("Board model"),
                        "serial": data.get("Serial Number") or data.get("Board serial number"),
                        "part": data.get("Part Number") or data.get("Board part number"),
                        "asset": data.get("Asset Number")}
    except Exception:
        pass
    return {}


def _sensors(c):
    temps, fans, volts, other = [], [], [], []
    try:
        for r in c.get_sensor_data():
            if getattr(r, "unavailable", False) or r.value is None:
                if r.type in ("Temperature", "Fan") or r.health:
                    other.append({"name": r.name, "type": r.type, "health": HEALTH.get(r.health, "OK"),
                                  "states": list(r.states or [])})
                continue
            h = HEALTH.get(r.health, "OK")
            if r.type == "Temperature" or r.units in ("°C", "C"):
                temps.append({"name": r.name, "c": round(float(r.value), 1), "health": h, "warn": None, "crit": None})
            elif r.type == "Fan" or r.units in ("RPM", "%"):
                fans.append({"name": r.name, "reading": round(float(r.value)), "units": r.units or "RPM", "health": h})
            elif r.type == "Voltage":
                volts.append({"name": r.name, "v": r.value, "health": h})
            elif h != "OK":
                other.append({"name": r.name, "type": r.type, "health": h, "states": list(r.states or [])})
    except Exception as e:
        other.append({"name": "Sensors", "type": "error", "health": "Unknown", "states": [str(e)]})
    return temps, fans, volts, other


def _sel(c, top=40):
    out = []
    try:
        for e in c.get_event_log():
            ts = e.get("timestamp")
            out.append({"id": e.get("event_id"), "created": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts))
                        if isinstance(ts, (int, float)) else str(ts or ""),
                        "severity": HEALTH.get(e.get("severity"), "OK") if isinstance(e.get("severity"), int) else e.get("severity"),
                        "message": " - ".join(str(x) for x in (e.get("component"), e.get("event"), e.get("event_data")) if x),
                        "code": e.get("component_type")})
    except Exception:
        pass
    return out[-top:][::-1]


def op_summary(c, job):
    dev = _device_id(c)
    fru = _fru(c)
    try:
        pw = c.get_power()
    except Exception:
        pw = None
    temps, fans, volts, other = _sensors(c)
    sel = _sel(c)
    worst = "OK"
    for x in temps + fans + volts + other:
        if x.get("health") == "Critical":
            worst = "Critical"
        elif x.get("health") == "Warning" and worst == "OK":
            worst = "Warning"
    watts = _watts(c)
    return {"device": dev, "model": fru.get("model"), "manufacturer": fru.get("manufacturer"),
            "service_tag": fru.get("serial"), "serial": fru.get("serial"), "part": fru.get("part"),
            "power_state": None if pw is None else ("On" if pw.get("powerstate") == "on" else "Off"),
            "health": worst, "temps": temps, "fans": fans, "volts": volts, "other_sensors": other,
            "power": {"watts": watts, "psus": [{"name": x["name"], "health": x["health"], "state": "Enabled"}
                                               for x in other if x.get("type") == "Power Supply"]},
            "sel": sel}


def run_op(c, o):
    op = o["op"]
    if op == "summary":
        return op_summary(c, o)
    if op == "device_id":
        return _device_id(c)
    if op == "power":
        return c.set_power(o["state"], wait=False)
    if op == "identify":
        return c.set_identify(on=bool(o.get("on", True)), duration=o.get("duration"))
    if op == "bootdev":
        return c.set_bootdev(o["dev"], persist=bool(o.get("persist")), uefiboot=bool(o.get("uefi")))
    if op == "reset_bmc":
        return c.reset_bmc()
    if op == "clear_sel":
        r = c.raw_command(netfn=0x0a, command=0x42)                  # reserve SEL
        rid = (r.get("data") or [0, 0])[:2]
        r = c.raw_command(netfn=0x0a, command=0x47, data=(rid[0], rid[1], 0x43, 0x4c, 0x52, 0xaa))
        if r.get("error"):
            raise RuntimeError(r["error"])
        return "SEL cleared"
    if op == "sel":
        return _sel(c, o.get("top", 100))
    if op == "fru":
        return {name: data for name, data in c.get_inventory() if data}
    raise ValueError(f"unknown op {op}")


def main():
    job = json.load(sys.stdin)
    out = {"ok": False}
    try:
        from pyghmi.ipmi import command as ipmicmd
    except ImportError:
        print(json.dumps({"ok": False, "error": "pyghmi is not installed", "kind": "setup"}))
        return
    try:
        try:
            c = ipmicmd.Command(bmc=job["host"], userid=job["user"], password=os.environ.get("IPMI_PASSWORD", ""),
                                port=int(job.get("port", 623)), keepalive=False)
        except Exception as e:
            out.update(error=f"IPMI login failed: {str(e) or 'no response'}", kind="connect")
            return
        res = []
        for o in job["ops"]:
            res.append(run_op(c, o))
        out.update(ok=True, results=res)
    except Exception as e:
        out.update(error=f"{type(e).__name__}: {e}", kind="command")
    finally:
        print(json.dumps(out, default=str))
        sys.stdout.flush()
        os._exit(0)


if __name__ == "__main__":
    main()
