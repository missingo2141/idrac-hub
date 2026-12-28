"""Background polling of every saved BMC (Redfish, or plain IPMI when there is no Redfish) + fan policies."""
import asyncio
import json
import time
from collections import deque

from . import db, ipmi, vendors
from .crypto import decrypt
from .redfish import RedfishClient

clients: dict[int, RedfishClient] = {}
status: dict[int, dict] = {}
history: dict[int, deque] = {}
proto_seen: dict[int, dict] = {}   # sid -> {"proto": "redfish"|"ipmi", "redfish_retry": ts}
fan_state: dict[int, dict] = {}   # what the hub last applied: {"pct": int|None, "at": ts, "failsafe": bool}
_wake = asyncio.Event()

OK = ("OK", None, "")


def server_row(sid):
    return db.q("SELECT * FROM servers WHERE id=?", (sid,), one=True)


def creds(row):
    return row["host"], row["username"], decrypt(row["password_enc"])


async def client_for(row) -> RedfishClient:
    c = clients.get(row["id"])
    host, user, pw = creds(row)
    if c and (c.host, c.port, c.username, c.password) == (host, row["port"], user, pw):
        return c
    if c:
        await c.close()
    c = RedfishClient(host, user, pw, row["port"])
    clients[row["id"]] = c
    return c


async def drop_client(sid):
    c = clients.pop(sid, None)
    if c:
        await c.close()
    status.pop(sid, None)
    history.pop(sid, None)
    fan_state.pop(sid, None)


def build_issues(d):
    issues = []

    def add(sev, text):
        issues.append({"severity": sev, "text": text})

    if d.get("health") not in OK:
        add(d["health"], f"Overall health: {d['health']}")
    for k, v in (d.get("rollups") or {}).items():
        if v not in ("Ok", "OK", "Unknown", "Absent", None, ""):
            add("Critical" if v.lower().startswith("crit") else "Warning", f"{k}: {v}")
    for t in d.get("temps", []):
        if t.get("health") not in OK:
            add(t["health"], f"{t['name']}: {t['c']}°C ({t['health']})")
        elif t.get("warn") and t["c"] is not None and t["c"] >= t["warn"]:
            add("Warning", f"{t['name']} at {t['c']}°C (warn {t['warn']}°C)")
    for f in d.get("fans", []):
        if f.get("health") not in OK:
            add(f["health"], f"{f['name']}: {f['reading']} {f['units']} ({f['health']})")
    for p in (d.get("power") or {}).get("psus", []):
        if p.get("health") not in OK and p.get("state") != "Absent":
            add(p["health"] or "Warning", f"{p['name']}: {p['health'] or p['state']}")
    for e in (d.get("sel") or [])[:10]:
        if e.get("severity") in ("Critical", "Warning"):
            add(e["severity"], f"SEL {e.get('created', '')[:16]}: {e.get('message')}")
    rank = {"Critical": 0, "Warning": 1}
    issues.sort(key=lambda i: rank.get(i["severity"], 2))
    return issues


def _cpu_temp(temps):
    cpu = [t["c"] for t in temps if t.get("c") is not None and "cpu" in (t["name"] or "").lower()]
    allt = [t["c"] for t in temps if t.get("c") is not None and "inlet" not in (t["name"] or "").lower()]
    return max(cpu) if cpu else (max(allt) if allt else None)


def _inlet(temps):
    for t in temps:
        if "inlet" in (t["name"] or "").lower():
            return t["c"]
    return None


def curve_pct(curve, temp):
    pts = sorted((float(a), float(b)) for a, b in curve)
    if not pts:
        return None
    if temp <= pts[0][0]:
        return pts[0][1]
    for (t1, p1), (t2, p2) in zip(pts, pts[1:]):
        if temp <= t2:
            return p1 + (p2 - p1) * (temp - t1) / (t2 - t1 if t2 != t1 else 1)
    return pts[-1][1]


async def apply_fan_policy(row, temp):
    pol = json.loads(row.get("fan_policy") or "{}")
    mode = pol.get("mode", "auto")
    st = fan_state.setdefault(row["id"], {"pct": None, "at": 0, "failsafe": False, "msg": ""})
    host, user, pw = creds(row)
    v = vendor_of(row)
    if mode != "auto" and not vendors.info(v)["fan"]:
        st["msg"] = f"Fan policy ignored: {vendors.info(v)['name']} {vendors.info(v)['bmc']} has no supported fan control"
        return
    try:
        if mode == "auto":
            if st["pct"] is not None:  # we were forcing fans; give control back
                await ipmi.fan_release(v, host, user, pw)
                st.update(pct=None, at=time.time(), failsafe=False, msg="Returned to automatic")
            return
        failsafe = float(pol.get("failsafe_c", 80))
        if temp is None or temp >= failsafe:
            if st["pct"] is not None or not st["failsafe"]:
                await ipmi.fan_release(v, host, user, pw)
            st.update(pct=None, at=time.time(), failsafe=True,
                      msg=f"FAILSAFE: {'no temperature reading' if temp is None else f'{temp}°C ≥ {failsafe}°C'}"
                          " — BMC automatic control")
            return
        target = int(pol.get("percent", 30)) if mode == "static" else int(round(curve_pct(pol.get("curve", []), temp) or 30))
        target = max(int(pol.get("min_pct", 5)), min(100, target))
        # resend when the target moves ≥3% or every 5 minutes (iDRAC can revert after a reset)
        if st["pct"] is None or abs(st["pct"] - target) >= 3 or time.time() - st["at"] > 300:
            await ipmi.fan_set(v, host, user, pw, target)
            st.update(pct=target, at=time.time(), failsafe=False, msg=f"{mode}: {target}% at {temp}°C")
    except Exception as e:
        st["msg"] = f"Fan policy error: {e}"


def vendor_of(row):
    """Detected vendor (from the last poll), else the saved one."""
    d = (status.get(row["id"]) or {}).get("data") or {}
    return d.get("vendor") or row.get("vendor") or "other"


async def fetch_summary(row):
    """Redfish first (richer); plain IPMI for BMCs without it. 'auto' remembers what worked and re-tries
    Redfish every 10 minutes in case it gets switched on."""
    sid, proto = row["id"], (row.get("protocol") or "auto")
    seen = proto_seen.setdefault(sid, {"proto": None, "redfish_retry": 0})
    host, user, pw = creds(row)
    redfish_err = None
    if proto == "redfish" or (proto == "auto" and (seen["proto"] != "ipmi" or time.time() > seen["redfish_retry"])):
        try:
            c = await client_for(row)
            d = await asyncio.wait_for(c.summary(), 60)
            seen["proto"] = "redfish"
            return d
        except Exception as e:
            redfish_err = e
            if proto == "redfish":
                raise
    try:
        d = await asyncio.wait_for(ipmi.summary(host, user, pw, row.get("ipmi_port") or 623), 90)
        seen.update(proto="ipmi", redfish_retry=time.time() + 600)
        if redfish_err:
            d["note"] = f"No Redfish ({str(redfish_err)[:120]}) - using IPMI"
        return d
    except Exception as e:
        if redfish_err and seen["proto"] != "ipmi":
            raise redfish_err          # the Redfish error is usually the more useful one
        raise e


async def device_summary(row):
    from . import amt, devices, netdev, unifi
    k = devices.kind(row)
    if k in ("switch", "router"):
        return await asyncio.wait_for(netdev.summary(row, k), 60)
    if k == "unifi":
        return await asyncio.wait_for(unifi.summary(row), 60)
    if k == "amt":
        return await asyncio.wait_for(amt.summary(row), 60)
    raise ValueError(f"unknown device kind {k}")


async def poll_device(row):
    sid = row["id"]
    prev = status.get(sid, {})
    try:
        d = await device_summary(row)
        issues = d.get("issues", [])
        rank = {"Critical": 0, "Warning": 1}
        issues.sort(key=lambda i: rank.get(i["severity"], 2))
        temp = max((t["c"] for t in d.get("temps") or [] if t.get("c") is not None), default=None)
        status[sid] = {"id": sid, "ok": True, "error": None, "updated": time.time(), "data": d, "issues": issues,
                       "cpu_temp": temp, "inlet": None, "fan_policy_state": None}
        h = history.setdefault(sid, deque(maxlen=240))
        h.append({"t": int(time.time()), "cpu": temp, "bps": d.get("throughput_bps") or
                  (((d.get("wan") or {}).get("rx_bps") or 0) + ((d.get("wan") or {}).get("tx_bps") or 0)) or None,
                  "w": (d.get("power") or {}).get("watts")})
    except Exception as e:
        status[sid] = {"id": sid, "ok": False, "error": str(e) or e.__class__.__name__, "updated": time.time(),
                       "data": prev.get("data"), "issues": [{"severity": "Critical", "text": f"Unreachable: {str(e) or e.__class__.__name__}"}],
                       "cpu_temp": None, "inlet": None, "fan_policy_state": None}


async def poll_one(row):
    from . import devices
    if devices.kind(row) != "bmc":
        return await poll_device(row)
    sid = row["id"]
    prev = status.get(sid, {})
    try:
        d = await fetch_summary(row)
        if d.get("vendor") and d["vendor"] != row.get("vendor"):
            db.execute("UPDATE servers SET vendor=? WHERE id=?", (d["vendor"], sid))
        temp = _cpu_temp(d["temps"])
        issues = build_issues(d)
        from . import inventory
        inv = inventory.cached(sid)
        if inv:   # RAID / disk / PSU / DIMM problems from the last hardware inventory
            have = {i["text"] for i in issues}
            issues += [i for i in inv.get("issues", []) if i["text"] not in have]
            rank = {"Critical": 0, "Warning": 1}
            issues.sort(key=lambda i: rank.get(i["severity"], 2))
        entry = {
            "id": sid, "ok": True, "error": None, "updated": time.time(), "data": d,
            "issues": issues, "cpu_temp": temp, "inlet": _inlet(d["temps"]),
        }
        h = history.setdefault(sid, deque(maxlen=240))
        h.append({"t": int(time.time()), "cpu": temp, "inlet": entry["inlet"],
                  "w": (d.get("power") or {}).get("watts"),
                  "fan": round(sum(f["reading"] or 0 for f in d["fans"]) / len(d["fans"])) if d["fans"] else None})
        if row.get("fan_policy"):
            await apply_fan_policy(row, temp)
        entry["fan_policy_state"] = fan_state.get(sid)
        status[sid] = entry
    except Exception as e:
        status[sid] = {"id": sid, "ok": False, "error": str(e), "updated": time.time(),
                       "data": prev.get("data"), "issues": [{"severity": "Critical", "text": f"Unreachable: {e}"}],
                       "cpu_temp": None, "inlet": None, "fan_policy_state": fan_state.get(sid)}
        # Never leave fans forced when we can't see temperatures
        st = fan_state.get(sid)
        if st and st.get("pct") is not None:
            try:
                await ipmi.fan_release(vendor_of(row), *creds(row))
                st.update(pct=None, failsafe=True, msg="FAILSAFE: BMC unreachable")
            except Exception:
                pass


async def poll_all():
    rows = db.q("SELECT * FROM servers")
    sem = asyncio.Semaphore(16)

    async def guarded(r):
        async with sem:
            await poll_one(r)
    await asyncio.gather(*(guarded(r) for r in rows))


def wake():
    _wake.set()


INVENTORY_EVERY = 6 * 3600
_inv_task = None


async def _inventory_refresher():
    """Refresh one stale inventory at a time in the background (racadm hwinventory is slow)."""
    from . import inventory
    for r in db.q("SELECT * FROM servers WHERE COALESCE(kind, 'bmc')='bmc'"):
        inv = inventory.cached(r["id"])
        if (not inv or time.time() - inv.get("collected", 0) > INVENTORY_EVERY) and status.get(r["id"], {}).get("ok"):
            try:
                await inventory.collect(r)
                print(f"[inventory] refreshed {r['name']}", flush=True)
            except Exception as e:
                print(f"[inventory] {r['name']}: {e}", flush=True)


async def loop():
    global _inv_task
    from . import legacyweb
    while True:
        try:
            await poll_all()
        except Exception as e:
            print("poll error", e)
        try:
            await legacyweb.cleanup()
        except Exception:
            pass
        try:
            from . import kvmproxy
            kvmproxy.save()
        except Exception as e:
            print("capture save failed", e, flush=True)
        if _inv_task is None or _inv_task.done():
            _inv_task = asyncio.create_task(_inventory_refresher())
        interval = int(db.get_setting("poll_interval", "30"))
        _wake.clear()
        try:
            await asyncio.wait_for(_wake.wait(), interval)
        except asyncio.TimeoutError:
            pass
