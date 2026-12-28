"""UniFi Network controller: UniFi OS consoles (UDM / UDR / UCG / Cloud Key Gen2+, API under /proxy/network)
and the classic self-hosted controller (port 8443).

Use a local admin account on the controller (Settings > Admins & Users > local access only; Ubiquiti
cloud/SSO accounts with 2FA can't sign in to the API)."""
import asyncio
import time

import httpx

from . import devices
from .net import SSL_CTX

_clients: dict = {}


class UniFiError(Exception):
    pass


class Controller:
    def __init__(self, host, port, user, password, site="default"):
        self.base = f"https://{host}" + ("" if int(port or 443) == 443 else f":{port}")
        self.user, self.password, self.site = user, password, site or "default"
        self.http = httpx.AsyncClient(verify=SSL_CTX, trust_env=False, timeout=httpx.Timeout(20, connect=8))
        self.prefix, self.csrf, self.logged = None, None, False

    async def login(self):
        body = {"username": self.user, "password": self.password, "remember": False}
        r = await self.http.post(self.base + "/api/auth/login", json=body)        # UniFi OS
        if r.status_code == 200:
            self.prefix, self.csrf = "/proxy/network", r.headers.get("x-csrf-token") or r.headers.get("x-updated-csrf-token")
        else:
            r2 = await self.http.post(self.base + "/api/login", json=body)        # classic controller
            if r2.status_code != 200:
                msg = (r2.json().get("meta", {}).get("msg") if "json" in r2.headers.get("content-type", "") else None) or r.status_code
                raise UniFiError(f"UniFi login failed ({msg}). Use a local admin account (not a Ubiquiti cloud/SSO login).")
            self.prefix = ""
        self.logged = True

    async def req(self, method, path, body=None, _again=True):
        if not self.logged:
            await self.login()
        h = {"X-CSRF-Token": self.csrf} if self.csrf else {}
        r = await self.http.request(method, self.base + self.prefix + path, json=body, headers=h)
        if r.headers.get("x-updated-csrf-token"):
            self.csrf = r.headers["x-updated-csrf-token"]
        if r.status_code in (401, 403) and _again:
            self.logged = False
            return await self.req(method, path, body, False)
        try:
            j = r.json()
        except ValueError:
            raise UniFiError(f"UniFi answered HTTP {r.status_code}")
        if r.status_code >= 400 or (j.get("meta", {}).get("rc") not in (None, "ok")):
            raise UniFiError(j.get("meta", {}).get("msg") or f"HTTP {r.status_code}")
        return j.get("data", j)

    def s(self, path):
        return f"/api/s/{self.site}{path}"

    async def close(self):
        await self.http.aclose()


def client_for(row):
    from .crypto import decrypt
    st = devices.settings(row)
    key = (row["id"], row["host"], row["port"], row["username"], row["password_enc"], st.get("unifi_site"))
    c = _clients.get(row["id"])
    if not c or c[0] != key:
        if c:
            asyncio.ensure_future(c[1].close())
        _clients[row["id"]] = (key, Controller(row["host"], row["port"], row["username"], decrypt(row["password_enc"]),
                                               st.get("unifi_site") or "default"))
    return _clients[row["id"]][1]


TYPE = {"usw": "Switch", "ugw": "Gateway", "udm": "Gateway", "uxg": "Gateway", "uap": "Access point",
        "ucg": "Gateway", "usp": "PDU", "uph": "Phone"}


def _port(p):
    return {"idx": p.get("port_idx"), "name": p.get("name") or f"Port {p.get('port_idx')}", "up": bool(p.get("up")),
            "enabled": p.get("enable", True) is not False, "speed": (p.get("speed") or 0) * 1_000_000 if p.get("up") else None,
            "duplex": "full" if p.get("full_duplex") else "half" if p.get("up") else None,
            "poe": bool(p.get("port_poe")), "poe_mode": p.get("poe_mode"), "poe_on": p.get("poe_enable"),
            "poe_w": float(p["poe_power"]) if p.get("poe_power") not in (None, "") else None, "poe_class": p.get("poe_class"),
            "in_bps": int(p.get("rx_bytes-r", 0) * 8) if p.get("rx_bytes-r") is not None else None,
            "out_bps": int(p.get("tx_bytes-r", 0) * 8) if p.get("tx_bytes-r") is not None else None,
            "uplink": bool(p.get("is_uplink")), "media": p.get("media"), "errors": (p.get("rx_errors") or 0) + (p.get("tx_errors") or 0),
            "vlan": p.get("native_networkconf_id")}


def _device(d):
    st = d.get("system-stats") or {}
    out = {"id": d.get("_id"), "mac": d.get("mac"), "name": d.get("name") or d.get("model"), "model": d.get("model"),
           "model_name": d.get("model_in_lts") or d.get("shortname") or d.get("model"),
           "type": TYPE.get(d.get("type"), d.get("type")), "raw_type": d.get("type"), "ip": d.get("ip"),
           "version": d.get("version"), "online": d.get("state") == 1, "state": d.get("state"),
           "upgradable": bool(d.get("upgradable")), "upgrade_to": d.get("upgrade_to_firmware"),
           "uptime_s": d.get("uptime"), "cpu": float(st["cpu"]) if st.get("cpu") not in (None, "") else None,
           "mem": float(st["mem"]) if st.get("mem") not in (None, "") else None, "temp_c": d.get("general_temperature"),
           "clients": d.get("num_sta") or d.get("user-num_sta"), "ports": [_port(p) for p in d.get("port_table") or []],
           "poe_budget_w": d.get("total_max_power"), "poe_used_w": sum((float(p["poe_power"]) for p in d.get("port_table") or []
                                                                     if p.get("poe_power") not in (None, "")), 0.0) or None,
           "locating": bool(d.get("locating"))}
    w = d.get("wan1") or {}
    if w:
        out["wan"] = {"ip": w.get("ip"), "up": w.get("up"), "speed": w.get("speed"), "isp": None}
    return out


async def summary(row):
    c = client_for(row)
    devs, health = await asyncio.gather(c.req("GET", c.s("/stat/device")), c.req("GET", c.s("/stat/health")))
    devs = [_device(d) for d in devs]
    hl = {h.get("subsystem"): h for h in health}
    wan = hl.get("wan") or {}
    www = hl.get("www") or {}
    issues = []
    for d in devs:
        if not d["online"]:
            issues.append({"severity": "Critical", "text": f"{d['type']} {d['name']} is offline"})
        if d["upgradable"]:
            issues.append({"severity": "Info", "text": f"{d['name']}: firmware {d['upgrade_to'] or 'update'} available"})
        for p in d["ports"]:
            if p["errors"] > 1000 and p["up"]:
                issues.append({"severity": "Warning", "text": f"{d['name']} {p['name']}: {p['errors']:,} errors"})
    if wan.get("status") not in (None, "ok"):
        issues.append({"severity": "Critical", "text": f"WAN {wan.get('status')}"})
    sw = [d for d in devs if d["raw_type"] == "usw"]
    return {"kind": "unifi", "model": "UniFi Network", "devices": devs,
            "sites": None, "site": c.site, "wan": {"status": wan.get("status"), "ip": wan.get("wan_ip"),
                                                    "isp": wan.get("isp_name"), "gateway": wan.get("gw_name"),
                                                    "latency_ms": www.get("latency"), "down_bps": (www.get("xput_down") or 0) * 1e6 or None,
                                                    "up_bps": (www.get("xput_up") or 0) * 1e6 or None,
                                                    "rx_bps": (wan.get("rx_bytes-r") or 0) * 8, "tx_bps": (wan.get("tx_bytes-r") or 0) * 8},
            "clients": sum((h.get("num_user") or 0) for h in health), "guests": sum((h.get("num_guest") or 0) for h in health),
            "online": sum(1 for d in devs if d["online"]), "total": len(devs),
            "ports_up": sum(1 for d in sw for p in d["ports"] if p["up"]), "ports_total": sum(len(d["ports"]) for d in sw),
            "poe_used_w": round(sum(d["poe_used_w"] or 0 for d in devs), 1) or None,
            "temps": [{"name": d["name"], "c": d["temp_c"], "health": "OK"} for d in devs if d.get("temp_c")],
            "fans": [], "power": {"watts": None}, "issues": issues, "health": "Warning" if issues else "OK",
            "power_state": "On", "protocol": "unifi"}


async def action(row, act, mac, port_idx=None):
    c = client_for(row)
    if act == "poe_cycle":
        await c.req("POST", c.s("/cmd/devmgr"), {"cmd": "power-cycle", "mac": mac, "port_idx": int(port_idx)})
        return f"PoE power-cycled on port {port_idx}"
    if act == "restart":
        await c.req("POST", c.s("/cmd/devmgr"), {"cmd": "restart", "mac": mac, "reboot_type": "soft"})
        return "Device restarting"
    if act in ("locate", "unlocate"):
        await c.req("POST", c.s("/cmd/devmgr"), {"cmd": "set-locate" if act == "locate" else "unset-locate", "mac": mac})
        return "Locate LED " + ("flashing" if act == "locate" else "off")
    if act in ("port_disable", "port_enable", "poe_off", "poe_auto"):
        devs = await c.req("GET", c.s(f"/stat/device/{mac}"))
        if not devs:
            raise UniFiError("Device not found on the controller")
        d = devs[0]
        overrides = [dict(o) for o in d.get("port_overrides") or []]
        o = next((x for x in overrides if x.get("port_idx") == int(port_idx)), None)
        if o is None:
            o = {"port_idx": int(port_idx)}
            overrides.append(o)
        if act == "port_disable":
            o["forward"] = "disabled"            # Network 8+; older versions use the 'Disabled' port profile
            confs = await c.req("GET", c.s("/rest/portconf"))
            dis = next((x for x in confs if (x.get("name") or "").lower() == "disabled" or x.get("forward") == "disabled"), None)
            if dis:
                o["portconf_id"] = dis["_id"]
        elif act == "port_enable":
            o.pop("forward", None)
            o.pop("portconf_id", None)
            o["forward"] = "native"
        elif act == "poe_off":
            o["poe_mode"] = "off"
        else:
            o["poe_mode"] = "auto"
        await c.req("PUT", c.s(f"/rest/device/{d['_id']}"), {"port_overrides": overrides})
        return {"port_disable": "Port disabled", "port_enable": "Port enabled", "poe_off": "PoE turned off",
                "poe_auto": "PoE set to auto"}[act] + f" (port {port_idx}) - the switch applies it in a few seconds"
    raise UniFiError(f"Unknown action {act}")
