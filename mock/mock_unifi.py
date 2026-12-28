"""Mock UniFi OS console (UDM Pro) with one switch and an AP.  python mock/mock_unifi.py <ip>   login: hubadmin / unifi-pass-123"""
import sys
import time

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()
LOG = []
SW = {"_id": "sw1", "mac": "74:83:c2:aa:bb:01", "type": "usw", "model": "US24P250", "shortname": "USW-24-POE",
      "name": "Office switch", "ip": "10.0.10.20", "version": "7.1.26", "state": 1, "uptime": 864000, "upgradable": True,
      "upgrade_to_firmware": "7.1.66", "general_temperature": 48, "system-stats": {"cpu": "12.0", "mem": "41.5"},
      "total_max_power": 250, "port_overrides": [],
      "port_table": [{"port_idx": i, "name": f"Port {i}", "up": i in (1, 2, 5), "enable": True, "speed": 1000 if i in (1, 2, 5) else 0,
                      "full_duplex": True, "port_poe": i <= 8, "poe_enable": i <= 8, "poe_mode": "auto" if i <= 8 else None,
                      "poe_power": "6.20" if i == 2 else "0.00" if i <= 8 else None, "poe_class": "Class 2" if i == 2 else None,
                      "rx_bytes-r": 120000.0 if i == 1 else 2000.0, "tx_bytes-r": 90000.0 if i == 1 else 1000.0,
                      "is_uplink": i == 1, "rx_errors": 0, "tx_errors": 0} for i in range(1, 9)]}
AP = {"_id": "ap1", "mac": "74:83:c2:aa:bb:02", "type": "uap", "model": "U6LR", "name": "Dining AP", "ip": "10.0.10.21",
      "version": "6.6.77", "state": 0, "uptime": 0, "num_sta": 0, "port_table": []}
GW = {"_id": "gw1", "mac": "74:83:c2:01:02:03", "type": "udm", "model": "UDMPRO", "name": "UDM Pro", "ip": "10.0.10.1",
      "version": "4.0.21", "state": 1, "uptime": 2000000, "system-stats": {"cpu": "22", "mem": "60"}, "port_table": [],
      "wan1": {"ip": "203.0.113.10", "up": True, "speed": 1000}}


def ok(data):
    return {"meta": {"rc": "ok"}, "data": data}


def authed(req):
    return req.cookies.get("TOKEN") == "tok123" and (req.method == "GET" or req.headers.get("x-csrf-token") == "csrf456")


@app.get("/")
def root():
    from fastapi.responses import HTMLResponse
    return HTMLResponse("<html><head><title>UniFi OS</title></head><body></body></html>", headers={"x-csrf-token": "csrf456"})


@app.post("/api/auth/login")
async def login(req: Request):
    b = await req.json()
    if (b.get("username"), b.get("password")) != ("hubadmin", "unifi-pass-123"):
        return JSONResponse({"errors": ["Invalid username or password"]}, status_code=401)
    r = JSONResponse({"username": "hubadmin"}, headers={"x-csrf-token": "csrf456"})
    r.set_cookie("TOKEN", "tok123", httponly=True, secure=True)
    return r


@app.get("/_log")
def getlog():
    return LOG


@app.api_route("/proxy/network/api/s/{site}/{path:path}", methods=["GET", "POST", "PUT"])
async def api(site: str, path: str, req: Request):
    if not authed(req):
        return JSONResponse({"meta": {"rc": "error", "msg": "api.err.LoginRequired"}, "data": []}, status_code=401)
    if site != "default":
        return JSONResponse({"meta": {"rc": "error", "msg": "api.err.NoSiteContext"}, "data": []}, status_code=400)
    if path == "stat/device":
        return ok([GW, SW, AP])
    if path == f"stat/device/{SW['mac']}":
        return ok([SW])
    if path == "stat/health":
        return ok([{"subsystem": "wan", "status": "ok", "wan_ip": "203.0.113.10", "isp_name": "Aussie Broadband", "gw_name": "UDM Pro",
                    "rx_bytes-r": 1_250_000, "tx_bytes-r": 250_000},
                   {"subsystem": "www", "status": "ok", "latency": 9, "xput_down": 940.5, "xput_up": 48.2},
                   {"subsystem": "lan", "status": "ok", "num_user": 37, "num_guest": 4}, {"subsystem": "wlan", "status": "warning", "num_user": 22}])
    if path == "rest/portconf":
        return ok([{"_id": "pc_all", "name": "All"}, {"_id": "pc_dis", "name": "Disabled", "forward": "disabled"}])
    body = await req.json() if (await req.body()) else {}
    LOG.append({"method": req.method, "path": path, "body": body})
    if path == "cmd/devmgr":
        return ok([])
    if path == "rest/device/sw1" and req.method == "PUT":
        SW["port_overrides"] = body.get("port_overrides", [])
        for o in SW["port_overrides"]:
            p = SW["port_table"][o["port_idx"] - 1]
            p["enable"] = o.get("forward") != "disabled"
        return ok([SW])
    return JSONResponse({"meta": {"rc": "error", "msg": "api.err.NotFound"}}, status_code=404)


if __name__ == "__main__":
    uvicorn.run(app, host=sys.argv[1], port=443, ssl_keyfile="/tmp/mk.key", ssl_certfile="/tmp/mk.crt", log_level="warning")
