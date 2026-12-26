"""Mock Redfish BMCs for other vendors (HPE iLO 5, Lenovo XCC, Supermicro, OpenBMC), shaped like the real
ones, for testing the Hub without hardware.  python mock/mock_vendor.py <vendor> <ip> [port]"""
import copy
import sys

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

VENDOR = sys.argv[1] if len(sys.argv) > 1 else "hpe"
USER, PW = {"hpe": ("Administrator", "hpe-pass-123"), "lenovo": ("USERID", "PASSW0RD"),
            "supermicro": ("ADMIN", "smc-pass-123"), "openbmc": ("root", "0penBmc")}[VENDOR]
LOG = []
STATE = {"power": "On", "led": "Off", "media": None}


def col(uri, ids):
    return {"@odata.id": uri, "Members": [{"@odata.id": f"{uri}/{i}"} for i in ids], "Members@odata.count": len(ids)}


def tree():
    t = {}
    S, M, C = "/redfish/v1/Systems/1", "/redfish/v1/Managers/1", "/redfish/v1/Chassis/1"
    if VENDOR == "openbmc":
        S, M, C = "/redfish/v1/Systems/system", "/redfish/v1/Managers/bmc", "/redfish/v1/Chassis/chassis"
    sid, mid, cid = S.rsplit("/", 1)[1], M.rsplit("/", 1)[1], C.rsplit("/", 1)[1]
    root = {"@odata.id": "/redfish/v1/", "RedfishVersion": "1.6.0", "Systems": {"@odata.id": "/redfish/v1/Systems"},
            "Managers": {"@odata.id": "/redfish/v1/Managers"}, "Chassis": {"@odata.id": "/redfish/v1/Chassis"},
            "SessionService": {"@odata.id": "/redfish/v1/SessionService"}}
    model = {"hpe": "ProLiant DL380 Gen10", "lenovo": "ThinkSystem SR650", "supermicro": "SYS-6029P-TRT",
             "openbmc": "Romulus"}[VENDOR]
    mfr = {"hpe": "HPE", "lenovo": "Lenovo", "supermicro": "Supermicro", "openbmc": "OpenPOWER"}[VENDOR]
    if VENDOR == "hpe":
        root.update(Vendor="HPE", Oem={"Hpe": {"Manager": [{"ManagerType": "iLO 5", "ManagerFirmwareVersion": "2.72"}]}})
    elif VENDOR == "lenovo":
        root.update(Vendor="Lenovo", Oem={"Lenovo": {}})
    elif VENDOR == "supermicro":
        root.update(Oem={"Supermicro": {}})
    else:
        root.update(Vendor="OpenBMC")
    t["/redfish/v1"] = root
    t["/redfish/v1/Systems"] = col("/redfish/v1/Systems", [sid])
    t["/redfish/v1/Managers"] = col("/redfish/v1/Managers", [mid])
    t["/redfish/v1/Chassis"] = col("/redfish/v1/Chassis", [cid])
    t[S] = {"@odata.id": S, "Id": sid, "Manufacturer": mfr, "Model": model, "SerialNumber": "SN-" + VENDOR.upper(),
            "SKU": "SKU-" + VENDOR.upper(), "BiosVersion": "U30 v2.80" if VENDOR == "hpe" else "1.2.3",
            "HostName": f"{VENDOR}-host", "PowerState": STATE["power"],
            "Status": {"Health": "Warning" if VENDOR == "lenovo" else "OK", "HealthRollup": "Warning" if VENDOR == "lenovo" else "OK"},
            "IndicatorLED": STATE["led"], "ProcessorSummary": {"Count": 2, "Model": "Intel Xeon Gold 6130"},
            "MemorySummary": {"TotalSystemMemoryGiB": 192},
            "Boot": {"BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Cd", "Hdd", "BiosSetup"]},
            "Actions": {"#ComputerSystem.Reset": {"target": S + "/Actions/ComputerSystem.Reset",
                                                  "ResetType@Redfish.AllowableValues": ["On", "ForceOff", "GracefulShutdown", "ForceRestart"]}},
            "Links": {"Chassis": [{"@odata.id": C}]},
            "Processors": {"@odata.id": S + "/Processors"}, "Memory": {"@odata.id": S + "/Memory"},
            "Storage": {"@odata.id": S + "/Storage"}, "EthernetInterfaces": {"@odata.id": S + "/EthernetInterfaces"},
            "LogServices": {"@odata.id": S + "/LogServices"}}
    mgr_model = {"hpe": "iLO 5", "lenovo": "XCC", "supermicro": "ASPEED", "openbmc": "OpenBmc"}[VENDOR]
    reset = {"target": M + "/Actions/Manager.Reset"}
    if VENDOR != "hpe":
        reset["ResetType@Redfish.AllowableValues"] = ["GracefulRestart", "ForceRestart"]
    t[M] = {"@odata.id": M, "Id": mid, "Model": mgr_model, "Manufacturer": mfr if VENDOR != "supermicro" else None,
            "FirmwareVersion": {"hpe": "iLO 5 v2.72", "lenovo": "TEI3A0Q 8.40", "supermicro": "01.74.11",
                                "openbmc": "2.11.0-dev"}[VENDOR],
            "Actions": {"#Manager.Reset": reset}, "LogServices": {"@odata.id": M + "/LogServices"},
            "VirtualMedia": {"@odata.id": M + "/VirtualMedia"}, "EthernetInterfaces": {"@odata.id": M + "/EthernetInterfaces"},
            "Oem": {"Hpe": {}} if VENDOR == "hpe" else {}}
    t[C] = {"@odata.id": C, "Id": cid, "Thermal": {"@odata.id": C + "/Thermal"}, "Power": {"@odata.id": C + "/Power"}}
    pct = VENDOR == "hpe"
    t[C + "/Thermal"] = {"Temperatures": [
        {"Name": "01-Inlet Ambient", "ReadingCelsius": 22, "UpperThresholdCritical": 42, "Status": {"Health": "OK"}},
        {"Name": "02-CPU 1", "ReadingCelsius": 47, "UpperThresholdCritical": 70, "Status": {"Health": "OK"}},
        {"Name": "03-CPU 2", "ReadingCelsius": 51, "UpperThresholdCritical": 70, "Status": {"Health": "OK"}}],
        "Fans": [{"Name": f"Fan {i}", "Reading": 31 if pct else 6800, "ReadingUnits": "Percent" if pct else "RPM",
                  "Status": {"Health": "OK", "State": "Enabled"}} for i in range(1, 5)] +
        [{"Name": "Fan 5", "Status": {"State": "Absent"}}]}
    t[C + "/Power"] = {"PowerControl": [{"PowerConsumedWatts": 285}], "Redundancy": [{"Mode": "Failover"}],
                       "PowerSupplies": [{"Name": "PSU 1", "Model": "865408-B21", "PowerCapacityWatts": 800,
                                          "FirmwareVersion": "1.00", "SerialNumber": "PS1", "Status": {"Health": "OK", "State": "Enabled"}},
                                         {"Name": "PSU 2", "Model": "865408-B21", "PowerCapacityWatts": 800,
                                          "Status": {"Health": "Critical" if VENDOR == "lenovo" else "OK", "State": "Enabled"}}]}
    # logs: where each vendor keeps them
    if VENDOR == "hpe":
        t[S + "/LogServices"] = col(S + "/LogServices", ["IML"])
        t[M + "/LogServices"] = col(M + "/LogServices", ["IEL"])
        log_uri = S + "/LogServices/IML"
    elif VENDOR == "lenovo":
        t[S + "/LogServices"] = col(S + "/LogServices", ["PlatformLog"])
        t[M + "/LogServices"] = col(M + "/LogServices", ["AuditLog"])
        log_uri = S + "/LogServices/PlatformLog"
    elif VENDOR == "supermicro":
        t[S + "/LogServices"] = col(S + "/LogServices", [])
        t[M + "/LogServices"] = col(M + "/LogServices", ["Log1"])
        log_uri = M + "/LogServices/Log1"
    else:
        t[S + "/LogServices"] = col(S + "/LogServices", ["EventLog"])
        t[M + "/LogServices"] = col(M + "/LogServices", ["Journal"])
        log_uri = S + "/LogServices/EventLog"
    t[log_uri] = {"@odata.id": log_uri, "Entries": {"@odata.id": log_uri + "/Entries"},
                  "Actions": {"#LogService.ClearLog": {"target": log_uri + "/Actions/LogService.ClearLog"}}}
    t[log_uri + "/Entries"] = {"Members": [
        {"Id": "1", "Created": "2026-12-20T10:00:00Z", "Severity": "OK", "Message": "Server power restored"},
        {"Id": "2", "Created": "2026-12-26T09:00:00Z", "Severity": "Critical" if VENDOR == "lenovo" else "Warning",
         "Message": "Power supply 2 failure" if VENDOR == "lenovo" else "Fan redundancy lost"}]}
    # inventory
    t[S + "/Processors"] = col(S + "/Processors", ["1", "2"])
    for i in ("1", "2"):
        t[f"{S}/Processors/{i}"] = {"Id": i, "Socket": f"Proc {i}", "Model": "Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz",
                                    "TotalCores": 16, "TotalThreads": 32, "MaxSpeedMHz": 3700, "ProcessorType": "CPU",
                                    "Status": {"Health": "OK", "State": "Enabled"}}
    t[S + "/Memory"] = col(S + "/Memory", ["proc1dimm1", "proc1dimm2", "proc2dimm1"])
    t[S + "/Memory/proc1dimm1"] = {"Id": "proc1dimm1", "DeviceLocator": "PROC 1 DIMM 1", "CapacityMiB": 65536,
                                   "OperatingSpeedMhz": 2666, "MemoryDeviceType": "DDR4", "Manufacturer": "HPE",
                                   "PartNumber": "840758-091", "Status": {"Health": "OK", "State": "Enabled"}}
    t[S + "/Memory/proc1dimm2"] = {"Id": "proc1dimm2", "DeviceLocator": "PROC 1 DIMM 2", "Status": {"State": "Absent"}}
    t[S + "/Memory/proc2dimm1"] = dict(t[S + "/Memory/proc1dimm1"], Id="proc2dimm1", DeviceLocator="PROC 2 DIMM 1")
    t[S + "/Storage"] = col(S + "/Storage", ["DE00A000"])
    st = S + "/Storage/DE00A000"
    t[st] = {"Id": "DE00A000", "Name": "Smart Array P408i-a", "StorageControllers": [
        {"Name": "HPE Smart Array P408i-a SR Gen10", "FirmwareVersion": "3.53", "Model": "P408i-a", "Status": {"Health": "OK"}}],
        "Drives": [{"@odata.id": st + "/Drives/0"}, {"@odata.id": st + "/Drives/1"}], "Volumes": {"@odata.id": st + "/Volumes"}}
    t[st + "/Drives/0"] = {"Id": "0", "Name": "1I:1:1", "Model": "MZ7KH960HAJR", "CapacityBytes": 960197124096,
                           "MediaType": "SSD", "Protocol": "SATA", "Revision": "HXM7404Q", "SerialNumber": "S1",
                           "PredictedMediaLifeLeftPercent": 97, "Status": {"Health": "OK", "State": "Enabled"}}
    t[st + "/Drives/1"] = dict(t[st + "/Drives/0"], Id="1", Name="1I:1:2", SerialNumber="S2",
                               FailurePredicted=VENDOR == "supermicro")
    t[st + "/Volumes"] = col(st + "/Volumes", ["1"])
    t[st + "/Volumes/1"] = {"Id": "1", "Name": "Logical Drive 1", "RAIDType": "RAID1", "CapacityBytes": 960197124096,
                            "Status": {"Health": "OK", "State": "Enabled"}}
    t[S + "/EthernetInterfaces"] = col(S + "/EthernetInterfaces", ["1"])
    t[S + "/EthernetInterfaces/1"] = {"Id": "1", "Name": "Embedded LOM 1 Port 1", "MACAddress": "94:40:c9:00:00:01",
                                      "LinkStatus": "LinkUp", "SpeedMbps": 10000,
                                      "IPv4Addresses": [{"Address": "10.0.0.50"}]}
    t[M + "/EthernetInterfaces"] = col(M + "/EthernetInterfaces", ["1"])
    t[M + "/EthernetInterfaces/1"] = {"Id": "1", "MACAddress": "94:40:c9:00:00:99", "HostName": f"{VENDOR}-bmc",
                                      "FQDN": f"{VENDOR}-bmc.lab.local", "SpeedMbps": 1000,
                                      "IPv4Addresses": [{"Address": "10.0.0.250", "SubnetMask": "255.255.255.0",
                                                         "Gateway": "10.0.0.1", "AddressOrigin": "DHCP"}],
                                      "NameServers": ["10.0.0.1"]}
    t["/redfish/v1/UpdateService/FirmwareInventory"] = col("/redfish/v1/UpdateService/FirmwareInventory", ["1", "2", "3"])
    for i, (n, v) in enumerate([(t[M]["Model"], t[M]["FirmwareVersion"]), ("System ROM", "2.80"), ("Smart Array P408i-a", "3.53")], 1):
        t[f"/redfish/v1/UpdateService/FirmwareInventory/{i}"] = {"Id": str(i), "Name": n, "Version": v, "Updateable": True}
    vm_ids = {"hpe": ["1", "2"], "lenovo": ["EXT1"], "supermicro": ["CD1"], "openbmc": ["Slot_0"]}[VENDOR]
    t[M + "/VirtualMedia"] = col(M + "/VirtualMedia", vm_ids)
    for i in vm_ids:
        types = ["Floppy", "USBStick"] if (VENDOR == "hpe" and i == "1") else ["CD", "DVD"]
        t[f"{M}/VirtualMedia/{i}"] = {"Id": i, "MediaTypes": types, "Image": STATE["media"], "Inserted": bool(STATE["media"]),
                                      "Actions": {"#VirtualMedia.InsertMedia": {"target": f"{M}/VirtualMedia/{i}/Actions/VirtualMedia.InsertMedia"},
                                                  "#VirtualMedia.EjectMedia": {"target": f"{M}/VirtualMedia/{i}/Actions/VirtualMedia.EjectMedia"}}}
    if VENDOR == "hpe":
        t[M + "/LicenseService"] = col(M + "/LicenseService", ["1"])
        t[M + "/LicenseService/1"] = {"Id": "1", "License": "iLO Advanced", "LicenseType": "Perpetual", "Name": "iLO License"}
    return t


app = FastAPI()


def authed(req: Request):
    import base64
    if req.headers.get("x-auth-token") == "tok-" + VENDOR:
        return True
    a = req.headers.get("authorization", "")
    if a.startswith("Basic "):
        u, _, p = base64.b64decode(a[6:]).decode().partition(":")
        return (u, p) == (USER, PW)
    return False


@app.post("/redfish/v1/SessionService/Sessions")
async def login(req: Request):
    b = await req.json()
    if (b.get("UserName"), b.get("Password")) != (USER, PW):
        return JSONResponse({"error": {"message": "Invalid credentials"}}, status_code=401)
    return JSONResponse({"Id": "1"}, status_code=201, headers={"X-Auth-Token": "tok-" + VENDOR,
                                                                "Location": "/redfish/v1/SessionService/Sessions/1"})


@app.delete("/redfish/v1/SessionService/Sessions/{x}")
async def logout(x: str):
    return JSONResponse({}, status_code=204)


@app.get("/_log")
async def getlog():
    return LOG


@app.api_route("/redfish/{path:path}", methods=["GET", "PATCH", "POST", "DELETE"])
async def any_(path: str, req: Request):
    if path in ("v1", "v1/") and req.method == "GET":
        return tree()["/redfish/v1"]
    if not authed(req):
        return JSONResponse({"error": {"message": "Unauthorized"}}, status_code=401)
    uri = "/redfish/" + path.rstrip("/")
    t = tree()
    if req.method == "GET":
        if uri in t:
            return t[uri]
        return JSONResponse({"error": {"message": "Not found"}}, status_code=404)
    body = await req.json() if (await req.body()) else {}
    LOG.append({"method": req.method, "uri": uri, "body": body})
    if req.method == "PATCH" and uri.endswith(("/1", "/system")) and "/Systems/" in uri:
        if "LocationIndicatorActive" in body:
            return JSONResponse({"error": {"message": "Property not supported"}}, status_code=400)
        if "IndicatorLED" in body:
            if VENDOR == "hpe" and body["IndicatorLED"] == "Blinking":
                return JSONResponse({"error": {"message": "Blinking not allowed; use Lit"}}, status_code=400)
            STATE["led"] = body["IndicatorLED"]
        return JSONResponse({}, status_code=200)
    if uri.endswith("ComputerSystem.Reset"):
        STATE["power"] = "Off" if body.get("ResetType") in ("ForceOff", "GracefulShutdown") else "On"
        return JSONResponse({}, status_code=204)
    if uri.endswith("Manager.Reset"):
        if VENDOR == "hpe" and body:
            return JSONResponse({"error": {"message": "ResetType not supported"}}, status_code=400)
        return JSONResponse({}, status_code=204)
    if uri.endswith("VirtualMedia.InsertMedia"):
        STATE["media"] = body.get("Image")
        return JSONResponse({}, status_code=204)
    if uri.endswith("VirtualMedia.EjectMedia"):
        STATE["media"] = None
        return JSONResponse({}, status_code=204)
    return JSONResponse({}, status_code=204)


if __name__ == "__main__":
    uvicorn.run(app, host=sys.argv[2], port=int(sys.argv[3]) if len(sys.argv) > 3 else 443,
                ssl_keyfile="/tmp/mk.key", ssl_certfile="/tmp/mk.crt", log_level="warning")
