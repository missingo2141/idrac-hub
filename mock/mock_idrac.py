"""Fake iDRAC9 Redfish service for testing the Hub without hardware.
python -m uvicorn mock.mock_idrac:app --host 127.0.0.2 --port 443 --ssl-keyfile k --ssl-certfile c
"""
import base64
import io
import math
import random
import time

from fastapi import FastAPI, Request, Response, HTTPException

app = FastAPI()
STATE = {"power": "On", "led": False, "attrs": {"ThermalSettings.1.ThermalProfile": "Default Thermal Profile Settings",
                                                "ThermalSettings.1.MinimumFanSpeed": 255,
                                                "ThermalSettings.1.FanSpeedOffset": "Off"}}
S = "/redfish/v1/Systems/System.Embedded.1"
M = "/redfish/v1/Managers/iDRAC.Embedded.1"
C = "/redfish/v1/Chassis/System.Embedded.1"


def auth(req: Request):
    if req.headers.get("X-Auth-Token") == "tok123":
        return
    if req.headers.get("authorization"):
        return
    raise HTTPException(401)


@app.get("/redfish/v1")
def root():
    return {"RedfishVersion": "1.17.0", "Vendor": "Dell", "Product": "Integrated Dell Remote Access Controller",
            "Oem": {"Dell": {"ServiceTag": "ABC1234"}}}


@app.post("/redfish/v1/SessionService/Sessions")
async def login(req: Request):
    b = await req.json()
    if b.get("Password") != "calvin":
        return Response(status_code=401)
    return Response('{"Id":"1"}', status_code=201, headers={"X-Auth-Token": "tok123",
                    "Location": "/redfish/v1/SessionService/Sessions/1"}, media_type="application/json")


@app.delete("/redfish/v1/SessionService/Sessions/1")
def logout():
    return Response(status_code=204)


@app.get("/redfish/v1/Systems")
def systems(req: Request):
    auth(req); return {"Members": [{"@odata.id": S}]}


@app.get("/redfish/v1/Managers")
def managers(req: Request):
    auth(req); return {"Members": [{"@odata.id": M}]}


@app.get("/redfish/v1/Chassis")
def chassis(req: Request):
    auth(req); return {"Members": [{"@odata.id": "/redfish/v1/Chassis/Enclosure.Internal.0-1"}, {"@odata.id": C}]}


@app.get(S)
def system(req: Request):
    auth(req)
    return {"Model": "PowerEdge FC640", "Manufacturer": "Dell Inc.", "SKU": "ABC1234", "SerialNumber": "CN123",
            "HostName": "pve1", "BiosVersion": "2.19.1", "PowerState": STATE["power"],
            "Status": {"Health": "OK", "HealthRollup": "Warning"}, "LocationIndicatorActive": STATE["led"],
            "ProcessorSummary": {"Count": 2, "Model": "Intel(R) Xeon(R) Gold 6230 CPU @ 2.10GHz"},
            "MemorySummary": {"TotalSystemMemoryGiB": 768},
            "Oem": {"Dell": {"DellSystem": {"ChassisServiceTag": "FX2S001", "ChassisName": "PowerEdge FX2s"}}},
            "Actions": {"#ComputerSystem.Reset": {"ResetType@Redfish.AllowableValues":
                        ["On", "ForceOff", "ForceRestart", "GracefulRestart", "GracefulShutdown", "PushPowerButton", "Nmi", "PowerCycle"]}},
            "Boot": {"BootSourceOverrideTarget@Redfish.AllowableValues": ["None", "Pxe", "Cd", "Hdd", "BiosSetup", "UefiShell"]}}


@app.patch(S)
async def system_patch(req: Request):
    auth(req); b = await req.json()
    if "LocationIndicatorActive" in b:
        STATE["led"] = b["LocationIndicatorActive"]
    return Response(status_code=204)


@app.post(S + "/Actions/ComputerSystem.Reset")
async def reset(req: Request):
    auth(req); b = await req.json()
    STATE["power"] = "Off" if b["ResetType"] in ("ForceOff", "GracefulShutdown") else "On"
    return Response(status_code=204)


@app.get(S + "/Oem/Dell/DellSystem/System.Embedded.1")
def rollups(req: Request):
    auth(req)
    return {"CPURollupStatus": "Ok", "StorageRollupStatus": "Warning", "FanRollupStatus": "Ok",
            "PSRollupStatus": "Ok", "SysMemPrimaryStatus": "Ok", "TempRollupStatus": "Ok", "BatteryRollupStatus": "Ok"}


@app.get(M)
def manager(req: Request):
    auth(req); return {"FirmwareVersion": "7.00.00.181", "Model": "14G Modular"}


@app.get(C + "/Thermal")
def thermal(req: Request):
    auth(req)
    t = time.time()
    cpu = round(48 + 8 * math.sin(t / 60) + random.random() * 2)
    return {"Temperatures": [
        {"Name": "System Board Inlet Temp", "ReadingCelsius": 24, "UpperThresholdCritical": 47, "UpperThresholdNonCritical": 42, "Status": {"Health": "OK"}},
        {"Name": "CPU1 Temp", "ReadingCelsius": cpu, "UpperThresholdCritical": 98, "UpperThresholdNonCritical": 93, "Status": {"Health": "OK"}},
        {"Name": "CPU2 Temp", "ReadingCelsius": cpu + 3, "UpperThresholdCritical": 98, "UpperThresholdNonCritical": 93, "Status": {"Health": "OK"}}],
        "Fans": []}


@app.get(C + "/Power")
def power(req: Request):
    auth(req)
    return {"PowerControl": [{"PowerConsumedWatts": 212 + random.randint(0, 30), "PowerMetrics": {"AverageConsumedWatts": 220, "MaxConsumedWatts": 410}}],
            "PowerSupplies": []}


@app.get(M + "/LogServices/Sel/Entries")
def sel(req: Request):
    auth(req)
    return {"Members": [
        {"Id": "2", "Created": "2026-12-16T21:04:11-06:00", "Severity": "Warning", "Message": "Disk 2 in Backplane 1 of Integrated Storage Controller 1 is not functioning correctly.", "MessageId": "PDR1016"},
        {"Id": "1", "Created": "2026-12-15T09:00:00-06:00", "Severity": "OK", "Message": "The process of installing an operating system is completed.", "MessageId": "OSE1002"}]}


@app.get(M + "/LogServices/Lclog/Entries")
def lc(req: Request):
    auth(req)
    return {"Members": [{"Id": "9", "Created": "2026-12-16T21:04:11-06:00", "Severity": "OK", "Message": "Successfully logged in using root, from 10.0.0.5 and REDFISH.", "MessageId": "USR0030"}]}


def _png():
    # 64x48 dark-blue PNG built by hand (no PIL needed)
    import struct, zlib
    w, h = 320, 200
    raw = b"".join(b"\x00" + bytes([10, 30, 80] * w) for _ in range(h))
    def chunk(t, d): return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


@app.post("/redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DellLCService/Actions/DellLCService.ExportServerScreenShot")
def shot(req: Request):
    auth(req); return {"ServerScreenShotFile": base64.b64encode(_png()).decode()}


@app.post("/redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DelliDRACCardService/Actions/DelliDRACCardService.GetKVMSession")
def kvm(req: Request):
    auth(req); return {"TempUsername": "abc", "TempPassword": "xyz"}


@app.get("/redfish/v1/Managers/{which}/Attributes")
def attrs(which: str, req: Request):
    auth(req)
    return {"Attributes": STATE["attrs"] if which == "System.Embedded.1" else {"VNCServer.1.Enable": "Disabled"}}


@app.patch("/redfish/v1/Managers/{which}/Attributes")
async def set_attrs(which: str, req: Request):
    auth(req); b = await req.json()
    if which == "System.Embedded.1":
        STATE["attrs"].update(b["Attributes"])
    return {"@Message.ExtendedInfo": [{"Message": "Successfully Completed Request"}]}


@app.get("/redfish/v1/Registries/ManagerAttributeRegistry")
def reg(req: Request):
    auth(req); return {"Location": [{"Uri": "/redfish/v1/Registries/ManagerAttributeRegistry/ManagerAttributeRegistry.v1_0_0.json"}]}


@app.get("/redfish/v1/Registries/ManagerAttributeRegistry/ManagerAttributeRegistry.v1_0_0.json")
def reg2(req: Request):
    auth(req)
    return {"RegistryEntries": {"Attributes": [
        {"AttributeName": "ThermalSettings.1.ThermalProfile", "DisplayName": "Thermal Profile", "Type": "Enumeration", "ReadOnly": False,
         "Value": [{"ValueDisplayName": "Default Thermal Profile Settings"}, {"ValueDisplayName": "Maximum Performance"}, {"ValueDisplayName": "Minimum Power"}]},
        {"AttributeName": "ThermalSettings.1.MinimumFanSpeed", "DisplayName": "Minimum Fan Speed", "Type": "Integer", "ReadOnly": False, "LowerBound": 0, "UpperBound": 255},
        {"AttributeName": "ThermalSettings.1.FanSpeedOffset", "DisplayName": "Fan Speed Offset", "Type": "Enumeration", "ReadOnly": False,
         "Value": [{"ValueDisplayName": "Off"}, {"ValueDisplayName": "Low Fan Speed"}, {"ValueDisplayName": "Medium Fan Speed"}, {"ValueDisplayName": "High Fan Speed"}, {"ValueDisplayName": "Max Fan Speed"}]}]}}
