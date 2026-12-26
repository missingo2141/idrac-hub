"""Async Redfish client for any vendor's BMC (Dell iDRAC, HPE iLO, Lenovo XCC, Supermicro, Fujitsu iRMC, Cisco CIMC,
AMI MegaRAC/OpenBMC boards...). Standard DMTF resources first; Dell OEM extras only on Dell."""
import asyncio
import time
from typing import Any, Optional

import httpx

from .net import describe, http_client

TIMEOUT = httpx.Timeout(20.0, connect=6.0)


class RedfishError(Exception):
    def __init__(self, msg, status=None, body=None):
        super().__init__(msg)
        self.status = status
        self.body = body


def _extended_msg(body) -> str:
    try:
        info = body["error"]["@Message.ExtendedInfo"]
        return "; ".join(i.get("Message", "") for i in info if i.get("Message"))
    except Exception:
        return ""


class RedfishClient:
    """One client per iDRAC. Uses an X-Auth-Token session, re-logging in on 401."""

    def __init__(self, host: str, username: str, password: str, port: int = 443):
        self.host = host
        self.port = port
        self.base = f"https://{host}" + ("" if port == 443 else f":{port}")
        self.username = username
        self.password = password
        self._token: Optional[str] = None
        self._session_uri: Optional[str] = None
        self._lock = asyncio.Lock()
        # iDRAC8 answers 503 when hit with several requests at once; keep it to two in flight.
        self._sem = asyncio.Semaphore(2)
        # iDRACs ship with self-signed certs; verification is off on purpose (LAN tool).
        self._http = http_client(TIMEOUT)
        self.system_uri = None
        self.manager_uri = None
        self.chassis_uri = None
        self._ids_at = 0

    async def close(self):
        try:
            if self._token and self._session_uri:
                await self._http.delete(self.base + self._session_uri, headers={"X-Auth-Token": self._token})
        except Exception:
            pass
        await self._http.aclose()

    async def _login(self):
        if getattr(self, "_basic_only", False):
            return
        r = await self._http.post(
            self.base + "/redfish/v1/SessionService/Sessions",
            json={"UserName": self.username, "Password": self.password},
        )
        if r.status_code in (200, 201) and r.headers.get("X-Auth-Token"):
            self._token = r.headers["X-Auth-Token"]
            loc = r.headers.get("Location", "")
            self._session_uri = loc.replace(self.base, "") if loc else None
            return
        if r.status_code == 401:
            raise RedfishError("Login failed: bad username/password", 401)
        # Fall back to HTTP basic auth (older firmware, or all iDRAC sessions in use)
        self._token = None
        self._basic_only = True

    def _headers(self):
        return {"X-Auth-Token": self._token} if self._token else {}

    def _auth(self):
        return None if self._token else (self.username, self.password)

    async def request(self, method: str, path: str, json: Any = None, retry=True) -> Any:
        if not path.startswith("/"):
            path = "/" + path
        async with self._lock:
            if self._token is None and retry:
                await self._login_with_retry()
        r = None
        last_exc = None
        for attempt in range(4):
            try:
                async with self._sem:
                    r = await self._http.request(method, self.base + path, json=json,
                                                 headers=self._headers(), auth=self._auth())
            except (httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError, httpx.ConnectError,
                    httpx.ReadTimeout) as e:
                last_exc = e
                await asyncio.sleep(1.5 * (attempt + 1))
                continue
            except httpx.HTTPError as e:
                raise RedfishError(f"Cannot reach {self.host}: {describe(e)}")
            if r.status_code == 503 and attempt < 3:  # busy: back off and retry
                await asyncio.sleep(2 * (attempt + 1))
                continue
            break
        if r is None:
            raise RedfishError(f"Cannot reach {self.host}: {describe(last_exc)}")
        if r.status_code == 401 and retry and self._token:
            self._token = None
            return await self.request(method, path, json, retry=False)
        body = None
        if r.content:
            try:
                body = r.json()
            except ValueError:
                body = r.text
        if r.status_code >= 400:
            msg = _extended_msg(body) if isinstance(body, dict) else ""
            hint = " (iDRAC busy - too many sessions? It frees them after a few minutes)" if r.status_code == 503 else ""
            raise RedfishError(f"{method} {path} -> HTTP {r.status_code}{': ' + msg if msg else ''}{hint}",
                               r.status_code, body)
        if body is None:
            body = {"status": r.status_code, "location": r.headers.get("Location")}
        return body

    async def _login_with_retry(self):
        last = None
        for attempt in range(3):
            try:
                return await self._login()
            except RedfishError:
                raise
            except httpx.HTTPError as e:
                last = e
                await asyncio.sleep(1.5 * (attempt + 1))
        # Session login keeps failing at the protocol level: fall back to HTTP basic auth
        self._token = None
        self._basic_only = True
        if last and isinstance(last, (httpx.ConnectError, httpx.ConnectTimeout)):
            raise RedfishError(f"Cannot reach {self.host}: {describe(last)}")

    async def get(self, path):
        return await self.request("GET", path)

    async def post(self, path, body=None):
        return await self.request("POST", path, body if body is not None else {})

    async def patch(self, path, body):
        return await self.request("PATCH", path, body)

    # ---------- discovery of resource ids ----------
    async def ids(self):
        if self.system_uri and time.time() - self._ids_at < 3600:
            return
        sys_c = await self.get("/redfish/v1/Systems")
        mgr_c = await self.get("/redfish/v1/Managers")
        ch_c = await self._safe(self.get("/redfish/v1/Chassis")) or {}
        systems = [m["@odata.id"] for m in sys_c.get("Members", [])]
        managers = [m["@odata.id"] for m in mgr_c.get("Members", [])]
        # Dell: System.Embedded.1 / iDRAC.Embedded.1; others usually "1", "Self", "system", "bmc"...
        self.system_uri = next((x for x in systems if "System.Embedded" in x), systems[0] if systems else None)
        self.manager_uri = next((x for x in managers if "iDRAC" in x or x.rstrip("/").endswith(("/1", "/bmc", "/BMC"))),
                                managers[0] if managers else None)
        chs = [m["@odata.id"] for m in ch_c.get("Members", [])]
        linked = []
        if self.system_uri:
            sysd = await self._safe(self.get(self.system_uri)) or {}
            linked = [c["@odata.id"] for c in (sysd.get("Links") or {}).get("Chassis", []) if "@odata.id" in c]
        # the server's own chassis: the one the system links to, preferring Dell's System.Embedded / not an enclosure
        self.chassis_uri = (next((c for c in chs if "System.Embedded" in c), None) or (linked[0] if linked else None)
                            or (chs[0] if chs else None))
        self._ids_at = time.time()

    async def root(self):
        if not getattr(self, "_root", None):
            self._root = await self._safe(self.get("/redfish/v1/")) or {}
        return self._root

    async def detect(self, manager=None, system=None):
        """-> (vendor, bmc name, bmc firmware); cached."""
        if getattr(self, "_vendor", None):
            return self._vendor
        from . import vendors
        await self.ids()
        r = await self.root()
        manager = manager if manager is not None else (await self._safe(self.get(self.manager_uri)) or {})
        system = system if system is not None else (await self._safe(self.get(self.system_uri)) or {})
        self._vendor = vendors.detect_redfish(r, manager, system)
        return self._vendor

    @property
    def mgr_id(self):
        return (self.manager_uri or "/iDRAC.Embedded.1").rstrip("/").split("/")[-1]

    # ---------- status collection ----------
    async def _safe(self, coro):
        try:
            return await coro
        except Exception:
            return None

    async def thermal(self):
        await self.ids()
        temps, fans = [], []
        th = await self._safe(self.get(self.chassis_uri + "/Thermal"))
        if th:
            for t in th.get("Temperatures", []):
                if t.get("ReadingCelsius") is None:
                    continue
                temps.append({
                    "name": t.get("Name"), "c": t.get("ReadingCelsius"),
                    "warn": t.get("UpperThresholdNonCritical"), "crit": t.get("UpperThresholdCritical"),
                    "health": (t.get("Status") or {}).get("Health"),
                })
            for f in th.get("Fans", []):
                if (f.get("Status") or {}).get("State") == "Absent":
                    continue
                fans.append({
                    "name": f.get("FanName") or f.get("Name"), "reading": f.get("Reading"),
                    "units": f.get("ReadingUnits", "RPM"), "health": (f.get("Status") or {}).get("Health"),
                })
            return temps, fans
        # Newer schema: ThermalSubsystem + Sensors
        fan_c = await self._safe(self.get(self.chassis_uri + "/ThermalSubsystem/Fans?$expand=*($levels=1)"))
        for f in (fan_c or {}).get("Members", []):
            sp = f.get("SpeedPercent") or {}
            fans.append({"name": f.get("Name"), "reading": sp.get("SpeedRPM") or sp.get("Reading"),
                         "units": "RPM" if sp.get("SpeedRPM") else "%",
                         "health": (f.get("Status") or {}).get("Health")})
        sens = await self._safe(self.get(self.chassis_uri + "/Sensors?$expand=*($levels=1)"))
        for s in (sens or {}).get("Members", []):
            if s.get("ReadingType") == "Temperature" and s.get("Reading") is not None:
                th_ = s.get("Thresholds") or {}
                temps.append({"name": s.get("Name"), "c": s.get("Reading"),
                              "warn": (th_.get("UpperCaution") or {}).get("Reading"),
                              "crit": (th_.get("UpperCritical") or {}).get("Reading"),
                              "health": (s.get("Status") or {}).get("Health")})
        return temps, fans

    async def power(self):
        await self.ids()
        p = await self._safe(self.get(self.chassis_uri + "/Power"))
        if not p:
            return {"watts": None, "psus": []}
        pc = (p.get("PowerControl") or [{}])[0]
        psus = [{"name": s.get("Name"), "health": (s.get("Status") or {}).get("Health"),
                 "state": (s.get("Status") or {}).get("State"), "watts": s.get("LastPowerOutputWatts"),
                 "capacity": s.get("PowerCapacityWatts")} for s in p.get("PowerSupplies", [])]
        return {"watts": pc.get("PowerConsumedWatts"),
                "avg": (pc.get("PowerMetrics") or {}).get("AverageConsumedWatts"),
                "max": (pc.get("PowerMetrics") or {}).get("MaxConsumedWatts"), "psus": psus}

    async def log_services(self):
        """The event logs this BMC offers, most useful first: SEL (Dell/Supermicro/generic), IML (HPE),
        PlatformLog (Lenovo), EventLog/Log1 (AMI/OpenBMC)..."""
        if getattr(self, "_logs", None) is not None:
            return self._logs
        await self.ids()
        found = []
        for base in (self.manager_uri, self.system_uri):
            col = await self._safe(self.get(f"{base}/LogServices")) if base else None
            for m in (col or {}).get("Members", []):
                uri = m.get("@odata.id", "")
                lid = uri.rstrip("/").split("/")[-1]
                found.append((uri, lid))
        prio = ["sel", "iml", "platformlog", "eventlog", "log1", "log", "systemlog", "iel", "lclog", "auditlog"]
        found.sort(key=lambda x: prio.index(x[1].lower()) if x[1].lower() in prio else 50)
        self._logs = [u for u, _ in found]
        return self._logs

    async def sel(self, top=50):
        await self.ids()
        cands = [u for u in await self.log_services() if not u.lower().rstrip("/").endswith(("lclog", "auditlog"))]
        for path in [f"{u}/Entries" for u in cands[:3]] + [f"{self.manager_uri}/Logs/Sel"]:
            d = await self._safe(self.get(path))
            if d and "Members" in d:
                out = [{"id": e.get("Id"), "created": e.get("Created"),
                        "severity": e.get("Severity") or e.get("MessageSeverity") or e.get("EntryType"),
                        "message": e.get("Message") or e.get("Name"), "code": e.get("MessageId") or e.get("SensorType")}
                       for e in d["Members"]]
                out.sort(key=lambda x: x.get("created") or "", reverse=True)
                return out[:top]
        return []

    async def lc_log(self, top=50):
        await self.ids()
        d = await self._safe(self.get(f"{self.manager_uri}/LogServices/Lclog/Entries?$top={top}"))
        if not d:
            return []
        return [{"id": e.get("Id"), "created": e.get("Created"), "severity": e.get("Severity"),
                 "message": e.get("Message"), "code": e.get("MessageId")} for e in d.get("Members", [])][:top]

    async def dell_rollups(self):
        """iDRAC9 OEM per-subsystem health rollup (CPU, memory, storage, fans, PSU, ...)."""
        await self.ids()
        sid = self.system_uri.rstrip("/").split("/")[-1]
        d = await self._safe(self.get(f"{self.system_uri}/Oem/Dell/DellSystem/{sid}"))
        if not d:
            return {}
        return {k.replace("RollupStatus", ""): v for k, v in d.items()
                if k.endswith("RollupStatus") and isinstance(v, str)}

    async def summary(self):
        await self.ids()
        sysd, mgr = await asyncio.gather(self.get(self.system_uri), self._safe(self.get(self.manager_uri)))
        vendor, bmc_name, bmc_fw = await self.detect(mgr or {}, sysd)

        async def none():
            return {}
        (temps, fans), power, rollups, sel = await asyncio.gather(
            self.thermal(), self.power(), self.dell_rollups() if vendor == "dell" else none(), self.sel(30))
        st = sysd.get("Status") or {}
        oem_dell = ((sysd.get("Oem") or {}).get("Dell") or {}).get("DellSystem") or {}
        return {
            "model": sysd.get("Model"),
            "manufacturer": sysd.get("Manufacturer"),
            "service_tag": sysd.get("SKU") or sysd.get("SerialNumber"),
            "serial": sysd.get("SerialNumber"),
            "hostname": sysd.get("HostName"),
            "bios": sysd.get("BiosVersion"),
            "power_state": sysd.get("PowerState"),
            "health": st.get("HealthRollup") or st.get("Health"),
            "led": sysd.get("IndicatorLED"),
            "location_led": sysd.get("LocationIndicatorActive"),
            "cpu": (sysd.get("ProcessorSummary") or {}).get("Model"),
            "cpu_count": (sysd.get("ProcessorSummary") or {}).get("Count"),
            "mem_gib": (sysd.get("MemorySummary") or {}).get("TotalSystemMemoryGiB"),
            "chassis_tag": oem_dell.get("ChassisServiceTag"),
            "chassis_name": oem_dell.get("ChassisName"),
            # idrac_* only for Dell: the console code keys iDRAC7/8 behaviour off these
            "idrac_fw": (mgr or {}).get("FirmwareVersion") if vendor == "dell" else None,
            "idrac_model": (mgr or {}).get("Model") if vendor == "dell" else None,
            "vendor": vendor, "bmc_name": bmc_name, "bmc_fw": bmc_fw, "bmc_model": (mgr or {}).get("Model"),
            "protocol": "redfish",
            "reset_types": ((sysd.get("Actions") or {}).get("#ComputerSystem.Reset") or {})
                .get("ResetType@Redfish.AllowableValues") or
                ["On", "ForceOff", "GracefulShutdown", "GracefulRestart", "ForceRestart", "PowerCycle", "Nmi"],
            "boot_targets": (sysd.get("Boot") or {}).get("BootSourceOverrideTarget@Redfish.AllowableValues") or
                ["None", "Pxe", "Cd", "Hdd", "BiosSetup", "UefiShell"],
            "temps": temps, "fans": fans, "power": power, "rollups": rollups, "sel": sel,
        }

    # ---------- actions ----------
    async def reset(self, reset_type: str):
        await self.ids()
        return await self.post(self.system_uri + "/Actions/ComputerSystem.Reset", {"ResetType": reset_type})

    async def reset_idrac(self):
        """Restart the BMC itself (works for any vendor's Manager.Reset)."""
        await self.ids()
        mgr = await self._safe(self.get(self.manager_uri)) or {}
        act = (mgr.get("Actions") or {}).get("#Manager.Reset") or {}
        target = act.get("target") or self.manager_uri + "/Actions/Manager.Reset"
        allowed = act.get("ResetType@Redfish.AllowableValues")
        if allowed is None and "@Redfish.ActionInfo" in act:
            info = await self._safe(self.get(act["@Redfish.ActionInfo"])) or {}
            allowed = next((p.get("AllowableValues") for p in info.get("Parameters", []) if p.get("Name") == "ResetType"), None)
        if allowed == []:
            return await self.post(target, {})                   # HPE iLO: no ResetType parameter
        rt = next((x for x in ("GracefulRestart", "ForceRestart") if not allowed or x in allowed), None)
        try:
            return await self.post(target, {"ResetType": rt} if rt else {})
        except RedfishError:
            return await self.post(target, {})

    async def clear_sel(self):
        await self.ids()
        logs = [u for u in await self.log_services() if not u.lower().rstrip("/").endswith(("lclog", "auditlog"))]
        target = (logs[0] if logs else self.manager_uri + "/LogServices/Sel") + "/Actions/LogService.ClearLog"
        return await self.post(target, {})

    async def identify(self, on: bool):
        await self.ids()
        last = None
        for body in ({"LocationIndicatorActive": on}, {"IndicatorLED": "Blinking" if on else "Off"},
                     {"IndicatorLED": "Lit" if on else "Off"}):      # HPE uses Lit/Off
            try:
                return await self.patch(self.system_uri, body)
            except RedfishError as e:
                last = e
        if self.chassis_uri:
            return await self.patch(self.chassis_uri, {"IndicatorLED": "Blinking" if on else "Off"})
        raise last

    async def boot_once(self, target: str, uefi: Optional[bool] = None):
        await self.ids()
        boot = {"BootSourceOverrideTarget": target, "BootSourceOverrideEnabled": "Once"}
        return await self.patch(self.system_uri, {"Boot": boot})

    async def attributes(self, which="iDRAC.Embedded.1"):
        return (await self.get(f"/redfish/v1/Managers/{which}/Attributes")).get("Attributes", {})

    async def set_attributes(self, attrs: dict, which="iDRAC.Embedded.1"):
        return await self.patch(f"/redfish/v1/Managers/{which}/Attributes", {"Attributes": attrs})

    async def _cd_device(self):
        """The virtual CD/DVD drive: under the manager (most vendors) or the system (newer Redfish)."""
        await self.ids()
        for base in (self.manager_uri, self.system_uri):
            col = await self._safe(self.get(f"{base}/VirtualMedia")) if base else None
            members = [m["@odata.id"] for m in (col or {}).get("Members", [])]
            best = None
            for uri in members:
                d = await self._safe(self.get(uri)) or {}
                types = [str(t).lower() for t in d.get("MediaTypes", [])]
                if any(t in ("cd", "dvd") for t in types) or uri.rstrip("/").split("/")[-1].lower() in ("cd", "cd1", "2"):
                    return uri, d
                best = best or (uri, d)
            if best:
                return best
        raise RedfishError("This BMC has no Redfish virtual media")

    async def insert_media(self, image_url: str, device="CD"):
        uri, d = await self._cd_device()
        act = ((d.get("Actions") or {}).get("#VirtualMedia.InsertMedia") or {}).get("target")
        if act:
            return await self.post(act, {"Image": image_url, "Inserted": True, "WriteProtected": True})
        return await self.patch(uri, {"Image": image_url, "Inserted": True})     # iLO 4 style

    async def eject_media(self, device="CD"):
        uri, d = await self._cd_device()
        act = ((d.get("Actions") or {}).get("#VirtualMedia.EjectMedia") or {}).get("target")
        if act:
            return await self.post(act, {})
        return await self.patch(uri, {"Image": None})

    # ---------- screen ----------
    async def screenshot_b64(self) -> str:
        await self.ids()
        body = {"FileType": "ServerScreenShot"}
        last = None
        for p in (f"/redfish/v1/Managers/{self.mgr_id}/Oem/Dell/DellLCService/Actions/DellLCService.ExportServerScreenShot",
                  f"/redfish/v1/Dell/Managers/{self.mgr_id}/DellLCService/Actions/DellLCService.ExportServerScreenShot"):
            try:
                r = await self.post(p, body)
                if isinstance(r, dict) and r.get("ServerScreenShotFile"):
                    return r["ServerScreenShotFile"]
            except RedfishError as e:
                last = e
        raise last or RedfishError("Screenshot not supported by this iDRAC")

    async def kvm_launch_url(self) -> str:
        """Single-use URL that opens the iDRAC9 HTML5 console without a login prompt (iDRAC9 4.x+)."""
        await self.ids()
        p = f"/redfish/v1/Managers/{self.mgr_id}/Oem/Dell/DelliDRACCardService/Actions/DelliDRACCardService.GetKVMSession"
        try:
            r = await self.post(p, {"SessionTypeName": "idrac_cert_file.txt"})
        except RedfishError:
            # Some firmware needs the SSL cert exported first
            await self._safe(self.post(
                f"/redfish/v1/Dell/Managers/{self.mgr_id}/DelliDRACCardService/Actions/DelliDRACCardService.ExportSSLCertificate",
                {"SSLCertType": "Server"}))
            r = await self.post(p, {"SessionTypeName": "idrac_cert_file.txt"})
        from urllib.parse import quote
        return (f"{self.base}/console?username={quote(self.username)}"
                f"&tempUsername={quote(r['TempUsername'])}&tempPassword={quote(r['TempPassword'])}")
