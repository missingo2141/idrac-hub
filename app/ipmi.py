"""IPMI over LAN (must be enabled on the iDRAC: iDRAC Settings > Connectivity > IPMI).

Uses ipmitool when it's installed (Linux package, or ipmitool.exe on Windows from Dell's
iDRAC Tools). Without it, `raw ...` commands - which is all the fan controls need - go
through the pure-Python pyghmi library, so nothing extra has to be installed.
"""
import asyncio
import glob
import json
import os
import shlex
import shutil
import subprocess
import sys


class IPMIError(Exception):
    pass


def _find_ipmitool():
    cands = [os.environ.get("IPMITOOL"), shutil.which("ipmitool")]
    if os.name == "nt":
        for pat in (r"C:\Program Files\Dell\SysMgt\*\ipmitool.exe",
                    r"C:\Program Files\Dell\SysMgt\*\*\ipmitool.exe",
                    r"C:\Program Files*\ipmitool*\ipmitool.exe",
                    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "ipmitool*", "ipmitool.exe")):
            cands += glob.glob(pat)
    return next((c for c in cands if c and os.path.isfile(c)), None)


IPMITOOL = _find_ipmitool()


def _num(x):
    return int(x, 16) if x.lower().startswith("0x") else int(x, 16) if any(c in "abcdef" for c in x.lower()) else int(x, 0)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_host_locks: dict = {}


def _lock(host):
    # One IPMI conversation per BMC at a time (they only allow a few sessions)
    return _host_locks.setdefault(host, asyncio.Lock())


def _raw_job_sync(host, user, password, commands, timeout):
    job = json.dumps({"host": host, "user": user, "timeout": timeout, "commands": commands})
    env = dict(os.environ, IPMI_PASSWORD=password)
    try:
        p = subprocess.run([sys.executable, "-m", "app.ipmi_raw"], input=job.encode(), capture_output=True,
                           env=env, cwd=ROOT, timeout=timeout * len(commands) + 30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise IPMIError("IPMI timed out - is IPMI over LAN enabled on the iDRAC?")
    try:
        r = json.loads(p.stdout.decode(errors="replace").strip().splitlines()[-1])
    except Exception:
        raise IPMIError("IPMI helper failed: " + (p.stderr.decode(errors="replace").strip()[-400:] or "no output"))
    if r.get("ok"):
        return r["results"]
    kind, err = r.get("kind"), r.get("error", "unknown error")
    if kind == "privilege":
        raise IPMIError(f"Insufficient privilege level (0xd4): {err}")
    if kind == "connect":
        raise IPMIError(f"{err}. Check that IPMI over LAN is enabled on the iDRAC (iDRAC Settings > "
                        "Connectivity > Network > IPMI Settings) and that the user has Administrator privilege.")
    raise IPMIError(err)


async def raw(host, user, password, commands, timeout=20):
    """commands: list of (netfn, cmd, [data bytes]). Returns list of hex reply strings."""
    async with _lock(host):
        if IPMITOOL:
            out = []
            for netfn, cmd, data in commands:
                args = ["raw", f"0x{netfn:02x}", f"0x{cmd:02x}", *[f"0x{d:02x}" for d in data]]
                out.append(await asyncio.to_thread(_run_sync, [IPMITOOL, "-I", "lanplus", "-H", host, "-U", user,
                                                               "-E", *args], dict(os.environ, IPMI_PASSWORD=password),
                                                   timeout + 10))
            return out
        return await asyncio.to_thread(_raw_job_sync, host, user, password,
                                       [[n, c, list(d)] for n, c, d in commands], timeout)


def _run_sync(cmd, env, timeout):
    try:
        p = subprocess.run(cmd, capture_output=True, env=env, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise IPMIError("ipmitool timed out (is IPMI over LAN enabled?)")
    text = (p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace")).strip()
    if p.returncode != 0:
        raise IPMIError(text or f"ipmitool exited {p.returncode}")
    return text


async def run(host, user, password, args, timeout=30):
    """Run an ipmitool-style command. Password goes via IPMI_PASSWORD (-E), never on the command line."""
    if isinstance(args, str):
        args = shlex.split(args, posix=True)
    for a in args:  # refuse attempts to override target/creds
        if a in ("-H", "-U", "-P", "-E", "-f", "-I", "-k", "-y"):
            raise IPMIError(f"Option {a} is set automatically")
    if not IPMITOOL:
        if args and args[0] == "raw" and len(args) >= 3:
            try:
                nums = [_num(a) for a in args[1:]]
            except ValueError:
                raise IPMIError("raw needs hex bytes, e.g. raw 0x30 0x30 0x01 0x01")
            return (await raw(host, user, password, [(nums[0], nums[1], nums[2:])], timeout))[0] or "(ok, no data)"
        raise IPMIError("ipmitool isn't installed on the hub, so only 'raw ...' commands work here. "
                        "Fan controls still work. For the full ipmitool, install Dell iDRAC Tools "
                        "(Windows) or the ipmitool package (Linux), or set the IPMITOOL env var.")
    cmd = [IPMITOOL, "-I", "lanplus", "-H", host, "-U", user, "-E", *args]
    env = dict(os.environ, IPMI_PASSWORD=password)
    async with _lock(host):
        return await asyncio.to_thread(_run_sync, cmd, env, timeout)


# ---- Dell fan control (iDRAC7/8, and iDRAC9 firmware older than 3.34.34.34) ----
async def fan_manual(host, user, pw, percent: int):
    percent = max(0, min(100, int(percent)))
    await raw(host, user, pw, [(0x30, 0x30, [0x01, 0x00]),            # manual fan control on
                               (0x30, 0x30, [0x02, 0xff, percent])])  # all fans to percent
    return f"Manual fan control on, all fans at {percent}%"


async def fan_auto(host, user, pw):
    await raw(host, user, pw, [(0x30, 0x30, [0x01, 0x01])])
    return "Fan control handed back to iDRAC (automatic)"


async def pcie_cooling_response(host, user, pw, enabled: bool):
    """Third-party PCIe card default cooling response (13G). 0x00 = enabled, 0x01 = disabled."""
    v = 0x00 if enabled else 0x01
    await raw(host, user, pw, [(0x30, 0xce, [0x00, 0x16, 0x05, 0x00, 0x00, 0x00, 0x05, 0x00, v, 0x00, 0x00])])
    return f"3rd-party PCIe cooling response {'enabled' if enabled else 'disabled'}"


async def sensors(host, user, pw):
    text = await run(host, user, pw, ["sdr", "elist", "full"])
    rows = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 5:
            rows.append({"name": parts[0], "status": parts[2], "reading": parts[4]})
    return rows


def parse_temp(reading: str):
    m = re.search(r"(-?\d+(?:\.\d+)?)\s*degrees C", reading)
    return float(m.group(1)) if m else None


# ---- standard IPMI for any vendor (python -m app.ipmi_ops in a fresh process) ----
def _ops_sync(host, user, password, ops, port, timeout):
    job = json.dumps({"host": host, "user": user, "port": port, "ops": ops})
    env = dict(os.environ, IPMI_PASSWORD=password)
    try:
        p = subprocess.run([sys.executable, "-m", "app.ipmi_ops"], input=job.encode(), capture_output=True,
                           env=env, cwd=ROOT, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        raise IPMIError("IPMI timed out - is IPMI over LAN enabled on the BMC?")
    try:
        r = json.loads(p.stdout.decode(errors="replace").strip().splitlines()[-1])
    except Exception:
        raise IPMIError("IPMI helper failed: " + (p.stderr.decode(errors="replace").strip()[-400:] or "no output"))
    if r.get("ok"):
        return r["results"]
    if r.get("kind") == "connect":
        raise IPMIError(f"{r.get('error')}. Check IPMI over LAN is enabled on the BMC and the user has "
                        "Administrator (or Operator) privilege.")
    raise IPMIError(r.get("error", "unknown error"))


async def ops(host, user, password, op_list, port=623, timeout=90):
    async with _lock(host):
        return await asyncio.to_thread(_ops_sync, host, user, password, op_list, port, timeout)


async def summary(host, user, password, port=623):
    """Poll a BMC over plain IPMI; same shape as RedfishClient.summary()."""
    from . import vendors
    d = (await ops(host, user, password, [{"op": "summary"}], port))[0]
    dev = d.pop("device", {}) or {}
    v = vendors.IPMI_MFR.get(dev.get("manufacturer_id")) or vendors.match(d.get("manufacturer")) or "other"
    d.update({
        "vendor": v, "bmc_name": vendors.info(v)["bmc"] + " (IPMI)", "bmc_fw": dev.get("fw"),
        "bmc_model": f"IPMI {dev.get('ipmi_version', '2.0')}", "protocol": "ipmi",
        "idrac_fw": dev.get("fw") if v == "dell" else None, "idrac_model": None,
        "reset_types": ["On", "ForceOff", "GracefulShutdown", "ForceRestart", "PowerCycle"],
        "boot_targets": ["None", "Pxe", "Hdd", "Cd", "BiosSetup"], "rollups": {},
        "led": None, "hostname": None, "bios": None, "cpu": None, "mem_gib": None,
    })
    return d


IPMI_POWER = {"On": "on", "ForceOff": "off", "GracefulShutdown": "shutdown", "ForceRestart": "reset",
              "PowerCycle": "boot", "GracefulRestart": "reset"}
IPMI_BOOT = {"Pxe": "network", "Hdd": "hd", "Cd": "optical", "BiosSetup": "setup", "None": "default",
             "UefiShell": "default"}


# ---- Supermicro fan control (X10/X11/X12/H11/H12 boards) ----
async def supermicro_fan_manual(host, user, pw, percent: int):
    percent = max(0, min(100, int(percent)))
    await raw(host, user, pw, [(0x30, 0x45, [0x01, 0x01]),               # fan mode: Full
                               (0x30, 0x70, [0x66, 0x01, 0x00, percent]),  # zone 0 (CPU) duty
                               (0x30, 0x70, [0x66, 0x01, 0x01, percent])]) # zone 1 (peripheral) duty
    return f"Fan mode Full, both zones at {percent}%"


async def supermicro_fan_auto(host, user, pw):
    await raw(host, user, pw, [(0x30, 0x45, [0x01, 0x00])])               # fan mode: Standard
    return "Fan mode back to Standard (automatic)"


async def fan_set(vendor, host, user, pw, percent):
    if vendor == "supermicro":
        return await supermicro_fan_manual(host, user, pw, percent)
    return await fan_manual(host, user, pw, percent)


async def fan_release(vendor, host, user, pw):
    if vendor == "supermicro":
        return await supermicro_fan_auto(host, user, pw)
    return await fan_auto(host, user, pw)
