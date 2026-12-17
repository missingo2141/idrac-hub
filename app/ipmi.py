"""IPMI over LAN (must be enabled on the iDRAC: iDRAC Settings > Connectivity > IPMI).

Uses ipmitool when it's installed (Linux package, or ipmitool.exe on Windows from Dell's
iDRAC Tools). Without it, `raw ...` commands - which is all the fan controls need - go
through the pure-Python pyghmi library, so nothing extra has to be installed.
"""
import asyncio
import glob
import os
import shlex
import shutil
import subprocess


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


def _raw_pyghmi(host, user, password, netfn, cmd, data, timeout):
    try:
        from pyghmi.ipmi import command as ipmicmd
    except ImportError:
        raise IPMIError("ipmitool isn't installed and pyghmi is missing (pip install pyghmi)")
    c = None
    try:
        c = ipmicmd.Command(bmc=host, userid=user, password=password, keepalive=False)
        r = c.raw_command(netfn=netfn, command=cmd, data=tuple(data), timeout=timeout)
    except Exception as e:
        detail = str(e) if str(e) not in ("", "None") else "no response / login failed"
        raise IPMIError(f"IPMI: {detail}. Check IPMI over LAN is enabled on the iDRAC and the login is right.")
    finally:
        try:
            if c:
                c.ipmi_session.logout()
        except Exception:
            pass
    if r.get("error"):
        code = r.get("code")
        msg = r["error"]
        if code == 0xd4 or "privilege" in str(msg).lower():
            msg = f"Insufficient privilege level (0xd4): {msg}"
        raise IPMIError(msg)
    return " ".join(f"{b:02x}" for b in r.get("data", []))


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
            return await asyncio.to_thread(_raw_pyghmi, host, user, password, nums[0], nums[1], nums[2:], timeout)
        raise IPMIError("ipmitool isn't installed on the hub, so only 'raw ...' commands work here. "
                        "Fan controls still work. For the full ipmitool, install Dell iDRAC Tools "
                        "(Windows) or the ipmitool package (Linux), or set the IPMITOOL env var.")
    cmd = [IPMITOOL, "-I", "lanplus", "-H", host, "-U", user, "-E", *args]
    env = dict(os.environ, IPMI_PASSWORD=password)
    return await asyncio.to_thread(_run_sync, cmd, env, timeout)


# ---- Dell fan control (iDRAC7/8, and iDRAC9 firmware older than 3.34.34.34) ----
async def fan_manual(host, user, pw, percent: int):
    percent = max(0, min(100, int(percent)))
    await run(host, user, pw, ["raw", "0x30", "0x30", "0x01", "0x00"])
    await run(host, user, pw, ["raw", "0x30", "0x30", "0x02", "0xff", f"0x{percent:02x}"])
    return f"Manual fan control on, all fans at {percent}%"


async def fan_auto(host, user, pw):
    await run(host, user, pw, ["raw", "0x30", "0x30", "0x01", "0x01"])
    return "Fan control handed back to iDRAC (automatic)"


async def pcie_cooling_response(host, user, pw, enabled: bool):
    """Third-party PCIe card default cooling response (13G). 0x00 = enabled, 0x01 = disabled."""
    v = "0x00" if enabled else "0x01"
    await run(host, user, pw, ["raw", "0x30", "0xce", "0x00", "0x16", "0x05", "0x00", "0x00", "0x00",
                               "0x05", "0x00", v, "0x00", "0x00"])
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
