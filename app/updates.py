"""Version info + self-update from GitHub (Windows install: windows/update.ps1 run by a scheduled task)."""
import hashlib
import json
import os
import subprocess
import sys
import time

import httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TASK_NOW = "iDRAC Hub-UpdateNow"
TASK_AUTO = "iDRAC Hub-AutoUpdate"
_latest_cache = {"at": 0, "data": None}


def _read_json(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            return json.load(f)
    except Exception:
        return None


def current():
    v = _read_json(os.path.join(ROOT, "VERSION.json"))
    if v and v.get("sha"):
        return v
    return {"sha": None, "message": "installed from a zip (not from GitHub yet)"}


def asset_version():
    """Changes whenever the web files change, so browsers never keep stale copies."""
    v = current().get("sha")
    if v:
        return v[:10]
    h = hashlib.sha1()
    for d in ("static",):
        for name in sorted(os.listdir(os.path.join(ROOT, d))):
            st = os.stat(os.path.join(ROOT, d, name))
            h.update(f"{name}{st.st_mtime_ns}{st.st_size}".encode())
    return h.hexdigest()[:10]


def config():
    c = _read_json(os.path.join(ROOT, "update.json")) or {}
    c.setdefault("repo", "missingo2141/idrac-hub")
    c.setdefault("branch", "main")
    return c


async def latest(force=False):
    if not force and _latest_cache["data"] and time.time() - _latest_cache["at"] < 300:
        return _latest_cache["data"]
    c = config()
    try:
        async with httpx.AsyncClient(timeout=10, headers={"User-Agent": "idrac-hub"}) as h:
            r = await h.get(f"https://api.github.com/repos/{c['repo']}/commits/{c['branch']}")
        if r.status_code == 200:
            j = r.json()
            data = {"sha": j["sha"], "date": j["commit"]["committer"]["date"],
                    "message": j["commit"]["message"].split("\n")[0]}
        elif r.status_code == 404:
            data = {"error": f"github.com/{c['repo']} (branch {c['branch']}) not found - is the repo created and public?"}
        else:
            data = {"error": f"GitHub said HTTP {r.status_code} for {c['repo']}@{c['branch']}"}
    except Exception as e:
        data = {"error": f"Can't reach GitHub: {e.__class__.__name__}"}
    _latest_cache.update(at=time.time(), data=data)
    return data


def log_tail(lines=40):
    from .db import DATA_DIR
    p = os.path.join(DATA_DIR, "update.log")
    if not os.path.exists(p):
        return ""
    with open(p, encoding="utf-8", errors="replace") as f:
        return "".join(f.readlines()[-lines:])


def _schtasks(*args):
    if sys.platform != "win32":
        return 1, "not Windows"
    p = subprocess.run(["schtasks.exe", *args], capture_output=True, text=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return p.returncode, (p.stdout + p.stderr).strip()


def task_exists(name):
    return _schtasks("/Query", "/TN", name)[0] == 0


def auto_enabled():
    code, out = _schtasks("/Query", "/TN", TASK_AUTO, "/FO", "LIST")
    if code != 0:
        return None
    return "Disabled" not in out


def run_now():
    if sys.platform != "win32":
        raise RuntimeError("One-click update is for the Windows install. On Linux run ./update.sh")
    if not task_exists(TASK_NOW):
        raise RuntimeError("Update task missing - run windows\\install.ps1 once more to set it up")
    code, out = _schtasks("/Run", "/TN", TASK_NOW)
    if code != 0:
        raise RuntimeError(out)


def set_auto(enabled: bool):
    code, out = _schtasks("/Change", "/TN", TASK_AUTO, "/ENABLE" if enabled else "/DISABLE")
    if code != 0:
        raise RuntimeError(out or "Couldn't change the auto-update task")
