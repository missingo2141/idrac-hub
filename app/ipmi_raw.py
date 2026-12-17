"""Run raw IPMI commands in a fresh process (python -m app.ipmi_raw < job.json).

pyghmi shares and caches sessions process-wide and isn't thread-safe, so running it inside the hub
leads to stale/broken sessions ("'<' not supported between 'float' and 'NoneType'"). A short-lived
process per job gives every command a clean session.

stdin:  {"host":..., "user":..., "timeout": 20, "commands": [[netfn, cmd, [data...]], ...]}
        password comes from the IPMI_PASSWORD environment variable
stdout: {"ok": true, "results": ["hex bytes", ...]}  or  {"ok": false, "error": "...", "kind": "..."}
"""
import json
import os
import sys


def main():
    job = json.load(sys.stdin)
    out = {"ok": False}
    try:
        from pyghmi.ipmi import command as ipmicmd
    except ImportError:
        out.update(error="pyghmi is not installed", kind="setup")
        print(json.dumps(out))
        return
    c = None
    try:
        try:
            c = ipmicmd.Command(bmc=job["host"], userid=job["user"], password=os.environ.get("IPMI_PASSWORD", ""),
                                keepalive=False)
        except Exception as e:
            msg = str(e) if str(e) not in ("", "None") else "no response"
            out.update(error=f"IPMI login failed: {msg}", kind="connect")
            return
        results = []
        for netfn, cmd, data in job["commands"]:
            r = c.raw_command(netfn=netfn, command=cmd, data=tuple(data), timeout=job.get("timeout", 20))
            if r.get("error"):
                code = r.get("code")
                kind = "privilege" if code == 0xd4 or "privilege" in str(r["error"]).lower() else "command"
                out.update(error=str(r["error"]) + (f" (code 0x{code:02x})" if isinstance(code, int) else ""),
                           kind=kind, results=results)
                return
            results.append(" ".join(f"{b:02x}" for b in r.get("data", [])))
        out.update(ok=True, results=results)
    except Exception as e:
        out.update(error=f"{type(e).__name__}: {e}", kind="command")
    finally:
        print(json.dumps(out))
        sys.stdout.flush()
        os._exit(0)  # don't wait on pyghmi's background threads / logout


if __name__ == "__main__":
    main()
