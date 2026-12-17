"""Run racadm (or any CLI command) on an iDRAC / CMC over SSH."""
import asyncio

import paramiko


class SSHError(Exception):
    pass


_locks: dict = {}


def _lock(host):
    # iDRACs only allow a couple of SSH sessions; keep it to one at a time per iDRAC
    return _locks.setdefault(host, asyncio.Lock())


def _connect(host, port, user, password):
    client = paramiko.SSHClient()
    # iDRAC host keys change on reset/regeneration; this is a LAN admin tool, so accept them.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=password, timeout=10,
                       banner_timeout=20, auth_timeout=20, look_for_keys=False, allow_agent=False)
    except paramiko.AuthenticationException:
        client.close()
        raise SSHError("SSH login failed (check credentials / SSH enabled on iDRAC)")
    except Exception as e:
        client.close()
        raise SSHError(f"SSH error: {e} (is SSH enabled on the iDRAC? iDRAC Settings > Network > Services)")
    return client


def _exec(client, command, timeout):
    _, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode(errors="replace")
    err = stderr.read().decode(errors="replace")
    return (out + ("\n" + err if err.strip() else "")).strip()


def _run_many_sync(host, port, user, password, commands, timeout):
    client = _connect(host, port, user, password)
    out = {}
    try:
        for cmd in commands:
            try:
                out[cmd] = _exec(client, cmd, timeout)
            except Exception as e:
                out[cmd] = f"ERROR: {e}"
        return out
    finally:
        client.close()


async def run(host, port, user, password, command, timeout=60):
    async with _lock(host):
        r = await asyncio.to_thread(_run_many_sync, host, port, user, password, [command], timeout)
    v = r[command]
    if v.startswith("ERROR: ") and "timed out" in v.lower():
        raise SSHError(v[7:])
    return v


async def run_many(host, port, user, password, commands, timeout=180):
    """Several commands over one SSH login (iDRAC logins are slow). Returns {command: output}."""
    async with _lock(host):
        return await asyncio.to_thread(_run_many_sync, host, port, user, password, list(commands), timeout)
