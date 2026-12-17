"""Run racadm (or any CLI command) on an iDRAC / CMC over SSH."""
import asyncio
import re
import socket
import time

import paramiko

# iDRAC7 and older iDRAC8 firmware only speak SHA-1 era SSH (diffie-hellman-group14/group1-sha1,
# ssh-rsa host keys, CBC ciphers). Newer paramiko leaves those out of its offer, so add back
# whatever this paramiko still supports - after the modern ones, so modern iDRACs aren't affected.
_LEGACY = {
    "_preferred_kex": ("diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha1",
                       "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"),
    "_preferred_keys": ("ssh-rsa", "ssh-dss"),
    "_preferred_ciphers": ("aes128-cbc", "aes256-cbc", "3des-cbc"),
    "_preferred_macs": ("hmac-sha1", "hmac-md5"),
}
_SUPPORTED = {"_preferred_kex": "_kex_info", "_preferred_keys": "_key_info", "_preferred_ciphers": "_cipher_info",
              "_preferred_macs": "_mac_info"}
for _attr, _extra in _LEGACY.items():
    _have = tuple(getattr(paramiko.Transport, _attr, ()))
    _known = getattr(paramiko.Transport, _SUPPORTED[_attr], {}) or {}
    setattr(paramiko.Transport, _attr, _have + tuple(a for a in _extra if a not in _have and a in _known))
LEGACY_OK = "diffie-hellman-group14-sha1" in paramiko.Transport._preferred_kex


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
    except paramiko.SSHException as e:
        client.close()
        if "incompatible" in str(e).lower() or "no acceptable" in str(e).lower():
            raise SSHError(f"SSH: this iDRAC only offers old encryption that this hub's SSH library refuses ({e}). "
                           "Run Settings > Updates > Update now to get the compatible SSH library, or update the "
                           "iDRAC firmware.")
        raise SSHError(f"SSH error: {e}")
    except Exception as e:
        client.close()
        raise SSHError(f"SSH error: {e} (is SSH enabled on the iDRAC? iDRAC Settings > Network > Services)")
    return client


def _exec(client, command, timeout):
    _, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode(errors="replace")
    err = stderr.read().decode(errors="replace")
    return (out + ("\n" + err if err.strip() else "")).strip()


_PROMPT = re.compile(r"(/admin1->|racadm>>|->|>>|[$#>])\s*$")


def _shell(client, command, timeout):
    """Type the command into an interactive shell - for iDRACs whose SSH won't run 'exec' commands."""
    ch = client.invoke_shell(width=250, height=2000)
    ch.settimeout(0.8)

    def read_until(pred, limit):
        buf, end = "", time.time() + limit
        while time.time() < end:
            try:
                data = ch.recv(65536)
                if not data:
                    break
                buf += data.decode(errors="replace")
                if pred(buf):
                    break
            except socket.timeout:
                if pred(buf, idle=True):
                    break
        return buf

    try:
        read_until(lambda b, idle=False: bool(_PROMPT.search(b.rstrip("\r\n ") + " ")) and idle, 20)
        ch.send(command + "\r\n")
        started = time.time()

        def done(b, idle=False):
            body = b.split("\n", 1)[1] if "\n" in b else ""
            tail = body.rstrip("\r\n ")
            return bool(body.strip()) and idle and bool(_PROMPT.search(tail + " ")) and time.time() - started > 1.5
        out = read_until(done, timeout)
        try:
            ch.send("exit\r\n")
        except Exception:
            pass
    finally:
        ch.close()
    lines = out.replace("\r", "").split("\n")
    if lines and command.strip() in lines[0]:
        lines = lines[1:]                      # echoed command
    while lines and (not lines[-1].strip() or _PROMPT.fullmatch(lines[-1].strip()) or lines[-1].strip().endswith("->")):
        lines.pop()                            # trailing prompt
    return "\n".join(lines).strip()


# iDRAC7 (and some iDRAC8 firmware) SSH quirks: only one 'exec' per connection ("SSH session not
# active" afterwards), or 'exec' refused outright ("Invalid packet blocking"). We learn per iDRAC.
_BROKEN = ("ssh session not active", "invalid packet blocking", "unable to open channel", "channel closed",
           "administratively prohibited", "connect failed")
_mode: dict = {}   # host -> "multi" | "single" | "shell"


def _bad(text):
    t = (text or "").lower()
    return any(b in t for b in _BROKEN)


def _run_many_sync(host, port, user, password, commands, timeout):
    out = {}
    client = None
    mode = _mode.get(host, "multi")

    def attempt(fn):
        try:
            return fn()
        except Exception as e:
            return f"ERROR: {e}"
    try:
        for cmd in commands:
            m = mode
            while True:
                if m == "multi":
                    fresh = client is None
                    if fresh:
                        client = _connect(host, port, user, password)
                    res = attempt(lambda: _exec(client, cmd, timeout))
                    if not _bad(res):
                        break
                    client.close()
                    client = None
                    m = "shell" if fresh else "single"   # fresh connection refused exec -> use a shell
                    continue
                c = _connect(host, port, user, password)
                try:
                    res = attempt(lambda: _shell(c, cmd, timeout) if m == "shell" else _exec(c, cmd, timeout))
                finally:
                    c.close()
                if m == "single" and _bad(res):
                    m = "shell"
                    continue
                break
            if not _bad(res):
                mode = _mode[host] = m   # remember what works for this iDRAC
            out[cmd] = res
        return out
    finally:
        if client:
            client.close()


def mode(host):
    return _mode.get(host)


async def run(host, port, user, password, command, timeout=60):
    # Ad-hoc commands (console setup, racadm tab, thermal) don't queue behind a background inventory
    # read - iDRACs allow a couple of SSH sessions, and the inventory only ever uses one.
    r = await asyncio.wait_for(asyncio.to_thread(_run_many_sync, host, port, user, password, [command], timeout),
                               timeout * 3 + 60)
    v = r[command]
    if v.startswith("ERROR: ") and "timed out" in v.lower():
        raise SSHError(v[7:])
    return v


async def run_many(host, port, user, password, commands, timeout=180, background=False):
    """Several commands over one SSH login (iDRAC logins are slow). Returns {command: output}.
    background=True (inventory) queues per iDRAC so we never use more than one SSH session for it."""
    commands = list(commands)
    job = asyncio.to_thread(_run_many_sync, host, port, user, password, commands, timeout)
    if background:
        async with _lock(host):
            return await job
    return await asyncio.wait_for(job, timeout * len(commands) + 120)
