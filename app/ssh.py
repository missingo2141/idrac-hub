"""Run racadm (or any CLI command) on an iDRAC / CMC over SSH."""
import asyncio

import paramiko


class SSHError(Exception):
    pass


def _run_sync(host, port, user, password, command, timeout):
    client = paramiko.SSHClient()
    # iDRAC host keys change on reset/regeneration; this is a LAN admin tool, so accept them.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(host, port=port, username=user, password=password, timeout=10,
                       banner_timeout=15, auth_timeout=15, look_for_keys=False, allow_agent=False)
        _, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")
        return (out + ("\n" + err if err.strip() else "")).strip()
    except paramiko.AuthenticationException:
        raise SSHError("SSH login failed (check credentials / SSH enabled on iDRAC)")
    except Exception as e:
        raise SSHError(f"SSH error: {e}")
    finally:
        client.close()


async def run(host, port, user, password, command, timeout=60):
    return await asyncio.to_thread(_run_sync, host, port, user, password, command, timeout)
