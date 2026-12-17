"""Talk RFB to the iDRAC's VNC server directly, to check exactly what will happen in the browser."""
import asyncio
import struct
import warnings


def _des_encrypt(key8: bytes, data: bytes) -> bytes:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:
            from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
        from cryptography.hazmat.primitives.ciphers import Cipher, modes
        enc = Cipher(TripleDES(key8 * 3), modes.ECB()).encryptor()   # 3DES with K,K,K == single DES
        return enc.update(data) + enc.finalize()


def _vnc_key(pw: str) -> bytes:
    k = (pw or "").encode()[:8].ljust(8, b"\0")
    return bytes(int(f"{b:08b}"[::-1], 2) for b in k)   # VNC's bit-reversed DES key


SEC_NAMES = {1: "None", 2: "VNC password", 16: "Tight", 18: "TLS", 19: "VeNCrypt (TLS)", 30: "Apple"}


async def probe(host, port, password=None, timeout=6):
    """Returns {'ok': bool, 'stage': ..., 'detail': ..., 'version': ..., 'security': [...]}"""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except Exception as e:
        return {"ok": False, "stage": "connect", "detail": f"nothing listening on {host}:{port} ({e.__class__.__name__})"}
    try:
        banner = await asyncio.wait_for(r.readexactly(12), timeout)
        if not banner.startswith(b"RFB "):
            return {"ok": False, "stage": "banner", "detail": f"port {port} isn't a VNC server (got {banner[:12]!r})"}
        ver = banner.decode().strip()
        major, minor = int(ver[4:7]), int(ver[8:11])
        w.write(b"RFB 003.008\n" if (major, minor) >= (3, 8) else b"RFB 003.003\n")
        await w.drain()
        if (major, minor) >= (3, 7):
            n = (await asyncio.wait_for(r.readexactly(1), timeout))[0]
            if n == 0:
                ln = struct.unpack(">I", await r.readexactly(4))[0]
                reason = (await r.readexactly(ln)).decode(errors="replace")
                return {"ok": False, "stage": "security", "version": ver, "detail": f"VNC server refused: {reason}"}
            types = list(await asyncio.wait_for(r.readexactly(n), timeout))
        else:
            types = [struct.unpack(">I", await r.readexactly(4))[0]]
        names = [SEC_NAMES.get(t, str(t)) for t in types]
        if 2 not in types and 1 not in types:
            return {"ok": False, "stage": "security", "version": ver, "security": names,
                    "detail": f"VNC server only offers {', '.join(names)} - i.e. VNC encryption is on, which browsers "
                              "can't use. Repair turns the iDRAC's VNC SSL encryption off."}
        if password is None:
            return {"ok": True, "stage": "banner", "version": ver, "security": names, "detail": "VNC server answering"}
        if 2 not in types:
            return {"ok": True, "stage": "auth", "version": ver, "security": names, "detail": "no password needed"}
        if (major, minor) >= (3, 7):
            w.write(b"\x02")
            await w.drain()
        chal = await asyncio.wait_for(r.readexactly(16), timeout)
        w.write(_des_encrypt(_vnc_key(password), chal))
        await w.drain()
        res = struct.unpack(">I", await asyncio.wait_for(r.readexactly(4), timeout))[0]
        if res != 0:
            return {"ok": False, "stage": "auth", "version": ver, "security": names,
                    "detail": "the iDRAC rejected the VNC password the Hub has saved (Repair sets a new one)"}
        return {"ok": True, "stage": "auth", "version": ver, "security": names, "detail": "password accepted"}
    except asyncio.IncompleteReadError:
        return {"ok": False, "stage": "handshake", "detail": "the VNC server closed the connection during the "
                "handshake (another VNC session may be active - the iDRAC allows only one, or VNC is disabled)"}
    except Exception as e:
        return {"ok": False, "stage": "handshake", "detail": f"VNC handshake failed: {e.__class__.__name__} {e}"}
    finally:
        try:
            w.close()
        except Exception:
            pass
