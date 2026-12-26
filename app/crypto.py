"""Encryption for saved BMC credentials and 2FA secrets (Fernet: AES-128-CBC + HMAC-SHA256).

The key comes from the IDRAC_HUB_KEY env var, or is generated once into the data folder.
  * Windows: stored as secret.key.dpapi, wrapped with DPAPI (machine-bound) - a copy of the file is
    useless on any other computer. A plain secret.key from older versions is converted and removed.
  * Elsewhere: secret.key, mode 600.
Back the key up (serve.py --export-key) together with the database: without it the saved passwords
can't be decrypted.
"""
import base64
import hashlib
import hmac
import os

from cryptography.fernet import Fernet

from .db import DATA_DIR

KEY_PATH = os.path.join(DATA_DIR, "secret.key")
DPAPI_PATH = KEY_PATH + ".dpapi"
_ENTROPY = b"BMC Hub secret key v1"


def _dpapi(data: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(b):
        buf = ctypes.create_string_buffer(b, len(b))
        return BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    src, _k1 = blob(data)
    ent, _k2 = blob(_ENTROPY)
    out = BLOB()
    flags = 0x1 | 0x4          # CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if protect:
        ok = fn(ctypes.byref(src), "BMC Hub", ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    else:
        ok = fn(ctypes.byref(src), None, ctypes.byref(ent), None, None, flags, ctypes.byref(out))
    if not ok:
        raise OSError(f"DPAPI {'protect' if protect else 'unprotect'} failed: {ctypes.GetLastError()}")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(out.pbData)


def _write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _load_key() -> bytes:
    env = os.environ.get("IDRAC_HUB_KEY")
    if env:
        return env.encode()
    if os.name == "nt":
        if os.path.exists(DPAPI_PATH):
            with open(DPAPI_PATH, "rb") as f:
                return _dpapi(f.read(), False).strip()
        if os.path.exists(KEY_PATH):
            with open(KEY_PATH, "rb") as f:
                key = f.read().strip()
        else:
            key = Fernet.generate_key()
        try:
            wrapped = _dpapi(key, True)
            if _dpapi(wrapped, False).strip() != key:
                raise OSError("DPAPI round-trip mismatch")
            _write_new(DPAPI_PATH + ".tmp", wrapped)
            os.replace(DPAPI_PATH + ".tmp", DPAPI_PATH)
            if os.path.exists(KEY_PATH):           # overwrite, then remove the plain copy
                with open(KEY_PATH, "r+b") as f:
                    f.write(os.urandom(len(key)))
                    f.flush()
                    os.fsync(f.fileno())
                os.remove(KEY_PATH)
        except OSError:
            if not os.path.exists(KEY_PATH):       # DPAPI unavailable: fall back to a plain key file
                _write_new(KEY_PATH, key)
        return key
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return f.read().strip()
    key = Fernet.generate_key()
    _write_new(KEY_PATH, key)
    return key


def export_key() -> str:
    return _load_key().decode()


_f = Fernet(_load_key())


def encrypt(s: str) -> str:
    return _f.encrypt((s or "").encode()).decode() if s else ""


def decrypt(s: str) -> str:
    return _f.decrypt(s.encode()).decode() if s else ""


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1)
    return base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def verify_password(pw: str, stored: str) -> bool:
    try:
        salt_b64, h_b64 = stored.split("$", 1)
        salt = base64.b64decode(salt_b64)
        h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1)
        return hmac.compare_digest(h, base64.b64decode(h_b64))
    except Exception:
        return False
