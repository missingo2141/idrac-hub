"""Encryption for saved iDRAC credentials (Fernet / AES-128-CBC + HMAC).

The key comes from the IDRAC_HUB_KEY env var, or is generated once into
<data>/secret.key (chmod 600). Back that file up with the database: without it
the saved passwords can't be decrypted.
"""
import base64
import hashlib
import hmac
import os

from cryptography.fernet import Fernet

from .db import DATA_DIR

KEY_PATH = os.path.join(DATA_DIR, "secret.key")


def _load_key() -> bytes:
    env = os.environ.get("IDRAC_HUB_KEY")
    if env:
        return env.encode()
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return f.read().strip()
    key = Fernet.generate_key()
    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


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
