"""Accounts, sign-in and sessions.

Design (the Hub holds the keys to every server's management controller, so it errs on the strict side):
  * Named user accounts with roles: viewer (read-only), operator (control servers), admin (everything).
  * Passwords: Argon2id (argon2-cffi), re-hashed automatically when parameters change. Minimum 12 characters,
    not a common password, not containing the username.
  * Two-factor sign-in is mandatory: authenticator-app codes (TOTP, RFC 6238) with replay protection,
    plus ten single-use recovery codes (stored hashed). New accounts enrol at first sign-in.
  * Brute force: failures are counted per username (whether or not it exists, so responses don't reveal
    which accounts exist) and per client IP. Lockouts grow with repeated failures.
  * Sessions: random 256-bit tokens, only their SHA-256 is stored. Idle timeout + absolute lifetime,
    revoked on password/2FA/role changes. Cookie is HttpOnly + SameSite=Strict (+ Secure, __Host- prefix on HTTPS).
  * "Sudo mode": sensitive actions need the password + a fresh 2FA code within the last few minutes.
  * Every sign-in event and admin change is audited with the user and client IP.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import struct
import time

from . import db
from .crypto import decrypt, encrypt

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
    _ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)   # 64 MiB, ~0.2-0.4 s
except ImportError:      # pragma: no cover - argon2-cffi is in requirements.txt
    _ph = None

ROLES = ("viewer", "operator", "admin")
RANK = {r: i for i, r in enumerate(ROLES)}

IDLE_S_DEFAULT = 30 * 60
ABSOLUTE_S_DEFAULT = 12 * 3600
SUDO_S = 10 * 60
TICKET_S = 5 * 60

USER_FAILS = 5            # failures before an account lock
IP_FAILS = 15             # failures from one address (any accounts) before it is blocked
WINDOW_S = 15 * 60


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pw_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    totp_enc TEXT DEFAULT '',
    totp_on INTEGER DEFAULT 0,
    totp_last INTEGER DEFAULT 0,
    recovery TEXT DEFAULT '[]',
    must_change INTEGER DEFAULT 0,
    disabled INTEGER DEFAULT 0,
    created REAL, pw_changed REAL, last_login REAL, last_ip TEXT
);
CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created REAL, last_seen REAL, expires REAL, sudo_until REAL DEFAULT 0,
    ip TEXT, agent TEXT
);
CREATE TABLE IF NOT EXISTS auth_fail (
    k TEXT PRIMARY KEY, count INTEGER, first REAL, locked_until REAL, strikes INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS auth_tickets (
    ticket_hash TEXT PRIMARY KEY, user_id INTEGER, purpose TEXT, data TEXT, expires REAL, tries INTEGER DEFAULT 0
);
"""
db.executescript(SCHEMA)


class AuthError(Exception):
    def __init__(self, msg, code="auth", status=401, extra=None):
        super().__init__(msg)
        self.code, self.status, self.extra = code, status, extra or {}


# ------------------------------------------------------------------ settings
def idle_s():
    return int(db.get_setting("sec:idle_s") or IDLE_S_DEFAULT)


def absolute_s():
    return int(db.get_setting("sec:absolute_s") or ABSOLUTE_S_DEFAULT)


def allowlist():
    try:
        return [ipaddress.ip_network(n.strip(), strict=False)
                for n in json.loads(db.get_setting("sec:allow") or "[]") if n.strip()]
    except ValueError:
        return []


def ip_allowed(ip):
    nets = allowlist()
    if not nets:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_loopback or any(a in n for n in nets)


# ------------------------------------------------------------------ passwords
_COMMON = set("""password password1 password12 password123 password1234 passw0rd p@ssw0rd p@ssword admin admin123
admin1234 administrator letmein welcome welcome1 qwerty qwerty123 qwertyuiop 123456 1234567 12345678 123456789
1234567890 abc123 iloveyou monkey dragon football baseball sunshine princess trustno1 changeme calvin root toor
superman batman master shadow default secret idrac ipmi supermicro ADMIN""".lower().split())


def password_problem(pw, username=""):
    if len(pw) < 12:
        return "Use at least 12 characters (a few words together is easiest)."
    if len(pw) > 256:
        return "That's too long (256 characters at most)."
    low = pw.lower()
    if low in _COMMON or low.rstrip("!1234567890") in _COMMON:
        return "That's a very common password - choose something else."
    if username and len(username) >= 3 and username.lower() in low:
        return "Don't include your username in the password."
    if len(set(pw)) < 5:
        return "That has too few different characters."
    return None


def hash_pw(pw):
    if _ph:
        return _ph.hash(pw)
    salt = os.urandom(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return "scrypt15$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def _legacy_scrypt(pw, stored):
    """The single-password Hub's format: b64(salt)$b64(hash), n=2^14."""
    try:
        if stored.startswith("scrypt15$"):
            _, s, h = stored.split("$")
            n = 2 ** 15
        else:
            s, h = stored.split("$", 1)
            n = 2 ** 14
        got = hashlib.scrypt(pw.encode(), salt=base64.b64decode(s), n=n, r=8, p=1, maxmem=64 * 1024 * 1024)
        return hmac.compare_digest(got, base64.b64decode(h))
    except Exception:
        return False


_DUMMY = None


def verify_pw(pw, stored):
    """-> (ok, needs_rehash)"""
    global _DUMMY
    if not stored:      # unknown user: spend the same time so timing doesn't reveal it
        if _ph:
            _DUMMY = _DUMMY or _ph.hash("dummy-password-for-timing")
            try:
                _ph.verify(_DUMMY, pw)
            except Exception:
                pass
        return False, False
    if stored.startswith("$argon2"):
        try:
            _ph.verify(stored, pw)
            return True, _ph.check_needs_rehash(stored)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False, False
    ok = _legacy_scrypt(pw, stored)
    return ok, ok and _ph is not None


# ------------------------------------------------------------------ TOTP (RFC 6238)
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _hotp(secret_b32, counter):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    d = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000)


def totp_check(secret_b32, code, last_counter=0, now=None):
    """-> matched counter or None. Accepts the previous/next 30 s step for clock drift; refuses reuse."""
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != 6:
        return None
    t = int((now or time.time()) // 30)
    for c in (t - 1, t, t + 1):
        if c > (last_counter or 0) and hmac.compare_digest(_hotp(secret_b32, c), code):
            return c
    return None


def otpauth_uri(secret_b32, username, issuer="BMC Hub"):
    from urllib.parse import quote
    return (f"otpauth://totp/{quote(issuer)}:{quote(username)}?secret={secret_b32}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits=6&period=30")


def qr_svg(text):
    try:
        import io

        import segno
        buf = io.BytesIO()
        segno.make(text, error="m").save(buf, kind="svg", scale=5, border=2, dark="#000", light="#fff")
        return buf.getvalue().decode()
    except Exception:
        return ""


def _rc_hash(code):
    return hashlib.sha256(("hub-recovery:" + code.replace("-", "").upper()).encode()).hexdigest()


def new_recovery_codes():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    codes = []
    for _ in range(10):
        c = "".join(secrets.choice(alphabet) for _ in range(10))
        codes.append(c[:5] + "-" + c[5:])
    return codes, [_rc_hash(c) for c in codes]


# ------------------------------------------------------------------ users
def user_by_id(uid):
    return db.q("SELECT * FROM users WHERE id=?", (uid,), one=True)


def user_by_name(name):
    return db.q("SELECT * FROM users WHERE username=? COLLATE NOCASE", ((name or "").strip(),), one=True)


def any_users():
    return bool(db.q("SELECT 1 FROM users LIMIT 1"))


def public_user(u):
    return {k: u[k] for k in ("id", "username", "role", "totp_on", "must_change", "disabled", "created",
                              "pw_changed", "last_login", "last_ip")} | {
        "recovery_left": len(json.loads(u.get("recovery") or "[]"))}


def create_user(username, password, role, must_change=False, check=True):
    username = (username or "").strip()
    if not (2 <= len(username) <= 64) or any(c.isspace() for c in username) or any(c in username for c in "<>\"'&/\\"):
        raise AuthError("Usernames are 2-64 characters, no spaces or < > \" ' & / \\", "bad", 400)
    if role not in ROLES:
        raise AuthError("Unknown role", "bad", 400)
    if check:
        p = password_problem(password, username)
        if p:
            raise AuthError(p, "weak", 400)
    if user_by_name(username):
        raise AuthError("That username is taken", "bad", 400)
    now = time.time()
    return db.execute("INSERT INTO users(username,pw_hash,role,must_change,created,pw_changed) VALUES(?,?,?,?,?,?)",
                      (username, hash_pw(password), role, 1 if must_change else 0, now, now))


def migrate_legacy():
    """The old Hub had one shared password (settings.admin_hash). Turn it into an 'admin' account with that
    password; the first sign-in then asks for 2FA enrolment and re-hashes it with Argon2id."""
    old = db.get_setting("admin_hash")
    if old and not any_users():
        now = time.time()
        db.execute("INSERT INTO users(username,pw_hash,role,must_change,created,pw_changed) VALUES(?,?,?,?,?,?)",
                   ("admin", old, "admin", 0, now, now))
        db.execute("DELETE FROM settings WHERE key='admin_hash'")
        db.execute("DELETE FROM sessions")
        db.audit(None, "security", "migrated the shared Hub password to user 'admin'", user="system")


def admins_left(excluding=None):
    return [u for u in db.q("SELECT id FROM users WHERE role='admin' AND disabled=0") if u["id"] != excluding]


# ------------------------------------------------------------------ brute-force limits
def _fail_row(k):
    r = db.q("SELECT * FROM auth_fail WHERE k=?", (k,), one=True)
    if r and r["first"] and time.time() - r["first"] > WINDOW_S and (r["locked_until"] or 0) < time.time():
        db.execute("UPDATE auth_fail SET count=0, first=? WHERE k=?", (time.time(), k))
        r["count"] = 0
    return r


def locked_for(k):
    r = _fail_row(k)
    if r and (r["locked_until"] or 0) > time.time():
        return int(r["locked_until"] - time.time())
    return 0


def record_fail(k, limit):
    now = time.time()
    r = _fail_row(k)
    if not r:
        db.execute("INSERT INTO auth_fail(k,count,first,locked_until,strikes) VALUES(?,?,?,0,0)", (k, 1, now))
        return
    count = (r["count"] or 0) + 1
    locked, strikes = r["locked_until"] or 0, r["strikes"] or 0
    if count >= limit:
        strikes += 1
        locked = now + min(15 * 60 * (2 ** (strikes - 1)), 24 * 3600)     # 15 min, 30, 60 ... up to a day
        count = 0
    db.execute("UPDATE auth_fail SET count=?, first=COALESCE(first,?), locked_until=?, strikes=? WHERE k=?",
               (count, now, locked, strikes, k))


def clear_fail(k, keep_strikes=False):
    if keep_strikes:
        db.execute("UPDATE auth_fail SET count=0, locked_until=0 WHERE k=?", (k,))
    else:
        db.execute("DELETE FROM auth_fail WHERE k=?", (k,))


def _ukey(name):
    return "u:" + (name or "").strip().lower()


def _ikey(ip):
    return "ip:" + (ip or "?")


def check_not_locked(username, ip):
    for k, what in ((_ikey(ip), "this address"), (_ukey(username), "this account")):
        s = locked_for(k)
        if s:
            raise AuthError(f"Too many failed attempts from {what}. Try again in {max(1, s // 60)} minute(s).",
                            "locked", 429)


def fail(username, ip, why):
    record_fail(_ukey(username), USER_FAILS)
    record_fail(_ikey(ip), IP_FAILS)
    db.audit(None, "login_failed", f"{username!r} from {ip}: {why}", ok=False, user=username or "?")


# ------------------------------------------------------------------ tickets (between password and 2FA)
def _h(token):
    return hashlib.sha256(token.encode()).hexdigest()


def new_ticket(uid, purpose, data=None):
    t = secrets.token_urlsafe(32)
    db.execute("DELETE FROM auth_tickets WHERE expires < ?", (time.time(),))
    db.execute("INSERT INTO auth_tickets(ticket_hash,user_id,purpose,data,expires) VALUES(?,?,?,?,?)",
               (_h(t), uid, purpose, json.dumps(data or {}), time.time() + TICKET_S))
    return t


def use_ticket(t, purpose):
    r = db.q("SELECT * FROM auth_tickets WHERE ticket_hash=?", (_h(t or ""),), one=True)
    if not r or r["purpose"] != purpose or r["expires"] < time.time():
        raise AuthError("That sign-in step expired - start again.", "expired", 401)
    if r["tries"] >= 5:
        db.execute("DELETE FROM auth_tickets WHERE ticket_hash=?", (r["ticket_hash"],))
        raise AuthError("Too many wrong codes - start again.", "expired", 401)
    db.execute("UPDATE auth_tickets SET tries=tries+1 WHERE ticket_hash=?", (r["ticket_hash"],))
    r["data"] = json.loads(r["data"] or "{}")
    return r


def drop_ticket(t):
    db.execute("DELETE FROM auth_tickets WHERE ticket_hash=?", (_h(t or ""),))


# ------------------------------------------------------------------ sign-in flow
def login_password(username, password, ip):
    """Step 1. -> {"next": "totp"|"enrol"|"change", "ticket": ...}"""
    check_not_locked(username, ip)
    u = user_by_name(username)
    ok, rehash = verify_pw(password or "", u["pw_hash"] if u else None)
    if not u or not ok:
        fail(username, ip, "wrong username or password")
        time.sleep(0.4)
        raise AuthError("Wrong username or password.", "bad_login", 401)
    if u["disabled"]:
        fail(username, ip, "account disabled")
        raise AuthError("Wrong username or password.", "bad_login", 401)
    if rehash:
        db.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_pw(password), u["id"]))
    if u["must_change"] or password_problem(password, u["username"]):
        return {"next": "change", "ticket": new_ticket(u["id"], "change"),
                "reason": "must_change" if u["must_change"] else "weak"}
    if not u["totp_on"]:
        return enrol_start(u)
    return {"next": "totp", "ticket": new_ticket(u["id"], "totp")}


def change_on_login(ticket, new_password, ip):
    r = use_ticket(ticket, "change")
    u = user_by_id(r["user_id"])
    p = password_problem(new_password or "", u["username"])
    if p:
        raise AuthError(p, "weak", 400)
    ok, _ = verify_pw(new_password, u["pw_hash"])
    if ok:
        raise AuthError("Choose a different password from the old one.", "weak", 400)
    db.execute("UPDATE users SET pw_hash=?, must_change=0, pw_changed=? WHERE id=?",
               (hash_pw(new_password), time.time(), u["id"]))
    drop_ticket(ticket)
    db.audit(None, "password_changed", f"{u['username']} at sign-in", user=u["username"])
    u = user_by_id(u["id"])
    if not u["totp_on"]:
        return enrol_start(u)
    return {"next": "totp", "ticket": new_ticket(u["id"], "totp")}


def enrol_start(u):
    secret = new_totp_secret()
    uri = otpauth_uri(secret, u["username"])
    return {"next": "enrol", "ticket": new_ticket(u["id"], "enrol", {"secret": encrypt(secret)}),
            "secret": secret, "uri": uri, "qr": qr_svg(uri)}


def enrol_finish(ticket, code, ip):
    r = use_ticket(ticket, "enrol")
    u = user_by_id(r["user_id"])
    secret = decrypt(r["data"]["secret"])
    c = totp_check(secret, code)
    if c is None:
        fail(u["username"], ip, "wrong code while setting up 2FA")
        raise AuthError("That code didn't match. Check the phone's clock and try the newest code.", "bad_code", 401)
    codes, hashes = new_recovery_codes()
    db.execute("UPDATE users SET totp_enc=?, totp_on=1, totp_last=?, recovery=? WHERE id=?",
               (encrypt(secret), c, json.dumps(hashes), u["id"]))
    drop_ticket(ticket)
    db.audit(None, "2fa_enrolled", u["username"], user=u["username"])
    return u, codes


def login_totp(ticket, code, ip):
    r = use_ticket(ticket, "totp")
    u = user_by_id(r["user_id"])
    check_not_locked(u["username"], ip)
    code = (code or "").strip()
    if "-" in code or any(ch.isalpha() for ch in code):            # recovery code
        hashes = json.loads(u["recovery"] or "[]")
        h = _rc_hash(code)
        if h not in hashes:
            fail(u["username"], ip, "wrong recovery code")
            raise AuthError("That recovery code isn't valid (each works once).", "bad_code", 401)
        hashes.remove(h)
        db.execute("UPDATE users SET recovery=? WHERE id=?", (json.dumps(hashes), u["id"]))
        db.audit(None, "recovery_code_used", f"{u['username']} ({len(hashes)} left)", user=u["username"])
    else:
        c = totp_check(decrypt(u["totp_enc"]), code, u["totp_last"])
        if c is None:
            fail(u["username"], ip, "wrong 2FA code")
            raise AuthError("Wrong code. Use the newest 6-digit code from your authenticator app.", "bad_code", 401)
        db.execute("UPDATE users SET totp_last=? WHERE id=?", (c, u["id"]))
    drop_ticket(ticket)
    return u


def finish_login(u, ip, agent):
    clear_fail(_ukey(u["username"]))
    clear_fail(_ikey(ip), keep_strikes=True)
    db.execute("UPDATE users SET last_login=?, last_ip=? WHERE id=?", (time.time(), ip, u["id"]))
    tok = secrets.token_urlsafe(32)
    now = time.time()
    db.execute("DELETE FROM user_sessions WHERE expires < ? OR last_seen < ?", (now, now - idle_s()))
    db.execute("INSERT INTO user_sessions(token_hash,user_id,created,last_seen,expires,sudo_until,ip,agent) "
               "VALUES(?,?,?,?,?,?,?,?)", (_h(tok), u["id"], now, now, now + absolute_s(), now + SUDO_S, ip,
                                           (agent or "")[:200]))
    db.audit(None, "login", f"{u['username']} from {ip}", user=u["username"])
    return tok


# ------------------------------------------------------------------ sessions
def session_for(token, touch=True):
    if not token:
        return None
    th = _h(token)
    s = db.q("SELECT * FROM user_sessions WHERE token_hash=?", (th,), one=True)
    now = time.time()
    if not s:
        return None
    if s["expires"] < now or s["last_seen"] < now - idle_s():
        db.execute("DELETE FROM user_sessions WHERE token_hash=?", (th,))
        return None
    u = user_by_id(s["user_id"])
    if not u or u["disabled"]:
        db.execute("DELETE FROM user_sessions WHERE token_hash=?", (th,))
        return None
    if touch and now - s["last_seen"] > 30:
        db.execute("UPDATE user_sessions SET last_seen=? WHERE token_hash=?", (now, th))
    s["user"] = u
    return s


def end_session(token):
    db.execute("DELETE FROM user_sessions WHERE token_hash=?", (_h(token or ""),))


def end_user_sessions(uid, keep_token=None):
    if keep_token:
        db.execute("DELETE FROM user_sessions WHERE user_id=? AND token_hash<>?", (uid, _h(keep_token)))
    else:
        db.execute("DELETE FROM user_sessions WHERE user_id=?", (uid,))


def list_sessions(uid, current_token=None):
    cur = _h(current_token or "")
    return [{"id": s["token_hash"][:16], "created": s["created"], "last_seen": s["last_seen"], "ip": s["ip"],
             "agent": s["agent"], "current": s["token_hash"] == cur}
            for s in db.q("SELECT * FROM user_sessions WHERE user_id=? ORDER BY last_seen DESC", (uid,))]


def revoke_session(uid, short_id):
    for s in db.q("SELECT token_hash FROM user_sessions WHERE user_id=?", (uid,)):
        if s["token_hash"].startswith(short_id) and len(short_id) >= 12:
            db.execute("DELETE FROM user_sessions WHERE token_hash=?", (s["token_hash"],))
            return True
    return False


def sudo(session, password, code, ip):
    u = session["user"]
    check_not_locked(u["username"], ip)
    ok, _ = verify_pw(password or "", u["pw_hash"])
    c = totp_check(decrypt(u["totp_enc"]), code or "", u["totp_last"]) if ok and u["totp_on"] else None
    if not ok or c is None:
        fail(u["username"], ip, "re-authentication failed")
        raise AuthError("Password or code wrong.", "bad_login", 401)
    db.execute("UPDATE users SET totp_last=? WHERE id=?", (c, u["id"]))
    db.execute("UPDATE user_sessions SET sudo_until=? WHERE token_hash=?", (time.time() + SUDO_S, session["token_hash"]))
    db.audit(None, "reauth", u["username"], user=u["username"])
