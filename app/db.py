"""SQLite storage. Secrets are stored encrypted (see crypto.py)."""
import contextvars
import os
import sqlite3
import threading
import time

DATA_DIR = os.environ.get("IDRAC_HUB_DATA", os.path.join(os.path.dirname(__file__), "..", "data"))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "idrac_hub.db")

_lock = threading.RLock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.row_factory = sqlite3.Row

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    username TEXT NOT NULL,
    password_enc TEXT NOT NULL,
    group_name TEXT DEFAULT '',
    notes TEXT DEFAULT '',
    ssh_port INTEGER NOT NULL DEFAULT 22,
    vnc_port INTEGER NOT NULL DEFAULT 5901,
    vnc_password_enc TEXT DEFAULT '',
    fan_policy TEXT DEFAULT '',
    created REAL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, expires REAL);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started REAL, finished REAL, user TEXT, targets TEXT, profile TEXT, status TEXT,
    summary TEXT, results TEXT, notes TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, server_id INTEGER, action TEXT, detail TEXT, ok INTEGER
);
"""

# who is making the current request - set by the auth layer, read by audit()
current_user = contextvars.ContextVar("current_user", default=None)   # username
current_ip = contextvars.ContextVar("current_ip", default=None)

with _lock:
    _conn.executescript(SCHEMA)
    _conn.execute("PRAGMA journal_mode=WAL")
    _conn.execute("PRAGMA secure_delete=ON")       # deleted secrets are overwritten, not left in free pages
    scols = {r[1] for r in _conn.execute("PRAGMA table_info(servers)")}
    for c, decl in (("vendor", "TEXT DEFAULT ''"), ("protocol", "TEXT DEFAULT 'auto'"), ("ipmi_port", "INTEGER DEFAULT 623"),
                    ("kind", "TEXT DEFAULT 'bmc'"), ("settings", "TEXT DEFAULT '{}'"), ("secrets_enc", "TEXT DEFAULT ''")):
        if c not in scols:
            _conn.execute(f"ALTER TABLE servers ADD COLUMN {c} {decl}")
    cols = {r[1] for r in _conn.execute("PRAGMA table_info(audit)")}
    for c in ("user", "ip"):
        if c not in cols:
            _conn.execute(f"ALTER TABLE audit ADD COLUMN {c} TEXT")
    _conn.commit()


def executescript(sql):
    with _lock:
        _conn.executescript(sql)
        _conn.commit()


def q(sql, args=(), one=False):
    with _lock:
        cur = _conn.execute(sql, args)
        rows = cur.fetchall()
        _conn.commit()
        if one:
            return dict(rows[0]) if rows else None
        return [dict(r) for r in rows]


def execute(sql, args=()):
    with _lock:
        cur = _conn.execute(sql, args)
        _conn.commit()
        return cur.lastrowid


def get_setting(key, default=None):
    row = q("SELECT value FROM settings WHERE key=?", (key,), one=True)
    return row["value"] if row else default


def set_setting(key, value):
    execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)))


def audit(server_id, action, detail="", ok=True, user=None):
    execute("INSERT INTO audit(ts,server_id,action,detail,ok,user,ip) VALUES(?,?,?,?,?,?,?)",
            (time.time(), server_id, action, str(detail)[:2000], 1 if ok else 0,
             user or current_user.get() or "system", current_ip.get()))
    execute("DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT 20000)")
