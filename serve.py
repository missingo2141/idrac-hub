"""Cross-platform launcher (Windows or Linux, no Docker needed).

python serve.py               -> HTTPS on 0.0.0.0:9443 with a self-signed cert in data/
python serve.py --port 9443 --log data/hub.log
Env vars: PORT, HOST, HTTP_ONLY=1, IDRAC_HUB_DATA (default ./data)
"""
import datetime
import ipaddress
import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
os.chdir(HERE)
sys.path.insert(0, HERE)
DATA = os.environ.setdefault("IDRAC_HUB_DATA", os.path.join(HERE, "data"))
os.makedirs(DATA, exist_ok=True)


def ensure_cert(crt, key):
    if os.path.exists(crt) and os.path.exists(key):
        return
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    host = socket.gethostname()
    ips = {"127.0.0.1"}
    try:
        ips |= {a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)}
    except Exception:
        pass
    names = [x509.DNSName(host), x509.DNSName("localhost")] + \
            [x509.IPAddress(ipaddress.ip_address(i)) for i in sorted(ips)]
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BMC Hub")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(k, hashes.SHA256()))
    with open(key, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption()))
    with open(crt, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"Generated self-signed certificate in {DATA}")


def other_hubs():
    """Other running copies of this hub (same install folder), excluding our own parent/children
    (on Windows a venv's python.exe is a launcher that starts the real interpreter as a child)."""
    try:
        import psutil
    except ImportError:
        return []
    me = psutil.Process()
    family = {me.pid} | {p.pid for p in me.parents()} | {c.pid for c in me.children(recursive=True)}
    here = os.path.normcase(os.path.abspath(os.path.join(HERE, "serve.py")))
    found = []
    for p in psutil.process_iter(["pid", "cmdline", "create_time"]):
        try:
            if p.info["pid"] in family or not p.info["cmdline"]:
                continue
            if any(os.path.normcase(os.path.abspath(a)) == here for a in p.info["cmdline"] if a.endswith("serve.py")):
                found.append(p)
        except Exception:
            continue
    return found


def stop_other_hubs():
    """Only one hub may run: two copies sharing the port split requests between them at random."""
    old = other_hubs()
    for p in old:
        try:
            print(f"Stopping another running copy of the hub (PID {p.pid})", flush=True)
            p.kill()
        except Exception as e:
            print(f"  couldn't stop PID {p.pid}: {e}", flush=True)
    if old:
        import time
        time.sleep(2)


def exclusive_socket(host, port):
    """Bind the port so nothing else can share it (Windows lets a second SO_REUSEADDR socket in)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name == "nt":
        sock.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", -5), 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(2048)
    sock.set_inheritable(True)
    return sock


def admin_cli(a):
    """Recovery tools for whoever can run commands on the Hub's own computer."""
    import getpass
    sys.path.insert(0, HERE)
    from app import auth, crypto, db
    auth.migrate_legacy()
    if a.export_key:
        print("Keep this somewhere safe and offline. With the database it decrypts every saved BMC password.")
        print(crypto.export_key())
        return
    if a.clear_allowlist:
        db.set_setting("sec:allow", "[]")
        db.audit(None, "security", "IP allowlist cleared from the command line", user="console")
        print("IP allowlist removed - every address can reach the sign-in page again.")
        return
    users = db.q("SELECT username, role, disabled, totp_on FROM users ORDER BY username")
    if a.list_users:
        for u in users:
            print(f"{u['username']:<24} {u['role']:<9} {'2FA on' if u['totp_on'] else '2FA not set up'}"
                  f"{'  (disabled)' if u['disabled'] else ''}")
        return print("(no accounts yet - open the Hub to create the first admin)") if not users else None
    if a.unlock:
        db.execute("DELETE FROM auth_fail WHERE k=? OR k LIKE 'ip:%'", ("u:" + a.unlock.strip().lower(),))
        db.audit(None, "security", f"unlocked {a.unlock} from the command line", user="console")
        print(f"Cleared lockouts for {a.unlock} and all addresses.")
        return
    if not users:
        print("No accounts yet - open the Hub in a browser to create the first admin.")
        return
    name = input(f"Account to reset [{users[0]['username']}]: ").strip() or users[0]["username"]
    u = auth.user_by_name(name)
    if not u:
        print("No such account.")
        return 1
    while True:
        pw = getpass.getpass("New password (12+ characters, hidden): ")
        prob = auth.password_problem(pw, u["username"])
        if prob:
            print(prob)
            continue
        if getpass.getpass("Again: ") != pw:
            print("They didn't match.")
            continue
        break
    db.execute("UPDATE users SET pw_hash=?, must_change=0, totp_on=0, totp_enc='', recovery='[]', disabled=0, "
               "pw_changed=? WHERE id=?", (auth.hash_pw(pw), __import__("time").time(), u["id"]))
    auth.end_user_sessions(u["id"])
    db.execute("DELETE FROM auth_fail WHERE k=?", ("u:" + u["username"].lower(),))
    db.audit(None, "user_reset", f"{u['username']}: password reset from the command line", user="console")
    print(f"Done. Sign in as {u['username']} with the new password; you'll be asked to set up 2FA again.")


def lock_down_data_folder():
    """Windows: limit the data folder (database, key, logs) to SYSTEM and Administrators - carefully.
    Grants first, then removes inherited access from the folder only, then checks the Hub can still read and
    write its own files. If anything fails, the folder's normal permissions are put back."""
    if os.name != "nt" or os.environ.get("IDRAC_HUB_NO_ACL"):
        return
    import subprocess
    data = os.environ.get("IDRAC_HUB_DATA", os.path.join(HERE, "data"))
    os.makedirs(data, exist_ok=True)
    marker = os.path.join(data, ".acl-ok")
    if os.path.exists(marker):
        return

    def icacls(*args):
        return subprocess.run(["icacls", data, *args], capture_output=True, timeout=120,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode == 0

    def can_use():
        try:
            probe = os.path.join(data, ".acl-test")
            with open(probe, "w") as f:
                f.write("ok")
            os.remove(probe)
            db = os.path.join(data, "idrac_hub.db")
            if os.path.exists(db):
                with open(db, "rb+") as f:
                    f.read(16)
            return True
        except OSError:
            return False
    try:
        ok = (icacls("/grant", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/T", "/C", "/Q")
              and icacls("/inheritance:r", "/Q") and can_use())
        if ok:
            with open(marker, "w") as f:
                f.write("data folder limited to SYSTEM and Administrators\n")
            print("Data folder limited to SYSTEM and Administrators.", flush=True)
            return
    except Exception as e:
        print(f"Couldn't restrict the data folder: {e}", flush=True)
    icacls("/reset", "/T", "/C", "/Q")       # never leave the Hub unable to read its own files
    print("Couldn't safely restrict the data folder's permissions - left them as they were.", flush=True)


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int)
    ap.add_argument("--http-only", action="store_true")
    ap.add_argument("--log", help="append output to this file (used by the Windows service)")
    ap.add_argument("--reset-password", action="store_true",
                    help="set a new password for an account (asks which); also clears its 2FA and signs it out")
    ap.add_argument("--list-users", action="store_true", help="list accounts")
    ap.add_argument("--unlock", metavar="USER", help="clear failed-sign-in lockouts for an account (and all addresses)")
    ap.add_argument("--clear-allowlist", action="store_true", help="remove the IP allowlist (if it locked you out)")
    ap.add_argument("--export-key", action="store_true", help="print the encryption key, for backup")
    a = ap.parse_args()
    if a.reset_password or a.list_users or a.unlock or a.clear_allowlist or a.export_key:
        return admin_cli(a)
    if a.port:
        os.environ["PORT"] = str(a.port)
    if a.http_only:
        os.environ["HTTP_ONLY"] = "1"
    if a.log:
        os.environ["IDRAC_HUB_LOG"] = os.path.abspath(a.log)
        if os.path.exists(a.log) and os.path.getsize(a.log) > 5_000_000:
            os.replace(a.log, a.log + ".old")
        f = open(a.log, "a", buffering=1, encoding="utf-8")
        sys.stdout = sys.stderr = f
    import time
    import logging
    import uvicorn
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)   # old iDRACs' SSH quirks are handled; don't spam the log
    stop_other_hubs()
    lock_down_data_folder()
    os.environ["IDRAC_HUB_STARTED"] = str(time.time())
    host = os.environ.get("HOST", "0.0.0.0")
    if os.environ.get("HTTP_ONLY") == "1":
        port = int(os.environ.get("PORT", "8080"))
        print(f"iDRAC Hub on http://{host}:{port} (PID {os.getpid()})")
        cfg = uvicorn.Config("app.main:app", proxy_headers=True, access_log=not os.environ.get("IDRAC_HUB_LOG"))
        uvicorn.Server(cfg).run(sockets=[exclusive_socket(host, port)])
        return
    port = int(os.environ.get("PORT", "9443"))
    crt, key = os.path.join(DATA, "tls.crt"), os.path.join(DATA, "tls.key")
    ensure_cert(crt, key)
    print(f"iDRAC Hub on https://{socket.gethostname()}:{port} (PID {os.getpid()})")
    cfg = uvicorn.Config("app.main:app", ssl_certfile=crt, ssl_keyfile=key,
                         access_log=not os.environ.get("IDRAC_HUB_LOG"))
    uvicorn.Server(cfg).run(sockets=[exclusive_socket(host, port)])


if __name__ == "__main__":
    main()
