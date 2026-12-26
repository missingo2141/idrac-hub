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
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "iDRAC Hub")])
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


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int)
    ap.add_argument("--http-only", action="store_true")
    ap.add_argument("--log", help="append output to this file (used by the Windows service)")
    ap.add_argument("--reset-password", action="store_true",
                    help="forget the Hub password and sign everyone out; servers and their logins are kept")
    a = ap.parse_args()
    if a.reset_password:
        import sqlite3
        data = os.environ.get("IDRAC_HUB_DATA", os.path.join(HERE, "data"))
        con = sqlite3.connect(os.path.join(data, "idrac_hub.db"))
        con.execute("DELETE FROM settings WHERE key='admin_hash'")
        con.execute("DELETE FROM sessions")
        con.commit()
        print("Hub password cleared. Open the Hub in your browser now and set a new one.")
        return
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
