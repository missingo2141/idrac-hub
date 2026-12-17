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


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int)
    ap.add_argument("--http-only", action="store_true")
    ap.add_argument("--log", help="append output to this file (used by the Windows service)")
    a = ap.parse_args()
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
    import uvicorn
    host = os.environ.get("HOST", "0.0.0.0")
    if os.environ.get("HTTP_ONLY") == "1":
        port = int(os.environ.get("PORT", "8080"))
        print(f"iDRAC Hub on http://{host}:{port}")
        uvicorn.run("app.main:app", host=host, port=port, proxy_headers=True,
                    access_log=not os.environ.get("IDRAC_HUB_LOG"))
        return
    port = int(os.environ.get("PORT", "9443"))
    crt, key = os.path.join(DATA, "tls.crt"), os.path.join(DATA, "tls.key")
    ensure_cert(crt, key)
    print(f"iDRAC Hub on https://{socket.gethostname()}:{port}")
    uvicorn.run("app.main:app", host=host, port=port, ssl_certfile=crt, ssl_keyfile=key,
                access_log=not os.environ.get("IDRAC_HUB_LOG"))


if __name__ == "__main__":
    main()
