"""Unauthenticated, read-only protocol probes the scanner uses to describe a device from the outside.

Nothing here logs in or changes anything: banners, TLS certificates, the SMB/NTLM handshake (which
Windows answers with its name, domain and build before any login), SNMP read with a community string,
mDNS / UPnP announcements, and IPMI's "Get Channel Authentication Capabilities".
"""
import asyncio
import datetime
import re
import socket
import struct

from .net import SSL_CTX

# --------------------------------------------------------------------------- port profiles
SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 69: "TFTP", 80: "HTTP",
    81: "HTTP", 88: "Kerberos", 102: "S7 PLC", 110: "POP3", 111: "RPC", 119: "NNTP", 123: "NTP", 135: "MS-RPC",
    137: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 179: "BGP", 389: "LDAP", 427: "SLP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 502: "Modbus", 512: "rexec", 513: "rlogin", 514: "rsh", 515: "LPD", 548: "AFP",
    554: "RTSP", 587: "SMTP-sub", 593: "RPC-HTTP", 623: "IPMI", 631: "IPP", 636: "LDAPS", 664: "ASF-RMCP",
    873: "rsync", 902: "VMware", 903: "VMware-console", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1194: "OpenVPN", 1433: "MSSQL", 1434: "MSSQL-mon", 1521: "Oracle", 1701: "L2TP", 1723: "PPTP", 1883: "MQTT",
    1900: "UPnP", 2049: "NFS", 2082: "cPanel", 2083: "cPanel-TLS", 2181: "ZooKeeper", 2375: "Docker",
    2376: "Docker-TLS", 2379: "etcd", 3000: "Grafana/dev", 3128: "Squid", 3260: "iSCSI", 3268: "LDAP-GC",
    3306: "MySQL", 3389: "RDP", 3478: "STUN", 3689: "DAAP", 4000: "dev", 4369: "Erlang", 4443: "HTTPS-alt",
    4500: "IPsec-NAT", 4786: "Cisco Smart Install", 5000: "UPnP/Synology", 5001: "Synology-TLS", 5060: "SIP",
    5061: "SIP-TLS", 5222: "XMPP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5555: "ADB", 5601: "Kibana",
    5672: "AMQP", 5683: "CoAP", 5900: "VNC", 5901: "VNC", 5938: "TeamViewer", 5985: "WinRM", 5986: "WinRM-TLS",
    6000: "X11", 6379: "Redis", 6443: "Kubernetes", 6667: "IRC", 7000: "AirPlay", 7070: "RTSP-alt", 7443: "HTTPS-alt",
    7547: "TR-069", 8000: "HTTP-alt", 8006: "Proxmox", 8008: "HTTP-alt", 8009: "AJP", 8080: "HTTP-proxy",
    8081: "HTTP-alt", 8086: "InfluxDB", 8088: "HTTP-alt", 8096: "Jellyfin", 8123: "Home Assistant", 8181: "HTTP-alt",
    8200: "Vault", 8291: "MikroTik Winbox", 8333: "Bitcoin", 8443: "HTTPS-alt", 8500: "Consul", 8728: "MikroTik API",
    8834: "Nessus", 8843: "UniFi-TLS", 8880: "UniFi-HTTP", 8883: "MQTT-TLS", 8888: "HTTP-alt", 9000: "Portainer/HTTP",
    9001: "HTTP-alt", 9042: "Cassandra", 9090: "Cockpit/Prometheus", 9091: "Transmission", 9100: "Printer (JetDirect)",
    9200: "Elasticsearch", 9443: "HTTPS-alt", 9999: "HTTP-alt", 10000: "Webmin", 10001: "UniFi discovery",
    10443: "HTTPS-alt", 11211: "Memcached", 16992: "Intel AMT", 16993: "Intel AMT (TLS)", 16994: "AMT redirection",
    16995: "AMT redirection (TLS)", 17988: "iLO virtual media", 17990: "iLO console", 20000: "DNP3",
    27017: "MongoDB", 32400: "Plex", 37777: "Dahua DVR", 47808: "BACnet", 49152: "UPnP", 50000: "SAP",
    51413: "BitTorrent", 62078: "iPhone sync",
}
QUICK = [21, 22, 23, 53, 80, 139, 443, 445, 554, 623, 631, 3389, 5900, 5901, 8006, 8080, 8096, 8443, 8883, 9100, 990, 1883,
         16992, 16993, 32400]
STANDARD = sorted(set(QUICK) | {25, 81, 88, 110, 111, 135, 143, 161, 389, 427, 465, 502, 515, 548, 587, 636, 873, 902,
                                993, 995, 1080, 1194, 1433, 1521, 1723, 2049, 2375, 2376, 3000, 3128, 3260, 3306, 3478,
                                4443, 4786, 5000, 5001, 5060, 5222, 5432, 5555, 5601, 5672, 5938, 5985, 5986, 6379, 6443,
                                7443, 7547, 8000, 8008, 8009, 8081, 8086, 8088, 8123, 8181, 8200, 8291, 8443, 8500,
                                8728, 8834, 8843, 8880, 8888, 9000, 9090, 9091, 9200, 9443, 10000, 10443, 11211,
                                16994, 16995, 17988, 17990, 27017, 37777, 47808, 49152, 62078})
DEEP = sorted(set(SERVICES) | set(range(1, 1025)) & {7, 9, 13, 17, 19, 37, 43, 79, 109, 113, 135, 389, 427, 444,
                                                    464, 497, 500, 513, 514, 543, 544, 548, 563, 593, 631, 691, 749,
                                                    808, 843, 873, 990, 1000, 1024}
              | {1025, 1026, 1027, 1110, 1755, 1900, 2000, 2001, 2121, 2717, 3001, 3005, 3052, 3260, 3690, 3986,
                 4001, 4045, 4899, 5009, 5050, 5051, 5101, 5190, 5357, 5631, 5666, 5800, 5802, 6001, 6002, 6646,
                 7001, 7002, 7004, 7100, 7777, 8010, 8031, 8082, 8083, 8084, 8085, 8087, 8089, 8090, 8099, 8180,
                 8222, 8300, 8800, 8899, 9080, 9081, 9418, 9500, 9502, 9503, 9535, 9575, 9593, 9594, 9595, 9618,
                 9666, 9876, 9877, 9878, 9898, 9900, 9917, 9929, 9943, 9944, 9968, 9998, 10012, 10024, 10025,
                 10082, 10180, 10215, 10243, 10566, 10616, 10617, 10621, 10626, 10628, 10629, 10778, 11110, 11111,
                 11967, 12000, 12174, 12265, 12345, 13456, 13722, 13782, 13783, 14000, 14238, 14441, 14442, 15000,
                 15002, 15003, 15004, 15660, 15742, 16000, 16001, 16012, 16016, 16018, 16080, 16113, 16992, 16993,
                 17877, 18040, 18101, 18988, 19101, 19283, 19315, 19350, 19780, 19801, 19842, 20005, 20031, 20221,
                 20222, 20828, 21571, 22939, 23502, 24444, 24800, 25734, 25735, 26214, 27000, 27352, 27353, 27355,
                 27356, 27715, 28201, 30000, 30718, 30951, 31038, 31337, 32768, 32769, 32770, 32771, 32772, 32773,
                 32774, 32775, 32776, 32777, 32778, 32779, 32780, 32781, 32782, 32783, 32784, 32785, 33354, 33899,
                 34571, 34572, 34573, 35500, 38292, 40193, 40911, 41511, 42510, 44176, 44442, 44443, 44501, 45100,
                 48080, 49153, 49154, 49155, 49156, 49157, 49158, 49159, 49160, 49161, 49163, 49165, 49167, 49175,
                 49176, 49400, 49999, 50001, 50002, 50003, 50006, 50300, 50389, 50500, 50636, 50800, 51103, 51493,
                 52673, 52822, 52848, 52869, 54045, 54328, 55055, 55056, 55555, 55600, 56737, 56738, 57294, 57797,
                 58080, 60020, 60443, 61532, 61900, 62078, 63331, 64623, 64680, 65000, 65129, 65389})
PROFILES = {"quick": QUICK, "standard": STANDARD, "deep": DEEP}


def service(port):
    return SERVICES.get(port, "")


# --------------------------------------------------------------------------- banners
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 587, 1883, 3306, 5900, 5901, 6379}


async def banner(ip, port, timeout=2.5):
    """First line a service sends on connect (SSH version, FTP/SMTP greeting, VNC version, MySQL...)."""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        try:
            if port == 6379:
                w.write(b"INFO server\r\n")
                await w.drain()
            data = await asyncio.wait_for(r.read(512), timeout)
        finally:
            w.close()
        if port == 3306 and len(data) > 5:                         # MySQL handshake: version string after header
            v = data[5:].split(b"\x00", 1)[0].decode("ascii", "replace")
            return f"MySQL {v}"
        if port == 23:
            data = bytes(b for b in data if b < 0xF0)              # strip telnet negotiation
        txt = data.decode("utf-8", "replace")
        txt = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", txt).strip()
        if port == 6379:
            m = re.search(r"redis_version:(\S+)", txt)
            return f"Redis {m.group(1)}" if m else txt.splitlines()[0][:120] if txt else None
        return txt.splitlines()[0][:160] if txt else None
    except Exception:
        return None


# --------------------------------------------------------------------------- TLS certificates
async def tls_info(ip, port, timeout=4):
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=SSL_CTX, server_hostname=None), timeout)
        so = w.get_extra_info("ssl_object")
        der = so.getpeercert(binary_form=True)
        ver, cipher = so.version(), (so.cipher() or [None])[0]
        w.close()
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import ExtensionOID, NameOID
        c = x509.load_der_x509_certificate(der)

        def attr(name, oid):
            v = name.get_attributes_for_oid(oid)
            return v[0].value if v else None
        try:
            san = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            sans = [str(x) for x in san.get_values_for_type(x509.DNSName)] + \
                   [str(x) for x in san.get_values_for_type(x509.IPAddress)]
        except Exception:
            sans = []
        pk = c.public_key()
        key = (f"RSA {pk.key_size}" if isinstance(pk, rsa.RSAPublicKey) else
               f"EC {pk.curve.name}" if isinstance(pk, ec.EllipticCurvePublicKey) else type(pk).__name__)
        try:
            nb, na = c.not_valid_before_utc, c.not_valid_after_utc
        except AttributeError:
            nb, na = c.not_valid_before.replace(tzinfo=datetime.timezone.utc), c.not_valid_after.replace(tzinfo=datetime.timezone.utc)
        now = datetime.datetime.now(datetime.timezone.utc)
        return {"cn": attr(c.subject, NameOID.COMMON_NAME), "org": attr(c.subject, NameOID.ORGANIZATION_NAME),
                "ou": attr(c.subject, NameOID.ORGANIZATIONAL_UNIT_NAME),
                "issuer": attr(c.issuer, NameOID.COMMON_NAME) or attr(c.issuer, NameOID.ORGANIZATION_NAME),
                "self_signed": c.issuer == c.subject, "sans": sans[:12],
                "not_before": nb.date().isoformat(), "not_after": na.date().isoformat(),
                "days_left": (na - now).days, "expired": na < now, "key": key,
                "sig": getattr(c.signature_hash_algorithm, "name", None), "tls": ver, "cipher": cipher,
                "serial": format(c.serial_number, "x")[:40]}
    except Exception:
        return None


# --------------------------------------------------------------------------- SMB2 / NTLM (Windows name, domain, build)
def _smb2_header(cmd, msg_id):
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ16s", 64, 0, 0, cmd, 1, 0, 0, msg_id, 0xfeff, 0, 0, b"\x00" * 16))


def _netbios(payload):
    return struct.pack(">I", len(payload)) + payload


def _ntlm_negotiate():
    flags = 0xe2088297
    return b"NTLMSSP\x00" + struct.pack("<II", 1, flags) + b"\x00" * 16 + bytes([6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f])


def _spnego(ntlm):
    """Wrap an NTLM NEGOTIATE in a minimal SPNEGO NegTokenInit."""
    def der(tag, body):
        n = len(body)
        ln = bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 0xff]))
        return bytes([tag]) + ln + body
    mech = der(0x30, der(0x06, bytes.fromhex("2b0601040182370202 0a".replace(" ", ""))))
    inner = der(0x30, der(0xa0, mech) + der(0xa2, der(0x04, ntlm)))
    return der(0x60, der(0x06, bytes.fromhex("2b0601050502")) + der(0xa0, inner))


async def smb_info(ip, timeout=4):
    """SMB2 negotiate + session setup (NTLM NEGOTIATE only). The server's CHALLENGE carries its NetBIOS/DNS
    names, domain and Windows build - before any credentials are sent."""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, 445), timeout)
    except Exception:
        return None
    try:
        dialects = [0x0202, 0x0210, 0x0300, 0x0302]
        neg = struct.pack("<HHHHI16sIHH", 36, len(dialects), 1, 0, 0x7f, b"hubscanner123456", 0, 0, 0) + \
            b"".join(struct.pack("<H", d) for d in dialects)
        w.write(_netbios(_smb2_header(0, 0) + neg))
        await w.drain()
        resp = await _read_nb(r, timeout)
        if not resp or resp[:4] != b"\xfeSMB":
            return {"smb": "SMB1 only" if resp and resp[:4] == b"\xffSMB" else None}
        dialect = struct.unpack("<H", resp[64 + 4:64 + 6])[0]
        sec_mode = struct.unpack("<H", resp[64 + 2:64 + 4])[0]
        token = _spnego(_ntlm_negotiate())
        ss = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(token), 0) + token
        w.write(_netbios(_smb2_header(1, 1) + ss))
        await w.drain()
        resp2 = await _read_nb(r, timeout)
        out = {"smb": {0x0202: "SMB 2.0.2", 0x0210: "SMB 2.1", 0x0300: "SMB 3.0", 0x0302: "SMB 3.0.2",
                       0x0311: "SMB 3.1.1"}.get(dialect, f"SMB 0x{dialect:x}"),
               "signing_required": bool(sec_mode & 0x02)}
        i = (resp2 or b"").find(b"NTLMSSP\x00\x02\x00\x00\x00")
        if i < 0:
            return out
        ch = resp2[i:]
        tlen, _, toff = struct.unpack("<HHI", ch[40:48])
        info = ch[toff:toff + tlen]
        names = {1: "netbios_name", 2: "netbios_domain", 3: "dns_name", 4: "dns_domain", 5: "dns_forest"}
        p = 0
        while p + 4 <= len(info):
            av, ln = struct.unpack("<HH", info[p:p + 4])
            if av == 0:
                break
            if av in names:
                out[names[av]] = info[p + 4:p + 4 + ln].decode("utf-16-le", "replace")
            p += 4 + ln
        if len(ch) >= 56 and toff >= 56:
            maj, mnr, build = ch[48], ch[49], struct.unpack("<H", ch[50:52])[0]
            out["os_build"] = f"{maj}.{mnr}.{build}"
            out["os"] = _windows_name(maj, mnr, build)
        return out
    except Exception:
        return None
    finally:
        w.close()


async def _read_nb(r, timeout):
    hdr = await asyncio.wait_for(r.readexactly(4), timeout)
    n = struct.unpack(">I", hdr)[0] & 0xffffff
    return await asyncio.wait_for(r.readexactly(n), timeout)


def _windows_name(maj, mnr, build):
    if maj == 10:
        if build >= 26100:
            return "Windows 11 24H2 / Server 2025"
        if build >= 22000:
            return "Windows 11"
        return {20348: "Windows Server 2022", 17763: "Windows 10 1809 / Server 2019",
                14393: "Windows 10 1607 / Server 2016"}.get(build, "Windows 10")
    return {(6, 3): "Windows 8.1 / Server 2012 R2", (6, 2): "Windows 8 / Server 2012", (6, 1): "Windows 7 / Server 2008 R2",
            (6, 0): "Windows Vista / Server 2008", (5, 2): "Windows Server 2003", (5, 1): "Windows XP"}.get(
        (maj, mnr), f"Windows {maj}.{mnr}" if maj >= 5 else "Samba / other")


# --------------------------------------------------------------------------- SNMP v2c (read-only GET)
SNMP_OIDS = {"1.3.6.1.2.1.1.1.0": "descr", "1.3.6.1.2.1.1.2.0": "object_id", "1.3.6.1.2.1.1.3.0": "uptime",
             "1.3.6.1.2.1.1.4.0": "contact", "1.3.6.1.2.1.1.5.0": "name", "1.3.6.1.2.1.1.6.0": "location"}


def _ber_len(n):
    return bytes([n]) if n < 128 else (bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 0xff]))


def _ber(tag, body):
    return bytes([tag]) + _ber_len(len(body)) + body


def _oid(o):
    parts = [int(x) for x in o.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7f]
        p >>= 7
        while p:
            enc.insert(0, (p & 0x7f) | 0x80)
            p >>= 7
        out += bytes(enc)
    return out


def snmp_get_packet(community, req_id=0x4855):
    vbs = b"".join(_ber(0x30, _ber(0x06, _oid(o)) + b"\x05\x00") for o in SNMP_OIDS)
    pdu = _ber(0xa0, _ber(0x02, struct.pack(">I", req_id)) + _ber(0x02, b"\x00") + _ber(0x02, b"\x00") + _ber(0x30, vbs))
    return _ber(0x30, _ber(0x02, b"\x01") + _ber(0x04, community.encode()) + pdu)


def _ber_read(b, i):
    tag = b[i]
    ln = b[i + 1]
    i += 2
    if ln & 0x80:
        k = ln & 0x7f
        ln = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, b[i:i + ln], i + ln


def _oid_str(b):
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7f)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def parse_snmp(data):
    out = {}
    try:
        _, msg, _ = _ber_read(data, 0)
        _, _, i = _ber_read(msg, 0)           # version
        _, _, i = _ber_read(msg, i)           # community
        tag, pdu, _ = _ber_read(msg, i)
        if tag != 0xa2:
            return out
        _, rid, j = _ber_read(pdu, 0)
        out["_rid"] = int.from_bytes(rid, "big")
        for _ in range(2):
            _, _, j = _ber_read(pdu, j)
        _, vbs, _ = _ber_read(pdu, j)
        k = 0
        while k < len(vbs):
            _, vb, k = _ber_read(vbs, k)
            _, oid, m = _ber_read(vb, 0)
            t, val, _ = _ber_read(vb, m)
            key = SNMP_OIDS.get(_oid_str(oid))
            if not key or t in (0x80, 0x81, 0x82, 0x05):
                continue
            if t == 0x04:
                out[key] = val.decode("utf-8", "replace").strip()
            elif t == 0x06:
                out[key] = _oid_str(val)
            elif t in (0x43, 0x02, 0x41, 0x42):
                n = int.from_bytes(val, "big")
                out[key] = f"{n // 8640000}d {n // 360000 % 24}h" if key == "uptime" else n
    except Exception:
        pass
    return out


class SNMPProto(asyncio.DatagramProtocol):
    def __init__(self):
        self.replies = {}

    def datagram_received(self, data, addr):
        r = parse_snmp(data)
        if len(r) > 1:
            self.replies.setdefault(addr[0], r)

    def error_received(self, exc):
        pass


# --------------------------------------------------------------------------- IPMI channel auth capabilities
IPMI_AUTHCAP = bytes.fromhex("0600ff07" "00" "00000000" "00000000" "09" "20" "18c8" "81" "00" "38" "8e04" "b5")


def parse_ipmi_authcap(data):
    """-> {'ipmi2': bool, 'anonymous': bool, 'null_user': bool, 'auth': [...]} from the RMCP reply."""
    try:
        if len(data) < 30 or data[4] != 0x00:
            return None
        msg = data[14:]
        cc = msg[6]
        if cc != 0:
            return None
        d = msg[7:]
        auth_types = d[1]
        status = d[2]
        out = {"ipmi2": bool(auth_types & 0x80),
               "auth": [n for b, n in ((0x01, "none"), (0x02, "MD2"), (0x04, "MD5"), (0x10, "password")) if auth_types & b],
               "anonymous": bool(status & 0x01), "null_user": bool(status & 0x02),
               "per_message_auth_off": bool(status & 0x10), "kg_set": bool(status & 0x20)}
        if len(d) > 3:
            out["ipmi2_supported"] = bool(d[3] & 0x02)
        return out
    except Exception:
        return None


class IPMIProto(asyncio.DatagramProtocol):
    def __init__(self):
        self.pong, self.caps = set(), {}

    def datagram_received(self, data, addr):
        if len(data) >= 9 and data[3] == 0x06 and data[8] == 0x40:
            self.pong.add(addr[0])
        elif len(data) >= 20 and data[3] == 0x07:
            c = parse_ipmi_authcap(data)
            self.pong.add(addr[0])
            if c:
                self.caps[addr[0]] = c

    def error_received(self, exc):
        pass


# --------------------------------------------------------------------------- mDNS (unicast query to :5353)
def _dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\x00"


def mdns_query(ip):
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qs = [(rev, 12), ("_services._dns-sd._udp.local", 12)]
    body = b"".join(_dns_name(n) + struct.pack(">HH", t, 0x8001) for n, t in qs)   # QU bit
    return struct.pack(">HHHHHH", 0x4855, 0, len(qs), 0, 0, 0) + body


def _read_name(b, i, depth=0):
    labels = []
    while i < len(b) and depth < 10:
        ln = b[i]
        if ln == 0:
            return ".".join(labels), i + 1
        if ln & 0xc0 == 0xc0:
            ptr = ((ln & 0x3f) << 8) | b[i + 1]
            n, _ = _read_name(b, ptr, depth + 1)
            labels.append(n)
            return ".".join(labels), i + 2
        labels.append(b[i + 1:i + 1 + ln].decode("utf-8", "replace"))
        i += 1 + ln
    return ".".join(labels), i


def parse_mdns(data):
    out = {"names": [], "services": []}
    try:
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
        i = 12
        for _ in range(qd):
            _, i = _read_name(data, i)
            i += 4
        for _ in range(an + ns + ar):
            name, i = _read_name(data, i)
            typ, _, _, rdlen = struct.unpack(">HHIH", data[i:i + 10])
            i += 10
            rd_start = i
            if typ == 12:
                target, _ = _read_name(data, rd_start)
                if name.endswith("in-addr.arpa"):
                    out["names"].append(target.rstrip("."))
                elif name.startswith("_services._dns-sd"):
                    out["services"].append(target.replace(".local", "").strip("."))
            elif typ == 1 and name.endswith(".local"):
                out["names"].append(name)
            i = rd_start + rdlen
    except Exception:
        pass
    out["names"] = sorted(set(out["names"]))
    out["services"] = sorted(set(out["services"]))
    return out if out["names"] or out["services"] else None


class MDNSProto(asyncio.DatagramProtocol):
    def __init__(self):
        self.replies = {}

    def datagram_received(self, data, addr):
        r = parse_mdns(data)
        if r:
            cur = self.replies.setdefault(addr[0], {"names": [], "services": []})
            cur["names"] = sorted(set(cur["names"] + r["names"]))
            cur["services"] = sorted(set(cur["services"] + r["services"]))

    def error_received(self, exc):
        pass


# --------------------------------------------------------------------------- SSDP / UPnP
SSDP_SEARCH = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
               "ST: ssdp:all\r\n\r\n").encode()


class SSDPProto(asyncio.DatagramProtocol):
    def __init__(self):
        self.replies = {}

    def datagram_received(self, data, addr):
        txt = data.decode("utf-8", "replace")
        hdr = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in txt.split("\r\n")[1:]) if k}
        cur = self.replies.setdefault(addr[0], {"server": None, "location": None, "types": set()})
        cur["server"] = cur["server"] or hdr.get("server")
        cur["location"] = cur["location"] or hdr.get("location")
        if hdr.get("st"):
            cur["types"].add(hdr["st"])

    def error_received(self, exc):
        pass


async def upnp_description(client, url):
    """Fetch a UPnP device description (only from the device's own address)."""
    try:
        r = await client.get(url, timeout=4)
        x = r.text[:200_000]
        get = lambda tag: (re.search(rf"<{tag}>\s*([^<]{{1,200}}?)\s*</{tag}>", x) or [None, None])[1]
        return {k: v for k, v in {"friendly_name": get("friendlyName"), "manufacturer": get("manufacturer"),
                                  "model": get("modelName"), "model_number": get("modelNumber"),
                                  "serial": get("serialNumber"), "device_type": get("deviceType"),
                                  "presentation": get("presentationURL")}.items() if v}
    except Exception:
        return None
