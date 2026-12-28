"""Network scanner (Advanced-IP-Scanner style, plus much more) that also identifies every brand of server BMC.

Per address: common TCP ports, IPMI (RMCP) ping, NetBIOS name query. Then for live hosts: MAC from the
ARP table + manufacturer from the IEEE OUI list, reverse DNS, web page title / server header, TLS
certificate owner, and the unauthenticated Redfish root.
"""
import asyncio
import html
import ipaddress
import re
import socket
import subprocess
import sys
import time

import httpx

from .net import SSL_CTX, describe, http_client

RMCP_PING = bytes.fromhex("0600ff06000011be80000000")
MAX_HOSTS = 65536

state = {"running": False, "progress": 0, "total": 0, "results": [], "started": None, "error": None,
         "finished": None, "open443": 0, "alive": 0, "phase": "", "targets": "", "notes": []}

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 139: "NetBIOS", 443: "HTTPS", 445: "SMB",
         554: "RTSP", 631: "IPP", 990: "FTPS", 1883: "MQTT", 3389: "RDP", 5900: "VNC", 5901: "VNC",
         8006: "Proxmox", 8080: "HTTP-alt", 8096: "Jellyfin", 8443: "HTTPS-alt", 8883: "MQTT-TLS",
         9100: "Printer", 32400: "Plex"}


def local_subnets():
    """IPv4 subnets on this host's interfaces (works when the container uses host networking)."""
    nets = []
    try:
        import psutil
        for iface, addrs in psutil.net_if_addrs().items():
            low = iface.lower()
            if low == "lo" or low.startswith(("docker", "br-", "veth", "loopback", "vethernet (wsl")):
                continue
            for a in addrs:
                if a.family == socket.AF_INET and a.netmask and not a.address.startswith(("127.", "169.254.")):
                    n = ipaddress.ip_interface(f"{a.address}/{a.netmask}").network
                    if n.prefixlen < 22:
                        n = ipaddress.ip_network(f"{a.address}/24", strict=False)
                    nets.append({"iface": iface, "cidr": str(n)})
        if nets:
            return nets
    except Exception:
        pass
    try:
        out = subprocess.run(["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, timeout=3).stdout
        for m in re.finditer(r"^\d+:\s+(\S+)\s+inet\s+(\S+)", out, re.M):
            iface, cidr = m.groups()
            if iface == "lo" or iface.startswith(("docker", "br-", "veth")):
                continue
            n = ipaddress.ip_interface(cidr).network
            if n.prefixlen < 22:  # keep scans sane
                n = ipaddress.ip_network(f"{ipaddress.ip_interface(cidr).ip}/24", strict=False)
            nets.append({"iface": iface, "cidr": str(n)})
    except Exception:
        pass
    return nets


def expand(targets: str):
    ips = []
    for part in re.split(r"[,\s]+", targets.strip()):
        if not part:
            continue
        if "-" in part and "/" not in part:
            a, b = part.split("-", 1)
            start = ipaddress.ip_address(a)
            end = ipaddress.ip_address(b) if "." in b else ipaddress.ip_address(a.rsplit(".", 1)[0] + "." + b)
            ips.extend(ipaddress.ip_address(i) for i in range(int(start), int(end) + 1))
        elif "/" in part:
            ips.extend(ipaddress.ip_network(part, strict=False).hosts())
        else:
            ips.append(ipaddress.ip_address(part))
        if len(ips) > MAX_HOSTS:
            raise ValueError(f"Too many addresses (max {MAX_HOSTS})")
    return [str(i) for i in ips]



async def _port(ip, port, timeout):
    """'open', 'closed' (refused = host is alive) or None (no answer)."""
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        w.close()
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError as e:
        if getattr(e, "winerror", None) in (10061, 1225) or e.errno == 111:
            return "closed"
        return None
    except Exception:
        return None


async def _tcp_open(ip, port, timeout):  # used by diagnostics
    return await _port(ip, port, timeout) == "open"


class _RMCP(asyncio.DatagramProtocol):
    def __init__(self):
        self.replies = set()

    def datagram_received(self, data, addr):
        if len(data) >= 9 and data[8] == 0x40:  # presence pong
            self.replies.add(addr[0])

    def error_received(self, exc):  # ICMP unreachable etc. - ignore
        pass


# ---- NetBIOS node status (what Windows / Samba boxes call themselves) ----
NBSTAT = bytes.fromhex("a1b2 0000 0001 0000 0000 0000".replace(" ", "")) + b"\x20" + b"CK" + b"A" * 30 + b"\x00" + \
    bytes.fromhex("00210001")


class _NB(asyncio.DatagramProtocol):
    def __init__(self):
        self.names = {}

    def datagram_received(self, data, addr):
        try:
            off = 12 + 34 + 4 + 4 + 2  # header, name, type/class, ttl, rdlength
            n = data[off]
            off += 1
            name = group = None
            for i in range(n):
                raw = data[off + i * 18: off + i * 18 + 18]
                nm = raw[:15].decode("ascii", "replace").strip()
                suffix, flags = raw[15], int.from_bytes(raw[16:18], "big")
                is_group = bool(flags & 0x8000)
                if suffix == 0x00 and not is_group and not name:
                    name = nm
                elif suffix == 0x00 and is_group and not group:
                    group = nm
            mac = data[off + n * 18: off + n * 18 + 6]
            macs = ":".join(f"{b:02X}" for b in mac) if len(mac) == 6 and any(mac) else None
            self.names[addr[0]] = {"name": name, "group": group, "mac": macs}
        except Exception:
            pass

    def error_received(self, exc):
        pass


def _norm_mac(m):
    m = m.replace("-", ":").upper()
    parts = m.split(":")
    if len(parts) != 6:
        return None
    m = ":".join(p.zfill(2) for p in parts)
    return None if m in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") else m


def arp_table():
    """IP -> MAC for hosts on the same LAN segment (filled in as a side effect of the scan)."""
    out = {}
    try:
        if sys.platform == "win32":
            txt = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
            for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", txt):
                m = _norm_mac(mac)
                if m:
                    out[ip] = m
        else:
            with open("/proc/net/arp") as f:
                next(f)
                for line in f:
                    p = line.split()
                    if len(p) >= 4 and p[2] != "0x0":
                        m = _norm_mac(p[3])
                        if m:
                            out[p[0]] = m
    except Exception:
        pass
    try:  # this machine's own addresses
        import psutil
        for iface, addrs in psutil.net_if_addrs().items():
            mac = next((_norm_mac(a.address) for a in addrs if a.family == getattr(psutil, "AF_LINK", -1)), None)
            for a in addrs:
                if a.family == socket.AF_INET and mac:
                    out.setdefault(a.address, mac)
    except Exception:
        pass
    return out


_oui_cache = {}


def mac_vendor(mac):
    if not mac:
        return None
    if int(mac[:2], 16) & 0x02:
        return "Private/random MAC"
    key = mac[:8]
    if key in _oui_cache:
        return _oui_cache[key]
    v = None
    try:
        from netaddr import EUI
        v = EUI(mac).oui.registration().org
        v = re.sub(r",?\s+(Inc|Co|Ltd|LLC|Corp|Corporation|Limited|GmbH|Technologies|Technology)\.?(,.*)?$", "", v,
                   flags=re.I).strip()
    except Exception:
        v = None
    _oui_cache[key] = v
    return v


async def _rdns(ip):
    try:
        name = (await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), 2.5))[0]
        return None if name == ip else name
    except Exception:
        return None


async def _cert(ip, port):
    """Owner of the TLS certificate (O= / CN=) - e.g. 'Dell Inc.' / 'idrac-ABC1234'."""
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=SSL_CTX, server_hostname=None), 4)
        der = w.get_extra_info("ssl_object").getpeercert(binary_form=True)
        w.close()
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        c = x509.load_der_x509_certificate(der)
        get = lambda oid: (c.subject.get_attributes_for_oid(oid) or [None])[0]
        o, cn = get(NameOID.ORGANIZATION_NAME), get(NameOID.COMMON_NAME)
        return {"org": o.value if o else None, "cn": cn.value if cn else None}
    except Exception:
        return None


async def _web(client, ip, port, tls):
    try:
        r = await client.get(f"{'https' if tls else 'http'}://{ip}{'' if port in (80, 443) else f':{port}'}/",
                             follow_redirects=True)
        t = re.search(r"<title[^>]*>(.*?)</title>", r.text[:30000], re.I | re.S)
        title = re.sub(r"\s+", " ", t.group(1)).strip()[:80] if t else None
        return {"title": title, "server": r.headers.get("server"), "status": r.status_code,
                "body": r.text[:30000].lower()}
    except Exception as e:
        return {"error": describe(e)}


async def _redfish_root(client, ip):
    try:
        r = await client.get(f"https://{ip}/redfish/v1")
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


TLS_PORTS = (443, 8443, 4443, 9443, 7443, 10443, 8006, 5001, 8843, 2083, 636, 993, 995, 465, 5986, 6443, 17990, 16993)
WEB_PORTS = (443, 80, 8443, 8080, 8000, 8006, 8081, 8888, 9443, 5000, 5001, 8123, 8096, 9000, 10000, 81, 8880)
PRIVATE = {"192.168.0.0/16": "192.168.x.x", "172.16.0.0/12": "172.16-31.x.x", "10.0.0.0/8": "10.x.x.x"}
CANCEL = {"flag": False}


def _vendor_of(*texts):
    from . import vendors
    return vendors.match(*texts)


def classify(h):
    """Work out what the device is from everything gathered."""
    from . import vendors
    rf, cert, web = h.get("redfish") or {}, h.get("tls") or {}, h.get("web") or {}
    snmp, smb, upnp, mdns = h.get("snmp") or {}, h.get("smb") or {}, h.get("upnp") or {}, h.get("mdns") or {}
    ports = set(h["ports"])
    title = web.get("title") or ""
    server = web.get("server") or ""
    oui = h.get("vendor") or ""
    body = (web.get("body") or "").lower()
    blob = " ".join(str(x) for x in (title, server, cert.get("org"), cert.get("cn"), cert.get("ou"), snmp.get("descr"),
                                     upnp.get("manufacturer"), upnp.get("model"), " ".join(h.get("banners", {}).values())))
    kind = typ = manu = product = os_ = None

    # --- server management controllers
    if rf:
        v = vendors.match(rf.get("Vendor"), " ".join((rf.get("Oem") or {}).keys()), rf.get("Product"), cert.get("org"),
                          cert.get("cn"), title, oui) or "other"
        if "Chassis Management" in (rf.get("Product") or ""):
            kind, manu, product = "CMC", "Dell", rf.get("Product")
        else:
            vi = vendors.info(v)
            kind, manu = "BMC", vi["name"] if v != "other" else (rf.get("Vendor") or None)
            product = rf.get("Product") or vi["bmc"]
            if v == "dell":
                product = rf.get("Product") or ("iDRAC8 (Redfish 1.0)" if str(rf.get("RedfishVersion", "")).startswith("1.0") else "iDRAC")
        h["bmc_vendor"] = v
        h["service_tag"] = ((rf.get("Oem") or {}).get("Dell") or {}).get("ServiceTag")
    elif ("integrated dell remote access" in body or "idrac" in title.lower()
          or re.fullmatch(r"idrac(-[a-z0-9]{5,9})?", str(cert.get("cn") or "").lower())):
        kind, manu, product, h["bmc_vendor"] = "BMC", "Dell", "iDRAC (no Redfish - old firmware)", "dell"
    elif "chassis management controller" in body:
        kind, manu, product = "CMC", "Dell", "Dell CMC"
    elif re.search(r"\bilo\b|integrated lights.out", (title + " " + body[:4000]).lower()):
        kind, manu, product, h["bmc_vendor"] = "BMC", "HPE", "iLO (no Redfish)", "hpe"
    elif h.get("ipmi") or 623 in ports:
        kind = "BMC"
        v = vendors.match(blob, oui)
        if v:
            manu, h["bmc_vendor"] = vendors.info(v)["name"], v
        product = "IPMI controller"
    if kind == "BMC" and re.fullmatch(r"idrac-[a-z0-9]{5,9}", str(cert.get("cn") or "").lower()) and not h.get("service_tag"):
        h["service_tag"] = cert["cn"].split("-", 1)[1].upper()
    if kind:
        typ = {"CMC": "Dell chassis controller (CMC)"}.get(kind) or f"{manu or 'Server'} {product or 'BMC'}".strip()

    if not kind and h.get("amt"):
        kind, manu, product = "AMT", None, f"Intel vPro (AMT {h['amt'].get('version') or ''})".strip()
        typ = product

    # --- operating system hints
    if smb.get("os"):
        os_ = smb["os"]
    ssh = (h.get("banners") or {}).get(22) or (h.get("banners") or {}).get("22") or ""
    if not os_ and ssh:
        m = re.search(r"(Ubuntu|Debian|Raspbian|FreeBSD|OpenBSD|NetBSD|RHEL|CentOS|Fedora|SUSE)", ssh, re.I)
        os_ = m.group(1) if m else ("Windows (OpenSSH)" if "Windows" in ssh else ("Linux / Unix" if "OpenSSH" in ssh else None))
    if not os_ and snmp.get("descr"):
        d = snmp["descr"]
        os_ = ("Windows" if "Windows" in d else "Linux" if "Linux" in d else "Cisco IOS" if "IOS" in d else
               "RouterOS" if "RouterOS" in d else "VMware ESXi" if "VMkernel" in d or "ESX" in d else None)

    # --- other devices
    if not typ:
        # strongest evidence first: what the device says about itself (UPnP, SNMP), then its web page
        sources = [" ".join(str(upnp.get(k, "")) for k in ("manufacturer", "model", "device_type", "friendly_name")),
                   snmp.get("descr", "") + " " + snmp.get("object_id", "")]
        if not smb.get("os"):            # a Windows identity from SMB beats a web page title
            sources.append(title + " " + server)
        rules = [
            ("unifi", "UniFi"), ("edgeos|edgerouter", "Ubiquiti EdgeRouter"), ("mikrotik|routeros", "MikroTik router"),
            ("pfsense", "pfSense firewall"), ("opnsense", "OPNsense firewall"), ("fortigate|fortinet", "Fortinet firewall"),
            ("sonicwall", "SonicWall firewall"), ("sophos", "Sophos firewall"), ("watchguard", "WatchGuard firewall"),
            ("cisco", "Cisco device"), ("procurve|aruba", "HPE Aruba switch"), ("netgear", "Netgear device"),
            ("synology|diskstation", "Synology NAS"), ("qnap", "QNAP NAS"), ("truenas|freenas", "TrueNAS"),
            ("unraid", "Unraid"), ("vmware esxi|vmkernel", "VMware ESXi"), ("vcenter", "VMware vCenter"),
            ("proxmox", "Proxmox VE"), ("home assistant", "Home Assistant"), ("hikvision", "Hikvision camera/NVR"),
            ("dahua", "Dahua camera/NVR"), ("axis", "Axis camera"), ("reolink", "Reolink camera"),
            ("printer|laserjet|officejet|brother|epson|canon|kyocera|ricoh|xerox|lexmark", "Printer"),
            ("sonos", "Sonos speaker"), ("chromecast|google cast", "Chromecast"), ("roku", "Roku"),
            ("apple tv|airplay", "Apple TV / AirPlay"), ("plex", "Plex server"), ("jellyfin", "Jellyfin server"),
            ("grafana", "Grafana"), ("portainer", "Portainer"), ("pi-hole|pihole", "Pi-hole"),
            ("apc|powerchute|network management card", "APC UPS"), ("eaton", "Eaton UPS"),
            ("bambu", "Bambu Lab 3D printer"), ("octoprint", "OctoPrint 3D printer"), ("hue", "Philips Hue bridge"),
            ("bmc hub", "BMC Hub (this tool)"),
        ]
        for src in sources:
            src = src.lower()
            typ = next((name for pat, name in rules if src.strip() and re.search(pat, src)), None)
            if typ:
                break
    if not typ:
        if 8006 in ports:
            typ = "Proxmox VE"
        elif {8883, 990} <= ports:
            typ = "3D printer (Bambu Lab?)"
        elif 9100 in ports or 631 in ports or 515 in ports:
            typ = "Printer"
        elif 554 in ports or 37777 in ports:
            typ = "Camera / NVR"
        elif 902 in ports:
            typ = "VMware ESXi"
        elif smb or 445 in ports:
            typ = (smb.get("os") or "Windows") + (" (domain controller)" if 88 in ports and 389 in ports else "")
        elif 3389 in ports:
            typ = "Windows (RDP)"
        elif 62078 in ports:
            typ = "iPhone / iPad"
        elif 5555 in ports:
            typ = "Android (ADB)"
        elif 32400 in ports:
            typ = "Plex server"
        elif 8096 in ports:
            typ = "Jellyfin server"
        elif title:
            typ = title[:60]
        elif upnp.get("friendly_name"):
            typ = upnp["friendly_name"]
        elif 22 in ports:
            typ = os_ or "SSH device"
        elif ports & set(WEB_PORTS):
            typ = "Web device"
        elif mdns.get("services"):
            typ = "Device (" + ", ".join(mdns["services"][:2]) + ")"
    if kind is None and snmp.get("descr") and re.search(r"switch|router|ios|junos|routeros|edgeswitch", snmp["descr"], re.I):
        typ = typ or "Network device"

    # what the Hub can add it as
    tl_all = " ".join(str(x) for x in (typ, title, snmp.get("descr"), upnp.get("model"))).lower()
    if kind in ("BMC", "CMC"):
        add = "bmc"
    elif kind == "AMT":
        add = "amt"
    elif re.search(r"unifi os|unifi network", title.lower()) or (8443 in ports and "unifi" in tl_all and "UniFi" in (typ or "")):
        add = "unifi"
    elif snmp and re.search(r"switch|catalyst|c29\d\d|c3[5-8]\d\d|c9[2-5]00|cbs\d{3}|procurve|aruba|edgeswitch|usw|gs\d{3}|"
                            r"sg\d{3}|ex\d{4}|powerconnect|nexus|comware|icx\d|dgs-|t1600|crs\d", tl_all):
        add = "switch"
    elif re.search(r"router|routeros|mikrotik|firewall|pfsense|opnsense|fortigate|sonicwall|edgerouter|udm|gateway|juniper srx|isr", tl_all) \
            or (snmp and "ios" in (snmp.get("descr") or "").lower()):
        add = "router"
    elif snmp:
        add = "switch" if (23 in ports or 22 in ports) else None
    else:
        add = None
    h["add_kind"] = add

    corg = cert.get("org") or ""
    manu = manu or upnp.get("manufacturer") or (corg if corg and corg.lower() not in ("unspecified", "none", "default company ltd", "internet widgits pty ltd") else None) \
        or (oui if oui and oui != "Private/random MAC" else None)
    h.update(kind=kind, manufacturer=manu, product=product, type=typ, os=os_, is_bmc=kind in ("BMC", "CMC"))
    h["name"] = (h.get("netbios") or smb.get("netbios_name") or snmp.get("name") or upnp.get("friendly_name")
                 or (mdns.get("names") or [None])[0] or (h["hostname"].split(".")[0] if h.get("hostname") else None))
    if h["name"] and h["name"].endswith(".local"):
        h["name"] = h["name"][:-6]
    h["findings"] = findings(h)


def findings(h):
    """Security observations anyone on the network could make - each with a severity."""
    out = []
    ports = set(h["ports"])

    def add(sev, text):
        out.append({"severity": sev, "text": text})
    if 23 in ports:
        add("high", "Telnet is open (logins travel unencrypted)")
    for p, n in ((512, "rexec"), (513, "rlogin"), (514, "rsh")):
        if p in ports:
            add("high", f"{n} is open (no encryption, weak authentication)")
    if 21 in ports:
        add("medium", "FTP is open (unencrypted)")
    if 4786 in ports:
        add("high", "Cisco Smart Install is open (known remote-takeover risk)")
    for p, n in ((2375, "Docker API without TLS"), (6379, "Redis"), (11211, "Memcached"), (27017, "MongoDB"),
                 (9200, "Elasticsearch"), (5555, "Android debug bridge")):
        if p in ports:
            add("high" if p in (2375, 5555) else "medium", f"{n} is reachable (often has no password)")
    ipmi = h.get("ipmi_caps") or {}
    if ipmi.get("anonymous"):
        add("high", "IPMI allows anonymous login")
    if ipmi.get("null_user"):
        add("medium", "IPMI allows a blank (null) username")
    if ipmi and not ipmi.get("ipmi2") and h.get("ipmi"):
        add("medium", "IPMI 1.5 only (weak authentication)")
    if h.get("ipmi"):
        add("info", "IPMI over LAN is enabled (UDP 623) - keep BMCs on an isolated management network")
    snmp = h.get("snmp") or {}
    if snmp:
        add("high" if snmp.get("community") not in ("public",) else "medium",
            f"SNMP answers to the community '{snmp.get('community')}' (read access without a real password)")
    t = h.get("tls") or {}
    if t.get("expired"):
        add("medium", f"TLS certificate expired on {t.get('not_after')}")
    elif t.get("days_left") is not None and t["days_left"] < 30:
        add("low", f"TLS certificate expires in {t['days_left']} days")
    if t.get("tls") in ("TLSv1", "TLSv1.1", "SSLv3"):
        add("medium", f"Old TLS version offered ({t['tls']})")
    if t.get("key", "").startswith("RSA") and int(re.sub(r"\D", "", t["key"]) or 4096) < 2048:
        add("medium", f"Weak certificate key ({t['key']})")
    if t.get("sig") in ("sha1", "md5"):
        add("medium", f"Certificate signed with {t['sig'].upper()}")
    smb = h.get("smb") or {}
    if smb.get("smb") == "SMB1 only":
        add("high", "Only SMBv1 is offered (obsolete, WannaCry-era protocol)")
    elif smb and smb.get("signing_required") is False:
        add("low", "SMB signing isn't required")
    if h.get("is_bmc") and 80 in ports and 443 not in ports:
        add("medium", "Management controller web page is plain HTTP only")
    if 3389 in ports:
        add("info", "Remote Desktop is reachable")
    if 5900 in ports or 5901 in ports:
        add("low", "VNC is reachable")
    if 1883 in ports:
        add("low", "MQTT without TLS is reachable")
    if 7547 in ports:
        add("low", "TR-069 (ISP remote management) is reachable")
    rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    out.sort(key=lambda f: rank[f["severity"]])
    return out


def _sortkey(ip):
    return tuple(int(p) for p in ip.split("."))


async def _web_info(client, ip, port, tls):
    url = f"{'https' if tls else 'http'}://{ip}:{port}/"
    try:
        r = await client.get(url, follow_redirects=True, timeout=5)
        txt = r.text[:300_000]
        m = re.search(r"<title[^>]*>(.{0,300}?)</title>", txt, re.I | re.S)
        title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()[:200] if m else None
        return {"url": url, "status": r.status_code, "title": title or None,
                "server": r.headers.get("server"), "powered_by": r.headers.get("x-powered-by"),
                "final_url": str(r.url) if str(r.url) != url else None,
                "hsts": "strict-transport-security" in r.headers, "body": txt[:20000]}
    except Exception as e:
        return {"url": url, "error": describe(e)}


async def _amt_probe(client, ip, port):
    """Intel AMT answers on 16992/16993 with 'Server: Intel(R) Active Management Technology x.y.z'."""
    from .amt import detect_header
    try:
        r = await client.get(f"{'https' if port == 16993 else 'http'}://{ip}:{port}/", timeout=4)
        v = detect_header(r.headers.get("server"))
        return {"version": v, "tls": port == 16993} if v else None
    except Exception:
        return None


async def _redfish(client, ip):
    try:
        r = await client.get(f"https://{ip}/redfish/v1/", timeout=5)
        if r.status_code == 200 and "json" in r.headers.get("content-type", ""):
            j = r.json()
            if "RedfishVersion" in j or "@odata.id" in j:
                return {k: j.get(k) for k in ("RedfishVersion", "Vendor", "Product", "Name", "Oem", "UUID")}
    except Exception:
        pass
    return None


def plan_targets(opts):
    """-> (list of direct targets, list of /24 networks to sweep in stage 1, description)"""
    direct, desc = [], []
    if opts.get("local"):
        nets = [n["cidr"] for n in local_subnets()]
        direct += nets
        desc.append("local networks (" + ", ".join(nets) + ")" if nets else "local networks (none found)")
    if (opts.get("targets") or "").strip():
        direct.append(opts["targets"].strip())
        desc.append(opts["targets"].strip())
    sweeps = [r for r in (opts.get("private") or []) if r in PRIVATE]
    if sweeps:
        desc.append("private ranges " + ", ".join(sweeps))
    return " ".join(direct), sweeps, "; ".join(desc) or "nothing"


def excluded(opts):
    ex = set()
    if (opts.get("exclude") or "").strip():
        ex.update(expand(opts["exclude"]))
    return ex


async def _sweep_networks(ranges, conn_sem, timeout):
    """Stage 1 for big private ranges: which /24s have anything at .1 / .254 (gateways) or appear in ARP?"""
    live = set()
    blocks = [n for r in ranges for n in ipaddress.ip_network(r).subnets(new_prefix=24)]
    state.update(phase=f"Finding networks in use ({len(blocks):,} /24 blocks)", total=len(blocks), progress=0)
    for ip in arp_table():
        try:
            n = ipaddress.ip_network(f"{ip}/24", strict=False)
            if any(n.subnet_of(ipaddress.ip_network(r)) for r in ranges):
                live.add(n)
        except ValueError:
            pass
    for n in local_subnets():
        net = ipaddress.ip_network(n["cidr"])
        for b in (net.subnets(new_prefix=24) if net.prefixlen < 24 else [net.supernet(new_prefix=24)]):
            if any(b.subnet_of(ipaddress.ip_network(r)) for r in ranges):
                live.add(b)

    async def one(block):
        if CANCEL["flag"] or block in live:
            state["progress"] += 1
            return
        base = int(block.network_address)
        for host in (1, 254):
            ip = str(ipaddress.ip_address(base + host))
            for port in (443, 80, 22, 53):
                async with conn_sem:
                    r = await _port(ip, port, timeout)
                if r is not None:
                    live.add(block)
                    state["progress"] += 1
                    return
        state["progress"] += 1
    # run in chunks so memory stays flat on 10/8
    for i in range(0, len(blocks), 4096):
        if CANCEL["flag"]:
            break
        await asyncio.gather(*(one(b) for b in blocks[i:i + 4096]))
        state["networks_found"] = len(live)
    return sorted(live)


async def scan(opts: dict, user=None):
    """opts: local(bool), targets(str), private([cidr]), exclude(str), profile(quick|standard|deep),
    snmp([communities]), probes(bool: banners/TLS/SMB/SNMP/mDNS/UPnP)"""
    from . import db, probes
    if state["running"]:
        raise RuntimeError("A scan is already running")
    CANCEL["flag"] = False
    profile = opts.get("profile") or "standard"
    ports_full = probes.PROFILES.get(profile, probes.STANDARD)
    timeout = float(opts.get("timeout") or (0.8 if profile != "deep" else 1.0))
    direct, sweeps, desc = plan_targets(opts)
    ex = excluded(opts)
    deep_probes = opts.get("probes", True)
    communities = [c for c in (opts.get("snmp") or ["public"]) if c][:5]
    conn_sem = asyncio.Semaphore(400 if sys.platform == "win32" else 900)
    host_sem = asyncio.Semaphore(48 if sys.platform == "win32" else 96)
    state.update(running=True, progress=0, total=0, results=[], started=time.time(), error=None, finished=None,
                 open443=0, alive=0, phase="Planning", targets=desc, notes=[], profile=profile, networks_found=None,
                 scan_id=None)
    scan_id = db.execute("INSERT INTO scans(started, user, targets, profile, status) VALUES(?,?,?,?,?)",
                         (time.time(), user, desc, profile, "running"))
    state["scan_id"] = scan_id
    print(f"[scan {scan_id}] {desc} ({profile})", flush=True)
    loop = asyncio.get_running_loop()
    udp = {}
    hosts = {}
    try:
        ips = expand(direct) if direct else []
        if sweeps:
            blocks = await _sweep_networks(sweeps, conn_sem, 0.6)
            have = set(ips)
            for b in blocks:
                for ip in b.hosts():
                    s_ = str(ip)
                    if s_ not in have:
                        ips.append(s_)
                        have.add(s_)
                if len(ips) > MAX_HOSTS:
                    state["notes"].append(f"Stopped at {MAX_HOSTS:,} addresses - narrow the ranges to see the rest.")
                    ips = ips[:MAX_HOSTS]
                    break
            state["notes"].append(f"{len(blocks)} network(s) in use found in {', '.join(sweeps)}")
        ips = [ip for ip in ips if ip not in ex]
        if not ips:
            raise ValueError("Nothing to scan - choose networks or enter addresses.")

        # UDP listeners: IPMI, NetBIOS, SNMP, mDNS, SSDP
        for name, proto, port in (("ipmi", probes.IPMIProto(), 623), ("nb", _NB(), 137), ("snmp", probes.SNMPProto(), 161),
                                  ("mdns", probes.MDNSProto(), 5353), ("ssdp", probes.SSDPProto(), 1900)):
            try:
                tr, _ = await loop.create_datagram_endpoint(lambda p=proto: p, local_addr=("0.0.0.0", 0), family=socket.AF_INET)
                udp[name] = (tr, proto, port)
            except Exception as e:
                state["notes"].append(f"UDP {port} probe unavailable: {describe(e)}")

        def send(name, ip, payload):
            if name in udp:
                try:
                    udp[name][0].sendto(payload, (ip, udp[name][2]))
                except Exception:
                    pass
        if "ssdp" in udp and deep_probes:
            send("ssdp", "239.255.255.250", probes.SSDP_SEARCH)

        # Stage 2: who's alive (quick ports + UDP pings)
        state.update(phase=f"Finding live hosts ({len(ips):,} addresses)", total=len(ips), progress=0)
        quick = probes.QUICK

        async def alive(ip):
            async with host_sem:
                if CANCEL["flag"]:
                    state["progress"] += 1
                    return
                send("ipmi", ip, probes.IPMI_AUTHCAP)
                send("nb", ip, NBSTAT)

                async def p(port):
                    async with conn_sem:
                        return await _port(ip, port, timeout)
                res = await asyncio.gather(*(p(x) for x in quick))
                if any(r is not None for r in res):
                    hosts[ip] = {"ip": ip, "ports": [x for x, r in zip(quick, res) if r == "open"]}
                state["progress"] += 1
        await asyncio.gather(*(alive(ip) for ip in ips), return_exceptions=True)
        await asyncio.sleep(1.2)
        arp = await asyncio.to_thread(arp_table)
        ipset = set(ips)
        for ip in ipset & (set(arp) | udp.get("ipmi", (None, probes.IPMIProto()))[1].pong |
                           set(udp.get("nb", (None, _NB()))[1].names) | set(udp.get("ssdp", (None, probes.SSDPProto()))[1].replies)):
            hosts.setdefault(ip, {"ip": ip, "ports": []})
        state["alive"] = len(hosts)
        if CANCEL["flag"]:
            raise asyncio.CancelledError()

        # Stage 3: full port profile on live hosts
        extra = [p for p in ports_full if p not in quick]
        if extra:
            state.update(phase=f"Port scan: {len(hosts)} live hosts × {len(ports_full)} ports", total=len(hosts), progress=0)

            async def ports_of(h):
                async with host_sem:
                    if CANCEL["flag"]:
                        return

                    async def p(port):
                        async with conn_sem:
                            return await _port(h["ip"], port, timeout)
                    res = await asyncio.gather(*(p(x) for x in extra))
                    h["ports"] = sorted(set(h["ports"]) | {x for x, r in zip(extra, res) if r == "open"})
                    state["progress"] += 1
            await asyncio.gather(*(ports_of(h) for h in hosts.values()), return_exceptions=True)

        # UDP enrichment for live hosts
        if deep_probes:
            for ip in hosts:
                for c_ in communities:
                    send("snmp", ip, probes.snmp_get_packet(c_, 0x4800 + communities.index(c_)))
                send("mdns", ip, probes.mdns_query(ip))
                send("ssdp", ip, probes.SSDP_SEARCH)
            await asyncio.sleep(2.0)

        # Stage 4: identify
        state.update(phase="Identifying devices", total=len(hosts), progress=0)
        ipmi_p = udp.get("ipmi", (None, probes.IPMIProto()))[1]
        nb_p = udp.get("nb", (None, _NB()))[1]
        snmp_p = udp.get("snmp", (None, probes.SNMPProto()))[1]
        mdns_p = udp.get("mdns", (None, probes.MDNSProto()))[1]
        ssdp_p = udp.get("ssdp", (None, probes.SSDPProto()))[1]
        async with http_client(httpx.Timeout(6.0, connect=3.0)) as client:
            async def ident(h):
                async with host_sem:
                    if CANCEL["flag"]:
                        return
                    ip, ports = h["ip"], set(h["ports"])
                    nbi = nb_p.names.get(ip) or {}
                    h.update(mac=arp.get(ip) or nbi.get("mac"), netbios=nbi.get("name"), workgroup=nbi.get("group"),
                             ipmi=ip in ipmi_p.pong or 623 in ports, ipmi_caps=ipmi_p.caps.get(ip))
                    h["vendor"] = mac_vendor(h["mac"])
                    h["services"] = {str(p): probes.service(p) for p in h["ports"]}
                    jobs = {"dns": _rdns(ip)}
                    tls_port = next((p for p in TLS_PORTS if p in ports), None)
                    web_port = next((p for p in WEB_PORTS if p in ports), None)
                    if 443 in ports:
                        jobs["redfish"] = _redfish(client, ip)
                    if tls_port and deep_probes:
                        jobs["tls"] = probes.tls_info(ip, tls_port)
                    elif tls_port:
                        jobs["tls"] = _cert(ip, tls_port)
                    if web_port:
                        jobs["web"] = _web_info(client, ip, web_port, web_port in TLS_PORTS or web_port in (443, 8443))
                    if 16992 in ports or 16993 in ports:
                        jobs["amt"] = _amt_probe(client, ip, 16992 if 16992 in ports else 16993)
                    if deep_probes:
                        if 445 in ports:
                            jobs["smb"] = probes.smb_info(ip)
                        for bp in sorted(ports & probes.BANNER_PORTS)[:4]:
                            jobs[f"banner:{bp}"] = probes.banner(ip, bp)
                        loc = (ssdp_p.replies.get(ip) or {}).get("location")
                        if loc and loc.split("//", 1)[-1].split(":", 1)[0].split("/", 1)[0] == ip:
                            jobs["upnp"] = probes.upnp_description(client, loc)
                    vals = await asyncio.gather(*jobs.values(), return_exceptions=True)
                    got = {k: (None if isinstance(v, BaseException) else v) for k, v in zip(jobs, vals)}
                    h["hostname"] = got.get("dns")
                    h["redfish"], h["tls"], h["web"], h["smb"], h["upnp"] = (got.get("redfish"), got.get("tls"), got.get("web"),
                                                                             got.get("smb"), got.get("upnp"))
                    h["amt"] = got.get("amt")
                    h["banners"] = {k.split(":")[1]: v for k, v in got.items() if k.startswith("banner:") and v}
                    sn = snmp_p.replies.get(ip)
                    if sn:
                        rid = sn.pop("_rid", 0x4800) - 0x4800
                        sn = dict(sn, community=communities[rid] if 0 <= rid < len(communities) else "?")
                    h["snmp"] = sn
                    h["mdns"] = mdns_p.replies.get(ip)
                    sd = ssdp_p.replies.get(ip)
                    if sd:
                        h["ssdp"] = {"server": sd["server"], "location": sd["location"], "types": sorted(sd["types"])[:8]}
                    classify(h)
                    if h.get("web"):
                        h["web"].pop("body", None)
                    state["results"].append(h)
                    state["progress"] += 1
            await asyncio.gather(*(ident(h) for h in hosts.values()), return_exceptions=True)
        state["results"].sort(key=lambda r: _sortkey(r["ip"]))
        if CANCEL["flag"]:
            state["error"] = "Cancelled"
    except asyncio.CancelledError:
        state["error"] = "Cancelled"
    except Exception as e:
        state["error"] = describe(e) if not isinstance(e, ValueError) else str(e)
        print(f"[scan] failed: {state['error']}", flush=True)
    finally:
        for tr, _, _ in udp.values():
            tr.close()
        state["running"] = False
        state["phase"] = ""
        state["finished"] = time.time()
        save_scan(scan_id)
        print(f"[scan {scan_id}] done: {len(state['results'])} alive, "
              f"{sum(1 for r in state['results'] if r.get('is_bmc'))} BMCs", flush=True)
    return state["results"]


# --------------------------------------------------------------------------- history, reports, compare
def summarise(results):
    types, sev = {}, {"high": 0, "medium": 0, "low": 0, "info": 0}
    for r in results:
        types[r.get("type") or "Unknown"] = types.get(r.get("type") or "Unknown", 0) + 1
        for f in r.get("findings") or []:
            sev[f["severity"]] += 1
    return {"hosts": len(results), "bmcs": sum(1 for r in results if r.get("is_bmc")),
            "open_ports": sum(len(r["ports"]) for r in results), "findings": sev,
            "types": dict(sorted(types.items(), key=lambda kv: -kv[1])[:20])}


def save_scan(scan_id):
    from . import db
    import json as _j
    res = state["results"]
    db.execute("UPDATE scans SET finished=?, status=?, summary=?, results=?, notes=? WHERE id=?",
               (state["finished"], "error" if state["error"] else "done", _j.dumps(summarise(res)),
                _j.dumps(res, default=str), _j.dumps({"error": state["error"], "notes": state["notes"]}), scan_id))
    db.execute("DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY id DESC LIMIT 100)")


def compare(a, b):
    """What changed between two scans (b is the newer)."""
    A = {r["ip"]: r for r in a}
    B = {r["ip"]: r for r in b}
    new = [B[ip] for ip in sorted(set(B) - set(A), key=_sortkey)]
    gone = [A[ip] for ip in sorted(set(A) - set(B), key=_sortkey)]
    changed = []
    for ip in sorted(set(A) & set(B), key=_sortkey):
        x, y = A[ip], B[ip]
        diff = []
        if set(x["ports"]) != set(y["ports"]):
            add, rem = sorted(set(y["ports"]) - set(x["ports"])), sorted(set(x["ports"]) - set(y["ports"]))
            diff.append("ports " + " ".join([f"+{p}" for p in add] + [f"-{p}" for p in rem]))
        for k in ("mac", "name", "type", "os"):
            if (x.get(k) or None) != (y.get(k) or None):
                diff.append(f"{k}: {x.get(k) or '—'} → {y.get(k) or '—'}")
        fx = {f["text"] for f in x.get("findings") or []}
        fy = {f["text"] for f in y.get("findings") or []}
        if fy - fx:
            diff.append("new findings: " + "; ".join(sorted(fy - fx)))
        if diff:
            changed.append({"ip": ip, "name": y.get("name"), "type": y.get("type"), "changes": diff})
    return {"new": new, "gone": gone, "changed": changed}
