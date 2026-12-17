"""Network scanner (Advanced-IP-Scanner style) that also identifies iDRACs and other BMCs.

Per address: common TCP ports, IPMI (RMCP) ping, NetBIOS name query. Then for live hosts: MAC from the
ARP table + manufacturer from the IEEE OUI list, reverse DNS, web page title / server header, TLS
certificate owner, and the unauthenticated Redfish root.
"""
import asyncio
import ipaddress
import re
import socket
import subprocess
import sys
import time

import httpx

from .net import SSL_CTX, describe, http_client

RMCP_PING = bytes.fromhex("0600ff06000011be80000000")
MAX_HOSTS = 4096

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


def _classify(h):
    """Work out manufacturer, device type and whether it's a manageable BMC."""
    rf, cert, web = h.get("_rf"), h.get("_cert") or {}, h.get("_web") or {}
    body = web.get("body", "")
    oui = h.get("vendor") or ""
    corg, ccn = (cert.get("org") or ""), (cert.get("cn") or "")
    ports = set(h["ports"])
    kind = product = typ = None
    manu = None
    if rf is not None:
        vendor = rf.get("Vendor") or ""
        prod = rf.get("Product") or ""
        oem = rf.get("Oem") or {}
        h["redfish"] = rf.get("RedfishVersion")
        h["service_tag"] = (oem.get("Dell") or {}).get("ServiceTag")
        dellish = ("Dell" in vendor or "Dell" in oem or "iDRAC" in prod or "Dell" in oui or "Dell" in corg
                   or ccn.lower().startswith("idrac") or "idrac" in body)
        if "Chassis Management" in prod:
            kind, manu, product = "CMC", "Dell", prod
        elif dellish:
            kind, manu = "iDRAC", "Dell"
            if prod:
                product = prod
            elif (h["redfish"] or "").startswith("1.0"):
                product = "iDRAC8 (Redfish 1.0)"
            else:
                product = "iDRAC"
            if ccn.lower().startswith("idrac-") and not h["service_tag"]:
                h["service_tag"] = ccn.split("-", 1)[1].upper()
        elif "HPE" in vendor or "Hpe" in oem or "Hp" in oem or "iLO" in prod:
            kind, manu, product = "iLO", "HPE", prod or "iLO"
        elif "Supermicro" in oem or "Supermicro" in vendor or "Super Micro" in oui:
            kind, manu, product = "BMC", "Supermicro", prod or "Supermicro BMC"
        elif "Lenovo" in oem or "Lenovo" in vendor:
            kind, manu, product = "BMC", "Lenovo", prod or "XClarity Controller"
        else:
            kind, manu, product = "BMC", vendor or None, prod or rf.get("Name") or "Redfish service"
    elif "idrac" in body or "integrated dell remote access" in body or ccn.lower().startswith("idrac"):
        kind, manu, product = "iDRAC", "Dell", "iDRAC (no Redfish - old firmware)"
    elif "chassis management controller" in body:
        kind, manu, product = "CMC", "Dell", "Dell CMC"
    if kind:
        typ = {"iDRAC": "Dell iDRAC", "CMC": "Dell CMC", "iLO": "HPE iLO"}.get(kind, "Server BMC")
    else:
        title = web.get("title") or ""
        tl = (title + " " + (web.get("server") or "")).lower()
        if "unifi" in tl:
            typ = title or "UniFi"
        elif 8006 in ports or "proxmox" in tl:
            typ = "Proxmox VE"
        elif {8883, 990} <= ports:
            typ = "3D printer (Bambu Lab?)"
        elif 9100 in ports or 631 in ports:
            typ = "Printer"
        elif 554 in ports:
            typ = "Camera / RTSP"
        elif 3389 in ports:
            typ = "Windows (RDP)"
        elif 445 in ports:
            typ = "Windows / file share"
        elif 32400 in ports:
            typ = "Plex server"
        elif 8096 in ports:
            typ = "Jellyfin server"
        elif title:
            typ = title
        elif 22 in ports:
            typ = "SSH device"
        elif ports & {80, 443, 8080, 8443}:
            typ = "Web device"
    if h.get("ipmi") and not kind:
        kind, typ = "BMC", typ or "IPMI device"
    manu = manu or (corg if corg and corg.lower() not in ("unspecified", "none", "default company ltd") else None) \
        or (oui if oui and oui != "Private/random MAC" else None)
    h.update(kind=kind, manufacturer=manu, product=product, type=typ, is_bmc=kind is not None)
    extra = []
    if web.get("server"):
        extra.append(web["server"])
    if ccn and not kind:
        extra.append(f"cert {ccn}")
    if web.get("error") and 443 in ports and not rf:
        extra.append(f"HTTPS: {web['error'][:80]}")
    h["details"] = " · ".join(extra)[:160]


async def scan(targets: str, concurrency=None, timeout=1.0):
    if state["running"]:
        raise RuntimeError("A scan is already running")
    ips = expand(targets)
    concurrency = concurrency or (24 if sys.platform == "win32" else 48)   # hosts at a time
    state.update(running=True, progress=0, total=len(ips), results=[], started=time.time(), error=None,
                 finished=None, open443=0, alive=0, phase="Probing ports", targets=targets, notes=[])
    print(f"[scan] {len(ips)} addresses: {targets}", flush=True)
    loop = asyncio.get_running_loop()
    rm, nb = _RMCP(), _NB()
    transports = []
    hosts = {}
    try:
        for proto, port in ((rm, 623), (nb, 137)):
            try:
                tr, _ = await loop.create_datagram_endpoint(lambda p=proto: p, local_addr=("0.0.0.0", 0),
                                                            family=socket.AF_INET)
                transports.append((tr, port))
            except Exception as e:
                state["notes"].append(f"UDP {port} probe unavailable: {describe(e)}")

        sem = asyncio.Semaphore(concurrency)

        async def probe(ip):
            async with sem:
                try:
                    for tr, port in transports:
                        try:
                            tr.sendto(RMCP_PING if port == 623 else NBSTAT, (ip, port))
                        except Exception:
                            pass
                    res = await asyncio.gather(*(_port(ip, p, timeout) for p in PORTS))
                    open_ports = [p for p, r in zip(PORTS, res) if r == "open"]
                    if any(r is not None for r in res):
                        hosts[ip] = {"ip": ip, "ports": open_ports}
                        if 443 in open_ports:
                            state["open443"] += 1
                except Exception as e:
                    if len(state["notes"]) < 5:
                        state["notes"].append(f"{ip}: {describe(e)}")
                finally:
                    state["progress"] += 1
        await asyncio.gather(*(probe(ip) for ip in ips), return_exceptions=True)
        await asyncio.sleep(1.0)  # late UDP replies

        state["phase"] = "Identifying devices"
        arp = await asyncio.to_thread(arp_table)
        targets_set = set(ips)
        for ip in targets_set & (set(arp) | rm.replies | set(nb.names)):
            hosts.setdefault(ip, {"ip": ip, "ports": []})
        state["alive"] = len(hosts)

        async with http_client(httpx.Timeout(5.0, connect=3.0)) as client:
            async def ident(h):
                async with sem:
                    ip = h["ip"]
                    nbi = nb.names.get(ip) or {}
                    h["mac"] = arp.get(ip) or nbi.get("mac")
                    h["vendor"] = mac_vendor(h["mac"])
                    h["netbios"] = nbi.get("name")
                    h["workgroup"] = nbi.get("group")
                    h["ipmi"] = ip in rm.replies
                    ports = h["ports"]
                    jobs = {"dns": _rdns(ip)}
                    if 443 in ports:
                        jobs["rf"] = _redfish_root(client, ip)
                        jobs["cert"] = _cert(ip, 443)
                        jobs["web"] = _web(client, ip, 443, True)
                    elif 8443 in ports:
                        jobs["cert"] = _cert(ip, 8443)
                        jobs["web"] = _web(client, ip, 8443, True)
                    elif 80 in ports:
                        jobs["web"] = _web(client, ip, 80, False)
                    elif 8080 in ports:
                        jobs["web"] = _web(client, ip, 8080, False)
                    vals = await asyncio.gather(*jobs.values(), return_exceptions=True)
                    got = {k: (None if isinstance(v, BaseException) else v) for k, v in zip(jobs, vals)}
                    h["hostname"] = got.get("dns")
                    h["_rf"], h["_cert"], h["_web"] = got.get("rf"), got.get("cert"), got.get("web")
                    h["name"] = h["netbios"] or (h["hostname"].split(".")[0] if h["hostname"] else None)
                    _classify(h)
                    h["title"] = (h["_web"] or {}).get("title")
                    for k in ("_rf", "_cert", "_web"):
                        h.pop(k, None)
                    state["results"].append(h)
            await asyncio.gather(*(ident(h) for h in hosts.values()), return_exceptions=True)
        state["results"].sort(key=lambda r: tuple(int(p) for p in r["ip"].split(".")))
    except Exception as e:
        state["error"] = describe(e)
        print(f"[scan] failed: {state['error']}", flush=True)
    finally:
        for tr, _ in transports:
            tr.close()
        state["running"] = False
        state["phase"] = ""
        state["finished"] = time.time()
        bmcs = sum(1 for r in state["results"] if r.get("is_bmc"))
        print(f"[scan] done: {len(state['results'])} alive, {bmcs} BMCs", flush=True)
    return state["results"]
