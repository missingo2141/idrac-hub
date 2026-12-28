"""Mock SNMP v1/v2c agent: a 10-port PoE switch (also answers router tables).
python mock/mock_snmp.py <ip> [port]     communities: public (read), private (read/write)"""
import asyncio
import struct
import sys
import time

sys.path.insert(0, __file__.rsplit("/mock/", 1)[0])
from app.probes import _ber, _ber_read, _oid, _oid_str  # noqa: E402

T0 = time.time()
INT, OCT, OID, NULL, IPA, C32, G32, TT, C64 = 0x02, 0x04, 0x06, 0x05, 0x40, 0x41, 0x42, 0x43, 0x46
MIB = {}
LOG = []


def put(oid, typ, val):
    MIB[tuple(int(x) for x in oid.split("."))] = (typ, val)


put("1.3.6.1.2.1.1.1.0", OCT, b"Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4")
put("1.3.6.1.2.1.1.2.0", OID, "1.3.6.1.4.1.9.1.1208")
put("1.3.6.1.2.1.1.3.0", TT, lambda: int((time.time() - T0 + 864000) * 100))
put("1.3.6.1.2.1.1.4.0", OCT, b"it@example.com")
put("1.3.6.1.2.1.1.5.0", OCT, b"core-sw-01")
put("1.3.6.1.2.1.1.6.0", OCT, b"Seven Hills comms rack")
STATE = {"admin": {i: 1 for i in range(1, 12)}, "poe": {i: 1 for i in range(1, 9)}}
for i in range(1, 11):
    up = i in (1, 2, 3, 5, 8, 10)
    put(f"1.3.6.1.2.1.2.2.1.2.{i}", OCT, f"GigabitEthernet1/0/{i}".encode())
    put(f"1.3.6.1.2.1.2.2.1.3.{i}", INT, 6)
    put(f"1.3.6.1.2.1.2.2.1.5.{i}", G32, 1000000000 if up else 10000000)
    put(f"1.3.6.1.2.1.2.2.1.7.{i}", INT, (lambda i=i: STATE["admin"][i]))
    put(f"1.3.6.1.2.1.2.2.1.8.{i}", INT, (lambda i=i, up=up: 1 if up and STATE["admin"][i] == 1 else 2))
    put(f"1.3.6.1.2.1.2.2.1.14.{i}", C32, 5000 if i == 3 else 0)
    put(f"1.3.6.1.2.1.2.2.1.20.{i}", C32, 0)
    put(f"1.3.6.1.2.1.31.1.1.1.1.{i}", OCT, f"Gi1/0/{i}".encode())
    rate = {1: 950_000_000, 2: 40_000_000, 5: 2_000_000}.get(i, 10_000 if up else 0)
    put(f"1.3.6.1.2.1.31.1.1.1.6.{i}", C64, (lambda r=rate: int((time.time() - T0) * r / 8) + 10**9))
    put(f"1.3.6.1.2.1.31.1.1.1.10.{i}", C64, (lambda r=rate: int((time.time() - T0) * r / 16) + 10**9))
    put(f"1.3.6.1.2.1.31.1.1.1.15.{i}", G32, 1000 if up else 10)
    put(f"1.3.6.1.2.1.31.1.1.1.18.{i}", OCT, {1: b"Uplink to router", 2: b"NAS", 3: b"AP lobby", 4: b"Printer office"}.get(i, b""))
    put(f"1.3.6.1.2.1.17.1.4.1.2.{i}", INT, i)
    put(f"1.3.6.1.2.1.17.7.1.4.5.1.1.{i}", G32, 10 if i < 5 else 20)
# a VLAN interface (virtual)
put("1.3.6.1.2.1.2.2.1.2.11", OCT, b"Vlan10"); put("1.3.6.1.2.1.2.2.1.3.11", INT, 53)
put("1.3.6.1.2.1.2.2.1.7.11", INT, 1); put("1.3.6.1.2.1.2.2.1.8.11", INT, 1); put("1.3.6.1.2.1.31.1.1.1.1.11", OCT, b"Vl10")
for i in range(1, 9):
    put(f"1.3.6.1.2.1.105.1.1.1.3.1.{i}", INT, (lambda i=i: STATE["poe"][i]))
    put(f"1.3.6.1.2.1.105.1.1.1.6.1.{i}", INT, (lambda i=i: 3 if i in (3, 8) and STATE["poe"][i] == 1 else 4 if i == 6 else 2 if STATE["poe"][i] == 1 else 1))
    put(f"1.3.6.1.2.1.105.1.1.1.10.1.{i}", INT, 5 if i == 3 else 1)
put("1.3.6.1.2.1.105.1.3.1.1.2.1", G32, 370); put("1.3.6.1.2.1.105.1.3.1.1.4.1", G32, 23)
put("1.3.6.1.2.1.25.3.3.1.2.1", INT, 14)
put("1.3.6.1.2.1.99.1.1.1.1.1001", INT, 8); put("1.3.6.1.2.1.99.1.1.1.2.1001", INT, 9); put("1.3.6.1.2.1.99.1.1.1.3.1001", INT, 0)
put("1.3.6.1.2.1.99.1.1.1.4.1001", INT, 41); put("1.3.6.1.2.1.99.1.1.1.5.1001", INT, 1)
put("1.3.6.1.2.1.47.1.1.1.1.7.1001", OCT, b"Switch 1 - Inlet Temp")
put("1.3.6.1.2.1.17.7.1.4.3.1.1.10", OCT, b"Staff"); put("1.3.6.1.2.1.17.7.1.4.3.1.1.20", OCT, b"POS")
for n, (vl, port) in enumerate([(10, 1), (10, 2), (20, 8), (20, 5)]):
    mac = [0x00, 0x11, 0x32, 0xaa, 0x00, n]
    put("1.3.6.1.2.1.17.7.1.2.2.1.2." + ".".join(map(str, [vl] + mac)), INT, port)
put("1.0.8802.1.1.2.1.3.7.1.3.1", OCT, b"Gi1/0/1"); put("1.0.8802.1.1.2.1.3.7.1.4.1", OCT, b"Gi1/0/1")
put("1.0.8802.1.1.2.1.4.1.1.5.0.1.1", OCT, bytes([0x74, 0x83, 0xc2, 0x01, 0x02, 0x03]))
put("1.0.8802.1.1.2.1.4.1.1.7.0.1.1", OCT, b"eth1"); put("1.0.8802.1.1.2.1.4.1.1.8.0.1.1", OCT, b"LAN")
put("1.0.8802.1.1.2.1.4.1.1.9.0.1.1", OCT, b"udm-pro"); put("1.0.8802.1.1.2.1.4.1.1.10.0.1.1", OCT, b"UniFi Dream Machine Pro")
put("1.3.6.1.2.1.4.20.1.2.10.0.10.2", INT, 11); put("1.3.6.1.2.1.4.20.1.3.10.0.10.2", IPA, bytes([255, 255, 255, 0]))
for dest, mask, nh, ifi, typ, proto in (("0.0.0.0", "0.0.0.0", "10.0.10.1", 11, 4, 3), ("10.0.10.0", "255.255.255.0", "10.0.10.2", 11, 3, 2)):
    put(f"1.3.6.1.2.1.4.21.1.2.{dest}", INT, ifi); put(f"1.3.6.1.2.1.4.21.1.7.{dest}", IPA, bytes(int(x) for x in nh.split(".")))
    put(f"1.3.6.1.2.1.4.21.1.8.{dest}", INT, typ); put(f"1.3.6.1.2.1.4.21.1.9.{dest}", INT, proto)
    put(f"1.3.6.1.2.1.4.21.1.11.{dest}", IPA, bytes(int(x) for x in mask.split(".")))
put("1.3.6.1.2.1.4.22.1.2.11.10.0.10.1", OCT, bytes([0x74, 0x83, 0xc2, 0x01, 0x02, 0x03]))
put("1.3.6.1.2.1.4.22.1.2.11.10.0.10.50", OCT, bytes([0x00, 0x11, 0x32, 0xaa, 0x00, 0x01]))
KEYS = sorted(MIB)


def enc(typ, val):
    if callable(val):
        val = val()
    if typ in (INT,):
        return _ber(INT, int(val).to_bytes((int(val).bit_length() + 8) // 8 or 1, "big", signed=True))
    if typ in (C32, G32, TT, C64):
        b = int(val).to_bytes((int(val).bit_length() + 8) // 8 or 1, "big")
        return _ber(typ, b)
    if typ == OID:
        return _ber(OID, _oid(val))
    if typ == IPA:
        return _ber(IPA, val)
    return _ber(OCT, val)


def nxt(key):
    import bisect
    i = bisect.bisect_right(KEYS, key)
    return KEYS[i] if i < len(KEYS) else None


class Agent(asyncio.DatagramProtocol):
    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        try:
            _, msg, _ = _ber_read(data, 0)
            _, ver, i = _ber_read(msg, 0)
            _, comm, i = _ber_read(msg, i)
            if comm not in (b"public", b"private"):
                return
            tag, pdu, _ = _ber_read(msg, i)
            _, rid, j = _ber_read(pdu, 0)
            _, a1, j = _ber_read(pdu, j)
            _, a2, j = _ber_read(pdu, j)
            _, vbl, _ = _ber_read(pdu, j)
            oids, k = [], 0
            while k < len(vbl):
                _, vb, k = _ber_read(vbl, k)
                _, o, m = _ber_read(vb, 0)
                vt, vv, _ = _ber_read(vb, m)
                oids.append((tuple(int(x) for x in _oid_str(o).split(".")), vt, vv))
            out, err, eidx = [], 0, 0
            if tag == 0xa0:                                      # GET
                for o, _, _ in oids:
                    out.append((o, enc(*MIB[o]) if o in MIB else b"\x81\x00"))
            elif tag == 0xa1:                                    # GETNEXT
                for o, _, _ in oids:
                    n = nxt(o)
                    out.append((n or o, enc(*MIB[n]) if n else b"\x82\x00"))
            elif tag == 0xa5:                                    # GETBULK
                maxrep = int.from_bytes(a2, "big") or 10
                for o, _, _ in oids:
                    cur = o
                    for _ in range(maxrep):
                        n = nxt(cur)
                        if not n:
                            out.append((cur, b"\x82\x00"))
                            break
                        out.append((n, enc(*MIB[n])))
                        cur = n
            elif tag == 0xa3:                                    # SET
                if comm != b"private":
                    err, eidx = 16, 1                            # authorizationError
                else:
                    for n_, (o, vt, vv) in enumerate(oids):
                        s = ".".join(map(str, o))
                        v = int.from_bytes(vv, "big", signed=True)
                        if s.startswith("1.3.6.1.2.1.2.2.1.7."):
                            STATE["admin"][int(s.split(".")[-1])] = v
                        elif s.startswith("1.3.6.1.2.1.105.1.1.1.3.1."):
                            STATE["poe"][int(s.split(".")[-1])] = v
                        else:
                            err, eidx = 17, n_ + 1               # notWritable
                            break
                        LOG.append((s, v))
                        print("SET", s, v, flush=True)
                        out.append((o, _ber(vt, vv)))
            vbs = b"".join(_ber(0x30, _ber(OID, _oid(".".join(map(str, o)))) + v) for o, v in out) if not err else vbl
            resp_pdu = _ber(0xa2, _ber(0x02, rid) + _ber(0x02, bytes([err])) + _ber(0x02, bytes([eidx])) + _ber(0x30, vbs))
            self.t.sendto(_ber(0x30, _ber(0x02, ver) + _ber(0x04, comm) + resp_pdu), addr)
        except Exception as e:
            print("agent error", e, flush=True)


async def main():
    await asyncio.get_running_loop().create_datagram_endpoint(Agent, local_addr=(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 161))
    print("snmp agent up", flush=True)
    await asyncio.Event().wait()

if __name__ == "__main__":
    asyncio.run(main())
