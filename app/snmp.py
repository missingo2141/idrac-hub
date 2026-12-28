"""SNMP v1 / v2c / v3 client (pysnmp, asyncio) with walk / bulk-walk / get / set."""
import asyncio

from pysnmp.hlapi.v3arch.asyncio import (CommunityData, ContextData, ObjectIdentity, ObjectType, SnmpEngine,
                                         UdpTransportTarget, UsmUserData, bulk_walk_cmd, get_cmd, set_cmd, walk_cmd)
from pysnmp.hlapi.v3arch.asyncio import (usmAesCfb128Protocol, usmAesCfb256Protocol, usmDESPrivProtocol,
                                         usmHMACMD5AuthProtocol, usmHMACSHAAuthProtocol, usmHMAC192SHA256AuthProtocol,
                                         usmHMAC384SHA512AuthProtocol, usmNoAuthProtocol, usmNoPrivProtocol)
from pysnmp.proto import rfc1902

from . import devices

AUTH = {"none": usmNoAuthProtocol, "MD5": usmHMACMD5AuthProtocol, "SHA": usmHMACSHAAuthProtocol,
        "SHA256": usmHMAC192SHA256AuthProtocol, "SHA512": usmHMAC384SHA512AuthProtocol}
PRIV = {"none": usmNoPrivProtocol, "DES": usmDESPrivProtocol, "AES": usmAesCfb128Protocol, "AES256": usmAesCfb256Protocol}
_engine = None


class SNMPError(Exception):
    pass


def engine():
    global _engine
    if _engine is None:
        _engine = SnmpEngine()
    return _engine


def auth_for(row, write=False):
    s, sec = devices.settings(row), devices.secrets(row)
    ver = str(s.get("snmp_version") or "2c")
    if ver == "3":
        return UsmUserData(s.get("snmp_user") or "",
                           authKey=sec.get("snmp_auth_key") or None, privKey=sec.get("snmp_priv_key") or None,
                           authProtocol=AUTH.get(s.get("snmp_auth_proto") or ("SHA" if sec.get("snmp_auth_key") else "none")),
                           privProtocol=PRIV.get(s.get("snmp_priv_proto") or ("AES" if sec.get("snmp_priv_key") else "none")))
    comm = (sec.get("snmp_write_community") if write else None) or sec.get("snmp_community") or "public"
    return CommunityData(comm, mpModel=0 if ver == "1" else 1)


class Client:
    def __init__(self, row, write=False, timeout=2.5, retries=1):
        self.row, self.host = row, row["host"]
        self.port = int(devices.settings(row).get("snmp_port") or 161)
        self.auth = auth_for(row, write)
        self.v1 = isinstance(self.auth, CommunityData) and self.auth.message_processing_model == 0
        self.timeout, self.retries = timeout, retries
        self._t = None

    async def target(self):
        if self._t is None:
            self._t = await UdpTransportTarget.create((self.host, self.port), timeout=self.timeout, retries=self.retries)
        return self._t

    @staticmethod
    def _check(ei, es, eidx, vbs):
        if ei:
            raise SNMPError(str(ei))
        if es:
            raise SNMPError(f"{es.prettyPrint()} at {vbs[int(eidx) - 1][0] if eidx and vbs else '?'}")

    async def get(self, *oids):
        ei, es, eidx, vbs = await get_cmd(engine(), self.auth, await self.target(), ContextData(),
                                          *[ObjectType(ObjectIdentity(o)) for o in oids])
        self._check(ei, es, eidx, vbs)
        return {str(o): v for o, v in vbs if v.__class__.__name__ not in ("NoSuchObject", "NoSuchInstance", "EndOfMibView")}

    async def walk(self, oid, limit=5000):
        """-> [(suffix_after_oid, value)]"""
        out = []
        base = tuple(int(x) for x in oid.split("."))
        gen = (walk_cmd(engine(), self.auth, await self.target(), ContextData(), ObjectType(ObjectIdentity(oid)),
                        lexicographicMode=False) if self.v1 else
               bulk_walk_cmd(engine(), self.auth, await self.target(), ContextData(), 0, 30,
                             ObjectType(ObjectIdentity(oid)), lexicographicMode=False))
        async for ei, es, eidx, vbs in gen:
            if ei:
                if not out:
                    raise SNMPError(str(ei))
                break
            if es:
                break
            for o, v in vbs:
                t = tuple(o)
                if t[:len(base)] != base:
                    return out
                if v.__class__.__name__ in ("NoSuchObject", "NoSuchInstance", "EndOfMibView"):
                    continue
                out.append((".".join(map(str, t[len(base):])), v))
                if len(out) >= limit:
                    return out
        return out

    async def set_int(self, oid, value):
        ei, es, eidx, vbs = await set_cmd(engine(), self.auth, await self.target(), ContextData(),
                                          ObjectType(ObjectIdentity(oid), rfc1902.Integer(int(value))))
        if ei and "timeout" in str(ei).lower():
            raise SNMPError("The device didn't answer the write. Check the write community / SNMPv3 user has write access.")
        if es and es.prettyPrint() in ("authorizationError", "noAccess", "readOnly", "notWritable", "noCreation"):
            raise SNMPError(f"The switch refused the change ({es.prettyPrint()}). Set a write community, or an SNMPv3 user "
                            "with write access, in this device's Edit tab - and allow writes on the switch.")
        self._check(ei, es, eidx, vbs)
        return True


def text(v):
    try:
        b = v.asOctets()
        s = b.decode("utf-8")
        return s if s.isprintable() or "\n" in s else b.hex(":")
    except Exception:
        return v.prettyPrint()


def num(v):
    try:
        return int(v)
    except Exception:
        return None


def mac(v):
    try:
        b = v.asOctets()
        return ":".join(f"{x:02X}" for x in b) if len(b) == 6 else None
    except Exception:
        return None
