"""Device kinds the Hub manages and their per-device settings.

  bmc     - server management controller (iDRAC, iLO, XCC, Supermicro, ... over Redfish/IPMI)
  amt     - Intel vPro / AMT desktop or laptop (WS-Management)
  switch  - network switch (SNMP; SSH/Telnet terminal)
  router  - router / firewall (SNMP; SSH/Telnet terminal)
  unifi   - UniFi Network controller (UDM / Cloud Key / self-hosted) - manages UniFi switches, gateways, APs

settings (plain JSON): snmp version/port, terminal protocol/port, UniFi site, AMT TLS...
secrets  (encrypted JSON): SNMP communities, SNMPv3 keys.
"""
import json

from .crypto import decrypt, encrypt

KINDS = {
    "bmc": "Server (BMC)", "amt": "Intel vPro (AMT)", "switch": "Switch", "router": "Router / firewall",
    "unifi": "UniFi controller",
}
SECRET_KEYS = ("snmp_community", "snmp_write_community", "snmp_auth_key", "snmp_priv_key")


def kind(row):
    return (row.get("kind") or "bmc") if row else "bmc"


def settings(row):
    try:
        return json.loads(row.get("settings") or "{}")
    except ValueError:
        return {}


def secrets(row):
    try:
        return json.loads(decrypt(row["secrets_enc"])) if row.get("secrets_enc") else {}
    except Exception:
        return {}


def split(values: dict, old_row=None):
    """Incoming form values -> (settings json, secrets_enc). Blank secrets keep the saved value."""
    old = secrets(old_row) if old_row else {}
    sec = {k: (values.get(k) if values.get(k) not in (None, "") else old.get(k)) for k in SECRET_KEYS}
    sec = {k: v for k, v in sec.items() if v}
    plain = {k: v for k, v in values.items() if k not in SECRET_KEYS and v is not None}
    return json.dumps(plain), (encrypt(json.dumps(sec)) if sec else "")


def public_settings(row):
    """Settings for the UI: secrets only as 'set / not set'."""
    s = settings(row)
    sec = secrets(row)
    for k in SECRET_KEYS:
        s[k + "_set"] = bool(sec.get(k))
    return s


def term_default(row):
    s = settings(row)
    proto = s.get("term") or ("ssh" if kind(row) in ("bmc", "switch", "router") else None)
    port = int(s.get("term_port") or (23 if proto == "telnet" else row.get("ssh_port") or 22))
    return proto, port
