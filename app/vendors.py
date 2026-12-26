"""Management-controller vendors: how to recognise them and what each can do.

Everything standard (power, health, sensors, logs, inventory, virtual media, BMC reset) goes through
Redfish (DMTF) or plain IPMI and works on any vendor. This file only holds the differences.
"""
import re

# key -> display info and capabilities
VENDORS = {
    "dell": {"name": "Dell", "bmc": "iDRAC", "fan": "dell", "screenshot": True, "console": "hub"},
    "hpe": {"name": "HPE", "bmc": "iLO", "fan": None, "screenshot": False, "console": "web"},
    "lenovo": {"name": "Lenovo", "bmc": "XClarity Controller", "fan": None, "screenshot": False, "console": "web"},
    "supermicro": {"name": "Supermicro", "bmc": "BMC", "fan": "supermicro", "screenshot": False, "console": "web"},
    "fujitsu": {"name": "Fujitsu", "bmc": "iRMC", "fan": None, "screenshot": False, "console": "web"},
    "cisco": {"name": "Cisco", "bmc": "CIMC", "fan": None, "screenshot": False, "console": "web"},
    "huawei": {"name": "Huawei / xFusion", "bmc": "iBMC", "fan": None, "screenshot": False, "console": "web"},
    "inspur": {"name": "Inspur", "bmc": "BMC", "fan": None, "screenshot": False, "console": "web"},
    "gigabyte": {"name": "Gigabyte", "bmc": "BMC (MegaRAC)", "fan": None, "screenshot": False, "console": "web"},
    "asrock": {"name": "ASRock Rack", "bmc": "BMC", "fan": None, "screenshot": False, "console": "web"},
    "asus": {"name": "ASUS", "bmc": "ASMB", "fan": None, "screenshot": False, "console": "web"},
    "intel": {"name": "Intel", "bmc": "BMC", "fan": None, "screenshot": False, "console": "web"},
    "ami": {"name": "AMI MegaRAC", "bmc": "BMC", "fan": None, "screenshot": False, "console": "web"},
    "openbmc": {"name": "OpenBMC", "bmc": "BMC", "fan": None, "screenshot": False, "console": "web"},
    "other": {"name": "Generic", "bmc": "BMC", "fan": None, "screenshot": False, "console": "web"},
}

# text (from Redfish Vendor/Manufacturer/Model/Oem keys, IPMI manufacturer IDs, web titles) -> vendor
_PATTERNS = [
    ("dell", r"\bdell\b|idrac"), ("hpe", r"\bhpe?\b|hewlett|\bilo\b|integrated lights"),
    ("lenovo", r"lenovo|xclarity|\bxcc\b|\bimm2?\b"), ("supermicro", r"supermicro|super micro"),
    ("fujitsu", r"fujitsu|\birmc\b|\bts fujitsu"), ("cisco", r"cisco|\bcimc\b"),
    ("huawei", r"huawei|xfusion|\bibmc\b"), ("inspur", r"inspur"), ("gigabyte", r"gigabyte|giga-byte"),
    ("asrock", r"asrock"), ("asus", r"\basus|asustek|asmb"), ("intel", r"\bintel\b"),
    ("openbmc", r"openbmc"), ("ami", r"\bami\b|megarac|american megatrends"),
]

# IPMI "Get Device ID" manufacturer IDs (IANA enterprise numbers)
IPMI_MFR = {674: "dell", 11: "hpe", 47196: "hpe", 19046: "lenovo", 2: "lenovo", 10876: "supermicro",
            47488: "supermicro", 10368: "fujitsu", 231: "fujitsu", 5771: "cisco", 2011: "huawei",
            58132: "huawei", 37945: "inspur", 15370: "gigabyte", 49622: "asrock", 2623: "asus",
            343: "intel", 7244: "intel", 20974: "ami", 49769: "openbmc"}


def match(*texts):
    blob = " ".join(str(t) for t in texts if t).lower()
    for key, pat in _PATTERNS:
        if re.search(pat, blob):
            return key
    return None


def detect_redfish(root: dict, manager: dict | None = None, system: dict | None = None):
    """-> (vendor key, BMC display name like 'iLO 5', BMC firmware)"""
    manager, system = manager or {}, system or {}
    oem_keys = " ".join(list((root.get("Oem") or {}).keys()) + list((manager.get("Oem") or {}).keys()))
    v = match(root.get("Vendor"), oem_keys, manager.get("Manufacturer"), manager.get("Model"),
              system.get("Manufacturer"), root.get("Product"), root.get("Name")) or "other"
    model = manager.get("Model") or ""
    bmc = VENDORS[v]["bmc"]
    if v == "hpe":
        m = re.search(r"iLO\s*(\d+)", model + " " + oem_keys + " " + str(root.get("Oem")), re.I)
        bmc = f"iLO {m.group(1)}" if m else "iLO"
    elif v == "dell":
        m = re.search(r"(\d+)G", model)       # Dell reports e.g. '14G Monolithic'
        gen = int(m.group(1)) if m else None
        bmc = {12: "iDRAC7", 13: "iDRAC8", 14: "iDRAC9", 15: "iDRAC9", 16: "iDRAC9", 17: "iDRAC10"}.get(gen, "iDRAC")
    elif v == "lenovo":
        bmc = "XClarity Controller" + (" 2" if "xcc2" in model.lower() else "") if "imm" not in model.lower() else "IMM2"
    elif v == "fujitsu":
        m = re.search(r"iRMC\s*S?(\d)", model, re.I)
        bmc = f"iRMC S{m.group(1)}" if m else "iRMC"
    return v, bmc, manager.get("FirmwareVersion")


def info(v):
    return VENDORS.get(v or "other", VENDORS["other"])


def console_url(vendor, host, port=443):
    """Where each vendor's own browser console lives (the Hub embeds Dell's itself)."""
    base = f"https://{host}" + ("" if int(port or 443) == 443 else f":{port}")
    return {
        "hpe": base + "/irc.html",                       # iLO 5/6 HTML5 remote console (needs the iLO session)
        "lenovo": base + "/#/remote-console",
        "supermicro": base + "/cgi/url_redirect.cgi?url_name=man_ikvm_html5_bootstrap",
        "fujitsu": base + "/avr.htm",
        "cisco": base + "/kvmViewer.html",
    }.get(vendor, base + "/")


def fan_note(vendor):
    return {
        "dell": None,
        "supermicro": "Uses Supermicro's IPMI fan commands (X10/X11/X12/H12 boards). Fan mode 'Full' is set first, "
                      "then each zone's duty cycle.",
        "hpe": "HPE iLO doesn't allow fan speeds to be set. Use the iLO's Fan Settings (Increased cooling / Optimal) "
               "or BIOS workload profile instead.",
        "lenovo": "Lenovo XClarity doesn't allow fan speeds to be set directly; set the thermal mode in BIOS/UEFI.",
    }.get(vendor, "This controller has no supported way to set fan speeds - the Hub shows them read-only.")
