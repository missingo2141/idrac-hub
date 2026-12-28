# BMC Hub (formerly iDRAC Hub)

A self-hosted web app for managing many servers' management controllers from one screen: Dell iDRAC, HPE iLO,
Lenovo XClarity, Supermicro, Fujitsu iRMC, Cisco CIMC and any other Redfish or IPMI BMC. It also covers Intel vPro (AMT)
PCs, network switches and routers, and UniFi controllers, and has built-in SSH/Telnet terminals and a network scanner
with exportable reports. The install folder and service keep the old `iDRACHub` names, so
updates carry straight on.

- **Dashboard** for every server: health, open issues, CPU and inlet temperatures, fan speeds, power draw and a temperature sparkline. Servers can be put in groups.
- **Any brand of BMC** (see *Supported management controllers*): auto-detected, polled over Redfish, or plain IPMI for older boards.
- **Locked-down sign-in**: named accounts with roles, mandatory authenticator-app 2FA, lockouts, short sessions and an audit trail. Saved BMC passwords are encrypted at rest (see *Security*).
- **Network scanner and reports**: scans the Hub's own networks, typed ranges, or every private range. For each device it reads open ports, service banners, TLS certificates, Windows name, domain and build, SNMP, UPnP, mDNS and NetBIOS, without logging in. It flags security findings, keeps a history, compares two scans, and exports HTML/CSV/JSON reports.
- **Command-line actions as buttons**: forced fan speed, return to automatic fans, the third-party PCIe cooling toggle, iDRAC9 thermal settings, power actions, one-time boot, the identify LED, iDRAC restart and clearing the SEL.
- **Fan policy run by the Hub**: a static % or a temperature curve, with a failsafe. If a temperature goes over the limit, or the iDRAC can't be read, fan control goes back to the iDRAC.
- **Bulk actions** across the servers you select: power, fans, LED or any racadm command.
- **Hardware inventory** (racadm over SSH, works on iDRAC7, 8 and 9):
  - System details: model, service tag, OS and host name, BIOS / iDRAC / Lifecycle Controller versions, licence.
  - CPUs, every memory DIMM, power supplies and PCIe devices.
  - Refreshed in the background every 6 hours.
- **Storage / RAID**: virtual disks with RAID level, state, rebuild progress and remaining redundancy; every physical drive (model, size, state, predicted failure, firmware, serial); controllers and batteries. Problems appear on the dashboard.
- **Network**:
  - The iDRAC's IP settings.
  - The server's network adapters, with MAC addresses, link state and speed.
  - The host OS's IP addresses, found by matching those MAC addresses against the network.
- **Firmware / "what needs updating"**:
  - Compares installed firmware with Dell's official update catalogue (BIOS, iDRAC, RAID, NICs, power supplies, drives).
  - Shows priority, release date and download links.
- **Screen control**:
  1. A live screenshot preview (Redfish on iDRAC9, the web-UI preview on iDRAC7/8).
  2. **Dell's own HTML5 console in the browser, through the Hub.** On iDRAC7/8 (firmware 2.30+) the Hub logs in, serves Dell's viewer page and relays its KVM connection (port 5900), so nothing gets installed or downloaded and there's no login. On iDRAC9 it opens the iDRAC's console with a one-time session.
  3. An **embedded console inside the Hub**: one button. The Hub turns on and configures the iDRAC's VNC server by itself, checks it's answering, and resets it if the password is rejected. It also reconnects if the link drops, and tells you clearly if the iDRAC's licence doesn't include a console. It supports Ctrl+Alt+Del, F-keys and typing from the clipboard.
  4. Virtual media mount and eject by URL.
- **Command line**: a racadm terminal (over SSH), an ipmitool terminal and a Redfish API explorer where links are clickable.
- **Logs**: the SEL and the Lifecycle log, with a filter. There's also a Hub activity/audit log.
- **Switches, routers, UniFi and vPro PCs** (see *Network devices and vPro*): ports, traffic, PoE, VLANs, neighbours and MAC tables; port and PoE control; power control for vPro PCs.
- **SSH and Telnet terminals in the page** for switches, routers and BMCs (admins only).

## Quick start: Windows Server (no Docker)

In **PowerShell as Administrator** on the Windows Server (2016+ or Windows 10+), run:

```powershell
irm https://raw.githubusercontent.com/missingo2141/idrac-hub/main/windows/bootstrap.ps1 | iex
```

That downloads the latest version from GitHub and installs it. To install from a copied zip instead, unzip it and run `powershell -ExecutionPolicy Bypass -File .\windows\install.ps1` in the unzipped folder.

**Updates:** go to **Settings → Updates** and click **Update now**, or tick *Update automatically every night*. The updater:
- downloads the latest commit from GitHub;
- backs up the current version and replaces the code (your `data` folder is never touched);
- updates the Python packages and restarts the hub.

If the new version doesn't start, the previous one is put back automatically. You can also run it by hand: `C:\iDRACHub\windows\update.ps1 -Force`.

The script:
- installs Python 3.12 for all users, if it isn't already installed;
- copies the app to `C:\iDRACHub` and installs its packages;
- opens TCP 9443 in the firewall (Domain/Private profiles);
- registers an **"iDRAC Hub"** scheduled task that starts at boot as SYSTEM and restarts itself if it crashes.

When it finishes, it prints the URL, for example `https://<server-ip>:9443`.

- Manage it: `C:\iDRACHub\windows\manage.ps1 status|restart|stop|start|log`
- Upgrade: unzip the new version and run `install.ps1` again. Your `data` folder is kept.
- Remove: `C:\iDRACHub\windows\uninstall.ps1` (add `-RemoveEverything` to delete the data too)
- Other port or folder: `install.ps1 -Port 9444 -InstallDir D:\iDRACHub`

**Running alongside other apps (e.g. War Room):** the hub uses only port 9443 and its own task, firewall rule, folder and Python. War Room uses Node on 8080/8443, so the two don't overlap. If 9443 is ever taken, the installer stops without changing anything.

The server needs internet access during install (python.org and pypi.org). After that it only talks to your iDRACs.

**ipmitool on Windows:** you don't need it. The fan controls and `raw ...` commands use a built-in Python IPMI library (pyghmi). For the full ipmitool tab (`sdr`, `sel`, `chassis` and so on), install Dell's *iDRAC Tools for Windows*. The hub finds `ipmitool.exe` under `C:\Program Files\Dell\SysMgt`. You can also point the `IPMITOOL` environment variable at any `ipmitool.exe`.

**Alternative: Hyper-V VM.** Make a small Ubuntu Server VM (1 vCPU, 1 GB RAM) on an *external* virtual switch, so it's on the same network as the iDRACs. Then run `./run-local.sh`, or install Docker and use the section below.

## Quick start (Docker, any Linux box / Proxmox VM or LXC)

```bash
unzip idrac-hub.zip && cd idrac-hub
docker compose up -d --build
```

Open **https://<hub-ip>:9443**. The certificate is self-signed, so accept the warning. Set an admin password, then use **Network scan** or **+ Add device**.

Without Docker, on Debian, Ubuntu or a Proxmox LXC:
```bash
apt install python3-venv ipmitool
./run-local.sh            # or: python3 serve.py --port 9443
```

Everything lives in `./data` (`C:\iDRACHub\data` on Windows): the database, `secret.key` (the credential encryption key) and the TLS cert. **Back up `data/` as a whole.** The saved passwords can't be decrypted without `secret.key`.

## Supported management controllers

| Vendor | Detected as | Monitoring, power, LED, logs, inventory, virtual media | Fan control | Console |
|---|---|---|---|---|
| Dell | iDRAC7/8/9/10 | Redfish (+ racadm over SSH for the richest inventory) | Yes (IPMI raw; thermal settings on iDRAC9 3.34+) | Embedded in the Hub |
| HPE | iLO 4/5/6 | Redfish (IML log, iLO licence) | No (iLO doesn't allow it) | Opens iLO's HTML5 console |
| Lenovo | XClarity Controller / IMM2 | Redfish | No | Opens XCC's console |
| Supermicro | X10/X11/X12/H11/H12 BMC | Redfish; IPMI on older boards | Yes (IPMI fan mode + zone duty) | Opens the BMC's HTML5 iKVM |
| Fujitsu, Cisco, Huawei/xFusion, Inspur, Gigabyte, ASRock Rack, ASUS, Intel, AMI MegaRAC, OpenBMC | by Redfish / IPMI vendor IDs | Redfish, or IPMI | No | Opens the BMC's web console |
| Anything else with IPMI 2.0 | "IPMI controller" | IPMI: sensors, power, boot device, identify, SEL, FRU | No | — |

When adding a server, **Advanced** lets you force Redfish or IPMI. "Automatic" tries Redfish first, falls back to IPMI, and re-checks Redfish every 10 minutes.

## Network devices and vPro

Use **+ Add device** and pick a type. The scanner also offers the right type on its **Add** button.

| Type | How the Hub talks to it | What you get |
|---|---|---|
| **Switch** (Cisco, HPE/Aruba, Dell, Juniper, Netgear, TP-Link, MikroTik, Ubiquiti EdgeSwitch, anything with SNMP) | SNMP v1/v2c/v3 | Every port's status, speed, description, live in/out traffic and errors; PoE status and watts with the PSE budget; VLANs; LLDP neighbours; the MAC address table; CPU, memory and temperatures. **Disable/enable ports** and **PoE on/off/power-cycle** when a write community (or a v3 user with write access) is set. |
| **Router / firewall** | SNMP | Interfaces and traffic, IP addresses, the routing table, ARP, uptime, CPU/memory. Basic viewing, plus SSH/Telnet. |
| **UniFi controller** (UDM / Cloud Key / UniFi OS, or the classic Network app) | The controller's local API | Every UniFi device with status, firmware updates, clients and WAN; switch ports with PoE. **PoE power-cycle, port disable/enable, restart, locate.** Use a *local* admin account, not a Ubiquiti cloud login. |
| **Intel vPro PC** (AMT) | WS-Management on 16992 (or TLS on 16993) | Power state, model, serial, BIOS, CPU, memory, AMT network settings, the AMT event log. **Power on, graceful shutdown/restart (needs Intel LMS in the OS), power off, reset, power cycle.** Works whether the PC is on or off. |

- **Finding vPro PCs:** the scanner checks ports 16992–16995 and reads the AMT version from the login challenge, without logging in. AMT has to be provisioned (enabled in MEBx or by Intel EMA) before it answers. For the remote screen use the AMT web UI, MeshCommander or Intel EMA; the Hub doesn't relay AMT KVM.
- **Permissions:** viewers can look. Operators can power-cycle PoE, restart UniFi devices and control vPro power. **Disabling a port or turning PoE off** asks for your password and 2FA again, because it can cut off a link (including the one the Hub uses). Adding or editing devices is admin only.
- **Secrets:** SNMP communities, SNMPv3 keys and device passwords are encrypted at rest like BMC passwords, and never sent back to the browser.

## Built-in terminal (SSH / Telnet)

Every switch, router and BMC has a **Terminal** tab: a full terminal window (xterm.js) in the browser, with the Hub making the SSH or Telnet connection. The Hub's saved login is used for SSH unless you type another.

- Admins only. Each session asks you to confirm your password and 2FA code, and uses a single-use ticket valid for 60 seconds.
- The SSH host key fingerprint (SHA256) is shown when you connect.
- Session start, end, user and target are recorded in Activity. Keystrokes are not recorded.
- **Telnet is unencrypted.** The page warns you. Use SSH wherever the device supports it.

## Network scanner

- **What to scan**: tick the Hub's own networks, type ranges (`10.0.0.0/24`, `10.0.0.10-60`, single IPs), add exclusions, or tick a whole **private range**. Private ranges are swept in two stages: first find which /24 networks answer at a gateway address (`.1` / `.254`) or appear in the ARP table, then scan only those. Rough times: 192.168.x.x about 15 s, 172.16–31.x.x about 1 min, 10.x.x.x 10–15 min.
- **Port profiles**: Quick (23 ports), Standard (104, recommended), Deep (411). Live hosts are found first, so the deep profile only runs against devices that exist.
- **Detail gathered (all read-only, no logins)**:
  - service banners (SSH/FTP/SMTP/VNC/MySQL/Redis versions);
  - TLS certificate subject, issuer, alternative names, expiry, key and TLS version;
  - web title and server header;
  - Windows computer name, domain, DNS name and build (from the SMB handshake);
  - SNMP description, name and location (with the community strings you give);
  - UPnP model, manufacturer and serial; mDNS names and services; NetBIOS;
  - reverse DNS, MAC and manufacturer;
  - IPMI version and anonymous-login status; Redfish vendor for any BMC;
  - Intel AMT (vPro) version, and whether a device looks like a switch, router or UniFi controller.
- **Findings**: Telnet/FTP/rsh open, readable SNMP, IPMI anonymous login, unauthenticated databases and Docker API, SMBv1-only, expired or weak certificates, BMC web pages on plain HTTP, and more, each graded high, medium, low or info.
- **History & reports**: the last 100 scans are kept. Each exports as a self-contained **HTML report** (opens anywhere, prints cleanly), **CSV** (one row per device) or **JSON** (everything). **Compare** any two scans to see new, missing and changed devices.
- Scan only networks you're responsible for.

## Prepare each iDRAC

| Feature | iDRAC setting |
|---|---|
| Dashboard, power, logs, thermal settings, screenshot, console launch | Redfish (on by default on iDRAC9 and iDRAC8 2.40+) |
| Forced fan speed, fan policy, ipmitool tab | **iDRAC Settings → Connectivity → Network → IPMI Settings → Enable IPMI over LAN** |
| racadm tab, VNC fallback | SSH enabled (on by default) |
| Embedded console | Enterprise or Datacenter licence (the Hub's "Enable VNC" button configures the rest) |

Use an iDRAC account with Administrator privileges if you want to use every feature.

## Fan control: read this

- **iDRAC7/8 (12G/13G) and iDRAC9 older than 3.34.34.34** accept the classic raw commands (`raw 0x30 0x30 0x01 0x00` / `0x02 0xff <pct>`). The Hub's fan slider and fan policy use these.
- **iDRAC9 3.34.34.34 and later** reject those commands with "Insufficient privilege". Dell removed them on purpose. Use the **iDRAC9 thermal settings** panel instead (minimum fan speed, fan speed offset, thermal profile). It's the supported way to make an iDRAC9 quieter. You can only get raw control back by downgrading the firmware, and Dell blocks downgrades below 7.00.00.172 once you're on 7.x.
- **FX2s / FC640 blades**: the chassis fans belong to the **CMC**, not to the blade iDRACs. That's why the blades show no fans. Add the CMC's IP as well (the dashboard part won't fill in, but the racadm tab works against it) and use the CMC's racadm/thermal options there.
- The Hub only runs its failsafe while a **fan policy** is active. If you set a manual % with the slider, it stays at that speed until you click "Back to automatic" or the iDRAC resets.

## Screen control notes

- **Launch iDRAC console** uses Dell's `GetKVMSession` Redfish action (iDRAC9 4.x+) to get a temporary login. It then opens `https://<idrac>/console?...` in a new tab, so your browser needs to be able to reach the iDRAC directly. On older firmware it just opens the normal console login.
- **The embedded console** turns on the iDRAC's VNC server with a random 8-character password and VNC TLS switched off. It uses port 5901 by default, and you can change the port per server. The Hub then bridges the browser's WebSocket to that port, so only the Hub needs to reach the iDRAC. Note that this means traffic between the Hub and the iDRAC isn't encrypted. Keep it on your management VLAN.
- The **screenshot preview** uses `DellLCService.ExportServerScreenShot` (iDRAC9).

## Security

The Hub holds admin logins for every server, so its own sign-in is deliberately strict.

- **Accounts and roles**:
  - viewer: read-only;
  - operator: power, console, fans, scans, PoE power-cycles;
  - admin: users, devices, settings, terminals, raw racadm/IPMI/SSH and Redfish writes.
- **Passwords**: Argon2id hashing, 12+ characters, common passwords refused.
- **2FA is mandatory** for every account: authenticator app (TOTP), with codes that can't be reused, plus 10 single-use recovery codes (stored hashed). New users get a temporary password and enrol at first sign-in.
- **Brute force**: 5 wrong attempts lock an account for 15 min, doubling each time up to a day. 15 failures from one address block that address. Unknown usernames behave identically, so accounts can't be probed.
- **Sessions**:
  - only a hash of each session token is stored;
  - cookies are `HttpOnly`, `SameSite=Strict`, `Secure` with the `__Host-` prefix, and end when the browser closes;
  - sessions also end after 30 idle minutes or 12 hours (both adjustable), and on password, role or 2FA changes;
  - you can see and sign out your other devices.
- **Re-confirmation**: changing users, servers, security settings or updates, and running raw commands, ask for your password and a fresh 2FA code (valid 10 minutes).
- **Browser protections**: requests that don't come from the Hub's own page are refused (cross-site request forgery). The Hub's pages send a strict Content Security Policy plus `nosniff`, `X-Frame-Options` and `Referrer-Policy` headers.
- **IP allowlist** (Settings → Security). It can't be set in a way that locks out your current address.
- **At rest**:
  - BMC passwords and 2FA secrets are encrypted (Fernet).
  - On Windows the key is wrapped with **DPAPI**, so it only works on that machine, and the data folder is restricted to SYSTEM and Administrators.
  - Deleted records are overwritten (`secure_delete`).
  - Back up the key with `serve.py --export-key`.
- **Audit**: every sign-in, failure, change, command and export is in Activity, with the user and address (exportable as CSV).
- **Network**: run the Hub on your management network. Don't port-forward it to the internet; use Tailscale, WireGuard or similar for remote access. BMC TLS certificates aren't verified, because BMCs ship with self-signed ones. To use your own reverse proxy, set `HTTP_ONLY=1` and terminate TLS there (WebSocket support is needed for consoles).

### Recovery (on the Hub's own computer, PowerShell as Administrator)

```powershell
cd C:\iDRACHub
.\venv\Scripts\python.exe serve.py --reset-password    # new password for an account; clears its 2FA, signs it out
.\venv\Scripts\python.exe serve.py --list-users
.\venv\Scripts\python.exe serve.py --unlock admin      # clear lockouts
.\venv\Scripts\python.exe serve.py --clear-allowlist   # if the IP allowlist locked you out
.\venv\Scripts\python.exe serve.py --export-key        # print the encryption key for your backup
```

**Upgrading from the single-password version**: your old password becomes the account **`admin`**. At the first sign-in you choose a 12+ character password and set up 2FA.

## Testing without hardware

`mock/mock_snmp.py <ip>` (a 10-port PoE switch over SNMP), `mock/mock_cli.py <ip>` (switch CLI over SSH and Telnet),
`mock/mock_unifi.py <ip>` (a UniFi OS controller) and `mock/mock_amt.py <ip>` (a vPro PC) imitate the network devices.

`mock/mock_vendor.py hpe|lenovo|supermicro|openbmc <ip>` imitates those vendors' BMCs (Redfish layout, log locations, LED and reset quirks).
`mock/mock_idrac8.py` is an iDRAC8-style front with the legacy web API and the HTML5 viewer. `mock/mock_idrac.py` is a fake iDRAC9 Redfish service:
```bash
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=mock -keyout /tmp/k -out /tmp/c
python3 -m uvicorn mock.mock_idrac:app --host 127.0.0.2 --port 443 --ssl-keyfile /tmp/k --ssl-certfile /tmp/c
# add 127.0.0.2 with root / calvin
```

## Credits

The iDRAC7/8 HTML5 console relay follows the approach of [Rust Drac](https://github.com/karubits/rustdrac) by Karubits (MIT licence): the login, console session id, viewer URL and the stand-in for the iDRAC web UI window.

## Layout

```
app/main.py        API, roles/permissions, security headers, WebSocket bridges
app/auth.py        accounts, Argon2id, TOTP 2FA, lockouts, sessions
app/crypto.py      encryption at rest (DPAPI-wrapped key on Windows)
app/vendors.py     vendor detection + per-vendor capabilities
app/redfish.py     Redfish client for any vendor (+ Dell OEM extras)
app/rfinventory.py hardware inventory over Redfish
app/ipmi.py        IPMI: raw commands, Dell/Supermicro fans, IPMI-only polling (ipmi_ops.py)
app/ssh.py         racadm / BMC CLI over SSH
app/discovery.py   network scanner (stages, classification, findings, history)
app/probes.py      banner / TLS / SMB / SNMP / mDNS / UPnP / IPMI probes
app/reports.py     HTML / CSV / JSON scan reports
app/poller.py      background polling, issue detection, fan-policy engine
app/devices.py     device types (BMC, vPro, switch, router, UniFi) and their settings/secrets
app/snmp.py        SNMP v1/v2c/v3 client; netdev.py = switch/router views and port/PoE control
app/unifi.py       UniFi controller API; amt.py = Intel AMT over WS-Management
app/terminal.py    SSH / Telnet bridge for the in-page terminal
static/            web UI (no build step); console.html = noVNC viewer
vendor/novnc       noVNC 1.5.0 (MPL-2.0)
vendor/xterm       xterm.js 6.0.0 + fit addon (MIT)
```

## Forgot the Hub password?

See *Security → Recovery* above: `serve.py --reset-password` on the Hub's computer. Your servers and their saved logins are kept.
