# iDRAC Hub

A self-hosted web app for managing many Dell iDRACs from one screen.

- **Dashboard** for every iDRAC: health, open issues, CPU and inlet temperatures, fan speeds, power draw and a temperature sparkline. Servers can be put in groups.
- **Saved logins**: passwords are encrypted at rest, and an admin password protects the Hub itself.
- **Network scanner** (like Advanced IP Scanner). For every device that answers it shows the name (NetBIOS / reverse DNS), the manufacturer (from the MAC address and TLS certificate), the MAC address, the device type and its open ports. iDRACs (iDRAC7, 8 and 9), CMCs, iLOs and other BMCs are highlighted, and you can add them one at a time or several at once.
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

Open **https://<hub-ip>:9443**. The certificate is self-signed, so accept the warning. Set an admin password, then use **Discover** or **+ Add iDRAC**.

Without Docker, on Debian, Ubuntu or a Proxmox LXC:
```bash
apt install python3-venv ipmitool
./run-local.sh            # or: python3 serve.py --port 9443
```

Everything lives in `./data` (`C:\iDRACHub\data` on Windows): the database, `secret.key` (the credential encryption key) and the TLS cert. **Back up `data/` as a whole.** The saved passwords can't be decrypted without `secret.key`.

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

- Run the Hub on your management network. **Don't port-forward it to the internet**: it holds admin logins for all your servers. For remote access, use Tailscale, WireGuard or similar.
- iDRAC TLS certificates aren't verified, because iDRACs ship with self-signed certificates.
- To use your own reverse proxy, set `HTTP_ONLY=1` and terminate TLS there. The proxy needs WebSocket support for the embedded console.

## Testing without hardware

`mock/mock_idrac.py` is a fake iDRAC9 Redfish service:
```bash
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=mock -keyout /tmp/k -out /tmp/c
python3 -m uvicorn mock.mock_idrac:app --host 127.0.0.2 --port 443 --ssl-keyfile /tmp/k --ssl-certfile /tmp/c
# add 127.0.0.2 with root / calvin
```

## Credits

The iDRAC7/8 HTML5 console relay follows the approach of [Rust Drac](https://github.com/karubits/rustdrac) by Karubits (MIT licence): the login, console session id, viewer URL and the stand-in for the iDRAC web UI window.

## Layout

```
app/main.py        API + WebSocket VNC bridge
app/redfish.py     Redfish client (sessions, thermal, power, logs, screenshot, KVM session)
app/ipmi.py        ipmitool wrapper + Dell fan raw commands
app/ssh.py         racadm over SSH
app/discovery.py   network scanner
app/poller.py      background polling, issue detection, fan-policy engine
static/            web UI (no build step); console.html = noVNC viewer
vendor/novnc       noVNC 1.5.0 (MPL-2.0)
```

## Forgot the Hub password?

On the Windows server, in PowerShell as Administrator:

```powershell
C:\iDRACHub\venv\Scripts\python.exe C:\iDRACHub\serve.py --reset-password
```

Then open the Hub and set a new password. Your servers and their saved logins are kept.
