#!/bin/sh
# Run without Docker (Debian/Ubuntu/Proxmox LXC): needs python3-venv (ipmitool optional)
set -e
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -q -r requirements.txt
exec python serve.py "$@"
