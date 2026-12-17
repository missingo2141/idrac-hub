#!/bin/sh
# Update a Linux (non-Docker) install from GitHub. Keeps data/. Restart the hub afterwards.
set -e
cd "$(dirname "$0")"
REPO=$(python3 -c "import json;print(json.load(open('update.json')).get('repo','missingo2141/idrac-hub'))" 2>/dev/null || echo missingo2141/idrac-hub)
BRANCH=$(python3 -c "import json;print(json.load(open('update.json')).get('branch','main'))" 2>/dev/null || echo main)
TMP=$(mktemp -d)
curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" | tar xz -C "$TMP"
SRC=$(dirname "$(find "$TMP" -name serve.py -path '*/serve.py' | head -1)")
[ -f "$SRC/app/main.py" ] || { echo "Download looks incomplete"; exit 1; }
for i in app static vendor windows serve.py requirements.txt README.md update.sh run-local.sh; do
  [ -e "$SRC/$i" ] && rm -rf "./$i" && cp -r "$SRC/$i" .
done
[ -d .venv ] && . .venv/bin/activate && pip install -q -r requirements.txt
rm -rf "$TMP"
echo "Updated from $REPO@$BRANCH - restart the hub (e.g. systemctl restart idrac-hub, or re-run ./run-local.sh)"
