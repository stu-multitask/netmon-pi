#!/bin/bash
# netmon installer: line + home network dashboard for the Pi.
# Run as the normal user (not with sudo):   bash netmon-install.sh
# Re-running it upgrades the program and keeps your settings and data.
set -euo pipefail
if [[ $EUID -eq 0 ]]; then echo "Run this as your normal user (e.g. pi), not with sudo."; exit 1; fi
DEST="$HOME/netmon"
echo "Installing netmon to $DEST ..."
mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
# unpack the program files appended below this script
sed '1,/^__PAYLOAD_BELOW__$/d' "$0" | base64 -d | tar xz -C "$TMP"
cp -r "$TMP"/netmon/netmon.py "$TMP"/netmon/static "$TMP"/netmon/README.txt "$TMP"/netmon/config.ini.template "$DEST"/
cp -r "$TMP"/netmon/bin "$TMP"/netmon/licences "$DEST"/ && chmod +x "$DEST/bin/dsl"
mkdir -p "$DEST/data"

if [[ ! -f "$DEST/config.ini" ]]; then
  user="$(grep -oP '^FRITZ_USER="\$\{FRITZ_USER:-\K[^}]*' "$HOME/fritzdump-resync.sh" 2>/dev/null || true)"
  topic="pi-smoke-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  sed -e "s/__FRITZ_USER__/${user}/" -e "s/__NTFY_TOPIC__/${topic}/" "$DEST/config.ini.template" > "$DEST/config.ini"
  chmod 600 "$DEST/config.ini"
  echo "Created $DEST/config.ini (FRITZ!Box user: ${user:-not found, edit config.ini})"
else
  echo "Keeping your existing $DEST/config.ini"
fi

if ! command -v speedtest-cli >/dev/null 2>&1; then
  echo "Installing speedtest-cli (for speed tests) ..."
  sudo apt-get install -y speedtest-cli >/dev/null 2>&1 || echo "  Could not install speedtest-cli; speed tests will show an error until it is installed."
fi

sudo tee /etc/systemd/system/netmon.service >/dev/null <<UNIT
[Unit]
Description=netmon line and network dashboard
After=network-online.target
Wants=network-online.target

[Service]
User=$USER
WorkingDirectory=$DEST
ExecStart=/usr/bin/python3 $DEST/netmon.py $DEST/config.ini
Restart=always
RestartSec=10
Nice=5

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable netmon >/dev/null 2>&1
sudo systemctl restart netmon
sleep 3
port="$(awk -F' *= *' '/^port/ {print $2; exit}' "$DEST/config.ini")"
ip="$(hostname -I | awk '{print $1}')"
if systemctl is-active --quiet netmon && curl -s -o /dev/null "http://127.0.0.1:${port}/api/status"; then
  echo
  echo "netmon is running. Open on any device at home:"
  echo "   http://$(hostname).local:${port}/    or    http://${ip}:${port}/"
  echo "Phone alerts: install the ntfy app and subscribe to:"
  echo "   $(awk -F' *= *' '/^ntfy_url/ {print $2; exit}' "$DEST/config.ini")"
else
  echo "netmon did not start. Check: journalctl -u netmon -n 30"
fi
# go-dsl check: FRITZ!OS 07.57 on the 7530 has a memory leak that go-dsl can trigger
fw="$(cd "$DEST" && python3 -c "import netmon; print(netmon.tr064('deviceinfo','DeviceInfo:1','GetInfo').get('NewSoftwareVersion',''))" 2>/dev/null | tail -1 || true)"
echo "FRITZ!OS version: ${fw:-unknown}"
if [[ "$fw" == *.07.57 ]]; then
  echo "WARNING: FRITZ!OS 07.57 has a memory leak that spectrum snapshots can trigger."
  echo "         Update the FRITZ!Box (07.90 or later) or set enabled = no under [spectrum] in config.ini."
fi
"$DEST/bin/dsl" -help >/dev/null 2>&1 && echo "go-dsl (spectrum snapshots) installed." || echo "go-dsl would not run on this Pi: the Spectrum tab will show an error."
exit 0
__PAYLOAD_BELOW__
