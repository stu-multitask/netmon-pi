#!/bin/bash
# Rebuild netmon-install.sh from the files in netmon/.
# Needs netmon/bin/dsl (go-dsl for linux/arm): run tools/build-go-dsl.sh first.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -x netmon/bin/dsl ]] || { echo "netmon/bin/dsl missing: run tools/build-go-dsl.sh"; exit 1; }
tar czf /tmp/netmon.tgz netmon/netmon.py netmon/static netmon/README.txt netmon/config.ini.template netmon/bin netmon/licences
{ cat tools/install-head.sh; base64 -w 76 /tmp/netmon.tgz; } > netmon-install.sh
chmod +x netmon-install.sh
echo "Built netmon-install.sh ($(du -h netmon-install.sh | cut -f1))"
