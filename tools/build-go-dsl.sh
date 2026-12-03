#!/bin/bash
# Build go-dsl (https://github.com/janh/go-dsl, MPL-2.0) as a static binary for the Pi.
# Needs Go 1.21+. Output: netmon/bin/dsl (linux/arm, ARMv7; also runs on 64-bit Pi OS).
set -euo pipefail
cd "$(dirname "$0")/.."
COMMIT=a460f78d7d0037aad0c8a34f41aa0d72beebc89c
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
git clone -q https://github.com/janh/go-dsl.git "$W/go-dsl"
git -C "$W/go-dsl" checkout -q "$COMMIT"
mkdir -p netmon/bin
(cd "$W/go-dsl" && CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="-s -w" -o "$OLDPWD/netmon/bin/dsl" ./cmd)
cp "$W/go-dsl/LICENSE" netmon/licences/go-dsl-LICENSE-MPL-2.0.txt
cp "$W/go-dsl/cmd/LICENSE-3RD-PARTY" netmon/licences/go-dsl-third-party-licences.txt
echo "Built netmon/bin/dsl from go-dsl $COMMIT"
