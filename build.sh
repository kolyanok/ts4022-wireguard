#!/usr/bin/env bash
# Linux x86-64, Go 1.25.14, GNU gzip. No network credentials or root required.
set -euo pipefail
cd "$(dirname "$0")"
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=mips GOMIPS=softfloat
[[ $(go env GOVERSION) == go1.25.14 ]] || { echo "For this MIPS build use Go 1.25.14, see TESTS.md" >&2; exit 1; }
d=$(mktemp -d)
trap 'rm -rf "$d"; rm -f src/assets/0.6.2.gz' EXIT
(
 cd src
 go build -trimpath -mod=readonly -buildvcs=false -ldflags='-s -w -buildid=' -o "$d/wgsvc" .
 gzip -n -9 -c "$d/wgsvc" >"$d/wgsvc.gz"
 hash=$(sha256sum "$d/wgsvc.gz" | cut -d' ' -f1)
 cp "$d/wgsvc.gz" assets/0.6.2.gz
 go build -tags=logomanager -trimpath -mod=readonly -buildvcs=false -ldflags="-s -w -buildid= -X main.modernHash=$hash" -o "$d/logo-mips" .
 go build -tags=installer -trimpath -mod=readonly -buildvcs=false -ldflags="-s -w -buildid= -X main.serviceHash=$hash" -o "$d/setup-mips" .
)
cp "$d/setup-mips" "$d/wgsvc.gz" "$d/logo-mips" .
python3 -B -m unittest discover -s tests -p test_layout.py
sha256sum setup-mips wgsvc.gz wireguard.ko logo-mips
