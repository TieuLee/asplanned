#!/usr/bin/env bash
# Builds release archives and SHA256SUMS for VERSION into OUT.
# Usage: build-release.sh v0.1.0-alpha.3 dist
set -euo pipefail
V=${1:?version}
OUT=${2:?output directory}
mkdir -p "$OUT"
for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do
  os=${p%/*}; arch=${p#*/}
  n=asplanned_${V#v}_${os}_${arch}
  ext=""; [ "$os" = windows ] && ext=.exe
  mkdir -p "$OUT/$n/third_party"
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$V" -o "$OUT/$n/asplanned$ext" ./cmd/asplanned
  cp LICENSE README.md "$OUT/$n/"
  cp -r third_party/pike "$OUT/$n/third_party/"
  if [ "$os" = windows ]; then (cd "$OUT" && zip -qr "$n.zip" "$n"); else tar -C "$OUT" -czf "$OUT/$n.tar.gz" "$n"; fi
  rm -rf "${OUT:?}/${n:?}"
done
(cd "$OUT" && { command -v sha256sum >/dev/null && sha256sum ./*.tar.gz ./*.zip || shasum -a 256 ./*.tar.gz ./*.zip; } | sed 's| \./| |' > SHA256SUMS)
