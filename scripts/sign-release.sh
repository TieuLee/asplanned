#!/usr/bin/env bash
# Signs a draft release built by the release workflow and publishes it.
# Downloads its SHA256SUMS, checks every archive against it, signs it with
# the geek0ps SSH signing key, uploads the signature and publishes.
# Usage: sign-release.sh v0.1.0-alpha.3
set -euo pipefail
V=${1:?version}
KEY=${SIGNING_KEY_FILE:-$HOME/.ssh/geek0ps_signing}
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
gh release download "$V" --repo geek0ps/asplanned --dir "$tmp"
(cd "$tmp" && shasum -a 256 -c SHA256SUMS)
gh attestation verify "$tmp/$(ls "$tmp" | grep -m1 linux_amd64)" --repo geek0ps/asplanned >/dev/null
ssh-keygen -Y sign -f "$KEY" -n file "$tmp/SHA256SUMS"
gh release upload "$V" "$tmp/SHA256SUMS.sig" --repo geek0ps/asplanned --clobber
gh release edit "$V" --repo geek0ps/asplanned --draft=false
echo "published $V"
