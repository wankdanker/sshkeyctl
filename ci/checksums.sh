#!/usr/bin/env bash
set -euo pipefail
version=$(sed -n 's/^version="\(.*\)"$/\1/p' Cargo.toml)
[[ "$1" == "v$version" ]] || exit 1
cd dist
if command -v sha256sum >/dev/null; then hash=(sha256sum); else hash=(shasum -a 256); fi
"${hash[@]}" "sshkeyctl-$version-linux-x86_64.tar.gz" \
  "sshkeyctl-$version-macos-arm64.tar.gz" \
  "sshkeyctl-$version-linux-arm64.tar.gz" \
  "sshkeyctl_${version}-1_arm64.deb" "sshkeyctl-$version-1.aarch64.rpm" \
  "sshkeyctl_${version}-1_amd64.deb" "sshkeyctl-$version-1.x86_64.rpm" >SHA256SUMS
"${hash[@]}" -c SHA256SUMS
