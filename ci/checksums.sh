#!/usr/bin/env bash
set -euo pipefail
version=$(sed -n 's/^version="\(.*\)"$/\1/p' Cargo.toml)
[[ "$1" == "v$version" ]]
cd dist
sha256sum "sshkeyctl-$version-linux-x86_64.tar.gz" \
  "sshkeyctl-$version-macos-arm64.tar.gz" \
  "sshkeyctl_${version}-1_amd64.deb" "sshkeyctl-$version-1.x86_64.rpm" >SHA256SUMS
sha256sum -c SHA256SUMS
