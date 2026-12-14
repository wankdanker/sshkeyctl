#!/usr/bin/env bash
set -euo pipefail
version=$(sed -n 's/^version="\(.*\)"$/\1/p' Cargo.toml)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
case "$(uname -sm)" in
  'Linux x86_64') target=x86_64-unknown-linux-musl; platform=linux-x86_64; deb_arch=amd64; rpm_arch=x86_64 ;;
  'Linux aarch64') target=aarch64-unknown-linux-musl; platform=linux-arm64; deb_arch=arm64; rpm_arch=aarch64 ;;
  'Darwin arm64') target=aarch64-apple-darwin; platform=macos-arm64 ;;
  *) echo "Unsupported runner architecture" >&2; exit 1 ;;
esac
rustup target add "$target"
cargo build --locked --release --target "$target"
bin="target/$target/release/sshkeyctl"
"$bin" --help >/dev/null
mkdir -p dist
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
install -m755 "$bin" "$tmp/sshkeyctl"
cp README.md "$tmp/"
tar -czf "dist/sshkeyctl-$version-$platform.tar.gz" -C "$tmp" sshkeyctl README.md
[[ $platform == linux-* ]] || exit 0
if readelf -l "$bin" | grep 'INTERP'; then
  echo "Expected a static binary" >&2
  exit 1
fi
install -Dm755 "$bin" "$tmp/deb/usr/bin/sshkeyctl"
mkdir "$tmp/deb/DEBIAN"
cat >"$tmp/deb/DEBIAN/control" <<CONTROL
Package: sshkeyctl
Version: $version-1
Architecture: $deb_arch
Maintainer: wankdanker <wankdanker@users.noreply.github.com>
Description: Offline SSH public key inventory and migration planning
CONTROL
deb="dist/sshkeyctl_${version}-1_$deb_arch.deb"
dpkg-deb --root-owner-group --build "$tmp/deb" "$deb"
dpkg-deb -x "$deb" "$tmp/extracted"
cmp "$bin" "$tmp/extracted/usr/bin/sshkeyctl"
rpmbuild -bb --define "_topdir $tmp/rpm" --define "app_version $version" \
  --define "app_binary $PWD/$bin" ci/sshkeyctl.spec
rpm="sshkeyctl-$version-1.$rpm_arch.rpm"
cp "$tmp/rpm/RPMS/$rpm_arch/$rpm" dist/
rpm -qlp "dist/$rpm" | grep -Fx /usr/bin/sshkeyctl
test "$(dpkg-deb -f "$deb" Architecture)" = "$deb_arch"
test "$(rpm -qp --queryformat '%{ARCH}' "dist/$rpm")" = "$rpm_arch"
