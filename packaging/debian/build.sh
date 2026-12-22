#!/usr/bin/env bash
# Builds the Ubuntu/Debian desktop package (.deb) into dist/.
#
#   ./packaging/debian/build.sh          (on Ubuntu/Debian with Rust installed)
#   powershell -ExecutionPolicy Bypass -File packaging\debian\build.ps1   (from Windows, via WSL)
#
# The resulting package installs /usr/bin/oxidetunnel plus a desktop launcher
# and a per-user systemd service. It is meant for a normal Ubuntu desktop, not
# for servers (servers use packaging/ubuntu/install.sh).
#
# Environment overrides:
#   OXIDETUNNEL_WSL_DISTRO  distro used by build.ps1 (default: Ubuntu)
#   OXIDETUNNEL_SKIP_BUILD  set to 1 to package an existing target/release/oxidetunnel
set -euo pipefail

if ! command -v cargo >/dev/null 2>&1; then
  if [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
  fi
fi
if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo not found. Install Rust (https://rustup.rs) in this environment," >&2
  echo "       or run this script via packaging/debian/build.ps1 on Windows with WSL." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

VERSION="$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)"
ARCH="$(dpkg --print-architecture)"
PKG="oxidetunnel_${VERSION}_${ARCH}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

if [[ "${OXIDETUNNEL_SKIP_BUILD:-0}" != "1" ]]; then
  echo "==> Building oxidetunnel $VERSION ($ARCH)..."
  cargo build --release --locked --bin oxidetunnel
fi
BIN="target/release/oxidetunnel"
if [[ ! -x "$BIN" ]]; then
  echo "error: $BIN not found (or not executable for this architecture)" >&2
  exit 1
fi

echo "==> Staging $PKG..."
mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/usr/bin" \
         "$STAGE/usr/share/applications" \
         "$STAGE/usr/share/icons/hicolor/256x256/apps" \
         "$STAGE/usr/share/doc/oxidetunnel" \
         "$STAGE/usr/lib/systemd/user"

install -m 0755 "$BIN" "$STAGE/usr/bin/oxidetunnel"
install -m 0644 assets/oxidetunnel.png "$STAGE/usr/share/icons/hicolor/256x256/apps/oxidetunnel.png"
install -m 0644 packaging/debian/oxidetunnel.desktop "$STAGE/usr/share/applications/oxidetunnel.desktop"
install -m 0644 packaging/debian/oxidetunnel-user.service "$STAGE/usr/lib/systemd/user/oxidetunnel-user.service"
install -m 0644 LICENSE "$STAGE/usr/share/doc/oxidetunnel/copyright"
install -m 0644 packaging/debian/README.Debian "$STAGE/usr/share/doc/oxidetunnel/README.Debian"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: oxidetunnel
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Depends: libc6 (>= 2.31)
Recommends: xdg-utils
Maintainer: OxideTunnel contributors <oxidetunnel@users.noreply.github.com>
Homepage: https://github.com/sosaramosalexis/oxidetunnel
Description: VPN-style exit proxy over OpenTunnel
 OxideTunnel runs a personal exit proxy for a phone running sing-box,
 connected through an encrypted OpenTunnel TLS tunnel. Includes a local
 web dashboard for device setup, traffic graphs, and the on/off switch.
 .
 Installed as a per-user background service with a desktop launcher that
 opens the dashboard at http://127.0.0.1:8787/ .
EOF

install -m 0755 packaging/debian/postinst "$STAGE/DEBIAN/postinst"
install -m 0755 packaging/debian/prerm "$STAGE/DEBIAN/prerm"
install -m 0755 packaging/debian/postrm "$STAGE/DEBIAN/postrm"

mkdir -p dist
dpkg-deb --root-owner-group --build "$STAGE" "dist/$PKG.deb"
echo "Built dist/$PKG.deb"
