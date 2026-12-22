#!/usr/bin/env bash
# One-line installer for Ubuntu / Debian servers.
#
#   curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash
#   curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash -s -- --name home
#   curl -fsSL .../get.sh | sudo bash -s -- --lan   (dashboard on the LAN, UFW opened if active)
#
# Downloads the project source from GitHub into a temporary directory and runs
# packaging/ubuntu/install.sh from it (which installs Rust if needed, builds the
# binary, sets up the systemd service /etc/oxidetunnel, and prints a summary).
# Any options after `--` are passed straight to install.sh (see its --help).
#
# Environment overrides:
#   OXIDETUNNEL_REF   branch, tag or commit to download (default: main)
#   OXIDETUNNEL_REPO  GitHub owner/repo (default: sosaramosalexis/oxidetunnel)
set -euo pipefail

REPO="${OXIDETUNNEL_REPO:-sosaramosalexis/oxidetunnel}"
REF="${OXIDETUNNEL_REF:-main}"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "error: run as root, e.g.: curl -fsSL <url> | sudo bash" >&2
  exit 1
fi

if ! command -v curl >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then
  echo "==> Installing curl and tar..."
  apt-get update -y
  apt-get install -y curl ca-certificates tar
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "==> Downloading OxideTunnel source ($REPO @ $REF)..."
archive="$tmp/src.tar.gz"
if ! curl -fsSL "https://github.com/$REPO/archive/refs/heads/$REF.tar.gz" -o "$archive" 2>/dev/null; then
  curl -fsSL "https://github.com/$REPO/archive/refs/tags/$REF.tar.gz" -o "$archive"
fi
tar -xzf "$archive" -C "$tmp"
src_dir="$(find "$tmp" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
if [[ ! -f "$src_dir/packaging/ubuntu/install.sh" ]]; then
  echo "error: downloaded source does not contain packaging/ubuntu/install.sh" >&2
  exit 1
fi

bash "$src_dir/packaging/ubuntu/install.sh" "$@"
