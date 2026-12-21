#!/usr/bin/env bash
# Stops and removes the oxidetunnel systemd service.
#
#   sudo ./packaging/ubuntu/uninstall.sh           keep config + tunnel identity
#   sudo ./packaging/ubuntu/uninstall.sh --purge   also delete /etc/oxidetunnel and /var/lib/oxidetunnel
#
# If you want to delete the tunnel itself on the OpenTunnel relay, run this
# BEFORE purging the identity:
#   sudo -u oxidetunnel env HOME=/var/lib/oxidetunnel OXIDETUNNEL_ACCESS_KEY=x /usr/local/bin/oxidetunnel --delete-tunnel
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "error: run as root (sudo $0)" >&2
  exit 1
fi

PURGE=0
if [[ "${1:-}" == "--purge" ]]; then
  PURGE=1
fi

systemctl disable --now oxidetunnel.service 2>/dev/null || true
rm -f /etc/systemd/system/oxidetunnel.service
systemctl daemon-reload
rm -f /usr/local/bin/oxidetunnel

if [[ $PURGE -eq 1 ]]; then
  echo "==> Removing configuration and tunnel identity..."
  rm -rf /etc/oxidetunnel /var/lib/oxidetunnel
  if id -u oxidetunnel >/dev/null 2>&1; then
    userdel oxidetunnel || true
  fi
  echo "Removed service, binary, configuration, and identity."
  echo "Note: the tunnel record on the OpenTunnel relay (if any) was left in place;"
  echo "the next install provisions a fresh tunnel with a new hostname."
else
  echo "Removed the service and binary."
  echo "Kept /etc/oxidetunnel (password) and /var/lib/oxidetunnel (tunnel identity)."
  echo "Re-run install.sh to bring it back with the same tunnel, or use --purge to delete everything."
fi
