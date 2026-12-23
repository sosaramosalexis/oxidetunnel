#!/usr/bin/env bash
# Installs oxidetunnel as an always-on systemd service on Ubuntu/Debian.
#
#   sudo ./packaging/ubuntu/install.sh [OPTIONS]
#
# Options:
#   --name <LABEL>        phone profile / dashboard label, e.g. home or work
#                         (written as OXIDETUNNEL_NAME; default: the route label)
#   --route <NAME>        route label: https://<route>.<tunnel-id>.opentunnel.xyz
#   --password <KEY>      access key for the phone profile (random on first install)
#   --lan                 serve the dashboard on the LAN at 0.0.0.0:8787
#                         (generates a login password, enables HTTPS with a self-signed
#                         cert, and opens the UFW port if UFW is active)
#   --ui <ADDR>           dashboard address (default 127.0.0.1:8787); use
#                         0.0.0.0:8787 to also serve it on the LAN
#   --ui-password <PW>    dashboard login password (HTTP Basic, any username).
#                         Required for a non-loopback --ui; generated if omitted.
#   --ui-tls              force HTTPS on the dashboard (default for non-loopback --ui)
#   --no-ui-tls           force plain HTTP (only for loopback or trusted networks)
#   --ui-cert <PEM>       custom TLS certificate chain (implies --ui-tls)
#   --ui-key <PEM>        custom TLS private key (must be used with --ui-cert)
#   --no-auto-update      disable the daily signed update check
#   --auto-update         enable the daily signed update check (default)
#   --reset-config        ignore the existing env file and write a fresh one
#   -h, --help            show this help
#
# What it does:
#   1. makes sure a Rust toolchain and a C compiler (needed by ring) are present
#   2. builds target/release/oxidetunnel from this repository (engine + dashboard UI)
#   3. installs the binary to /usr/local/bin/oxidetunnel
#   4. creates the system user "oxidetunnel" with state in /var/lib/oxidetunnel
#   5. creates /etc/oxidetunnel/oxidetunnel.env (kept on re-run; flags override single keys)
#   6. installs and starts oxidetunnel.service (enabled at boot, restarts on failure)
#   7. enables a daily systemd timer that applies signed releases with `--update`
#
# The dashboard is loopback-only by default (reach it through an SSH tunnel:
#   ssh -L 127.0.0.1:8787:127.0.0.1:8787 <user>@<server>   then http://127.0.0.1:8787/).
# To open it on the LAN instead, pass --lan (or --ui 0.0.0.0:8787). Non-loopback
# dashboards use HTTPS with a generated self-signed certificate by default.
set -euo pipefail

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"
}

NAME_ARG=""
ROUTE_ARG=""
PASSWORD_ARG=""
UI_ARG=""
UI_PASSWORD_ARG=""
UI_TLS_ARG=""
UI_CERT_ARG=""
UI_KEY_ARG=""
AUTO_UPDATE_ARG=""
RESET_CONFIG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name) NAME_ARG="${2:-}"; shift 2 ;;
    --route) ROUTE_ARG="${2:-}"; shift 2 ;;
    --password) PASSWORD_ARG="${2:-}"; shift 2 ;;
    --lan|--ui-lan) UI_ARG="0.0.0.0:8787"; shift ;;
    --ui) UI_ARG="${2:-}"; shift 2 ;;
    --ui-password) UI_PASSWORD_ARG="${2:-}"; shift 2 ;;
    --ui-tls) UI_TLS_ARG=1; shift ;;
    --no-ui-tls) UI_TLS_ARG=0; shift ;;
    --ui-cert) UI_CERT_ARG="${2:-}"; shift 2 ;;
    --ui-key) UI_KEY_ARG="${2:-}"; shift 2 ;;
    --auto-update) AUTO_UPDATE_ARG=1; shift ;;
    --no-auto-update) AUTO_UPDATE_ARG=0; shift ;;
    --reset-config) RESET_CONFIG=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option '$1' (try --help)" >&2; exit 2 ;;
  esac
done

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "error: run as root (sudo $0)" >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "error: systemd (systemctl) is required for this installer" >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
UNIT_SRC="$REPO_DIR/packaging/ubuntu/oxidetunnel.service"
UNIT_DST="/etc/systemd/system/oxidetunnel.service"
UPDATE_SERVICE_SRC="$REPO_DIR/packaging/ubuntu/oxidetunnel-update.service"
UPDATE_SERVICE_DST="/etc/systemd/system/oxidetunnel-update.service"
UPDATE_TIMER_SRC="$REPO_DIR/packaging/ubuntu/oxidetunnel-update.timer"
UPDATE_TIMER_DST="/etc/systemd/system/oxidetunnel-update.timer"
SERVICE_USER="oxidetunnel"
CONFIG_DIR="/etc/oxidetunnel"
ENV_FILE="$CONFIG_DIR/oxidetunnel.env"
BIN="/usr/local/bin/oxidetunnel"

rand_key() { # $1 = length
  local out
  out="$(head -c 512 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | head -c "$1" || true)"
  if [[ ${#out} -lt $1 ]]; then
    out="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | head -c "$1")"
  fi
  printf '%s' "$out"
}

# --- 1. Build toolchain ------------------------------------------------------
export PATH="/root/.cargo/bin:${HOME:-/root}/.cargo/bin:/usr/local/cargo/bin:$PATH"

if ! command -v cc >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
  echo "==> Installing build prerequisites (build-essential, curl, ca-certificates)..."
  apt-get update -y
  apt-get install -y build-essential curl ca-certificates
fi

if ! command -v cargo >/dev/null 2>&1; then
  echo "==> cargo not found; installing Rust via rustup (minimal profile)..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  export PATH="${HOME:-/root}/.cargo/bin:$PATH"
fi

# --- 2. Build and install the binary -----------------------------------------
echo "==> Building oxidetunnel (release)..."
(cd "$REPO_DIR" && cargo build --release --bin oxidetunnel)
install -Dm0755 "$REPO_DIR/target/release/oxidetunnel" "$BIN"

# --- 3. Service user ---------------------------------------------------------
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  echo "==> Creating system user '$SERVICE_USER'..."
  useradd --system --home-dir /var/lib/oxidetunnel --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
fi

# --- 4. Settings: existing env file + flags ----------------------------------
declare -A CURRENT=()
if [[ -f "$ENV_FILE" && $RESET_CONFIG -eq 0 ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    [[ -z "$line" || "$line" == \#* || "$line" != *=* ]] && continue
    key="${line%%=*}"
    value="${line#*=}"
    key="${key//[[:space:]]/}"
    if [[ "$value" =~ ^\".*\"$ || "$value" =~ ^\'.*\'$ ]]; then
      value="${value:1:${#value}-2}"
    fi
    CURRENT["$key"]="$value"
  done < "$ENV_FILE"
fi

UI_PASSWORD_IS_NEW=0
if [[ -n "$PASSWORD_ARG" ]]; then
  ACCESS_KEY="$PASSWORD_ARG"
elif [[ -n "${CURRENT[OXIDETUNNEL_ACCESS_KEY]:-}" ]]; then
  ACCESS_KEY="${CURRENT[OXIDETUNNEL_ACCESS_KEY]}"
else
  ACCESS_KEY="$(rand_key 32)"
fi
ROUTE="${ROUTE_ARG:-${CURRENT[OXIDETUNNEL_ROUTE]:-vpn}}"
NAME="${NAME_ARG:-${CURRENT[OXIDETUNNEL_NAME]:-$ROUTE}}"
UI="${UI_ARG:-${CURRENT[OXIDETUNNEL_UI]:-127.0.0.1:8787}}"
UI_PASSWORD="${UI_PASSWORD_ARG:-${CURRENT[OXIDETUNNEL_UI_PASSWORD]:-}}"
LISTEN="${CURRENT[OXIDETUNNEL_LISTEN]:-127.0.0.1:1080}"
PROFILE="${CURRENT[OXIDETUNNEL_PROFILE]:-}"
API_URL="${CURRENT[OPENTUNNEL_API]:-}"

if [[ "$UI" == \[* ]]; then
  UI_HOST="${UI#\[}"; UI_HOST="${UI_HOST%%\]*}"
else
  UI_HOST="${UI%%:*}"
fi
UI_PORT="${UI##*:}"
IS_LOOPBACK=1
case "$UI_HOST" in
  127.0.0.1|localhost|::1) ;;
  *) IS_LOOPBACK=0 ;;
esac
if [[ $IS_LOOPBACK -eq 0 && -z "$UI_PASSWORD" ]]; then
  UI_PASSWORD="$(rand_key 20)"
  UI_PASSWORD_IS_NEW=1
fi

UI_CERT="${UI_CERT_ARG:-${CURRENT[OXIDETUNNEL_UI_CERT]:-}}"
UI_KEY="${UI_KEY_ARG:-${CURRENT[OXIDETUNNEL_UI_KEY]:-}}"
if [[ -n "$UI_CERT" && -z "$UI_KEY" || -z "$UI_CERT" && -n "$UI_KEY" ]]; then
  echo "error: --ui-cert and --ui-key (or OXIDETUNNEL_UI_CERT / OXIDETUNNEL_UI_KEY) must be given together" >&2
  exit 2
fi
if [[ -n "$UI_CERT" ]]; then
  UI_TLS=1
elif [[ -n "$UI_TLS_ARG" ]]; then
  UI_TLS="$UI_TLS_ARG"
elif [[ -n "${CURRENT[OXIDETUNNEL_UI_TLS]:-}" ]]; then
  case "${CURRENT[OXIDETUNNEL_UI_TLS],,}" in
    1|true|yes|on) UI_TLS=1 ;;
    *) UI_TLS=0 ;;
  esac
elif [[ $IS_LOOPBACK -eq 0 ]]; then
  UI_TLS=1
else
  UI_TLS=0
fi
if [[ $UI_TLS -eq 1 ]]; then UI_SCHEME="https"; else UI_SCHEME="http"; fi

if [[ -n "$AUTO_UPDATE_ARG" ]]; then
  AUTO_UPDATE="$AUTO_UPDATE_ARG"
elif [[ -n "${CURRENT[OXIDETUNNEL_AUTO_UPDATE]:-}" ]]; then
  case "${CURRENT[OXIDETUNNEL_AUTO_UPDATE],,}" in
    1|true|yes|on) AUTO_UPDATE=1 ;;
    *) AUTO_UPDATE=0 ;;
  esac
else
  AUTO_UPDATE=1
fi

# When the dashboard is exposed beyond loopback, open the port in UFW if it is
# active (and tell the user what to do for other firewalls / cloud groups).
UFW_STATE="none"
if [[ $IS_LOOPBACK -eq 0 ]] && command -v ufw >/dev/null 2>&1; then
  if LC_ALL=C ufw status 2>/dev/null | grep -q '^Status: active'; then
    if ufw allow "$UI_PORT/tcp" >/dev/null 2>&1; then
      UFW_STATE="opened"
    else
      UFW_STATE="failed"
    fi
  else
    UFW_STATE="inactive"
  fi
fi

if [[ ! -f "$ENV_FILE" || $RESET_CONFIG -eq 1 ]]; then
  echo "==> Writing $ENV_FILE (random access key)"
else
  echo "==> Updating $ENV_FILE (existing values kept)"
fi
install -d -m 0750 -g "$SERVICE_USER" "$CONFIG_DIR"
{
  cat <<EOF
# OxideTunnel service configuration (systemd EnvironmentFile; keep this file private).
# Written by packaging/ubuntu/install.sh. After editing: sudo systemctl restart oxidetunnel

# Access key for the first device profile (more devices are added in the dashboard).
OXIDETUNNEL_ACCESS_KEY=$ACCESS_KEY

# Phone profile / dashboard label (e.g. home, work) and route label.
OXIDETUNNEL_NAME=$NAME
OXIDETUNNEL_ROUTE=$ROUTE

# Local proxy listener and dashboard address.
OXIDETUNNEL_LISTEN=$LISTEN
OXIDETUNNEL_UI=$UI

# Dashboard transport. Non-loopback dashboards use HTTPS by default with a
# self-signed certificate generated under the service's OpenTunnel data folder.
# Set OXIDETUNNEL_UI_TLS=0 only for plaintext HTTP on a trusted network.
OXIDETUNNEL_UI_TLS=$UI_TLS

# Daily signed update check (systemd timer; 0 disables it).
OXIDETUNNEL_AUTO_UPDATE=$AUTO_UPDATE
EOF
  if [[ -n "$UI_PASSWORD" ]]; then
    cat <<EOF

# Dashboard login (HTTP Basic: any username + this password). Required because
# OXIDETUNNEL_UI is not a loopback address; loopback requests never ask for it.
OXIDETUNNEL_UI_PASSWORD=$UI_PASSWORD
EOF
  fi
  if [[ -n "$UI_CERT" ]]; then
    cat <<EOF

# Custom dashboard TLS certificate chain and private key.
OXIDETUNNEL_UI_CERT=$UI_CERT
OXIDETUNNEL_UI_KEY=$UI_KEY
EOF
  fi
  if [[ -n "$PROFILE" ]]; then
    echo "OXIDETUNNEL_PROFILE=$PROFILE"
  fi
  if [[ -n "$API_URL" ]]; then
    echo "OPENTUNNEL_API=$API_URL"
  fi
} > "$ENV_FILE"
chown root:"$SERVICE_USER" "$ENV_FILE"
chmod 0640 "$ENV_FILE"

# --- 5. systemd unit ---------------------------------------------------------
echo "==> Installing and starting oxidetunnel.service..."
install -Dm0644 "$UNIT_SRC" "$UNIT_DST"
install -Dm0644 "$UPDATE_SERVICE_SRC" "$UPDATE_SERVICE_DST"
install -Dm0644 "$UPDATE_TIMER_SRC" "$UPDATE_TIMER_DST"
systemctl daemon-reload
systemctl enable oxidetunnel.service >/dev/null
systemctl restart oxidetunnel.service
if [[ $AUTO_UPDATE -eq 1 ]]; then
  echo "==> Enabling daily signed update checks..."
  systemctl enable --now oxidetunnel-update.timer >/dev/null
else
  systemctl disable --now oxidetunnel-update.timer >/dev/null 2>&1 || true
fi

# --- 6. Report ---------------------------------------------------------------
echo "==> Waiting for the tunnel to come up (first run issues a certificate, ~1 minute)..."
for _ in $(seq 1 90); do
  if journalctl -u oxidetunnel.service -n 120 --no-pager 2>/dev/null | grep -q "tunnel ready"; then
    break
  fi
  if [[ "$(systemctl is-active oxidetunnel.service 2>/dev/null || true)" == "failed" ]]; then
    break
  fi
  sleep 1
done

PUBLIC_URL="$(journalctl -u oxidetunnel.service -n 200 --no-pager 2>/dev/null |
  grep -oE 'https://[a-z0-9.-]+\.opentunnel\.xyz' | tail -n 1 || true)"
SERVICE_STATE="$(systemctl is-active oxidetunnel.service 2>/dev/null || true)"

echo
echo "[+] OxideTunnel is installed and enabled at boot"
echo
echo "  [service]   oxidetunnel.service  ($SERVICE_STATE)"
if [[ $AUTO_UPDATE -eq 1 ]]; then
  echo "  [updates]   daily automatic signed update check enabled"
else
  echo "  [updates]   automatic updates disabled (run: sudo oxidetunnel --update)"
fi
if [[ -n "$PUBLIC_URL" ]]; then
  echo "  [tunnel]    $PUBLIC_URL  (route '$ROUTE')"
else
  echo "  [tunnel]    provisioning... follow: journalctl -u oxidetunnel -f"
fi
echo "  [profile]   $NAME  (phone profile name from the QR code)"
if [[ $IS_LOOPBACK -eq 1 ]]; then
  echo "  [dashboard] $UI_SCHEME://$UI/  on the server's loopback only"
  echo "              ssh -L $UI:$UI <user>@<this-server>   then open $UI_SCHEME://$UI/"
  echo "              LAN access: re-run with --lan (binds 0.0.0.0:8787, HTTPS + password)"
  if [[ $UI_TLS -eq 1 ]]; then
    echo "  [tls]       HTTPS enabled; accept the browser warning for the self-signed certificate"
  fi
else
  LAN_IP="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -vE '^127\.|^::1$|^$' | head -n 1 || true)"
  URL_HOST="${LAN_IP:-<this-server>}"
  if [[ "$URL_HOST" == *:* ]]; then URL_HOST="[$URL_HOST]"; fi
  echo "  [dashboard] $UI_SCHEME://$URL_HOST:$UI_PORT/  (listening on $UI)"
  if [[ $UI_TLS -eq 1 ]]; then
    echo "  [tls]       HTTPS enabled (self-signed unless a cert/key is configured)"
    echo "              the browser will warn until you trust the certificate"
  else
    echo "  [warning]   dashboard is plaintext HTTP on the LAN; use --ui-tls to enable HTTPS"
  fi
  case "$UFW_STATE" in
    opened)
      echo "  [firewall]  ufw: allowed $UI_PORT/tcp"
      ;;
    inactive)
      echo "  [firewall]  ufw is inactive; if you enable it later: sudo ufw allow $UI_PORT/tcp"
      ;;
    failed)
      echo "  [firewall]  could not add the ufw rule; run: sudo ufw allow $UI_PORT/tcp"
      ;;
    *)
      echo "  [firewall]  if the page is blocked, allow $UI_PORT/tcp in your firewall or cloud security group"
      ;;
  esac
fi
if [[ -n "$UI_PASSWORD" ]]; then
  if [[ $UI_PASSWORD_IS_NEW -eq 1 ]]; then
    echo "  [login]     any username + $UI_PASSWORD  (generated dashboard password)"
  else
    echo "  [login]     any username + $UI_PASSWORD  (HTTP Basic)"
  fi
fi
echo
echo "  dashboard   on/off switch, per-device keys/QR/setup links, traffic graphs, visitor networks, LAN devices, activity"
echo "  config      $ENV_FILE   (edit, then: sudo systemctl restart oxidetunnel)"
echo "  logs        journalctl -u oxidetunnel -f"
echo "  update      sudo oxidetunnel --update   (signed releases; runs daily automatically)"
echo "  remove      sudo ./packaging/ubuntu/uninstall.sh [--purge]"
echo
echo "  phone       sing-box for Android: Dashboard -> Profiles -> + -> Scan QR code"
echo "              (reveal the QR under [2] devices & setup on the dashboard, then start the VPN)"
echo
