<p align="center">
  <img src="assets/logo.jpg" alt="OxideTunnel logo" width="220">
</p>

# OxideTunnel

A VPN-style exit proxy built on [OpenTunnel](https://github.com/anomalyco/opentunnel), written
in Rust. Your Android phone runs stock **sing-box** in VPN mode and sends its traffic through
an encrypted TLS tunnel to your computer or server — so you can browse through your home
connection and reach your home LAN devices (router, NAS, printers) from anywhere.

```text
phone (sing-box VPN) ──TLS──▶ OpenTunnel relay ──▶ oxidetunnel on your PC / server ──▶ LAN or internet
```

## Demo

![OxideTunnel dashboard, connected](assets/screenshots/dashboard-connected.png)

![OxideTunnel dashboard, VPN switched off](assets/screenshots/dashboard-off.png)

<sub>The real dashboard rendered with demo data (hostname, IPs and MACs are examples). Per-device
QR codes stay hidden until you reveal one.</sub>

## What it does

- **Exit node for your phone** — all phone traffic leaves through the machine running
  OxideTunnel, or only what you route to it.
- **Reach home LAN devices** — the exit machine connects to whatever the phone asks for,
  including LAN IPs and services bound to `127.0.0.1` on that machine.
- **One-command identity** — OxideTunnel embeds the OpenTunnel client: it creates its own
  tunnel and certificate on first run and reconnects automatically.
- **Phone setup by QR or link** — every named device gets its own access key, setup URL and
  QR code for the sing-box profile (hidden until you press *QR*, auto-hides after 60 s).
- **On/off switch** — turn the VPN on or off from the dashboard, the Windows taskbar tray
  button, or the local API; off unclaims the route and cuts active connections.
- **Dashboard** — tunnel status, named devices with real active connection counts, visitor
  networks grouped by IP prefix, live traffic and connection graphs, LAN devices
  (ARP/neighbor cache), per-device key rotation/removal, revoke-all, optional key expiry,
  activity log. Terminal-style UI. Loopback-only by default; optional HTTPS with a
  self-signed or custom certificate, login throttling, and Host/Origin checks.
- **Immediate revocation** — rotating a key, removing a device, revoking all keys, or a key
  reaching its expiry closes that device's active relayed connections right away.
- **Signed updates** — release assets and `SHA256SUMS` carry Ed25519 signatures verified
  before install, in addition to SHA-256 digest checks.
- **TCP + UDP** — TCP CONNECT and Trojan UDP ASSOCIATE (for QUIC/HTTP3, games, VoIP, and other UDP traffic) are relayed through the OpenTunnel TCP bridge. IPv6 destinations are still rejected because the exit has no IPv6 route.

## Built on / runs on

| | |
| --- | --- |
| Language | Rust (engine, Windows app, tooling) |
| Transport | [OpenTunnel](https://github.com/anomalyco/opentunnel) (`opentunnel` crate + relay at `opentunnel.xyz`, self-hostable via `--api`) |
| Phone | [sing-box for Android](https://github.com/SagerNet/sing-box-for-android) — its `trojan` outbound over TLS; OxideTunnel implements the inner handshake and exit proxy |
| Windows app | Native window hosting the embedded dashboard via WebView2 (`tao`, `wry`), system-tray button (`tray-icon`), installer built with Inno Setup |
| Ubuntu desktop | `.deb` package: `/usr/bin/oxidetunnel`, desktop launcher, per-user systemd service (`oxidetunnel-user.service`) |
| Ubuntu service | Systemd unit (`oxidetunnel.service`), self-contained binary |
| Dashboard | Single embedded HTML/CSS/JS page, no external assets |
| Runs on | Windows 10/11 x64 · Ubuntu/Debian desktop or server · Android phone with sing-box |
| Network | Outbound HTTPS/WebSocket to `opentunnel.xyz` only; no inbound ports or port forwarding |

## Install — Windows

Download the installer (`oxidetunnel-setup-*.exe`) from the
[latest release](https://github.com/sosaramosalexis/oxidetunnel/releases/latest) and run it
(no Rust needed). If SmartScreen warns about an unknown publisher, choose
*More info → Run anyway* — the installer is unsigned.

The installer is per-user (no admin rights):

- installs to `%LOCALAPPDATA%\Programs\oxidetunnel` with a Start Menu shortcut **OxideTunnel**
  and an optional desktop icon;
- adds an **OxideTunnel tray button** to the taskbar notification area: left click opens the
  dashboard window; right click → **Start VPN (on)**, **Stop VPN (off)**, **Open**,
  **Quit**. Closing the window hides it to the tray;
- registers the hidden background service **`oxidetunnel`** (starts at sign-in, restarts if it
  exits; can be unticked in the installer).

**Updates:** the app checks GitHub Releases at launch and the tray menu has **Check for
updates…**. If a newer release exists it downloads the installer and its `.sig`, verifies the
Ed25519 signature and SHA-256 digest, installs it silently, and reopens the app. Unsigned or
tampered downloads are refused before execution.

Config: `%APPDATA%\oxidetunnel\oxidetunnel.env` · logs: `%LOCALAPPDATA%\oxidetunnel\` ·
restart service: `Stop-ScheduledTask oxidetunnel; Start-ScheduledTask oxidetunnel` · uninstall
from *Settings → Apps*.

## Install — Ubuntu desktop (`.deb`)

For a normal Ubuntu/Debian desktop (no Rust needed). Download
`oxidetunnel_<version>_amd64.deb` from the
[latest release](https://github.com/sosaramosalexis/oxidetunnel/releases/latest), then:

```bash
sudo apt install ./oxidetunnel_0.4.3_amd64.deb
```

(or double-click it in *Files*). The package:

- installs `/usr/bin/oxidetunnel` and an **OxideTunnel** app-menu launcher that opens the
  dashboard at `http://127.0.0.1:8787/`;
- on first install creates `~/.config/oxidetunnel/oxidetunnel.env` with a random access key;
- enables and starts a per-user systemd service `oxidetunnel-user.service` for the desktop
  user who installed it (no root daemon, no `/etc` config).

Useful commands:

```bash
systemctl --user status oxidetunnel-user
systemctl --user restart oxidetunnel-user
journalctl --user -u oxidetunnel-user -f
```

To open the dashboard from another device on the LAN, add to
`~/.config/oxidetunnel/oxidetunnel.env`:

```env
OXIDETUNNEL_UI=0.0.0.0:8787
OXIDETUNNEL_UI_TLS=1
OXIDETUNNEL_UI_PASSWORD=<a strong password>
```

then `systemctl --user restart oxidetunnel-user` and `sudo ufw allow 8787/tcp`. With
`OXIDETUNNEL_UI_TLS=1` the dashboard uses HTTPS with a persisted self-signed certificate
(accept the browser warning), or set `OXIDETUNNEL_UI_CERT` and `OXIDETUNNEL_UI_KEY` to PEM
files for a trusted certificate. Plain HTTP on a LAN is supported with `OXIDETUNNEL_UI_TLS=0`
but sends the password unencrypted, so prefer TLS.

**Updates:** `sudo oxidetunnel --update` downloads the latest `.deb` and its `.sig`, verifies
the Ed25519 signature and SHA-256 digest, and installs it with `apt` (or download and
`sudo apt install ./oxidetunnel_*.deb` again). For an always-on headless server use the server
installer below.

## Install — Ubuntu / Debian server

One line (installs build prerequisites + Rust if missing, builds OxideTunnel, sets up the
`oxidetunnel` systemd service, and prints the dashboard details):

```bash
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash
```

Common options (anything after `--` is passed to `install.sh`):

```bash
# phone profile / dashboard label "home"
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash -s -- --name home

# also serve the dashboard on the LAN at 0.0.0.0:8787; HTTPS with a self-signed cert
# and a login password are set up, and the UFW port is opened when UFW is active
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash -s -- --name home --lan

# use your own trusted certificate instead of the self-signed one
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash -s -- --lan --ui-cert /etc/ssl/oxidetunnel/fullchain.pem --ui-key /etc/ssl/oxidetunnel/privkey.pem
```

From a clone: `sudo ./packaging/ubuntu/install.sh [--lan] [--name home] [--ui ADDR] [--ui-password PW] [--ui-tls|--no-ui-tls] [--ui-cert PEM --ui-key PEM] [--auto-update|--no-auto-update] [--route NAME] [--password KEY] [--reset-config]`.

- By default the dashboard listens on `127.0.0.1:8787` only; open it through an SSH tunnel:
  `ssh -L 127.0.0.1:8787:127.0.0.1:8787 <user>@<server>` then `http://127.0.0.1:8787/`.
- For access from another device on the LAN, re-run the installer with `--lan` (or
  `--ui 0.0.0.0:8787`). It generates/keeps a dashboard login password, enables HTTPS with a
  self-signed certificate (persisted under the service data folder) unless you supply
  `--ui-cert`/`--ui-key`, opens the UFW port when UFW is active, and prints the LAN URL.
  `--no-ui-tls` forces plain HTTP for a trusted network only. Even with TLS, allow the port
  in any cloud firewall/security group only if you need LAN/external access.
- Other options: `--device-ttl-days N` (or `OXIDETUNNEL_DEVICE_TTL_DAYS`) expires device keys
  after N days; `OXIDETUNNEL_UI_TLS`, `OXIDETUNNEL_UI_CERT`, and
  `OXIDETUNNEL_UI_KEY` can also be set in the env file.
- Config: `/etc/oxidetunnel/oxidetunnel.env` · logs: `journalctl -u oxidetunnel -f` ·
  restart: `sudo systemctl restart oxidetunnel` · remove:
  `sudo ./packaging/ubuntu/uninstall.sh [--purge]`.
- **Updates:** `sudo oxidetunnel --update` downloads the latest tagged GitHub release's
  `oxidetunnel-src-<version>.tar.gz` and `.sig`, verifies the Ed25519 signature and SHA-256
  digest, re-runs the installer and restarts the service (or re-run the one-liner above).
  The server installer also enables `oxidetunnel-update.timer`, which runs that signed
  update check daily with a random delay; disable it with `--no-auto-update`.

## Connect your phone

1. Install **sing-box for Android** (SFA) — Play Store, F-Droid, or GitHub releases.
2. Open the OxideTunnel dashboard (app window, browser, or SSH tunnel). Under
   **[2] devices & setup**, press **qr** next to a device (the existing install's first device
   keeps its current setup link).
3. In sing-box: **Dashboard → Profiles → + → Scan QR code** — it adds a Remote profile named
   after the device. Start the VPN and allow the VPN permission. Can't scan? Press **url** to
   copy the same setup link and add it as a Remote profile instead.

Add more devices with the **new device name** field — each gets an independent access key,
setup URL and QR, and the dashboard shows which named device is connected. The setup URLs and
access keys are secrets: keep them private. Use **rotate** to replace a device's key (refresh
or re-import that device's Remote profile), **remove** to revoke it, or **revoke all** to
replace every device key at once. Rotating, removing, revoking all, or a device key expiring
closes that device's active relayed connections immediately. You can remove the last device
too — the list is then empty until you add a new device, which gets a fresh setup link and QR.

Device keys never expire by default. Start OxideTunnel with `--device-ttl-days N` (or set
`OXIDETUNNEL_DEVICE_TTL_DAYS=N` in the env file) to give each key an expiry; rotating a key
refreshes it, and the dashboard shows the expiry and marks expired devices.

## Security & hardening

- **Dashboard exposure:** loopback (`127.0.0.1:8787`) is the default and does not require a
  login. Any non-loopback `--ui` requires `--ui-password`; add `--ui-tls` (or set
  `OXIDETUNNEL_UI_TLS=1`) to serve HTTPS. With no custom `--ui-cert`/`--ui-key`, OxideTunnel
  generates and persists a self-signed certificate in
  `<OpenTunnel data>/dashboard-tls/{cert.pem,key.pem}`. The server installer's `--lan`
  enables TLS automatically. Running plaintext HTTP on a non-loopback address prints a
  warning because Basic auth and setup links would cross the network unencrypted.
- **Request validation:** dashboard requests must carry an allowed local/single-label `Host`
  (IP literals, `localhost`, the machine hostname, or a single-label LAN name; arbitrary
  dotted domains are rejected to blunt DNS rebinding). `Origin`, when present, must match
  `Host`, and `Sec-Fetch-Site: cross-site` is rejected. State-changing requests still require
  the `X-OxideTunnel: 1` header.
- **Login throttling:** failed dashboard logins are tracked per peer IP with exponential
  backoff up to 5 minutes, returning `429 Too Many Requests` and `Retry-After` while locked;
  a successful login clears the counter.
- **Headers:** responses send `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and a restrictive
  `Content-Security-Policy`.
- **Revocation and expiry:** key rotation, device removal, revoke-all, and key expiry cut
  active relayed connections in addition to blocking new handshakes.
- **Signed releases:** the updater requires a matching `.sig` asset (base64 Ed25519 signature
  over the exact file bytes) for the `.exe`, `.deb`, or `oxidetunnel-src-<version>.tar.gz`,
  verifies it with the public key compiled into the binary, and still checks the SHA-256
  digest when published. Release `SHA256SUMS` is signed too. The Windows installer is still
  Authenticode-unsigned for now, so SmartScreen may warn about an unknown publisher.

## Built from source

```powershell
cargo test
cargo build --release                    # engine: target/release/oxidetunnel(.exe); dashboard UI is embedded
cargo build --release --features gui --bin oxidetunnel-app   # Windows desktop app
powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1   # Windows app + installer -> dist\
powershell -ExecutionPolicy Bypass -File packaging\debian\build.ps1    # Ubuntu desktop .deb -> dist\ (via WSL)
```

Windows builds need the MSVC toolchain, Windows SDK (`rc.exe`), and Inno Setup 6.

The `.deb` can also be built directly on Ubuntu/Debian with Rust installed:
`./packaging/debian/build.sh` (uses `dpkg-deb`; produces
`dist/oxidetunnel_<version>_<arch>.deb`). The WSL build uses the `Ubuntu` distro by
default; set `OXIDETUNNEL_WSL_DISTRO` to pick another.

### Signing a release

The updater verifies Ed25519 signatures with the public key embedded in `src/update.rs`.
Generate the private signing key once outside the repository (never commit or upload it;
`.key` files are gitignored as a safety net):

```powershell
cargo run --release --bin oxidetunnel-sign -- keygen C:\path\to\oxidetunnel-release-signing.key
# prints the public key hex; put it in RELEASE_PUBLIC_KEY_HEX in src/update.rs before building
```

After building the Windows `.exe` and Ubuntu `.deb`, create the source archive, signatures,
and `SHA256SUMS` (run from a clean committed/tagged tree so the source archive matches the
release):

```powershell
powershell -ExecutionPolicy Bypass -File packaging\release\sign-release.ps1 `
  -Version 0.4.3 -KeyPath C:\path\to\oxidetunnel-release-signing.key -Ref v0.4.3
```

The script writes `dist/oxidetunnel-src-<version>.tar.gz`, signs the `.exe`, `.deb`, source
archive, and `SHA256SUMS` with `.sig` files, and prints the `gh release create` upload
command. Every asset and its `.sig` must be uploaded to the GitHub release, because the
updater refuses an asset without a valid signature. The signer can also be used directly:
`oxidetunnel-sign sign <key> <file>...` and
`oxidetunnel-sign verify <public-key-hex> <file> [sig-file]`.

## Roadmap

Destination policy/ACLs (global and per-device host/CIDR/port allow/deny rules, IP
resolution checks, link-local/metadata blocking, and dashboard policy view) are the next
planned hardening milestone; see [ROADMAP.md](ROADMAP.md).

## License

MIT — see [LICENSE](LICENSE). OxideTunnel is an independent project built on
[OpenTunnel](https://github.com/anomalyco/opentunnel); it is not affiliated with Anomaly.
