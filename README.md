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

<sub>The real dashboard rendered with demo data (hostname, IPs and MACs are examples). The QR
code stays hidden until you reveal it; the access key is masked.</sub>

## What it does

- **Exit node for your phone** — all phone traffic leaves through the machine running
  OxideTunnel, or only what you route to it.
- **Reach home LAN devices** — the exit machine connects to whatever the phone asks for,
  including LAN IPs and services bound to `127.0.0.1` on that machine.
- **One-command identity** — OxideTunnel embeds the OpenTunnel client: it creates its own
  tunnel and certificate on first run and reconnects automatically.
- **Phone setup by QR** — the dashboard serves the sing-box profile and shows a QR code
  (hidden until you press *Reveal*, auto-hides after 60 s).
- **On/off switch** — turn the VPN on or off from the dashboard, the Windows taskbar tray
  button, or the local API; off unclaims the route and cuts active connections.
- **Dashboard** — tunnel status, active devices, live traffic and connection graphs, LAN
  devices (ARP/neighbor cache), access-key rotation, activity log. Terminal-style UI with
  hover-reactive labels.
- **TCP only** — no UDP (QUIC/HTTP3 falls back to TCP; games/VoIP over UDP won't work).

## Built on / runs on

| | |
| --- | --- |
| Language | Rust (engine, Windows app, tooling) |
| Transport | [OpenTunnel](https://github.com/anomalyco/opentunnel) (`opentunnel` crate + relay at `opentunnel.xyz`, self-hostable via `--api`) |
| Phone | [sing-box for Android](https://github.com/SagerNet/sing-box-for-android) — its `trojan` outbound over TLS; OxideTunnel implements the inner handshake and exit proxy |
| Windows app | Native window hosting the embedded dashboard via WebView2 (`tao`, `wry`), system-tray button (`tray-icon`), installer built with Inno Setup |
| Ubuntu service | Systemd unit (`oxidetunnel.service`), self-contained binary |
| Dashboard | Single embedded HTML/CSS/JS page, no external assets |
| Runs on | Windows 10/11 x64 · Ubuntu/Debian servers (systemd) · Android phone with sing-box |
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
updates…**. If a newer release exists it downloads the installer, verifies its SHA-256 against
the release digest, installs it silently, and reopens the app.

Config: `%APPDATA%\oxidetunnel\oxidetunnel.env` · logs: `%LOCALAPPDATA%\oxidetunnel\` ·
restart service: `Stop-ScheduledTask oxidetunnel; Start-ScheduledTask oxidetunnel` · uninstall
from *Settings → Apps*.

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

# also serve the dashboard on the LAN (0.0.0.0:8787); a login password is generated and printed
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash -s -- --name home --ui 0.0.0.0:8787
```

From a clone: `sudo ./packaging/ubuntu/install.sh [--name home] [--ui ADDR] [--ui-password PW] [--route NAME] [--password KEY] [--reset-config]`.

- By default the dashboard listens on `127.0.0.1:8787` only; open it through an SSH tunnel:
  `ssh -L 127.0.0.1:8787:127.0.0.1:8787 <user>@<server>` then `http://127.0.0.1:8787/`.
  A non-loopback `--ui` requires (or generates) a dashboard login password; allow the port in
  your firewall.
- Config: `/etc/oxidetunnel/oxidetunnel.env` · logs: `journalctl -u oxidetunnel -f` ·
  restart: `sudo systemctl restart oxidetunnel` · remove:
  `sudo ./packaging/ubuntu/uninstall.sh [--purge]`.
- **Updates:** `sudo oxidetunnel --update` downloads the latest tagged GitHub release,
  re-runs the installer and restarts the service (or re-run the one-liner above).

## Connect your phone

1. Install **sing-box for Android** (SFA) — Play Store, F-Droid, or GitHub releases.
2. Open the OxideTunnel dashboard (app window, browser, or SSH tunnel). Under
   **[2] phone setup** press **reveal qr & link**.
3. In sing-box: **Dashboard → Profiles → + → Scan QR code** — it adds a Remote profile named
   after your `--name` label. Start the VPN and allow the VPN permission.

The tunnel URL and access key are secrets: keep the QR and setup link private, and rotate the
access key from the dashboard (**[4] access key → rotate**) if it leaks.

## Built from source

```powershell
cargo test
cargo build --release                    # engine: target/release/oxidetunnel(.exe); dashboard UI is embedded
cargo build --release --features gui --bin oxidetunnel-app   # Windows desktop app
powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1   # Windows app + installer -> dist\
```

Windows builds need the MSVC toolchain, Windows SDK (`rc.exe`), and Inno Setup 6.

## License

MIT — see [LICENSE](LICENSE). OxideTunnel is an independent project built on
[OpenTunnel](https://github.com/anomalyco/opentunnel); it is not affiliated with Anomaly.
