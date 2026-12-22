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
  (ARP/neighbor cache), per-device key rotation, activity log. Terminal-style UI.
- **TCP only** — no UDP (QUIC/HTTP3 falls back to TCP; games/VoIP over UDP won't work).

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
updates…**. If a newer release exists it downloads the installer, verifies its SHA-256 against
the release digest, installs it silently, and reopens the app.

Config: `%APPDATA%\oxidetunnel\oxidetunnel.env` · logs: `%LOCALAPPDATA%\oxidetunnel\` ·
restart service: `Stop-ScheduledTask oxidetunnel; Start-ScheduledTask oxidetunnel` · uninstall
from *Settings → Apps*.

## Install — Ubuntu desktop (`.deb`)

For a normal Ubuntu/Debian desktop (no Rust needed). Download
`oxidetunnel_<version>_amd64.deb` from the
[latest release](https://github.com/sosaramosalexis/oxidetunnel/releases/latest), then:

```bash
sudo apt install ./oxidetunnel_0.3.2_amd64.deb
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
OXIDETUNNEL_UI_PASSWORD=<a strong password>
```

then `systemctl --user restart oxidetunnel-user` and `sudo ufw allow 8787/tcp`.

**Updates:** `sudo oxidetunnel --update` downloads the latest `.deb`, verifies its SHA-256
against the release digest, and installs it with `apt` (or download and `sudo apt install
./oxidetunnel_*.deb` again). For an always-on headless server use the server installer below.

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

# also serve the dashboard on the LAN at 0.0.0.0:8787; a login password is generated,
# printed, and the UFW port is opened when UFW is active
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash -s -- --name home --lan
```

From a clone: `sudo ./packaging/ubuntu/install.sh [--lan] [--name home] [--ui ADDR] [--ui-password PW] [--route NAME] [--password KEY] [--reset-config]`.

- By default the dashboard listens on `127.0.0.1:8787` only; open it through an SSH tunnel:
  `ssh -L 127.0.0.1:8787:127.0.0.1:8787 <user>@<server>` then `http://127.0.0.1:8787/`.
- For access from another device on the LAN, re-run the installer with `--lan` (or
  `--ui 0.0.0.0:8787`). It generates/keeps a dashboard login password, opens the UFW port
  when UFW is active, and prints the LAN URL. Use this only on a trusted network: the
  dashboard is plain HTTP, so put it behind a VPN/TLS reverse proxy if it is reachable from
  the internet, and allow the port in any cloud firewall/security group as well.
- Config: `/etc/oxidetunnel/oxidetunnel.env` · logs: `journalctl -u oxidetunnel -f` ·
  restart: `sudo systemctl restart oxidetunnel` · remove:
  `sudo ./packaging/ubuntu/uninstall.sh [--purge]`.
- **Updates:** `sudo oxidetunnel --update` downloads the latest tagged GitHub release,
  re-runs the installer and restarts the service (or re-run the one-liner above).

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
or re-import that device's Remote profile) and **remove** to revoke it for new connections.
Existing connections stay open until they close. You can remove the last device too — the
list is then empty until you add a new device, which gets a fresh setup link and QR.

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

## License

MIT — see [LICENSE](LICENSE). OxideTunnel is an independent project built on
[OpenTunnel](https://github.com/anomalyco/opentunnel); it is not affiliated with Anomaly.
