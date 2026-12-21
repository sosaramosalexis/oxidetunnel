# OxideTunnel

A VPN-style exit proxy built on [OpenTunnel](https://github.com/anomalyco/opentunnel), written in Rust.
Your Android phone runs stock [sing-box](https://sing-box.sagernet.org/) in VPN (TUN) mode
and sends its traffic through an encrypted TLS stream to
`https://<route>.<tunnel-id>.opentunnel.xyz`. The OpenTunnel relay forwards the encrypted
stream to your computer, where `oxidetunnel` completes the inner proxy handshake (OpenTunnel
has already terminated TLS) and connects to whatever the phone asked for — devices on your
home LAN (router, NAS, `192.168.x.x`) or the public internet using the computer's
connection.

No custom phone app, no self-hosted relay, and no extra accounts are required. It runs on
Windows, macOS, and Linux desktops, and as a systemd service on Ubuntu/Debian servers.

```text
phone (sing-box TUN, VPN mode)
  │  TLS to <route>.<tunnel-id>.opentunnel.xyz:443 (publicly trusted certificate)
  ▼
OpenTunnel relay (blind: reads the TLS SNI only, forwards ciphertext over a WebSocket bridge)
  ▼
oxidetunnel on the computer  ── embedded OpenTunnel client terminates TLS ──► 127.0.0.1:1080
  │  proxy handshake (access key) + TCP CONNECT
  ▼
home LAN / the internet via the computer
```

## Dashboard

![OxideTunnel dashboard, connected](assets/screenshots/dashboard-connected.png)

![OxideTunnel dashboard, VPN switched off](assets/screenshots/dashboard-off.png)

<sub>The real dashboard UI rendered with demo data: the tunnel hostname, visitor/LAN IPs and MAC
addresses are examples. The QR code is hidden until revealed; the access key is masked.</sub>

## Install

### Windows (installer from the release page)

Download **`oxidetunnel-setup-0.1.0.exe`** from the
[latest release](https://github.com/sosaramosalexis/oxidetunnel/releases/latest) and run it.
No Rust toolchain is needed on Windows. The installer runs per-user (no admin rights), adds a
Start Menu shortcut **OxideTunnel**, an optional desktop icon, a **taskbar tray button**
(notification area) to start/stop the VPN, the background service that starts at sign-in, and
an uninstaller in *Settings → Apps*. If SmartScreen warns about an unknown publisher, choose
*More info → Run anyway* (the installer is unsigned).

### Ubuntu / Debian server (one line)

```bash
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash
# with options (anything after -- goes to install.sh):
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash -s -- --name home --ui 0.0.0.0:8787
```

This downloads the source from GitHub, installs the build prerequisites and Rust (rustup,
minimal) if missing, builds OxideTunnel, installs the `oxidetunnel` systemd service, and
prints the dashboard details. From a clone, `sudo ./packaging/ubuntu/install.sh` does the same.

## Features

- **One-command setup** — `oxidetunnel` embeds the OpenTunnel client: it creates a tunnel and
  certificate on first run (about a minute), claims a route, and reconnects automatically.
- **Phone setup by QR code** — the generated sing-box profile is served over the tunnel
  itself and printed as a scannable QR code. On Android: sing-box → *Profiles → + → Scan QR
  code*. No file copying needed.
- **On/off switch** — a VPN-style power button in the dashboard (and app window): turning it
  off unclaims the tunnel route so the relay refuses visitors and cuts active connections;
  turning it on re-attaches automatically.
- **Localhost dashboard (`--ui`)** — status, active devices and connections, live traffic and
  connection graphs, LAN devices (ARP/neighbor table), a **QR code that stays hidden until
  you reveal it** (auto-hides after 60 s), access-key reveal/copy/rotate (applied live), and a
  live activity log.
- **Several exit machines** — each computer runs its own tunnel and access key; `--name home`
  / `--name work` labels the phone profile so you can switch exits from sing-box.
- **Access key rotation** — generate a new key from the dashboard; new proxy handshakes and
  the profile served to the phone update immediately.
- **Ubuntu/Debian service installer** — one idempotent script installs a hardened systemd
  unit (enabled at boot, auto-restart, loopback-only dashboard).
- **Windows app + installer** — a native desktop window hosting the dashboard, packaged as a
  normal per-user setup `.exe` with Start Menu shortcut, background auto-start task, and
  uninstaller.

## How OpenTunnel behaves

- OpenTunnel is a **blind TLS reverse tunnel**, not a VPN. The relay reads only the TLS
  ClientHello, routes on SNI `<route>.<id>.<domain>`, and forwards the still-encrypted bytes
  over a WebSocket bridge. Only the apex domain is terminated by the relay.
- The client on your computer holds the tunnel's private key, **terminates TLS locally**,
  then copies plaintext bytes unchanged to the route target (here `127.0.0.1:1080`). The
  certificate covers `<id>.<domain>` and `*.<id>.<domain>` and is publicly trusted on the
  hosted relay.
- One bridge WebSocket multiplexes connections (`open`/`data`/`end`/`reset`, 32 KiB frames).
  Limits: up to 256 concurrent connections per bridge, 15 min idle reset, reconnect with
  backoff 250 ms → 30 s.
- **TCP only**: no UDP, ICMP, or raw IP. UDP-based traffic (QUIC/HTTP3, WireGuard, voice,
  games) does not travel through it. The bundled sing-box profile rejects QUIC so browsers
  fall back to TCP.
- Traffic is end-to-end encrypted between phone and computer. The relay sees metadata (SNI,
  visitor IP, frame sizes/timing) and the tunnel token, never plaintext. The route URL is
  **not** authentication — the access key is the access control, so use a strong one.
- A device keeps one tunnel (`<id>.<domain>`) per profile and can share it across routes.
  Deleting a tunnel loses its hostname.

## Requirements

- **Computer:** Rust 1.89 or newer (`cargo`), and a C compiler for the `ring` crate
  (bundled with MSVC Build Tools on Windows, Xcode command line tools on macOS,
  `build-essential` on Debian/Ubuntu).
- **Phone:** Android with [sing-box for Android (SFA)](https://github.com/SagerNet/sing-box-for-android)
  installed (Google Play, F-Droid, or GitHub releases).
- Outbound HTTPS/WebSocket access to the OpenTunnel relay (`opentunnel.xyz` by default).
  No inbound ports or port forwarding are needed.

## Quick start (Windows / macOS / Linux desktop)

Build:

```bash
cargo build --release
```

Generate an access key (the shared secret between the phone profile and `oxidetunnel`) and
start it with the dashboard:

```powershell
# Windows PowerShell
$env:OXIDETUNNEL_ACCESS_KEY = -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 32 | ForEach-Object { [char]$_ })
.\target\release\oxidetunnel.exe --ui 127.0.0.1:8787
```

```bash
# macOS / Linux
export OXIDETUNNEL_ACCESS_KEY="$(openssl rand -hex 16)"
./target/release/oxidetunnel --ui 127.0.0.1:8787
```

`--ui` serves the dashboard at `http://127.0.0.1:8787/` and opens it in your browser (use
`--no-open` to skip that, or omit `--ui` for terminal-only). The first run creates the
tunnel and its certificate (about a minute); later runs start in a second or two.

```text
oxidetunnel: exit proxy listening on 127.0.0.1:1080 (password auth)
oxidetunnel: dashboard on http://127.0.0.1:8787/
oxidetunnel: tunnel ready
  public URL   : https://<route>.<id>.opentunnel.xyz
  local exit   : 127.0.0.1:1080 (password auth)
  tunnel data  : <data dir>/opentunnel/<profile>
  phone setup  : https://<route>-setup.<id>.opentunnel.xyz/<random token>
```

Keep the process running while you want the VPN — it also serves the phone setup link and
the dashboard.

### Connect the phone (Android)

1. Install **sing-box for Android (SFA)**.
2. Open **Dashboard → Profiles → + → Scan QR code** and scan the QR printed in the terminal
   (or shown on the dashboard's *Phone setup* card).
3. That adds a **Remote** profile named `vpn` pointing at the setup link. Start the VPN and
   grant the VPN permission when asked.

The QR encodes `sing-box://import-remote-profile?url=<setup link>#vpn`. The profile is
fetched over HTTPS through OpenTunnel itself, so the phone only needs internet, not your
home Wi-Fi. If the QR is hard to scan, enlarge the terminal window/font, or use **Create
Manually → Remote** and paste the printed `phone setup` URL. You can also import the
generated profile file directly (Local profile), for example after running with
`--write-singbox sing-box-android.json`.

Check that it works:

- A website that shows your IP should show your home/computer connection's IP.
- A home LAN address (for example your router at `http://192.168.1.1`) should be reachable.
- The sing-box connection log should show traffic leaving through `proxy`.

### How the phone setup link behaves

- The setup link carries a random 128-bit token, answers only while `oxidetunnel` is running,
  and serves the profile containing the access key. Keep the QR code and URL private.
- sing-box adds it as a **Remote** profile, which by default refreshes its content every
  60 minutes by fetching the setup link again. Rotating the access key and restarting
  `oxidetunnel` is therefore picked up on the phone's next refresh. If the computer is off at
  refresh time the update fails harmlessly and the saved copy keeps working. Auto Update
  can be turned off in the profile for manual control.
- `--no-qr` disables the setup route, HTTP server, and QR code entirely.

### Dashboard (`--ui 127.0.0.1:8787`)

A single-page dashboard served by `oxidetunnel` itself (plain HTML/CSS/JS embedded in the
binary, no external assets, works offline). It is styled as a terminal/manpage in the spirit
of OpenCode: monospace throughout, near-black flat canvas, 1px hairlines, sharp corners,
`[+]`/`[x]` bracketed markers, grayscale with a single signal green — and **labels react to
hover**: buttons, stat captions, section captions and activity timestamps swap text (e.g.
`[ ● on ]` → `[ ○ turn off ]`, `copy` → `copy url`, time → event kind), device/LAN rows
reveal “click to copy ip” and copy on click, and `Space` toggles the VPN when nothing is
focused. An index strip at the top links to `[1] connection … [7] activity`.

- **Connection** — the hero card at the top: a large power button and a VPN switch to turn
  the VPN on or off (like a VPN app). *Connected* means the phone's traffic exits through
  this computer; *Off* means the tunnel claims no routes, the relay drops visitors, and any
  active relayed connections are cut. Turning it on again reconnects in a second or two.
  The card also shows active devices, active connections, engine uptime, and the public URL.
- **Status** — tunnel state (Connected / Connecting / Reconnecting / Stopped / Off), last
  error, route, profile, local exit address, relay.
- **Devices** — every device that has used the route, identified by the visitor's real
  public IP from OpenTunnel's `ConnectionOpened` event, with active/total connection counts
  and last-seen time. Two phones behind the same NAT or carrier IP look like one device.
- **Traffic · last 60 seconds** — two canvas graphs sampled once per second: throughput
  (download/upload bytes per second) and active connections/devices, plus current rates,
  total bytes relayed since start, and total connections.
- **Home network devices** — the computer's ARP / neighbor table (`arp -a` on Windows and
  macOS, `ip neigh show` on Linux): IP, MAC, interface, and neighbor state of devices on the
  local network it has recently talked to. Read-only; no packets are sent. Refresh reads it
  again (also refreshed every 30 s).
- **Phone setup** — hidden by default. The card shows a lock and a **Reveal QR & link**
  button; only then are the QR code (SVG) and setup link loaded into the page, and they hide
  themselves again after 60 seconds (or immediately with *Hide now*, or when the VPN is
  switched off). This keeps the access key off your screen unless you are actually scanning
  with sing-box.
- **Access key** — masked by default with Show / Copy, and a **Rotate** button that
  generates a new 32-character key and applies it live: new proxy handshakes need the new
  key immediately, the profile served at the setup link is re-rendered, and the
  `--write-singbox` file (if configured) is rewritten. Existing connections keep running
  until they close. Refresh or re-import the profile on the phone afterwards.
- **Activity** — live log of the last 200 events: CONNECT targets, closed streams with byte
  counts, failed/timed-out connections, handshake errors, and access-key rotations.

**Security:** the dashboard shows the access key, so keep it on loopback (the default in
every example) or put a login on it:

- Loopback bind (no login): `--ui 127.0.0.1:8787` — reachable only from that computer (for a
  remote server, use an SSH tunnel).
- LAN bind: `--ui 0.0.0.0:8787 --ui-password '<dashboard password>'` (or
  `OXIDETUNNEL_UI_PASSWORD`). This makes the dashboard reachable at `http://<this-pc-lan-ip>:8787/`
  from other devices; the browser asks for HTTP Basic credentials (any username + the
  dashboard password). `oxidetunnel` refuses a non-loopback `--ui` address without a password.
  Requests from the same computer (loopback) never need the login — that is how the Windows
  app window and local browsers open the dashboard.
  The login travels over plain HTTP, so use this only on a network you trust (for example
  your home Wi-Fi, or through the VPN itself) — otherwise stick to loopback + SSH tunnel.
  On Windows, other LAN devices also need an inbound firewall rule for the port.

Cross-origin reads are blocked (no CORS headers) and `POST /api/rotate-password` requires an
`X-OxideTunnel: 1` header, so other websites cannot rotate the key from your browser.

API: `GET /api/status` (returns `enabled`, tunnel state, `name`, `access_key`,
`active_devices`, `active_connections`, `devices`, `traffic`, `history` (60 one-second
samples), `activity`, and more), `GET /api/lan`, `GET /api/qr.svg`, and the POST actions
`/api/rotate-password`, `/api/vpn/on`, `/api/vpn/off` (the POST actions require an
`X-OxideTunnel: 1` header so other websites cannot trigger them).

### Rotating the access key

Easiest is the **Rotate** button in the dashboard (no restart needed). From the command
line, stop `oxidetunnel`, set a new key, and start it again (the env var keeps its name,
`OXIDETUNNEL_ACCESS_KEY`):

```powershell
$env:OXIDETUNNEL_ACCESS_KEY = '<new strong access key>'
.\target\release\oxidetunnel.exe --ui 127.0.0.1:8787
```

The tunnel hostname does not change. If sing-box's Auto Update refreshes the Remote profile,
no re-import is needed; otherwise add `--write-singbox .\sing-box-android.json` and
re-import/paste the new JSON, or edit the key in the app's profile editor. The access key is
stored only in the served/written profile (and, on a server, the root-readable environment
file) — never on the relay.

A key rotated from the dashboard is applied in memory only; it is **not** written back to
`OXIDETUNNEL_ACCESS_KEY` or `/etc/oxidetunnel/oxidetunnel.env`. Restarting later reverts to the key in
the environment, so persist a new key there if you want it to survive restarts.

### Removing the tunnel

```powershell
.\target\release\oxidetunnel.exe --delete-tunnel
Remove-Item .\sing-box-android.json
```

This deletes the tunnel on the relay and the local identity for the profile. The next run
creates a new tunnel with a new hostname.

### Windows app + installer

**End users:** download `oxidetunnel-setup-0.1.0.exe` from the
[latest release](https://github.com/sosaramosalexis/oxidetunnel/releases/latest) — see
[Install](#install) above. To build the app and installer from source instead:

```powershell
# prerequisites: Rust (MSVC toolchain), Windows SDK (rc.exe), Inno Setup 6
powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1
# -> dist\oxidetunnel-setup-0.1.0.exe
```

The installer:

- installs per-user to `%LOCALAPPDATA%\Programs\oxidetunnel` (no admin rights needed) with a
  Start Menu shortcut **OxideTunnel**, an optional desktop icon, and an uninstaller in
  *Settings → Apps*;
- optionally (checked by default) registers and starts the hidden background task
  **`oxidetunnel`** — the engine starts at sign-in and restarts if it exits;
- keeps your existing `%APPDATA%\oxidetunnel\oxidetunnel.env` and tunnel identity across
  reinstalls; first run creates the config with a random access key.

**The app and its taskbar tray button.** `oxidetunnel-app.exe` opens the dashboard in its own
window (system WebView2) and puts an **OxideTunnel button in the taskbar notification area**:

- **Left click** the tray button (or double click) → opens/focuses the window.
- **Right click** → menu: **Open OxideTunnel**, **Start VPN (on)**, **Stop VPN (off)**,
  **Quit OxideTunnel**. Start/Stop call the engine's local API (`/api/vpn/on` /
  `/api/vpn/off`), so you can switch the VPN on or off straight from the taskbar without
  opening the window.
- **Closing the window hides it to the tray** (the app keeps running, and the tray button
  stays available). Use *Quit OxideTunnel* in the tray menu to exit the app.

The app works in two engine modes:

- **Background engine already running** (from the task at sign-in): the app attaches to its
  dashboard; quitting the app leaves the background engine/VPN running.
- **Engine not running**: the app starts `oxidetunnel.exe` from its install folder, hidden,
  and stops it again when you quit the app. The window shows *starting oxidetunnel…* for a
  second until the engine is ready (about a minute on the very first run, while the tunnel
  certificate is issued).

The engine CLI is still installed next to the app (`oxidetunnel.exe`) for scripting. Uninstalling
removes the app, the Start Menu entries, and the background task, but keeps
`%APPDATA%\oxidetunnel` (config) and `%USERPROFILE%\.local\share\opentunnel` (tunnel identity).

### Windows: background task without the installer (from source)

When running from a source checkout, a hidden background task managed by Task Scheduler can
be installed directly:

```powershell
# home PC: dashboard reachable on the LAN with a login, profile label "home"
powershell -ExecutionPolicy Bypass -File scripts\install-windows.ps1 -Name home -Ui 0.0.0.0:8787

# or loopback-only dashboard (no login prompt), label "work"
powershell -ExecutionPolicy Bypass -File scripts\install-windows.ps1 -Name work
```

The installer creates `%APPDATA%\oxidetunnel\oxidetunnel.env` (access key, dashboard password,
labels; an existing config is kept on re-runs unless `-ResetConfig` is passed), restricts
it to your user, registers the scheduled task **`oxidetunnel`** (hidden, starts at your
logon, restarts if it exits), and starts it now. Logs go to
`%LOCALAPPDATA%\oxidetunnel\oxidetunnel.log` and `oxidetunnel.err.log`. It prints the tunnel URL and
dashboard login at the end.

| Task | Command |
| --- | --- |
| Check / restart | `Get-ScheduledTask oxidetunnel` · `Stop-ScheduledTask oxidetunnel; Start-ScheduledTask oxidetunnel` |
| Edit config | edit `%APPDATA%\oxidetunnel\oxidetunnel.env`, then restart the task |
| Logs | `Get-Content "$env:LOCALAPPDATA\oxidetunnel\oxidetunnel.err.log" -Tail 20` |
| Remove | `powershell -ExecutionPolicy Bypass -File scripts\uninstall-windows.ps1` (`-Purge` also deletes config and logs) |

Keep the PC awake (sleep/hibernate drops the tunnel).

## Using two exits (for example home and work)

Each computer runs its own `oxidetunnel` with its own tunnel identity and access key. The two
instances do not interfere: they get different tunnel hostnames
(`<route>.<id>.opentunnel.xyz`), certificates, and keys.

1. On the home computer, run with a label: `oxidetunnel --ui 127.0.0.1:8787 --name home`
   (on a server: set `OXIDETUNNEL_NAME=home` in `/etc/oxidetunnel/oxidetunnel.env` and restart).
2. On the work computer, build the same project, pick a **different** access key and run
   `oxidetunnel --ui 127.0.0.1:8787 --name work`.
3. Scan the home QR code in sing-box → profile **home**; scan the work QR code → profile
   **work**. Both are Remote profiles and refresh on their own.
4. Leave `oxidetunnel` running on both machines. To switch exits, open sing-box → **Profiles** →
   select the other profile → start the VPN (only one VPN profile is active on Android at a
   time).

With the home profile active, your phone's internet exits through the home connection and
you can reach home LAN devices by IP or hostname (and services bound to `127.0.0.1` on the
home computer); the dashboard's *Home network devices* card helps you find their addresses.
With the work profile active, traffic exits through the work computer and whatever its
network allows — make sure outbound access to `opentunnel.xyz` is permitted there.

## Ubuntu / Debian server: install as a service

On an Ubuntu/Debian server the same binary runs as an always-on systemd service (no inbound
ports need to be opened; it only makes outbound TLS connections to the OpenTunnel relay).
The quickest way is the one-line installer from [Install](#install):

```bash
curl -fsSL https://raw.githubusercontent.com/sosaramosalexis/oxidetunnel/main/packaging/ubuntu/get.sh | sudo bash
```

From a clone of the repository:

```bash
sudo ./packaging/ubuntu/install.sh                       # loopback dashboard + SSH tunnel
sudo ./packaging/ubuntu/install.sh --name home           # label the phone profile / dashboard
sudo ./packaging/ubuntu/install.sh --ui 0.0.0.0:8787     # also serve the dashboard on the LAN
sudo ./packaging/ubuntu/install.sh --help
```

Options mirror the Windows installer: `--name <LABEL>` (phone profile / dashboard label,
written as `OXIDETUNNEL_NAME`), `--route <NAME>`, `--password <ACCESS_KEY>`, `--ui <ADDR>`
(default `127.0.0.1:8787`), `--ui-password <PW>`, and `--reset-config`. Existing values in
the env file are kept on re-runs; flags override single keys.

The installer is idempotent and:

1. installs `build-essential`, `curl`, `ca-certificates` and Rust (rustup, minimal profile)
   if missing,
2. builds `target/release/oxidetunnel` from this repository (the engine with the dashboard UI
   embedded — the same terminal-style dashboard, on/off switch and hidden QR as the Windows
   app) and installs it to `/usr/local/bin/oxidetunnel`,
3. creates the system user `oxidetunnel` with state in `/var/lib/oxidetunnel` (the tunnel identity),
4. writes `/etc/oxidetunnel/oxidetunnel.env` (root:`oxidetunnel`, mode 0640) with a random access key
   on first install — kept on re-runs; see `packaging/ubuntu/oxidetunnel.env.example` for all
   variables,
5. installs and starts `oxidetunnel.service` (enabled at boot, `Restart=always`, sandboxed:
   `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges`, `PrivateTmp`, only the
   state directory writable; `AF_NETLINK` allowed so the LAN devices card can read
   `ip neigh`), and waits for the tunnel to come up,
6. prints a summary: `[service]`, `[tunnel]` public URL, `[profile]` label, `[dashboard]`
   address and `[login]` if one is set.

The dashboard listens on the server's loopback only by default. Open it from your own
computer through an SSH tunnel:

```bash
ssh -L 127.0.0.1:8787:127.0.0.1:8787 <user>@<server>
# then browse http://127.0.0.1:8787/ on your computer
```

To serve the dashboard directly on the LAN instead, bind it to `0.0.0.0:8787`
(`--ui 0.0.0.0:8787` or `OXIDETUNNEL_UI=0.0.0.0:8787`). A login password is then required: the
installer generates `OXIDETUNNEL_UI_PASSWORD` if none is given and prints it in the `[login]`
line (any username works); requests from the server itself never ask for it. Open the
dashboard port in the firewall (`sudo ufw allow 8787/tcp`) and remember the login travels
over plain HTTP — prefer the SSH tunnel on untrusted networks.

In the dashboard, reveal the QR under **[2] phone setup** (it is hidden by default and
auto-hides after 60 s), scan it in sing-box for Android, and start the VPN. The power control
in **[1] connection** turns the service on and off without restarting systemd (`POST
/api/vpn/on` / `/api/vpn/off`).

| Task | Command (on the server) |
| --- | --- |
| Logs | `journalctl -u oxidetunnel -f` |
| Status | `systemctl status oxidetunnel` |
| Edit access key / route / dashboard address | edit `/etc/oxidetunnel/oxidetunnel.env`, then `sudo systemctl restart oxidetunnel` |
| Update after `git pull` | `sudo ./packaging/ubuntu/install.sh` (keeps env file and tunnel identity) |
| Uninstall (keep config + identity) | `sudo ./packaging/ubuntu/uninstall.sh` |
| Uninstall everything | `sudo ./packaging/ubuntu/uninstall.sh --purge` |

To delete the tunnel on the OpenTunnel relay before purging the identity:

```bash
sudo -u oxidetunnel env HOME=/var/lib/oxidetunnel OXIDETUNNEL_ACCESS_KEY=x /usr/local/bin/oxidetunnel --delete-tunnel
```

## Options

| Flag | Env fallback | Default | Meaning |
| --- | --- | --- | --- |
| `--password <PW>` | `OXIDETUNNEL_ACCESS_KEY` | — | Access key (prefer the env var; command lines are visible to other processes) |
| `--password-sha224 <HEX>` | `OXIDETUNNEL_ACCESS_KEY_SHA224` | — | Pre-hashed key instead of the plaintext access key (cannot write the sing-box file or serve the setup profile) |
| `--listen <ADDR>` | `OXIDETUNNEL_LISTEN` | `127.0.0.1:1080` | Local proxy listener; keep it on loopback — only the OpenTunnel client needs to reach it |
| `--profile <NAME>` | `OXIDETUNNEL_PROFILE` | `vpn` | OpenTunnel profile and stored tunnel identity |
| `--route <NAME>` | `OXIDETUNNEL_ROUTE` | `vpn` | Route label → `https://<route>.<id>.opentunnel.xyz` |
| `--name <LABEL>` | `OXIDETUNNEL_NAME` | `ROUTE` | Phone profile name (QR code) and dashboard label, e.g. `home` or `work` |
| `--api <URL>` | `OPENTUNNEL_API` | `https://opentunnel.xyz` | OpenTunnel relay (point at your own self-hosted relay if you run one) |
| `--ui <ADDR>` | `OXIDETUNNEL_UI` | off | Serve the dashboard on this address, e.g. `127.0.0.1:8787` (opens in a browser); `0.0.0.0:8787` also exposes it on the LAN |
| `--ui-password <PW>` | `OXIDETUNNEL_UI_PASSWORD` | — | Require HTTP Basic login for the dashboard (any username + this password); mandatory for non-loopback `--ui` addresses |
| `--no-open` | `OXIDETUNNEL_NO_OPEN` | opens browser | Do not open the dashboard in a browser automatically (for servers/systemd) |
| `--write-singbox <PATH>` | — | — | Also write a ready-to-import sing-box profile file with the real hostname and access key |
| `--no-qr` | — | — | Do not serve the phone setup link (route `ROUTE-setup`) or print the QR code |
| `--delete-tunnel` | — | — | Delete the tunnel on the relay and locally, then exit |
| `--local-only` | — | — | Run only the local proxy listener and dashboard (debugging; no OpenTunnel) |
| `--hash-password <PW>` | — | — | Print `hex(SHA-224(PW))` and exit |
| `-h`, `--help` | — | — | Show help |

Tunnel identities live in `%USERPROFILE%\.local\share\opentunnel\<profile>\` on Windows and
`$XDG_DATA_HOME/opentunnel/<profile>/` (default `~/.local/share/opentunnel/<profile>/`)
elsewhere — the same layout as the OpenTunnel CLI and SDK: `tunnel.json`, `token`,
`private-key.pem`, `certificate.pem`, `chain.pem`. Keep this directory private.

## What the sing-box profile does

- **Inbound:** `tun` with both IPv4 and IPv6 addresses, `auto_route`, `strict_route` — it
  captures the phone's traffic so nothing leaks around the VPN.
- **Outbound `proxy`:** sing-box's `trojan` outbound type to `<route>.<id>.opentunnel.xyz:443`
  with TLS, `server_name` equal to that host (so SNI routing and certificate validation
  both work), and your access key. `domain_resolver: dns-bootstrap` resolves the tunnel
  hostname with the phone's normal DNS, avoiding a bootstrap loop.
- **DNS:** app DNS is hijacked and sent through the tunnel to `tcp://1.1.1.1` via the
  computer (`dns-via-pc`), `strategy: ipv4_only` (IPv6 literal traffic still works; IPv6 DNS
  results are just not preferred).
- **Routing:** QUIC is rejected so apps fall back to TCP; `final: proxy` sends everything
  else — internet and private LAN ranges — through the computer. Domain names in CONNECT
  requests are resolved by the computer, so split-horizon/home DNS names work when the
  computer can resolve them.

**Naming / protocol note:** the inner wire protocol is *Trojan*, an open TLS proxy protocol
(the one sing-box's `trojan` outbound speaks). That word therefore appears inside the
generated sing-box profile (`"type": "trojan"`, which the phone app requires) and in this
repository's code comments. Everything in `oxidetunnel` itself — CLI, logs, dashboard, and
these docs — calls it the **access key** and the **exit proxy**.

## Limitations and notes

- **No UDP.** Only TCP CONNECT is implemented. If you need UDP (games, VoIP, WireGuard
  inside the VPN), adding UDP ASSOCIATE over the TCP tunnel is possible but extra work; it
  would be slower and is not implemented.
- **One machine, one exit.** This is a phone → computer exit, not a mesh VPN between many
  devices. The computer must be powered on and `oxidetunnel` running; sleep/hibernate drops the
  tunnel.
- **Devices are counted by public IP.** Several phones behind the same NAT or carrier IP
  appear as one device. Anyone with the access key can connect; separate profiles/routes
  are the way to give devices independent keys.
- **Performance:** traffic goes phone → nearest OpenTunnel relay → computer → destination,
  so latency includes that hop and throughput is bounded by upload bandwidth and the single
  WebSocket bridge (256 concurrent connections per bridge). Normal browsing, SSH, and RDP
  work well; large parallel downloads are throttled by that.
- **Self-hosting the relay (optional):** run `crates/opentunnel-server` from the OpenTunnel
  repository (Rust + MySQL 8, a domain with wildcard DNS, raw TCP 443 with SNI passthrough)
  and point `--api` / `OPENTUNNEL_API` at it. With `ISSUER=local` the phone must trust the
  relay's private CA (stock sing-box cannot unless the certificate is signed by a trusted CA
  or you configure `certificate_path`/`insecure`), so use ACME mode with a public CA or stay
  on the hosted relay. The relay only ever sees ciphertext either way.

## Development

```powershell
cargo test
cargo build --release --features gui --bin oxidetunnel-app            # Windows desktop app only (engine: cargo build --release)
powershell -ExecutionPolicy Bypass -File scripts\smoke-local.ps1   # local proxy listener, no OpenTunnel
powershell -ExecutionPolicy Bypass -File scripts\smoke-ui.ps1      # dashboard + live key rotation (--local-only)
powershell -ExecutionPolicy Bypass -File scripts\smoke-e2e.ps1 -HostName '<route>.<id>.opentunnel.xyz'
```

`smoke-e2e.ps1` starts its own `oxidetunnel` (make sure no other instance is using the default
listener and route) and checks the full path through the public relay: the phone setup URL
serves the profile, and a TLS connection with a proxy CONNECT reaches a local echo server.

### Repository layout

| Path | What it is |
| --- | --- |
| `src/main.rs` | CLI, embedded OpenTunnel client (provisioning + bridge), sing-box profile writer, phone-setup HTTP server + terminal QR code, localhost dashboard server |
| `src/wire.rs` | Minimal proxy handshake parser (the open `trojan` wire format that sing-box's outbound speaks; TCP CONNECT) |
| `src/lan.rs` | Reads the computer's ARP / neighbor table (`arp -a`, `ip neigh show`) for the LAN devices card |
| `src/bin/oxidetunnel-app.rs` | Windows desktop app (feature `gui`): native window hosting the dashboard, taskbar tray button (Start VPN / Stop VPN / Open / Quit), starts/attaches to the engine |
| `build.rs`, `assets/` | Embeds the app icon and version info into the Windows executables; icon source |
| `ui/index.html` | Dashboard page embedded into the binary (no external assets) |
| `packaging/windows/` | Inno Setup script, `build.ps1` (builds app + installer), icon generator, installed-task scripts |
| `config/sing-box-android.json` | sing-box profile template with `__TUNNEL_HOST__` / `__ACCESS_KEY__` placeholders |
| `packaging/ubuntu/` | systemd unit, example env file, `install.sh` / `uninstall.sh`, and `get.sh` (one-line installer) for Ubuntu/Debian servers |
| `scripts/smoke-local.ps1` | Tests the exit-proxy listener without OpenTunnel |
| `scripts/smoke-ui.ps1` | Tests the dashboard + live access-key rotation in `--local-only` mode |
| `scripts/smoke-e2e.ps1` | Tests the full path through the public relay: setup URL serves the profile, TLS → proxy CONNECT reaches a local echo server |
| `scripts/install-windows.ps1`, `run-windows.ps1`, `uninstall-windows.ps1` | Windows background task (Task Scheduler) installer, hidden launcher, and uninstaller |

Generated at runtime and git-ignored: `target/`, `dist/` (installer output),
`sing-box-android.json` (contains the access key), `oxidetunnel.log`, `oxidetunnel.err.log`.

## License

MIT — see [LICENSE](LICENSE).
