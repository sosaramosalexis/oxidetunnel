//! oxidetunnel: a small VPN-style exit proxy whose public reachability comes from
//! OpenTunnel, with an optional localhost dashboard and a phone setup QR code.
//!
//! ```text
//! phone (sing-box TUN) --TLS--> OpenTunnel relay --WS bridge--> this process
//!   (OpenTunnel client terminates TLS, then forwards plaintext to 127.0.0.1:1080)
//!   -> proxy handshake + TCP CONNECT -> LAN device or the internet via this PC
//! ```

mod lan;
mod update;
mod wire;

use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use opentunnel::{Client, ClientOptions, Event, ProxyProtocol, Route, Routes, State, Storage, Tunnel};
use qrcode::QrCode;
use qrcode::render::{svg, unicode};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast::error::RecvError, mpsc, watch};
use tokio_rustls::TlsAcceptor;

use wire::{
    CMD_TCP, CMD_UDP, KEY_LEN, UdpFrame, constant_time_eq, parse_key, password_key,
    read_handshake_any, read_udp_frame, write_udp_frame,
};

type AnyError = Box<dyn Error + Send + Sync>;

const DEFAULT_LISTEN: &str = "127.0.0.1:1080";
const DEFAULT_PROFILE: &str = "vpn";
const DEFAULT_ROUTE: &str = "vpn";
const DEFAULT_API: &str = "https://opentunnel.xyz";

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-destination send timeout for relayed UDP packets (including QUIC).
const UDP_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum distinct UDP destinations tracked in one Trojan UDP association.
const MAX_UDP_DESTINATIONS: usize = 256;
const MAX_ACTIVITY: usize = 200;
/// Number of one-second samples kept for the dashboard graphs (60 seconds).
const HISTORY_LEN: usize = 60;
/// Visitor networks idle for longer than this are dropped from the dashboard.
const VISITOR_IDLE_SECS: u64 = 15 * 60;
/// Failed dashboard logins are throttled per peer IP; entries are pruned above this.
const LOGIN_TRACK_MAX: usize = 1024;
const LOGIN_IDLE_SECS: u64 = 30 * 60;
const DASHBOARD_CSP: &str = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

const SINGBOX_TEMPLATE: &str = include_str!("../config/sing-box-android.json");
const UI_INDEX_HTML: &str = include_str!("../ui/index.html");

const HELP: &str = "\
oxidetunnel - a VPN-style exit proxy on top of OpenTunnel

USAGE:
    oxidetunnel [OPTIONS]

WHAT IT DOES:
    1. listens on 127.0.0.1:1080 as a password-protected proxy server
    2. provisions (first run) or reuses an OpenTunnel tunnel for PROFILE
    3. claims ROUTE on that tunnel and forwards it to the local listener
    4. prints a QR code that imports the phone profile in sing-box for Android:
       the profile is served on ROUTE-setup while this window is open, and the
       app can re-fetch it later (so rotating the password updates the phone)
    5. optionally serves a localhost dashboard (--ui) and writes the profile to
       a file (--write-singbox)

OPTIONS:
    --password <PW>            access key (or env OXIDETUNNEL_ACCESS_KEY; prefer the env var,
                               command lines are visible to other processes)
    --password-sha224 <HEX>    hex(SHA-224(PW)) instead of the plain access key
                               (or env OXIDETUNNEL_ACCESS_KEY_SHA224)
    --listen <ADDR>            local listener (default 127.0.0.1:1080, env OXIDETUNNEL_LISTEN)
    --profile <NAME>           OpenTunnel profile / tunnel (default vpn, env OXIDETUNNEL_PROFILE)
    --route <NAME>             route label on the tunnel (default vpn, env OXIDETUNNEL_ROUTE)
    --name <LABEL>             phone profile / dashboard label, e.g. home or work
                               (default: ROUTE, env OXIDETUNNEL_NAME)
    --api <URL>                OpenTunnel relay (default https://opentunnel.xyz, env OPENTUNNEL_API)
    --ui <ADDR>                serve the dashboard on this address, e.g. 127.0.0.1:8787
                               (or env OXIDETUNNEL_UI); loopback needs no login
    --ui-password <PW>         require HTTP Basic login for the dashboard (any username, this
                               password; or env OXIDETUNNEL_UI_PASSWORD). Required when --ui is not
                               a loopback address, e.g. --ui 0.0.0.0:8787
    --ui-tls                   serve the dashboard over HTTPS (or env OXIDETUNNEL_UI_TLS=1). Uses
                               --ui-cert/--ui-key when given, otherwise generates and reuses a
                               self-signed certificate in the OpenTunnel data folder
    --no-ui-tls                disable HTTPS when OXIDETUNNEL_UI_TLS is set
    --ui-cert <PEM>            TLS certificate chain for the dashboard (or env OXIDETUNNEL_UI_CERT)
    --ui-key <PEM>             TLS private key for the dashboard (or env OXIDETUNNEL_UI_KEY);
                               must be given together with --ui-cert
    --device-ttl-days <DAYS>   expire device access keys after DAYS (0 = never; or env
                               OXIDETUNNEL_DEVICE_TTL_DAYS); existing connections are cut on expiry
    --no-open                  do not open the dashboard in a browser (or env OXIDETUNNEL_NO_OPEN)
    --write-singbox <PATH>     write a sing-box Android profile for this tunnel and password
    --no-qr                    do not serve the phone profile or print its QR code
    --local-only               only run the local proxy listener and dashboard (debugging; no OpenTunnel)
    --delete-tunnel            delete the tunnel for PROFILE on the relay and locally, then exit
    --hash-password <PW>       print hex(SHA-224(PW)) and exit
    --check-update             ask GitHub for the latest release; exit 10 if a newer one exists
    --update                   download and install the latest GitHub release
                               (Windows: runs the installer and reopens the app;
                               Ubuntu: run with sudo, reinstalls the systemd service)
    -V, --version              print the version and exit
    -h, --help                 show this help

The sing-box profile and the dashboard contain the access key; keep them private.
";

#[derive(Default)]
struct Args {
    listen: Option<String>,
    password: Option<String>,
    password_sha224: Option<String>,
    profile: Option<String>,
    route: Option<String>,
    name: Option<String>,
    api: Option<String>,
    ui: Option<String>,
    ui_password: Option<String>,
    ui_tls: Option<bool>,
    ui_cert: Option<PathBuf>,
    ui_key: Option<PathBuf>,
    device_ttl_days: Option<u64>,
    no_open: bool,
    write_singbox: Option<PathBuf>,
    hash_password: Option<String>,
    no_qr: bool,
    local_only: bool,
    delete_tunnel: bool,
    check_update: bool,
    update: bool,
    version: bool,
    help: bool,
}

fn parse_args<I>(mut args: I) -> Result<Args, String>
where
    I: Iterator<Item = String>,
{
    let mut parsed = Args::default();
    while let Some(arg) = args.next() {
        let mut value = |flag: &str| {
            args.next()
                .ok_or_else(|| format!("{flag} needs a value (try --help)"))
        };
        match arg.as_str() {
            "--listen" => parsed.listen = Some(value("--listen")?),
            "--password" => parsed.password = Some(value("--password")?),
            "--password-sha224" => parsed.password_sha224 = Some(value("--password-sha224")?),
            "--profile" => parsed.profile = Some(value("--profile")?),
            "--route" => parsed.route = Some(value("--route")?),
            "--name" => parsed.name = Some(value("--name")?),
            "--api" => parsed.api = Some(value("--api")?),
            "--ui" => parsed.ui = Some(value("--ui")?),
            "--ui-password" => parsed.ui_password = Some(value("--ui-password")?),
            "--ui-tls" => parsed.ui_tls = Some(true),
            "--no-ui-tls" => parsed.ui_tls = Some(false),
            "--ui-cert" => parsed.ui_cert = Some(PathBuf::from(value("--ui-cert")?)),
            "--ui-key" => parsed.ui_key = Some(PathBuf::from(value("--ui-key")?)),
            "--device-ttl-days" => {
                let raw = value("--device-ttl-days")?;
                parsed.device_ttl_days = Some(
                    raw.trim()
                        .parse::<u64>()
                        .map_err(|_| "--device-ttl-days must be a non-negative number".to_string())?,
                );
            }
            "--write-singbox" => parsed.write_singbox = Some(PathBuf::from(value("--write-singbox")?)),
            "--hash-password" => parsed.hash_password = Some(value("--hash-password")?),
            "--no-open" => parsed.no_open = true,
            "--no-qr" => parsed.no_qr = true,
            "--local-only" => parsed.local_only = true,
            "--delete-tunnel" => parsed.delete_tunnel = true,
            "--check-update" => parsed.check_update = true,
            "--update" => parsed.update = true,
            "-V" | "--version" => parsed.version = true,
            "-h" | "--help" => parsed.help = true,
            other => return Err(format!("unknown argument '{other}' (try --help)")),
        }
    }
    Ok(parsed)
}

fn env_nonempty(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

/// Parses a boolean environment flag such as `OXIDETUNNEL_UI_TLS=1`.
fn parse_bool_env(name: &str) -> Result<Option<bool>, String> {
    let Some(raw) = env_nonempty(name) else {
        return Ok(None);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "off" => Ok(Some(false)),
        other => Err(format!("{name} must be true/false (got '{other}')")),
    }
}

/// `$XDG_DATA_HOME/opentunnel` (same layout as the OpenTunnel CLI and SDK), with
/// a Windows-friendly fallback so identities never land in a temp directory.
fn opentunnel_data_root() -> PathBuf {
    let home = env_nonempty("HOME")
        .or_else(|| env_nonempty("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    let data_home = env_nonempty("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local").join("share"));
    data_home.join("opentunnel")
}

struct RunOptions {
    listen: SocketAddr,
    key: [u8; KEY_LEN],
    password_plain: Option<String>,
    profile: String,
    route: String,
    name: String,
    api: Option<String>,
    ui: Option<SocketAddr>,
    ui_password: Option<String>,
    ui_tls: bool,
    ui_cert: Option<PathBuf>,
    ui_key: Option<PathBuf>,
    device_ttl_secs: Option<u64>,
    open_browser: bool,
    write_singbox: Option<PathBuf>,
    no_qr: bool,
    local_only: bool,
}

// ---------------------------------------------------------------------------
// Shared runtime state (used by the proxy listener, setup server, UI and events)
// ---------------------------------------------------------------------------

struct Activity {
    ts: u64,
    kind: &'static str,
    text: String,
}

struct StatusInfo {
    bridge: &'static str,
    last_error: Option<String>,
    public_url: String,
    profile: String,
    route: String,
    listen: SocketAddr,
    started_at: u64,
}

/// One one-second sample for the dashboard graphs.
struct TrafficSample {
    t: u64,
    conns: usize,
    devices: usize,
    up: u64,
    down: u64,
}

/// One named device profile: its own access key and its own setup URL token,
/// so the exit can tell devices apart and each phone/laptop imports separately.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeviceProfile {
    id: String,
    name: String,
    /// Plain access key, needed to render this device's sing-box profile. Absent
    /// only for a legacy setup started with just the password hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    /// hex(SHA-224(password)); duplicated here so hash-only mode still works.
    key: String,
    /// Random setup-URL path segment; absent when setup links are disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    created_at: u64,
    /// Unix timestamp after which this device's access key is rejected and
    /// active connections are closed. `None` means the key never expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
}

impl DeviceProfile {
    fn handshake_key(&self) -> [u8; KEY_LEN] {
        parse_key(&self.key).unwrap_or([0u8; KEY_LEN])
    }

    fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|expires| now >= expires)
    }
}

/// Persisted devices file (`devices.json` inside the tunnel data folder).
#[derive(Serialize, Deserialize)]
struct DevicesFile {
    #[serde(default)]
    version: u32,
    devices: Vec<DeviceProfile>,
}

/// Live connection counters for one device profile (not persisted).
#[derive(Clone, Default)]
struct DeviceStats {
    active: usize,
    total: u64,
    last_seen: u64,
    last_ip: String,
}

/// Live counters for one visitor network (IP prefix), not a device identity:
/// mobile carriers rotate public IPs per connection, so prefixes are grouped.
#[derive(Clone, Default)]
struct VisitorNet {
    active: usize,
    total: u64,
    last_seen: u64,
}

/// Failed dashboard login tracking for one peer IP.
struct LoginThrottle {
    failures: u32,
    last_failure: Instant,
    locked_until: Instant,
}

fn login_backoff(failures: u32) -> Duration {
    let exponent = failures.saturating_sub(1).min(9);
    Duration::from_secs((1u64 << exponent).min(300))
}

struct AppState {
    /// Label for the dashboard (e.g. "home" or "work").
    name: String,
    /// When set, the dashboard requires HTTP Basic auth with this password.
    ui_password: Option<String>,
    /// Bumped whenever device keys change (rotate, remove, revoke-all, expiry)
    /// so active relayed connections can revalidate and close immediately.
    profiles_revision: watch::Sender<u64>,
    /// Failed dashboard logins per peer IP, for rate limiting.
    login_failures: Mutex<HashMap<IpAddr, LoginThrottle>>,
    /// Lifetime applied to newly added/rotated device keys, when configured.
    device_ttl_secs: Option<u64>,
    /// Device ids already observed as expired, to log/bump revision once.
    expired_devices: Mutex<HashSet<String>>,
    /// On/off switch: while false the tunnel claims no routes, so the relay
    /// refuses visitors, and active relayed connections are cut.
    enabled: watch::Sender<bool>,
    /// Routes claimed on the tunnel while the VPN is on (ROUTE and ROUTE-setup).
    routes: RwLock<Routes>,
    /// The running tunnel client, once connected (absent in --local-only mode).
    tunnel: RwLock<Option<Arc<Tunnel>>>,
    /// Device profiles (access key + setup token each).
    profiles: RwLock<Vec<DeviceProfile>>,
    /// Where the profiles are saved; None in --local-only mode.
    profiles_file: Option<PathBuf>,
    /// `https://<route>-setup.<hostname>` when phone setup is being served.
    setup_base: Option<String>,
    no_setup_reason: Option<String>,
    write_singbox: Option<PathBuf>,
    api: String,
    info: RwLock<StatusInfo>,
    activity: Mutex<VecDeque<Activity>>,
    active_connections: AtomicUsize,
    /// Connections that completed a proxy CONNECT since start.
    total_connections: AtomicU64,
    /// Bytes relayed from phone to destinations (uploaded) and back (downloaded).
    bytes_up: Arc<AtomicU64>,
    bytes_down: Arc<AtomicU64>,
    /// Totals at the previous one-second sample, for computing rates.
    last_sample_totals: Mutex<(u64, u64)>,
    /// Last HISTORY_LEN one-second samples for the dashboard graphs.
    history: Mutex<VecDeque<TrafficSample>>,
    /// Per-device live counters keyed by device id.
    device_stats: Mutex<HashMap<String, DeviceStats>>,
    /// Per-visitor-network live counters keyed by network prefix.
    visitor_nets: Mutex<HashMap<String, VisitorNet>>,
    started: Instant,
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

fn mutex_lock<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

impl AppState {
    fn is_enabled(&self) -> bool {
        *self.enabled.borrow()
    }

    /// Turns the VPN on or off. Off: the tunnel is told to claim no routes
    /// (the OpenTunnel client goes to WaitingRoutes and the relay closes
    /// visitors), and the enabled watch channel makes every active relayed
    /// connection drop. On: the routes are claimed again and the bridge
    /// reconnects by itself.
    fn set_vpn_enabled(&self, enable: bool) -> Result<(), String> {
        if enable == self.is_enabled() {
            return Ok(());
        }
        {
            let tunnel_guard = read_lock(&self.tunnel);
            if let Some(tunnel) = tunnel_guard.as_ref() {
                let routes = if enable {
                    read_lock(&self.routes).clone()
                } else {
                    Routes::new()
                };
                tunnel
                    .set_routes(routes)
                    .map_err(|error| format!("cannot update the tunnel routes: {error}"))?;
            }
        }
        if enable {
            self.set_bridge("connecting", None);
            self.enabled.send_replace(true);
            self.push_activity("info", "VPN turned on".to_string());
        } else {
            self.enabled.send_replace(false);
            self.set_bridge("off", None);
            self.push_activity("info", "VPN turned off".to_string());
        }
        Ok(())
    }

    fn push_activity(&self, kind: &'static str, text: String) {
        let mut activity = mutex_lock(&self.activity);
        if activity.len() >= MAX_ACTIVITY {
            activity.pop_front();
        }
        activity.push_back(Activity {
            ts: unix_now(),
            kind,
            text,
        });
    }

    fn set_bridge(&self, bridge: &'static str, error: Option<String>) {
        let mut info = write_lock(&self.info);
        info.bridge = bridge;
        if error.is_some() {
            info.last_error = error;
        } else if bridge == "connected" {
            info.last_error = None;
        }
    }

    /// Setup URL for a device profile, when setup links are being served and
    /// the device has a token.
    fn setup_url_for(&self, device: &DeviceProfile) -> Option<String> {
        let base = self.setup_base.as_deref()?;
        let token = device.token.as_deref()?;
        Some(format!("{base}/{token}"))
    }

    /// Profile name shown by sing-box for this device (e.g. "home-phone").
    fn profile_label_for(&self, device: &DeviceProfile) -> String {
        if device.name == self.name {
            self.name.clone()
        } else {
            format!("{}-{}", self.name, device.name)
        }
    }

    /// The `sing-box://import-remote-profile?...` link encoded in the QR.
    fn import_link_for(&self, device: &DeviceProfile) -> Option<String> {
        let url = self.setup_url_for(device)?;
        Some(build_import_link(&url, &self.profile_label_for(device)))
    }

    /// Rendered sing-box profile for one device, or None when its plaintext
    /// access key is unavailable (hash-only mode).
    fn render_profile_for(&self, device: &DeviceProfile) -> Option<Vec<u8>> {
        let password = device.password.as_deref()?;
        let host = {
            let info = read_lock(&self.info);
            info.public_url.trim_start_matches("https://").to_string()
        };
        render_singbox_config(&host, password)
            .ok()
            .map(String::into_bytes)
    }

    fn save_profiles(&self) -> Result<(), String> {
        let Some(path) = &self.profiles_file else {
            return Ok(());
        };
        let devices = read_lock(&self.profiles).clone();
        let file = DevicesFile {
            version: 1,
            devices,
        };
        let mut text = serde_json::to_string_pretty(&file).map_err(|error| error.to_string())?;
        text.push('\n');
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        fs::write(path, text).map_err(|error| error.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    /// Adds a new device profile with its own access key and setup token.
    fn add_device(&self, name: &str) -> Result<DeviceProfile, String> {
        let name = validate_device_name(name)?;
        {
            let profiles = read_lock(&self.profiles);
            if profiles
                .iter()
                .any(|device| device.name.eq_ignore_ascii_case(&name))
            {
                return Err(format!("a device named '{name}' already exists"));
            }
        }
        let password = random_password()?;
        let key_hex = String::from_utf8_lossy(&password_key(&password)).into_owned();
        let mut id = random_device_id()?;
        while read_lock(&self.profiles).iter().any(|device| device.id == id) {
            id = random_device_id()?;
        }
        let token = if self.setup_base.is_some() {
            Some(random_token().map_err(|error| error.to_string())?)
        } else {
            None
        };
        let now = unix_now();
        let device = DeviceProfile {
            id,
            name,
            password: Some(password),
            key: key_hex,
            token,
            created_at: now,
            expires_at: self.new_expiry(now),
        };
        write_lock(&self.profiles).push(device.clone());
        if let Err(error) = self.save_profiles() {
            write_lock(&self.profiles).retain(|entry| entry.id != device.id);
            return Err(format!("could not save the devices file: {error}"));
        }
        self.push_activity("info", format!("Device '{}' added", device.name));
        Ok(device)
    }

    fn rename_device(&self, id: &str, name: &str) -> Result<(), String> {
        let name = validate_device_name(name)?;
        {
            let profiles = read_lock(&self.profiles);
            if profiles
                .iter()
                .any(|device| device.id != id && device.name.eq_ignore_ascii_case(&name))
            {
                return Err(format!("a device named '{name}' already exists"));
            }
        }
        let old = {
            let mut profiles = write_lock(&self.profiles);
            let Some(device) = profiles.iter_mut().find(|device| device.id == id) else {
                return Err("no such device".into());
            };
            std::mem::replace(&mut device.name, name.clone())
        };
        if let Err(error) = self.save_profiles() {
            if let Some(device) = write_lock(&self.profiles)
                .iter_mut()
                .find(|device| device.id == id)
            {
                device.name = old;
            }
            return Err(format!("could not save the devices file: {error}"));
        }
        self.push_activity("info", format!("Device '{old}' renamed to '{name}'"));
        Ok(())
    }

    fn new_expiry(&self, now: u64) -> Option<u64> {
        self.device_ttl_secs.map(|secs| now.saturating_add(secs))
    }

    fn bump_profiles_revision(&self) {
        let next = self.profiles_revision.borrow().wrapping_add(1);
        self.profiles_revision.send_replace(next);
    }

    /// True when the device still exists, has not expired, and its current
    /// access key matches `key`. Active connections use this to stop as soon
    /// as their key is revoked, rotated, removed or expired.
    fn device_key_is_current(&self, device_id: &str, key: &[u8; KEY_LEN]) -> bool {
        let now = unix_now();
        read_lock(&self.profiles).iter().any(|device| {
            device.id == device_id
                && !device.is_expired(now)
                && constant_time_eq(&device.handshake_key(), key)
        })
    }

    fn login_retry_after(&self, ip: IpAddr) -> Option<u64> {
        let now = Instant::now();
        let failures = mutex_lock(&self.login_failures);
        let entry = failures.get(&ip)?;
        if entry.locked_until > now {
            let wait = entry.locked_until.saturating_duration_since(now);
            Some(wait.as_secs() + u64::from(wait.subsec_nanos() > 0))
        } else {
            None
        }
    }

    fn record_login_failure(&self, ip: IpAddr) -> u64 {
        let now = Instant::now();
        let mut failures = mutex_lock(&self.login_failures);
        if failures.len() >= LOGIN_TRACK_MAX && !failures.contains_key(&ip) {
            failures.retain(|_, entry| {
                entry.locked_until > now
                    || now.saturating_duration_since(entry.last_failure)
                        < Duration::from_secs(LOGIN_IDLE_SECS)
            });
            while failures.len() >= LOGIN_TRACK_MAX {
                let oldest = failures
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_failure)
                    .map(|(key, _)| *key);
                match oldest {
                    Some(oldest) => {
                        failures.remove(&oldest);
                    }
                    None => break,
                }
            }
        }
        let entry = failures.entry(ip).or_insert(LoginThrottle {
            failures: 0,
            last_failure: now,
            locked_until: now,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_failure = now;
        entry.locked_until = now + login_backoff(entry.failures);
        let wait = entry.locked_until.saturating_duration_since(now);
        wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
    }

    fn record_login_success(&self, ip: IpAddr) {
        mutex_lock(&self.login_failures).remove(&ip);
    }

    /// Rotates one device's access key. The setup URL stays the same, so the
    /// device only needs to refresh its Remote profile. Active relayed
    /// connections using the old key are closed immediately.
    fn rotate_device(&self, id: &str) -> Result<(), String> {
        let new_password = random_password()?;
        let new_key = String::from_utf8_lossy(&password_key(&new_password)).into_owned();
        let now = unix_now();
        let previous = {
            let mut profiles = write_lock(&self.profiles);
            let Some(device) = profiles.iter_mut().find(|device| device.id == id) else {
                return Err("no such device".into());
            };
            let previous = (device.password.clone(), device.key.clone(), device.expires_at);
            device.password = Some(new_password.clone());
            device.key = new_key;
            if self.device_ttl_secs.is_some() {
                device.expires_at = self.new_expiry(now);
            }
            previous
        };
        if let Err(error) = self.save_profiles() {
            if let Some(device) = write_lock(&self.profiles)
                .iter_mut()
                .find(|device| device.id == id)
            {
                device.password = previous.0;
                device.key = previous.1;
                device.expires_at = previous.2;
            }
            return Err(format!("could not save the devices file: {error}"));
        }
        self.bump_profiles_revision();
        let name = read_lock(&self.profiles)
            .iter()
            .find(|device| device.id == id)
            .map(|device| device.name.clone())
            .unwrap_or_default();
        let is_primary = read_lock(&self.profiles)
            .first()
            .is_some_and(|device| device.id == id);
        if is_primary {
            if let Some(path) = &self.write_singbox {
                let host = {
                    let info = read_lock(&self.info);
                    info.public_url.trim_start_matches("https://").to_string()
                };
                write_singbox_config(path, &host, &new_password)
                    .map_err(|error| error.to_string())?;
            }
        }
        self.push_activity(
            "info",
            format!("Access key rotated for '{name}'; active connections closed"),
        );
        Ok(())
    }

    /// Replaces every device's access key and closes all active connections.
    fn revoke_all_devices(&self) -> Result<usize, String> {
        let old = read_lock(&self.profiles).clone();
        if old.is_empty() {
            return Ok(0);
        }
        let now = unix_now();
        let mut replacements = Vec::with_capacity(old.len());
        for _ in &old {
            let password = random_password()?;
            let key = String::from_utf8_lossy(&password_key(&password)).into_owned();
            let expires_at = if self.device_ttl_secs.is_some() {
                self.new_expiry(now)
            } else {
                None
            };
            replacements.push((password, key, expires_at));
        }
        let first_password = replacements[0].0.clone();
        {
            let mut profiles = write_lock(&self.profiles);
            for (device, (password, key, expires_at)) in profiles.iter_mut().zip(replacements) {
                device.password = Some(password);
                device.key = key;
                if self.device_ttl_secs.is_some() {
                    device.expires_at = expires_at;
                }
            }
        }
        if let Err(error) = self.save_profiles() {
            *write_lock(&self.profiles) = old;
            return Err(format!("could not save the devices file: {error}"));
        }
        self.bump_profiles_revision();
        if let Some(path) = &self.write_singbox {
            let host = {
                let info = read_lock(&self.info);
                info.public_url.trim_start_matches("https://").to_string()
            };
            write_singbox_config(path, &host, &first_password)
                .map_err(|error| error.to_string())?;
        }
        let count = old.len();
        self.push_activity(
            "info",
            format!("All {count} device key(s) revoked; active connections closed"),
        );
        Ok(count)
    }

    fn remove_device(&self, id: &str) -> Result<(), String> {
        // The last device can be removed too: the dashboard then shows an
        // empty list until a new device (with a fresh key and setup QR) is
        // added. The saved file stays in place so a restart does not silently
        // recreate the old primary device.
        let removed = {
            let mut profiles = write_lock(&self.profiles);
            let Some(index) = profiles.iter().position(|device| device.id == id) else {
                return Err("no such device".into());
            };
            profiles.remove(index)
        };
        if let Err(error) = self.save_profiles() {
            write_lock(&self.profiles).push(removed);
            return Err(format!("could not save the devices file: {error}"));
        }
        self.bump_profiles_revision();
        mutex_lock(&self.device_stats).remove(id);
        mutex_lock(&self.expired_devices).remove(id);
        self.push_activity(
            "info",
            format!("Device '{}' removed; active connections closed", removed.name),
        );
        Ok(())
    }

    /// Records an authenticated connection for a device and its visitor
    /// network; the returned guard decrements the counters when the connection
    /// closes (including early returns and panics).
    fn begin_device_connection(self: &Arc<Self>, device_id: &str, visitor_ip: Option<&str>) -> DeviceGuard {
        let now = unix_now();
        let network = visitor_ip.and_then(|ip| visitor_network(ip));
        {
            let mut stats = mutex_lock(&self.device_stats);
            let entry = stats.entry(device_id.to_string()).or_default();
            entry.active += 1;
            entry.total += 1;
            entry.last_seen = now;
            if let Some(ip) = visitor_ip {
                entry.last_ip = ip.to_string();
            }
        }
        if let Some(network) = &network {
            let mut nets = mutex_lock(&self.visitor_nets);
            let entry = nets.entry(network.clone()).or_default();
            entry.active += 1;
            entry.total += 1;
            entry.last_seen = now;
        }
        DeviceGuard {
            state: Arc::clone(self),
            device_id: device_id.to_string(),
            network,
        }
    }

    /// Stops counting connections for a removed device (existing sockets end
    /// when they close; new ones are refused because the key is gone).
    fn forget_visitors_idle(&self) {
        let now = unix_now();
        mutex_lock(&self.visitor_nets).retain(|_, entry| {
            entry.active > 0 || now.saturating_sub(entry.last_seen) < VISITOR_IDLE_SECS
        });
    }

    /// Detects devices whose key has just expired, records it once and bumps
    /// the revision so active connections authenticated with that key close.
    fn check_expired_devices(&self) {
        let now = unix_now();
        let expired_now: HashSet<String> = read_lock(&self.profiles)
            .iter()
            .filter(|device| device.is_expired(now))
            .map(|device| device.id.clone())
            .collect();
        let newly_expired: Vec<String> = {
            let mut seen = mutex_lock(&self.expired_devices);
            let newly: Vec<String> = expired_now
                .iter()
                .filter(|id| !seen.contains(*id))
                .cloned()
                .collect();
            *seen = expired_now;
            newly
        };
        if newly_expired.is_empty() {
            return;
        }
        let names: Vec<String> = read_lock(&self.profiles)
            .iter()
            .filter(|device| newly_expired.contains(&device.id))
            .map(|device| device.name.clone())
            .collect();
        self.bump_profiles_revision();
        for name in names {
            self.push_activity(
                "info",
                format!("Access key expired for '{name}'; active connections closed"),
            );
        }
    }

    /// Takes one graph sample: current connection/device counts and the bytes
    /// relayed since the previous sample.
    fn sample_traffic(&self) {
        self.check_expired_devices();
        let up = self.bytes_up.load(Ordering::Relaxed);
        let down = self.bytes_down.load(Ordering::Relaxed);
        let (prev_up, prev_down) = {
            let mut last = mutex_lock(&self.last_sample_totals);
            let previous = *last;
            *last = (up, down);
            previous
        };
        let conns = self.active_connections.load(Ordering::Relaxed);
        let devices = {
            let stats = mutex_lock(&self.device_stats);
            stats.values().filter(|entry| entry.active > 0).count()
        };
        self.forget_visitors_idle();
        let sample = TrafficSample {
            t: unix_now(),
            conns,
            devices,
            up: up.saturating_sub(prev_up),
            down: down.saturating_sub(prev_down),
        };
        let mut history = mutex_lock(&self.history);
        if history.len() >= HISTORY_LEN {
            history.pop_front();
        }
        history.push_back(sample);
    }
}

/// Decrements the device/visitor active counters when a connection ends.
struct DeviceGuard {
    state: Arc<AppState>,
    device_id: String,
    network: Option<String>,
}

impl Drop for DeviceGuard {
    fn drop(&mut self) {
        let now = unix_now();
        if let Some(entry) = mutex_lock(&self.state.device_stats).get_mut(&self.device_id) {
            entry.active = entry.active.saturating_sub(1);
            entry.last_seen = now;
        }
        if let Some(network) = &self.network {
            if let Some(entry) = mutex_lock(&self.state.visitor_nets).get_mut(network) {
                entry.active = entry.active.saturating_sub(1);
                entry.last_seen = now;
            }
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn validate_device_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty()
        || name.chars().count() > 40
        || name.chars().any(|c| c.is_control())
    {
        return Err("device name must be 1-40 printable characters".into());
    }
    Ok(name.to_string())
}

fn random_device_id() -> Result<String, String> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).map_err(|error| format!("cannot generate a device id: {error}"))?;
    Ok(hex::encode(bytes))
}

/// Groups a visitor IP into the network prefix shown on the dashboard: /16 for
/// IPv4 (mobile carriers rotate addresses within one pool) and /48 for IPv6.
fn visitor_network(ip: &str) -> Option<String> {
    let address: IpAddr = ip.trim().parse().ok()?;
    let address = match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    Some(match address {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            format!("{}.{}.0.0/16", octets[0], octets[1])
        }
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", segments[0], segments[1], segments[2])
        }
    })
}

#[tokio::main]
async fn main() {
    if let Err(error) = real_main().await {
        eprintln!("oxidetunnel: error: {error}");
        std::process::exit(1);
    }
}

async fn real_main() -> Result<(), AnyError> {
    let args = parse_args(env::args().skip(1))?;
    if args.help {
        print!("{HELP}");
        return Ok(());
    }
    if args.version {
        println!("oxidetunnel {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if args.check_update {
        match update::check() {
            Ok(check) => {
                println!("{}", check.message);
                std::process::exit(if check.available { 10 } else { 0 });
            }
            Err(error) => {
                eprintln!("oxidetunnel: could not check for updates: {error}");
                std::process::exit(1);
            }
        }
    }
    if args.update {
        return match update::perform() {
            Ok(message) => {
                println!("{message}");
                Ok(())
            }
            Err(error) => Err(format!("update failed: {error}").into()),
        };
    }
    if let Some(password) = args.hash_password.as_deref() {
        let key = password_key(password);
        println!("{}", String::from_utf8_lossy(&key));
        return Ok(());
    }

    let api = args.api.or_else(|| env_nonempty("OPENTUNNEL_API"));
    let profile = args
        .profile
        .or_else(|| env_nonempty("OXIDETUNNEL_PROFILE"))
        .unwrap_or_else(|| DEFAULT_PROFILE.to_string());

    if args.delete_tunnel {
        let client = build_client(api.as_deref())?;
        client.remove(&profile).await?;
        println!("oxidetunnel: deleted the tunnel and local identity for profile '{profile}'");
        return Ok(());
    }

    let password_sha224 = args
        .password_sha224
        .or_else(|| env_nonempty("OXIDETUNNEL_ACCESS_KEY_SHA224"));
    let password = args.password.or_else(|| env_nonempty("OXIDETUNNEL_ACCESS_KEY"));
    let (key, password_plain) = if let Some(password) = password {
        (password_key(&password), Some(password))
    } else if let Some(hash) = password_sha224 {
        (parse_key(&hash)?, None)
    } else {
        return Err(
            "no access key configured: set OXIDETUNNEL_ACCESS_KEY or pass --password / --password-sha224 (see --help)"
                .into(),
        );
    };

    let listen_raw = args
        .listen
        .or_else(|| env_nonempty("OXIDETUNNEL_LISTEN"))
        .unwrap_or_else(|| DEFAULT_LISTEN.to_string());
    let listen = listen_raw
        .parse::<SocketAddr>()
        .map_err(|error| format!("invalid listen address '{listen_raw}': {error}"))?;
    let route = args
        .route
        .or_else(|| env_nonempty("OXIDETUNNEL_ROUTE"))
        .unwrap_or_else(|| DEFAULT_ROUTE.to_string());
    let name = args
        .name
        .or_else(|| env_nonempty("OXIDETUNNEL_NAME"))
        .unwrap_or_else(|| route.clone())
        .trim()
        .to_string();
    if name.is_empty() || name.len() > 60 || name.chars().any(|c| c.is_control()) {
        return Err(
            "--name must be 1-60 printable characters (it labels the phone profile and the dashboard)"
                .into(),
        );
    }

    let ui_raw = args.ui.or_else(|| env_nonempty("OXIDETUNNEL_UI"));
    let ui = ui_raw
        .as_deref()
        .map(str::parse::<SocketAddr>)
        .transpose()
        .map_err(|error| format!("invalid --ui address '{}': {error}", ui_raw.unwrap_or_default()))?;
    let open_browser = !args.no_open && env_nonempty("OXIDETUNNEL_NO_OPEN").is_none();
    let ui_password = args
        .ui_password
        .or_else(|| env_nonempty("OXIDETUNNEL_UI_PASSWORD"));
    if let Some(password) = &ui_password {
        if password.trim().is_empty() || password.chars().any(|c| c.is_control()) {
            return Err("--ui-password must be a non-empty printable string".into());
        }
        if password.len() < 8 {
            eprintln!("oxidetunnel: warning: the dashboard password is shorter than 8 characters");
        }
    }
    let ui_cert = args
        .ui_cert
        .or_else(|| env_nonempty("OXIDETUNNEL_UI_CERT").map(PathBuf::from));
    let ui_key = args
        .ui_key
        .or_else(|| env_nonempty("OXIDETUNNEL_UI_KEY").map(PathBuf::from));
    if ui_cert.is_some() != ui_key.is_some() {
        return Err(
            "--ui-cert and --ui-key must be given together (or OXIDETUNNEL_UI_CERT / OXIDETUNNEL_UI_KEY)"
                .into(),
        );
    }
    let ui_tls = args
        .ui_tls
        .or(parse_bool_env("OXIDETUNNEL_UI_TLS")?)
        .unwrap_or(false)
        || ui_cert.is_some();
    let ttl_days = match args.device_ttl_days {
        Some(days) => days,
        None => env_nonempty("OXIDETUNNEL_DEVICE_TTL_DAYS")
            .map(|raw| {
                raw.trim()
                    .parse::<u64>()
                    .map_err(|_| "OXIDETUNNEL_DEVICE_TTL_DAYS must be a non-negative number".to_string())
            })
            .transpose()?
            .unwrap_or(0),
    };
    let device_ttl_secs = if ttl_days == 0 {
        None
    } else {
        Some(
            ttl_days
                .checked_mul(86_400)
                .ok_or("--device-ttl-days is too large")?,
        )
    };

    run(RunOptions {
        listen,
        key,
        password_plain,
        profile,
        route,
        name,
        api,
        ui,
        ui_password,
        ui_tls,
        ui_cert,
        ui_key,
        device_ttl_secs,
        open_browser,
        write_singbox: args.write_singbox,
        no_qr: args.no_qr,
        local_only: args.local_only,
    })
    .await
}

fn build_client(api: Option<&str>) -> Result<Client, AnyError> {
    Ok(Client::new(ClientOptions {
        api: api
            .map(str::parse)
            .transpose()
            .map_err(|error| format!("invalid --api URL: {error}"))?,
        storage: Some(Storage::at(opentunnel_data_root())),
        ca_cert: None,
    }))
}

async fn run(options: RunOptions) -> Result<(), AnyError> {
    // 1. Local proxy listener. The OpenTunnel client connects to it over loopback.
    let listener = TcpListener::bind(options.listen)
        .await
        .map_err(|error| format!("cannot listen on {}: {error}", options.listen))?;
    let local = listener.local_addr()?;
    println!("oxidetunnel: exit proxy listening on {local} (password auth)");

    let api_display = options
        .api
        .clone()
        .unwrap_or_else(|| DEFAULT_API.to_string());

    if options.local_only {
        let now = unix_now();
        let local_profile = DeviceProfile {
            id: random_device_id()?,
            name: options.name.clone(),
            password: options.password_plain.clone(),
            key: String::from_utf8_lossy(&options.key).into_owned(),
            token: None,
            created_at: now,
            expires_at: options.device_ttl_secs.map(|secs| now.saturating_add(secs)),
        };
        let state = Arc::new(AppState {
            name: options.name.clone(),
            ui_password: options.ui_password.clone(),
            profiles_revision: watch::channel(0u64).0,
            login_failures: Mutex::new(HashMap::new()),
            device_ttl_secs: options.device_ttl_secs,
            expired_devices: Mutex::new(HashSet::new()),
            enabled: watch::channel(true).0,
            routes: RwLock::new(Routes::new()),
            tunnel: RwLock::new(None),
            profiles: RwLock::new(vec![local_profile]),
            profiles_file: None,
            setup_base: None,
            no_setup_reason: Some("--local-only: there is no OpenTunnel route for the phone setup link.".into()),
            write_singbox: None,
            api: api_display,
            info: RwLock::new(StatusInfo {
                bridge: "local-only",
                last_error: None,
                public_url: "(local only)".into(),
                profile: options.profile.clone(),
                route: options.route.clone(),
                listen: local,
                started_at: unix_now(),
            }),
            activity: Mutex::new(VecDeque::new()),
            active_connections: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            bytes_up: Arc::new(AtomicU64::new(0)),
            bytes_down: Arc::new(AtomicU64::new(0)),
            last_sample_totals: Mutex::new((0, 0)),
            history: Mutex::new(VecDeque::new()),
            device_stats: Mutex::new(HashMap::new()),
            visitor_nets: Mutex::new(HashMap::new()),
            started: Instant::now(),
        });
        spawn_sampler(&state);
        let accept_state = Arc::clone(&state);
        tokio::spawn(async move { accept_loop(listener, accept_state).await });
        if let Some(ui_addr) = options.ui {
            spawn_ui(
                ui_addr,
                &state,
                options.open_browser,
                options.ui_tls,
                options.ui_cert.as_deref(),
                options.ui_key.as_deref(),
            )?;
        }
        println!("oxidetunnel: --local-only: not connecting to OpenTunnel; press Ctrl+C to stop");
        let _ = tokio::signal::ctrl_c().await;
        println!("oxidetunnel: shutting down");
        return Ok(());
    }

    // 2. Tunnel identity: create on first run, otherwise check/renew the certificate.
    let data_root = opentunnel_data_root();
    let client = build_client(options.api.as_deref())?;
    let identity = match client.get(&options.profile)? {
        Some(_) => client.ensure(&options.profile).await?,
        None => {
            eprintln!(
                "oxidetunnel: no tunnel for profile '{}' yet; creating one (the first run can take about a minute while a certificate is issued)...",
                options.profile
            );
            client
                .create(&options.profile, |stage| eprintln!("oxidetunnel:   {stage:?}"))
                .await?
        }
    };

    // 3. Claim ROUTE on the tunnel, pointing at our local listener.
    let port = local.port();
    let target = if local.ip().is_unspecified() {
        format!("127.0.0.1:{port}")
    } else {
        local.to_string()
    };
    let mut routes = Routes::new();
    // PROXY protocol v1 makes the tunnel client prepend each visitor's real
    // address to the local stream, so the exit knows who is connecting even
    // when only one phone's key authenticates it.
    routes.insert(
        options.route.clone(),
        Route::new(target).with_proxy_protocol(Some(ProxyProtocol::V1)),
    );

    let public_host = format!("{}.{}", options.route, identity.hostname);
    let public_url = format!("https://{public_host}");

    // 4. Phone setup: serve each device's sing-box profile at its own token
    //    under https://<route>-setup.<hostname>/<token>. The profile contains
    //    the access key, so the URL carries a random persisted token.
    let mut setup_listener = None;
    let mut setup_base = None;
    let mut no_setup_reason = None;
    if options.no_qr {
        no_setup_reason = Some("--no-qr was given, so the phone setup link is disabled.".into());
    } else if options.password_plain.is_none() {
        eprintln!(
            "oxidetunnel: note: not offering the phone setup link/QR because only the password hash was given (it needs the plain password)"
        );
        no_setup_reason = Some(
            "Only the password hash was given, so the setup profile cannot be generated.".into(),
        );
    } else {
        let setup_route = format!("{}-setup", options.route);
        if setup_route.len() > 63 {
            return Err(format!(
                "route '{}' is too long to derive a setup route (max 63 characters); use --no-qr or a shorter --route",
                options.route
            )
            .into());
        }
        let setup_host = format!("{setup_route}.{}", identity.hostname);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let setup_port = listener.local_addr()?.port();
        routes.insert(
            setup_route,
            Route::new(format!("127.0.0.1:{setup_port}"))
                .with_proxy_protocol(Some(ProxyProtocol::V1)),
        );
        setup_base = Some(format!("https://{setup_host}"));
        setup_listener = Some(listener);
    }

    // 4b. Device profiles. Existing installs are migrated on first start: their
    //     configured access key and persisted setup token become the first
    //     device, so the existing setup URL keeps working.
    let profile_dir = data_root.join(&options.profile);
    let profiles_path = profile_dir.join("devices.json");
    let mut profiles = load_devices(&profiles_path);
    // A devices.json that exists and explicitly lists zero devices means the
    // user removed them all; do not resurrect the old primary on restart.
    let explicitly_empty = fs::read_to_string(&profiles_path)
        .ok()
        .and_then(|text| serde_json::from_str::<DevicesFile>(&text).ok())
        .is_some_and(|file| file.devices.is_empty());
    if profiles.is_empty() && !explicitly_empty {
        let token = if setup_base.is_some() {
            Some(load_or_create_setup_token(&profile_dir.join("setup-token"))?)
        } else {
            None
        };
        let now = unix_now();
        let device = DeviceProfile {
            id: random_device_id()?,
            name: options.name.clone(),
            password: options.password_plain.clone(),
            key: String::from_utf8_lossy(&options.key).into_owned(),
            token,
            created_at: now,
            expires_at: options.device_ttl_secs.map(|secs| now.saturating_add(secs)),
        };
        profiles.push(device);
        save_devices_file(&profiles_path, &profiles)?;
        eprintln!(
            "oxidetunnel: created device profile '{}' ({} device(s) configured)",
            options.name,
            profiles.len()
        );
    }

    let state = Arc::new(AppState {
        name: options.name.clone(),
        ui_password: options.ui_password.clone(),
        profiles_revision: watch::channel(0u64).0,
        login_failures: Mutex::new(HashMap::new()),
        device_ttl_secs: options.device_ttl_secs,
        expired_devices: Mutex::new(HashSet::new()),
        enabled: watch::channel(true).0,
        routes: RwLock::new(routes.clone()),
        tunnel: RwLock::new(None),
        profiles: RwLock::new(profiles.clone()),
        profiles_file: Some(profiles_path),
        setup_base,
        no_setup_reason,
        write_singbox: options.write_singbox.clone(),
        api: api_display,
        info: RwLock::new(StatusInfo {
            bridge: "connecting",
            last_error: None,
            public_url: public_url.clone(),
            profile: options.profile.clone(),
            route: options.route.clone(),
            listen: local,
            started_at: unix_now(),
        }),
        activity: Mutex::new(VecDeque::new()),
        active_connections: AtomicUsize::new(0),
        total_connections: AtomicU64::new(0),
        bytes_up: Arc::new(AtomicU64::new(0)),
        bytes_down: Arc::new(AtomicU64::new(0)),
        last_sample_totals: Mutex::new((0, 0)),
        history: Mutex::new(VecDeque::new()),
        device_stats: Mutex::new(HashMap::new()),
        visitor_nets: Mutex::new(HashMap::new()),
        started: Instant::now(),
    });
    spawn_sampler(&state);

    let accept_state = Arc::clone(&state);
    tokio::spawn(async move { accept_loop(listener, accept_state).await });
    if let Some(listener) = setup_listener {
        let setup_state = Arc::clone(&state);
        tokio::spawn(async move { setup_accept_loop(listener, setup_state).await });
    }
    if let Some(ui_addr) = options.ui {
        spawn_ui(
            ui_addr,
            &state,
            options.open_browser,
            options.ui_tls,
            options.ui_cert.as_deref(),
            options.ui_key.as_deref(),
        )?;
    }

    let tunnel = Arc::new(client.connect(&options.profile, routes)?);
    *write_lock(&state.tunnel) = Some(Arc::clone(&tunnel));
    let mut events = tunnel.subscribe();
    wait_until_ready(&tunnel).await?;

    // 5. Optionally also write the phone profile to a file.
    if let Some(path) = &options.write_singbox {
        let password = options.password_plain.as_deref().ok_or(
            "--write-singbox needs the plain password (use --password or OXIDETUNNEL_ACCESS_KEY), not only its hash",
        )?;
        write_singbox_config(path, &public_host, password)?;
    }

    let event_state = Arc::clone(&state);
    let event_url = public_url.clone();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(event) => {
                    match &event {
                        Event::Connected { .. } => event_state.set_bridge("connected", None),
                        Event::Connecting { .. } if event_state.is_enabled() => {
                            event_state.set_bridge("connecting", None)
                        }
                        Event::Reconnecting { .. } if event_state.is_enabled() => {
                            event_state.set_bridge("reconnecting", None)
                        }
                        Event::Disconnected { reason } if event_state.is_enabled() => {
                            event_state.set_bridge("reconnecting", Some(reason.clone()))
                        }
                        Event::Stopped { error } => {
                            event_state.set_bridge("stopped", error.clone())
                        }
                        _ => {}
                    }
                    if let Some(message) = describe_event(&event) {
                        eprintln!("oxidetunnel: [{event_url}] {message}");
                    }
                }
                Err(RecvError::Lagged(skipped)) => {
                    eprintln!("oxidetunnel: dropped {skipped} tunnel event(s)");
                }
                Err(RecvError::Closed) => break,
            }
        }
    });

    println!();
    println!("oxidetunnel: tunnel ready");
    println!("  public URL   : {public_url}");
    println!("  local exit   : {local} (device access keys)");
    println!("  tunnel data  : {}", data_root.join(&options.profile).display());
    println!("  profile name : {}", options.name);
    println!("  devices      : {}", profiles.len());
    let mut first_setup: Option<(String, String)> = None;
    for device in &profiles {
        match state.setup_url_for(device) {
            Some(url) => {
                println!("    - {}: {url}", device.name);
                if first_setup.is_none() {
                    if let Some(link) = state.import_link_for(device) {
                        first_setup = Some((url, link));
                    }
                }
            }
            None => println!("    - {}: (no setup link)", device.name),
        }
    }
    if let Some(path) = &options.write_singbox {
        println!("  sing-box file: {}", path.display());
    }
    if let Some((setup, link)) = &first_setup {
        println!();
        println!("Scan this QR code for the first device in sing-box for Android (Dashboard -> Profiles -> + -> Scan QR code),");
        println!("then start the VPN. Add more devices from the dashboard, each with its own QR/URL:");
        println!();
        if let Err(error) = print_qr(link) {
            eprintln!(
                "oxidetunnel: could not render the QR code ({error}); in sing-box add a Remote profile with the phone setup URL above instead ({setup})"
            );
        }
        println!();
        println!("The setup link only works while this window is open; it contains that device's access key.");
    } else {
        println!();
        println!("Import a sing-box profile into sing-box for Android and start the VPN.");
    }
    println!("Keep this window open. Press Ctrl+C to stop.");
    println!();

    tokio::select! {
        result = wait_until_stopped(&tunnel) => {
            result?;
        }
        _ = tokio::signal::ctrl_c() => {
            println!("oxidetunnel: shutting down");
        }
    }
    Ok(())
}

/// Resolves only if the tunnel task stops on its own after a fatal error
/// (normal reconnects and the on/off switch keep it running or waiting).
async fn wait_until_stopped(tunnel: &Tunnel) -> Result<(), AnyError> {
    let mut status = tunnel.status_watch();
    loop {
        {
            let current = status.borrow_and_update();
            if current.state == State::Stopped {
                let reason = current
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "unknown error".into());
                return Err(format!("the tunnel stopped: {reason}").into());
            }
        }
        if status.changed().await.is_err() {
            return Ok(());
        }
    }
}

/// Samples traffic and connection counts once per second for the dashboard graphs.
fn spawn_sampler(state: &Arc<AppState>) {
    let sampler_state = Arc::clone(state);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        loop {
            ticker.tick().await;
            sampler_state.sample_traffic();
        }
    });
}

/// The sing-box import link embedded in the QR code; `name` becomes the profile
/// name the app shows (e.g. "vpn-home" or "vpn-work").
fn build_import_link(setup_url: &str, name: &str) -> String {
    format!(
        "sing-box://import-remote-profile?url={}#{}",
        percent_encode(setup_url),
        percent_encode(name)
    )
}

/// Wraps a stream and counts the bytes read and written through it.
struct CountingIo<T> {
    inner: T,
    read_bytes: Arc<AtomicU64>,
    write_bytes: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for CountingIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let read = buf.filled().len().saturating_sub(before);
            if read > 0 {
                self.read_bytes.fetch_add(read as u64, Ordering::Relaxed);
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountingIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = &result {
            if *written > 0 {
                self.write_bytes.fetch_add(*written as u64, Ordering::Relaxed);
            }
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// This computer's hostname, when it is safe to place in a certificate or
/// compare against a Host header.
fn machine_hostname() -> Option<String> {
    env_nonempty("COMPUTERNAME")
        .or_else(|| env_nonempty("HOSTNAME"))
        .map(|value| value.trim().to_string())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 253
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        })
}

#[allow(deprecated)] // ring provider is intentional (no aws-lc build dependency)
fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor, AnyError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|error| format!("cannot read certificate {}: {error}", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("invalid certificate {}: {error}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!("certificate {} contains no certificates", cert_path.display()).into());
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|error| format!("cannot read private key {}: {error}", key_path.display()))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("cannot configure TLS: {error}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|error| format!("invalid dashboard TLS certificate or key: {error}"))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Loads the persisted self-signed dashboard certificate, generating it on
/// first use. The private key is kept mode 0600 on Unix.
fn load_or_create_self_signed_cert() -> Result<(PathBuf, PathBuf), AnyError> {
    let dir = opentunnel_data_root().join("dashboard-tls");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    if cert_path.is_file() && key_path.is_file() {
        return Ok((cert_path, key_path));
    }
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    if let Some(host) = machine_hostname() {
        if !sans.iter().any(|entry| entry.eq_ignore_ascii_case(&host)) {
            sans.push(host);
        }
    }
    let generated = rcgen::generate_simple_self_signed(sans)
        .map_err(|error| format!("cannot generate a self-signed dashboard certificate: {error}"))?;
    fs::write(&cert_path, generated.cert.pem())?;
    fs::write(&key_path, generated.signing_key.serialize_pem())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok((cert_path, key_path))
}

/// Starts the localhost dashboard and, unless disabled, opens it in a browser.
fn spawn_ui(
    ui_addr: SocketAddr,
    state: &Arc<AppState>,
    open_browser: bool,
    ui_tls: bool,
    ui_cert: Option<&Path>,
    ui_key: Option<&Path>,
) -> Result<String, AnyError> {
    if !ui_addr.ip().is_loopback() && state.ui_password.is_none() {
        return Err(format!(
            "refusing to serve the dashboard on non-loopback address {ui_addr} without a login: pass --ui-password <PW> (or set OXIDETUNNEL_UI_PASSWORD), or keep --ui on 127.0.0.1 and reach it through an SSH tunnel"
        )
        .into());
    }
    let (acceptor, cert_info) = if ui_tls || ui_cert.is_some() {
        let (cert_path, key_path, self_signed) = match (ui_cert, ui_key) {
            (Some(cert), Some(key)) => (cert.to_path_buf(), key.to_path_buf(), false),
            _ => {
                let (cert, key) = load_or_create_self_signed_cert()?;
                (cert, key, true)
            }
        };
        let acceptor = load_tls_acceptor(&cert_path, &key_path)?;
        (Some(acceptor), Some((cert_path, self_signed)))
    } else {
        (None, None)
    };
    let use_tls = acceptor.is_some();
    if !use_tls && !ui_addr.ip().is_loopback() {
        eprintln!(
            "oxidetunnel: WARNING: serving the dashboard on {ui_addr} over plaintext HTTP; the login and access keys cross the network unencrypted. Add --ui-tls (or OXIDETUNNEL_UI_TLS=1) to enable HTTPS."
        );
    }
    let listener = std::net::TcpListener::bind(ui_addr)
        .map_err(|error| format!("cannot listen for the dashboard on {ui_addr}: {error}"))?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    let ui_state = Arc::clone(state);
    tokio::spawn(async move { ui_accept_loop(listener, ui_state, acceptor).await });
    // An unspecified bind (0.0.0.0 / ::) is opened locally via loopback.
    let open_host = if bound.ip().is_unspecified() {
        format!("127.0.0.1:{}", bound.port())
    } else {
        bound.to_string()
    };
    let scheme = if use_tls { "https" } else { "http" };
    let url = format!("{scheme}://{open_host}/");
    println!("oxidetunnel: dashboard on {url}");
    if let Some((cert_path, self_signed)) = &cert_info {
        if *self_signed {
            println!(
                "oxidetunnel: dashboard uses a self-signed TLS certificate ({}); the browser will ask you to accept it the first time",
                cert_path.display()
            );
        }
    }
    if bound.ip().is_unspecified() {
        println!(
            "oxidetunnel: dashboard also reachable at {scheme}://<this-pc-lan-ip>:{}/ from other devices{}",
            bound.port(),
            if state.ui_password.is_some() {
                " (HTTP Basic login required: any username + the dashboard password)"
            } else {
                ""
            }
        );
    }
    if open_browser {
        open_in_browser(&url);
    }
    Ok(url)
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    let spawned = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let spawned = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let spawned = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos", unix)))]
    let spawned: std::io::Result<std::process::Child> = Err(std::io::Error::other("unsupported platform"));

    if let Err(error) = spawned {
        eprintln!("oxidetunnel: could not open a browser automatically ({error}); open {url} yourself");
    }
}

/// Waits until the bridge first attaches (the public URL works), or fails with
/// the fatal error that stopped the tunnel before it attached.
async fn wait_until_ready(tunnel: &Tunnel) -> Result<(), AnyError> {
    let mut status = tunnel.status_watch();
    loop {
        {
            let current = status.borrow_and_update();
            match current.state {
                State::Connected => return Ok(()),
                State::Stopped => {
                    let reason = current
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "unknown error".into());
                    return Err(format!("tunnel stopped before attaching: {reason}").into());
                }
                _ => {}
            }
        }
        if status.changed().await.is_err() {
            return Err("tunnel stopped before attaching".into());
        }
    }
}

fn describe_event(event: &Event) -> Option<String> {
    match event {
        Event::Connecting { attempt } => Some(format!("connecting to the relay (attempt {attempt})")),
        Event::Connected { routes, .. } => {
            Some(format!("bridge attached; routes: {}", routes.join(", ")))
        }
        Event::Disconnected { reason } => Some(format!("bridge disconnected ({reason}); reconnecting")),
        Event::Reconnecting { attempt, delay_ms } => {
            Some(format!("reconnecting in {delay_ms} ms (attempt {attempt})"))
        }
        Event::CertificateRenewed { expiry } => {
            Some(format!("certificate renewed; expires {expiry}"))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Exit proxy listener
// ---------------------------------------------------------------------------

async fn accept_loop(listener: TcpListener, state: Arc<AppState>) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let state = Arc::clone(&state);
                tokio::spawn(handle_connection(stream, state));
            }
            Err(error) => {
                eprintln!("oxidetunnel: accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Reads an optional PROXY protocol v1 preamble (written by the tunnel client
/// for routes configured with `proxy_protocol = "v1"`), returning the visitor
/// IP reported by the relay when present. Streams without one pass through
/// unchanged (e.g. direct local tests).
async fn read_proxy_v1(
    stream: TcpStream,
) -> std::io::Result<(Option<String>, BufReader<TcpStream>)> {
    let mut reader = BufReader::with_capacity(8 * 1024, stream);
    if !reader.fill_buf().await?.starts_with(b"PROXY ") {
        return Ok((None, reader));
    }
    let mut line = Vec::with_capacity(64);
    loop {
        let (position, length) = {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated proxy protocol header",
                ));
            }
            (available.iter().position(|byte| *byte == b'\n'), available.len())
        };
        if let Some(position) = position {
            line.extend_from_slice(&reader.fill_buf().await?[..=position]);
            reader.consume(position + 1);
            break;
        }
        line.extend_from_slice(reader.fill_buf().await?);
        reader.consume(length);
        if line.len() > 108 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "proxy protocol header too long",
            ));
        }
    }
    let text = String::from_utf8_lossy(&line);
    let parts: Vec<&str> = text.trim_end_matches(['\r', '\n']).split(' ').collect();
    let ip = if parts.len() >= 6 && matches!(parts[1], "TCP4" | "TCP6") {
        parts[2].parse::<IpAddr>().ok().map(|ip| ip.to_string())
    } else {
        None
    };
    Ok((ip, reader))
}

async fn handle_connection(inbound: TcpStream, state: Arc<AppState>) {
    let local_peer = inbound
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| "?".into());
    let _ = inbound.set_nodelay(true);

    // While the VPN switch is off, refuse connections outright.
    let mut enabled_rx = state.enabled.subscribe();
    if !*enabled_rx.borrow() {
        return;
    }

    // Subscribe before snapshotting keys so any rotate/remove/revoke/expiry
    // during or after the handshake bumps the revision and reaches the relay.
    let mut revision_rx = state.profiles_revision.subscribe();
    let now = unix_now();
    let profiles: Vec<DeviceProfile> = read_lock(&state.profiles)
        .iter()
        .filter(|device| !device.is_expired(now))
        .cloned()
        .collect();
    let keys: Vec<[u8; KEY_LEN]> = profiles
        .iter()
        .map(DeviceProfile::handshake_key)
        .collect();
    let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let (visitor_ip, mut reader) = read_proxy_v1(inbound).await?;
        let (request, index) = read_handshake_any(&mut reader, &keys).await?;
        Ok::<_, wire::Error>((visitor_ip, reader, request, index))
    })
    .await;
    let (visitor_ip, inbound_reader, request, index) = match handshake {
        Ok(Ok(parts)) => parts,
        Ok(Err(error)) => {
            let message = format!("handshake failed: {error}");
            eprintln!("oxidetunnel: [local exit {local_peer}] {message}");
            state.push_activity("error", format!("{local_peer}: {message}"));
            return;
        }
        Err(_) => {
            let message = "handshake timed out".to_string();
            eprintln!("oxidetunnel: [local exit {local_peer}] {message}");
            state.push_activity("error", format!("{local_peer}: {message}"));
            return;
        }
    };
    let Some(profile) = profiles.get(index) else {
        return;
    };
    let device_id = profile.id.clone();
    let device_key = profile.handshake_key();
    // Revalidate after the handshake: the key may have been rotated, removed,
    // revoked or expired while the handshake bytes were in flight.
    if !state.device_key_is_current(&device_id, &device_key) {
        let message = format!("device '{}' key was revoked during handshake", profile.name);
        eprintln!("oxidetunnel: [local exit {local_peer}] {message}");
        state.push_activity("error", message);
        return;
    }
    let peer = visitor_ip.clone().unwrap_or_else(|| local_peer.clone());
    // Authenticated connection: count it against this device profile until the
    // guard drops at the end of the function.
    let _device_guard = state.begin_device_connection(&device_id, visitor_ip.as_deref());
    let device_name = profile.name.clone();

    if request.command == CMD_UDP {
        let target_text = format_target(&request.host, request.port);
        state.active_connections.fetch_add(1, Ordering::Relaxed);
        state.total_connections.fetch_add(1, Ordering::Relaxed);
        eprintln!("oxidetunnel: [local exit {peer}] ({device_name}) UDP {target_text}");
        state.push_activity("open", format!("[{device_name}] UDP {target_text}"));
        let result = relay_udp(
            inbound_reader,
            &state,
            &device_id,
            &device_key,
            enabled_rx,
            revision_rx,
        )
        .await;
        state.active_connections.fetch_sub(1, Ordering::Relaxed);
        match result {
            Ok(stats) => {
                let message = format!(
                    "UDP {target_text} closed (sent {} B / {} packets, received {} B / {} packets)",
                    stats.bytes_up, stats.packets_up, stats.bytes_down, stats.packets_down
                );
                eprintln!("oxidetunnel: [local exit {peer}] ({device_name}) {message}");
                state.push_activity("closed", format!("[{device_name}] {message}"));
            }
            Err(error) => {
                let message = format!("UDP {target_text} relay error: {error}");
                eprintln!("oxidetunnel: [local exit {peer}] ({device_name}) {message}");
                state.push_activity("error", format!("[{device_name}] {message}"));
            }
        }
        return;
    }

    if request.command != CMD_TCP {
        let message = format!(
            "rejected command 0x{:02x} (only TCP CONNECT and UDP ASSOCIATE are supported)",
            request.command
        );
        eprintln!("oxidetunnel: [local exit {peer}] {message}");
        state.push_activity("error", format!("[{device_name}] {message}"));
        return;
    }

    let target_text = format_target(&request.host, request.port);

    let mut outbound = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((request.host.as_str(), request.port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            let message = format!("CONNECT {target_text} failed: {error}");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("error", format!("[{device_name}] {message}"));
            return;
        }
        Err(_) => {
            let message = format!("CONNECT {target_text} timed out");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("error", format!("[{device_name}] {message}"));
            return;
        }
    };
    let _ = outbound.set_nodelay(true);

    // No response header: sing-box's client expects the relayed bytes right
    // away on the TCP path (its `trojan` outbound wire format).
    state.active_connections.fetch_add(1, Ordering::Relaxed);
    state.total_connections.fetch_add(1, Ordering::Relaxed);
    eprintln!("oxidetunnel: [local exit {peer}] ({device_name}) CONNECT {target_text}");
    state.push_activity("open", format!("[{device_name}] CONNECT {target_text}"));

    // Count bytes as they flow: inbound reads are uploads (phone -> target),
    // inbound writes are downloads (target -> phone).
    let mut counted_inbound = CountingIo {
        inner: inbound_reader,
        read_bytes: Arc::clone(&state.bytes_up),
        write_bytes: Arc::clone(&state.bytes_down),
    };
    // Switching the VPN off aborts every connection that is being relayed.
    // Rotating/removing/revoking this device (or expiry) aborts its connections
    // immediately as well.
    let result = tokio::select! {
        result = tokio::io::copy_bidirectional(&mut counted_inbound, &mut outbound) => result,
        _ = enabled_rx.wait_for(|enabled| !*enabled) => Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "VPN turned off",
        )),
        _ = wait_for_device_revocation(&state, &mut revision_rx, &device_id, &device_key) => {
            Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "device key revoked, removed or expired",
            ))
        }
    };

    state.active_connections.fetch_sub(1, Ordering::Relaxed);
    match result {
        Ok((sent, received)) => {
            let message = format!("{target_text} closed (sent {sent} B, received {received} B)");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("closed", format!("[{device_name}] {message}"));
        }
        Err(error) => {
            let message = format!("{target_text} relay error: {error}");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("error", format!("[{device_name}] {message}"));
        }
    }
}

/// Resolves once the given device no longer holds the supplied key (rotated,
/// removed, revoke-all, or expired). Revision bumps for other devices wake the
/// loop but do not end this connection.
async fn wait_for_device_revocation(
    state: &AppState,
    revision_rx: &mut watch::Receiver<u64>,
    device_id: &str,
    device_key: &[u8; KEY_LEN],
) {
    loop {
        if revision_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if !state.device_key_is_current(device_id, device_key) {
            return;
        }
    }
}

fn format_target(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[derive(Default)]
struct UdpStats {
    bytes_up: u64,
    bytes_down: u64,
    packets_up: u64,
    packets_down: u64,
}

struct UdpReply {
    source: SocketAddr,
    payload: Vec<u8>,
}

fn is_transient_udp_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    )
}

/// Resolves one UDP destination (preferring IPv4 because the exit has no IPv6
/// upstream) and returns a connected socket for it.
async fn open_udp_destination(host: &str, port: u16) -> Result<UdpSocket, String> {
    let resolved = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| format!("UDP resolve {host}:{port} timed out"))?
        .map_err(|error| format!("UDP resolve {host}:{port} failed: {error}"))?;
    let mut addresses: Vec<SocketAddr> = resolved.collect();
    addresses.sort_by_key(|address| !address.is_ipv4());
    let mut last_error = None;
    for address in addresses {
        let bind = if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        match UdpSocket::bind(bind).await {
            Ok(socket) => match socket.connect(address).await {
                Ok(()) => return Ok(socket),
                Err(error) => {
                    last_error = Some(format!("UDP connect to {address} failed: {error}"));
                }
            },
            Err(error) => last_error = Some(format!("UDP bind for {address} failed: {error}")),
        }
    }
    Err(last_error.unwrap_or_else(|| format!("UDP destination {host}:{port} has no addresses")))
}

/// Relays Trojan UDP ASSOCIATE frames over one inbound TCP stream. The OpenTunnel
/// bridge stays TCP-only, so UDP datagrams are carried as framed packets inside
/// the Trojan stream; each destination gets a connected local UDP socket.
async fn relay_udp(
    inbound: BufReader<TcpStream>,
    state: &Arc<AppState>,
    device_id: &str,
    device_key: &[u8; KEY_LEN],
    mut enabled_rx: watch::Receiver<bool>,
    mut revision_rx: watch::Receiver<u64>,
) -> Result<UdpStats, String> {
    let (mut read_half, mut write_half) = tokio::io::split(inbound);
    let (frame_tx, mut frame_rx) = mpsc::channel::<Result<UdpFrame, String>>(256);
    let (reply_tx, mut reply_rx) = mpsc::channel::<UdpReply>(512);

    let reader_task = tokio::spawn(async move {
        loop {
            match read_udp_frame(&mut read_half).await {
                Ok(frame) => {
                    if frame_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Err(wire::Error::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    break;
                }
                Err(error) => {
                    let _ = frame_tx
                        .send(Err(format!("UDP frame read failed: {error}")))
                        .await;
                    break;
                }
            }
        }
    });

    let revoke_state = Arc::clone(state);
    let revoke_id = device_id.to_string();
    let revoke_key = *device_key;
    let mut revoke_task = tokio::spawn(async move {
        wait_for_device_revocation(&revoke_state, &mut revision_rx, &revoke_id, &revoke_key).await;
    });

    let mut destinations: HashMap<(String, u16), Arc<UdpSocket>> = HashMap::new();
    let mut receivers = tokio::task::JoinSet::new();
    let mut stats = UdpStats::default();

    let result = loop {
        tokio::select! {
            frame = frame_rx.recv() => {
                let Some(frame) = frame else {
                    break Ok(stats);
                };
                let frame = match frame {
                    Ok(frame) => frame,
                    Err(error) => break Err(error),
                };
                let key = (frame.host.to_ascii_lowercase(), frame.port);
                let socket = if let Some(socket) = destinations.get(&key) {
                    Arc::clone(socket)
                } else {
                    if destinations.len() >= MAX_UDP_DESTINATIONS {
                        break Err(format!(
                            "too many UDP destinations in one association (max {MAX_UDP_DESTINATIONS})"
                        ));
                    }
                    match open_udp_destination(&frame.host, frame.port).await {
                        Ok(socket) => {
                            let socket = Arc::new(socket);
                            destinations.insert(key, Arc::clone(&socket));
                            let receiver_socket = Arc::clone(&socket);
                            let receiver_tx = reply_tx.clone();
                            receivers.spawn(async move {
                                let mut buffer = vec![0u8; 65535];
                                loop {
                                    match receiver_socket.recv_from(&mut buffer).await {
                                        Ok((length, source)) => {
                                            let payload = buffer[..length].to_vec();
                                            if receiver_tx.send(UdpReply { source, payload }).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(error) if is_transient_udp_error(&error) => continue,
                                        Err(_) => break,
                                    }
                                }
                            });
                            socket
                        }
                        Err(error) => break Err(error),
                    }
                };
                match tokio::time::timeout(UDP_SEND_TIMEOUT, socket.send(&frame.payload)).await {
                    Ok(Ok(sent)) => {
                        stats.bytes_up += sent as u64;
                        stats.packets_up += 1;
                        state.bytes_up.fetch_add(sent as u64, Ordering::Relaxed);
                    }
                    Ok(Err(error)) if is_transient_udp_error(&error) => {
                        eprintln!("oxidetunnel: UDP send to {} transient error: {error}", format_target(&frame.host, frame.port));
                    }
                    Ok(Err(error)) => {
                        break Err(format!("UDP send to {} failed: {error}", format_target(&frame.host, frame.port)));
                    }
                    Err(_) => {
                        eprintln!("oxidetunnel: UDP send to {} timed out; dropping datagram", format_target(&frame.host, frame.port));
                    }
                }
            }
            reply = reply_rx.recv() => {
                let Some(reply) = reply else {
                    break Err("UDP receiver tasks ended unexpectedly".into());
                };
                let host = reply.source.ip().to_string();
                if let Err(error) = write_udp_frame(&mut write_half, &host, reply.source.port(), &reply.payload).await {
                    break Err(format!("UDP write to phone failed: {error}"));
                }
                stats.bytes_down += reply.payload.len() as u64;
                stats.packets_down += 1;
                state.bytes_down.fetch_add(reply.payload.len() as u64, Ordering::Relaxed);
            }
            _ = async { let _ = enabled_rx.wait_for(|enabled| !*enabled).await; } => {
                break Err("VPN turned off".into());
            }
            _ = &mut revoke_task => {
                break Err("device key revoked, removed or expired".into());
            }
        }
    };

    reader_task.abort();
    revoke_task.abort();
    receivers.abort_all();
    let _ = reader_task.await;
    let _ = revoke_task.await;
    while receivers.join_next().await.is_some() {}
    result
}

// ---------------------------------------------------------------------------
// Tiny HTTP helpers shared by the setup server and the dashboard
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

async fn read_http_request<R>(stream: &mut R) -> Option<HttpRequest>
where
    R: AsyncRead + Unpin,
{
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let header_end = loop {
        if head.len() > 16384 {
            return None;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(read)) => {
                head.extend_from_slice(&chunk[..read]);
                if let Some(position) = head.windows(4).position(|window| window == b"\r\n\r\n") {
                    break position + 4;
                }
            }
        }
    };

    let text = String::from_utf8_lossy(&head[..header_end]);
    let mut lines = text.lines();
    let mut request_line = lines.next()?.split_whitespace();
    let method = request_line.next()?.to_string();
    let target = request_line.next()?;
    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > 64 * 1024 {
        return None;
    }
    let mut body = head[header_end..].to_vec();
    body.truncate(content_length);
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let want = remaining.min(chunk.len());
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk[..want])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(read)) => body.extend_from_slice(&chunk[..read]),
        }
    }
    Some(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http_response<W>(
    mut stream: W,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    extra_headers: &str,
) where
    W: AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: {DASHBOARD_CSP}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    if !head_only {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.shutdown().await;
}

// ---------------------------------------------------------------------------
// Phone setup server: serves the sing-box profile at GET /<token>
// ---------------------------------------------------------------------------

async fn setup_accept_loop(listener: TcpListener, state: Arc<AppState>) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let state = Arc::clone(&state);
                tokio::spawn(async move { handle_setup_connection(stream, state).await });
            }
            Err(error) => {
                eprintln!("oxidetunnel: setup listener accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle_setup_connection(stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    // ROUTE-setup uses PROXY protocol v1 too; skip its preamble.
    let (_, mut reader) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_proxy_v1(stream)).await
    {
        Ok(Ok(parts)) => parts,
        _ => return,
    };
    let Some(request) = read_http_request(&mut reader).await else {
        return;
    };
    let mut stream = reader.into_inner();
    let head_only = request.method == "HEAD";
    if request.method != "GET" && request.method != "HEAD" {
        write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed\n",
            false,
            "",
        )
        .await;
        return;
    }

    // GET /<token>: one token per device profile.
    let token = request
        .path
        .strip_prefix('/')
        .unwrap_or_default()
        .to_ascii_lowercase();
    let device = if token.len() == 32 {
        read_lock(&state.profiles)
            .iter()
            .find(|device| device.token.as_deref() == Some(token.as_str()))
            .cloned()
    } else {
        None
    };
    let body = device.as_ref().and_then(|device| state.render_profile_for(device));
    match body {
        Some(body) => {
            write_http_response(
                &mut stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                head_only,
                "",
            )
            .await;
        }
        None => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                head_only,
                "",
            )
            .await;
        }
    }
}

// ---------------------------------------------------------------------------
// Dashboard server
// ---------------------------------------------------------------------------

/// Removes an optional :port from a Host header and lowercases the host.
fn strip_host_port(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if !(after.is_empty() || (after.starts_with(':') && after[1..].chars().all(|c| c.is_ascii_digit()))) {
            return None;
        }
        return Some(host.to_ascii_lowercase());
    }
    if trimmed.matches(':').count() > 1 {
        return trimmed
            .parse::<IpAddr>()
            .ok()
            .map(|ip| ip.to_string().to_ascii_lowercase());
    }
    let (host, port) = match trimmed.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (trimmed, None),
    };
    if host.is_empty() || port.is_some_and(|port| !port.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// DNS-rebinding protection: only accept IP literals, localhost, this
/// machine's hostname, or single-label LAN names in the Host header. Public
/// dotted domains are refused even if they resolve to this machine.
fn host_header_allowed(host_header: &str) -> bool {
    let Some(host) = strip_host_port(host_header) else {
        return false;
    };
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Some(name) = machine_hostname() {
        let name = name.to_ascii_lowercase();
        if host == name || host == format!("{name}.local") {
            return true;
        }
    }
    !host.contains('.')
        && !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn origin_matches_host(request: &HttpRequest) -> bool {
    let Some(origin) = request.header("origin") else {
        return true;
    };
    let Some(host) = request.header("host") else {
        return false;
    };
    let origin = origin.trim().to_ascii_lowercase();
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    let Some(rest) = rest else {
        return false;
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() || rest.contains(['/', '?', '#']) {
        return false;
    }
    rest == host.trim().to_ascii_lowercase()
}

/// Validates Host, Origin and Fetch Metadata before authentication or routing.
fn validate_dashboard_request(request: &HttpRequest) -> Result<(), (&'static str, &'static str)> {
    let Some(host) = request.header("host") else {
        return Err(("400 Bad Request", "missing Host header"));
    };
    if !host_header_allowed(host) {
        return Err((
            "400 Bad Request",
            "dashboard Host header is not a local address",
        ));
    }
    if !origin_matches_host(request) {
        return Err(("403 Forbidden", "Origin does not match Host"));
    }
    if let Some(site) = request.header("sec-fetch-site") {
        let site = site.trim().to_ascii_lowercase();
        if !matches!(site.as_str(), "same-origin" | "same-site" | "none") {
            return Err(("403 Forbidden", "cross-site request rejected"));
        }
    }
    Ok(())
}

async fn ui_accept_loop(
    listener: TcpListener,
    state: Arc<AppState>,
    acceptor: Option<TlsAcceptor>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let state = Arc::clone(&state);
                let acceptor = acceptor.clone();
                let peer_ip = peer.ip();
                tokio::spawn(async move {
                    match acceptor {
                        Some(acceptor) => {
                            match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream))
                                .await
                            {
                                Ok(Ok(stream)) => {
                                    handle_ui_connection(stream, state, peer_ip).await;
                                }
                                Ok(Err(error)) => eprintln!(
                                    "oxidetunnel: dashboard TLS handshake failed from {peer_ip}: {error}"
                                ),
                                Err(_) => eprintln!(
                                    "oxidetunnel: dashboard TLS handshake timed out from {peer_ip}"
                                ),
                            }
                        }
                        None => handle_ui_connection(stream, state, peer_ip).await,
                    }
                });
            }
            Err(error) => {
                eprintln!("oxidetunnel: dashboard listener accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// True when no dashboard login is configured, or the request carries HTTP
/// Basic credentials whose password matches (the username is ignored).
fn ui_authorized(request: &HttpRequest, expected_password: Option<&str>) -> bool {
    let Some(expected) = expected_password else {
        return true;
    };
    let Some(header) = request.header("authorization") else {
        return false;
    };
    let Some(encoded) = header
        .strip_prefix("Basic ")
        .or_else(|| header.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Some(separator) = decoded.iter().position(|byte| *byte == b':') else {
        return false;
    };
    constant_time_eq(&decoded[separator + 1..], expected.as_bytes())
}

async fn handle_ui_connection<S>(mut stream: S, state: Arc<AppState>, peer_ip: IpAddr)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Requests from this computer (loopback) never need the login: that is how
    // the desktop app window and local browsers open the dashboard. Devices on
    // the network do need it when it is set.
    let from_loopback = peer_ip.is_loopback();
    let Some(request) = read_http_request(&mut stream).await else {
        return;
    };
    if let Err((status, message)) = validate_dashboard_request(&request) {
        let body = serde_json::json!({ "ok": false, "error": message }).to_string();
        write_http_response(
            stream,
            status,
            "application/json; charset=utf-8",
            body.as_bytes(),
            false,
            "",
        )
        .await;
        return;
    }
    if !from_loopback && state.ui_password.is_some() {
        if let Some(retry_after) = state.login_retry_after(peer_ip) {
            let extra = format!("Retry-After: {retry_after}\r\n");
            write_http_response(
                stream,
                "429 Too Many Requests",
                "text/plain; charset=utf-8",
                b"too many failed login attempts\n",
                false,
                &extra,
            )
            .await;
            return;
        }
        if !ui_authorized(&request, state.ui_password.as_deref()) {
            let retry_after = state.record_login_failure(peer_ip);
            let extra = format!(
                "WWW-Authenticate: Basic realm=\"oxidetunnel\"\r\nRetry-After: {retry_after}\r\n"
            );
            write_http_response(
                stream,
                "401 Unauthorized",
                "text/plain; charset=utf-8",
                b"login required\n",
                false,
                &extra,
            )
            .await;
            return;
        }
        state.record_login_success(peer_ip);
    }
    let head_only = request.method == "HEAD";

    // GET /api/devices/<id>/qr.svg: QR for one device's import link.
    if request.method == "GET" || request.method == "HEAD" {
        if let Some(id) = request
            .path
            .strip_prefix("/api/devices/")
            .and_then(|rest| rest.strip_suffix("/qr.svg"))
        {
            let (status, content_type, body): (&str, &str, Vec<u8>) = match qr_svg(&state, id) {
                Some(svg) => ("200 OK", "image/svg+xml; charset=utf-8", svg.into_bytes()),
                None => (
                    "404 Not Found",
                    "application/json; charset=utf-8",
                    br#"{"ok":false,"error":"no setup link for that device"}"#.to_vec(),
                ),
            };
            write_http_response(stream, status, content_type, &body, head_only, "").await;
            return;
        }
    }

    let device_post = matches!(
        request.path.as_str(),
        "/api/devices"
            | "/api/devices/rename"
            | "/api/devices/rotate"
            | "/api/devices/remove"
            | "/api/devices/revoke-all"
    ) && request.method == "POST";
    let csrf_ok = request.header("x-oxidetunnel") == Some("1");
    if device_post {
        if !csrf_ok {
            write_http_response(
                stream,
                "403 Forbidden",
                "application/json; charset=utf-8",
                br#"{"ok":false,"error":"missing X-OxideTunnel header"}"#,
                false,
                "",
            )
            .await;
            return;
        }
        let result = match request.path.as_str() {
            "/api/devices" => json_field(&request, "name")
                .ok_or_else(|| "missing device name".to_string())
                .and_then(|name| state.add_device(&name).map(|_| ())),
            "/api/devices/rename" => json_field(&request, "id")
                .zip(json_field(&request, "name"))
                .ok_or_else(|| "missing device id or name".to_string())
                .and_then(|(id, name)| state.rename_device(&id, &name)),
            "/api/devices/rotate" => json_field(&request, "id")
                .ok_or_else(|| "missing device id".to_string())
                .and_then(|id| state.rotate_device(&id)),
            "/api/devices/remove" => json_field(&request, "id")
                .ok_or_else(|| "missing device id".to_string())
                .and_then(|id| state.remove_device(&id)),
            "/api/devices/revoke-all" => state.revoke_all_devices().map(|_| ()),
            _ => unreachable!(),
        };
        let (status, body): (&str, Vec<u8>) = match result {
            Ok(()) => ("200 OK", status_json(&state).into_bytes()),
            Err(error) => (
                "400 Bad Request",
                serde_json::json!({ "ok": false, "error": error })
                    .to_string()
                    .into_bytes(),
            ),
        };
        write_http_response(
            stream,
            status,
            "application/json; charset=utf-8",
            &body,
            false,
            "",
        )
        .await;
        return;
    }

    let (status, content_type, body): (&str, &str, Vec<u8>) =
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/") | ("HEAD", "/") => (
                "200 OK",
                "text/html; charset=utf-8",
                UI_INDEX_HTML.as_bytes().to_vec(),
            ),
            ("GET", "/api/status") => (
                "200 OK",
                "application/json; charset=utf-8",
                status_json(&state).into_bytes(),
            ),
            ("GET", "/api/lan") => {
                let devices = tokio::task::spawn_blocking(lan::list)
                    .await
                    .unwrap_or_default();
                let list: Vec<serde_json::Value> = devices
                    .iter()
                    .map(|device| {
                        serde_json::json!({
                            "ip": device.ip,
                            "mac": device.mac,
                            "state": device.state,
                            "interface": device.interface,
                        })
                    })
                    .collect();
                (
                    "200 OK",
                    "application/json; charset=utf-8",
                    serde_json::json!({ "count": list.len(), "devices": list })
                        .to_string()
                        .into_bytes(),
                )
            }
            ("POST", "/api/vpn/on") | ("POST", "/api/vpn/off") => {
                if !csrf_ok {
                    (
                        "403 Forbidden",
                        "application/json; charset=utf-8",
                        br#"{"ok":false,"error":"missing X-OxideTunnel header"}"#.to_vec(),
                    )
                } else {
                    let enable = request.path == "/api/vpn/on";
                    match state.set_vpn_enabled(enable) {
                        Ok(()) => (
                            "200 OK",
                            "application/json; charset=utf-8",
                            status_json(&state).into_bytes(),
                        ),
                        Err(error) => (
                            "400 Bad Request",
                            "application/json; charset=utf-8",
                            serde_json::json!({ "ok": false, "error": error })
                                .to_string()
                                .into_bytes(),
                        ),
                    }
                }
            }
            _ => (
                "404 Not Found",
                "application/json; charset=utf-8",
                br#"{"ok":false,"error":"not found"}"#.to_vec(),
            ),
        };
    write_http_response(stream, status, content_type, &body, head_only, "").await;
}

fn json_field(request: &HttpRequest, field: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(&request.body).ok()?;
    value.get(field)?.as_str().map(str::to_string)
}

fn status_json(state: &AppState) -> String {
    let (bridge, last_error, public_url, profile, route, listen, started_at) = {
        let info = read_lock(&state.info);
        (
            info.bridge,
            info.last_error.clone(),
            info.public_url.clone(),
            info.profile.clone(),
            info.route.clone(),
            info.listen.to_string(),
            info.started_at,
        )
    };
    let activity: Vec<serde_json::Value> = {
        let activity = mutex_lock(&state.activity);
        activity
            .iter()
            .map(|entry| {
                serde_json::json!({ "ts": entry.ts, "kind": entry.kind, "text": entry.text })
            })
            .collect()
    };
    let profiles = read_lock(&state.profiles).clone();
    let now = unix_now();
    let stats = mutex_lock(&state.device_stats).clone();
    let (active_devices, devices): (usize, Vec<serde_json::Value>) = {
        let mut active = 0usize;
        let list = profiles
            .iter()
            .map(|device| {
                let entry = stats.get(&device.id).cloned().unwrap_or_default();
                if entry.active > 0 {
                    active += 1;
                }
                serde_json::json!({
                    "id": device.id,
                    "name": device.name,
                    "profile": state.profile_label_for(device),
                    "url": state.setup_url_for(device),
                    "import_link": state.import_link_for(device),
                    "access_key": device.password,
                    "active": entry.active,
                    "total": entry.total,
                    "last_seen": entry.last_seen,
                    "last_ip": entry.last_ip,
                    "created_at": device.created_at,
                    "expires_at": device.expires_at,
                    "expired": device.is_expired(now),
                })
            })
            .collect();
        (active, list)
    };
    let visitors: Vec<serde_json::Value> = {
        let nets = mutex_lock(&state.visitor_nets);
        let mut entries: Vec<(&String, &VisitorNet)> = nets.iter().collect();
        entries.sort_by(|a, b| {
            b.1.active
                .cmp(&a.1.active)
                .then_with(|| b.1.last_seen.cmp(&a.1.last_seen))
                .then_with(|| a.0.cmp(b.0))
        });
        entries
            .into_iter()
            .map(|(network, entry)| {
                serde_json::json!({
                    "network": network,
                    "active": entry.active,
                    "total": entry.total,
                    "last_seen": entry.last_seen,
                })
            })
            .collect()
    };
    let primary = profiles.first();
    let primary_setup_url = primary.and_then(|device| state.setup_url_for(device));
    let primary_import_link = primary.and_then(|device| state.import_link_for(device));
    let primary_key = primary.and_then(|device| device.password.clone());
    let qr_available = profiles
        .iter()
        .any(|device| state.setup_url_for(device).is_some());
    let (history, last_up, last_down): (Vec<serde_json::Value>, u64, u64) = {
        let history = mutex_lock(&state.history);
        let last_up = history.back().map(|sample| sample.up).unwrap_or(0);
        let last_down = history.back().map(|sample| sample.down).unwrap_or(0);
        let list = history
            .iter()
            .map(|sample| {
                serde_json::json!({
                    "t": sample.t,
                    "conns": sample.conns,
                    "devices": sample.devices,
                    "up": sample.up,
                    "down": sample.down,
                })
            })
            .collect();
        (list, last_up, last_down)
    };
    let traffic = serde_json::json!({
        "bytes_up": state.bytes_up.load(Ordering::Relaxed),
        "bytes_down": state.bytes_down.load(Ordering::Relaxed),
        "up_bps": last_up,
        "down_bps": last_down,
        "total_connections": state.total_connections.load(Ordering::Relaxed),
    });
    serde_json::json!({
        "name": state.name,
        "enabled": state.is_enabled(),
        "bridge": bridge,
        "last_error": last_error,
        "public_url": public_url,
        "setup_url": primary_setup_url,
        "import_link": primary_import_link,
        "no_setup_reason": state.no_setup_reason,
        "qr_available": qr_available,
        "profile": profile,
        "route": route,
        "listen": listen,
        "api": state.api,
        "uptime_secs": state.started.elapsed().as_secs(),
        "started_at": started_at,
        "active_connections": state.active_connections.load(Ordering::Relaxed),
        "active_devices": active_devices,
        "device_ttl_secs": state.device_ttl_secs,
        "devices": devices,
        "visitors": visitors,
        "traffic": traffic,
        "history": history,
        "access_key": primary_key,
        "activity": activity,
    })
    .to_string()
}

fn qr_svg(state: &AppState, device_id: &str) -> Option<String> {
    let link = {
        let profiles = read_lock(&state.profiles);
        let device = profiles.iter().find(|device| device.id == device_id)?;
        state.import_link_for(device)?
    };
    let code = QrCode::new(link.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color>()
            .min_dimensions(260, 260)
            .quiet_zone(true)
            .dark_color(svg::Color("#0b1220"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    )
}

// ---------------------------------------------------------------------------
// Profile rendering, QR, misc helpers
// ---------------------------------------------------------------------------

fn json_escape(value: &str) -> String {
    let quoted = serde_json::to_string(value).expect("serializing a string cannot fail");
    quoted[1..quoted.len() - 1].to_string()
}

fn render_singbox_config(host: &str, password: &str) -> Result<String, AnyError> {
    let config = SINGBOX_TEMPLATE
        .replace("__TUNNEL_HOST__", &json_escape(host))
        .replace("__ACCESS_KEY__", &json_escape(password));
    // Refuse to hand out something the sing-box app would reject as invalid JSON.
    serde_json::from_str::<serde_json::Value>(&config)?;
    Ok(config)
}

fn write_singbox_config(path: &Path, host: &str, password: &str) -> Result<(), AnyError> {
    let config = render_singbox_config(host, password)?;
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, config)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 128-bit random token for the setup URL (it protects the profile, which
/// contains the access key).
fn random_token() -> Result<String, AnyError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| format!("cannot generate a setup token: {error}"))?;
    Ok(hex::encode(bytes))
}

/// Reads the persisted setup token (32 hex characters), or generates and stores
/// a new one. Keeping it stable across restarts means the phone's Remote profile
/// keeps refreshing from the same URL and receives updated sing-box profiles.
fn load_or_create_setup_token(path: &Path) -> Result<String, AnyError> {
    if let Ok(existing) = fs::read_to_string(path) {
        let trimmed = existing.trim();
        if trimmed.len() == 32 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(trimmed.to_ascii_lowercase());
        }
    }
    let token = random_token()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, &token)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(token)
}

/// Loads `devices.json`, keeping only well-formed, unique entries.
fn load_devices(path: &Path) -> Vec<DeviceProfile> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let file: DevicesFile = match serde_json::from_str(&text) {
        Ok(file) => file,
        Err(error) => {
            eprintln!(
                "oxidetunnel: warning: could not read {} ({error}); starting a fresh devices file",
                path.display()
            );
            return Vec::new();
        }
    };
    let mut devices = Vec::new();
    for mut device in file.devices {
        device.name = device.name.trim().to_string();
        if device.id.is_empty()
            || device.name.is_empty()
            || parse_key(&device.key).is_err()
            || devices.iter().any(|existing: &DeviceProfile| {
                existing.id == device.id || existing.name.eq_ignore_ascii_case(&device.name)
            })
        {
            continue;
        }
        if let Some(token) = &device.token {
            if token.len() != 32 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
                device.token = None;
            } else {
                device.token = Some(token.to_ascii_lowercase());
            }
        }
        devices.push(device);
    }
    devices
}

fn save_devices_file(path: &Path, devices: &[DeviceProfile]) -> Result<(), AnyError> {
    let file = DevicesFile {
        version: 1,
        devices: devices.to_vec(),
    };
    let mut text = serde_json::to_string_pretty(&file)?;
    text.push('\n');
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 32-character password from a 64-symbol alphabet (each random byte selects one
/// symbol, so the distribution is uniform).
fn random_password() -> Result<String, String> {
    const ALPHABET: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| format!("cannot generate a password: {error}"))?;
    Ok(bytes
        .iter()
        .map(|byte| ALPHABET[(*byte & 63) as usize] as char)
        .collect())
}

/// Percent-encodes everything except RFC 3986 unreserved characters.
fn percent_encode(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

/// Renders a QR code for dark terminals: light modules become solid blocks in
/// the terminal's foreground colour and dark modules stay background, keeping
/// the normal dark-on-light polarity phone scanners expect.
fn print_qr(text: &str) -> Result<(), AnyError> {
    let code = QrCode::new(text.as_bytes())?;
    let art = code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    println!("{art}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> Arc<AppState> {
        Arc::new(AppState {
            name: "home".into(),
            ui_password: None,
            profiles_revision: watch::channel(0u64).0,
            login_failures: Mutex::new(HashMap::new()),
            device_ttl_secs: None,
            expired_devices: Mutex::new(HashSet::new()),
            enabled: watch::channel(true).0,
            routes: RwLock::new(Routes::new()),
            tunnel: RwLock::new(None),
            profiles: RwLock::new(vec![DeviceProfile {
                id: "dev00001".into(),
                name: "home".into(),
                password: Some("old-password".into()),
                key: String::from_utf8_lossy(&password_key("old-password")).into_owned(),
                token: Some("0123456789abcdef0123456789abcdef".into()),
                created_at: 0,
                expires_at: None,
            }]),
            profiles_file: None,
            setup_base: Some("https://vpn-setup.abc.opentunnel.xyz".into()),
            no_setup_reason: None,
            write_singbox: None,
            api: DEFAULT_API.into(),
            info: RwLock::new(StatusInfo {
                bridge: "connected",
                last_error: None,
                public_url: "https://vpn.abc.opentunnel.xyz".into(),
                profile: "vpn".into(),
                route: "vpn".into(),
                listen: "127.0.0.1:1080".parse().unwrap(),
                started_at: 0,
            }),
            activity: Mutex::new(VecDeque::new()),
            active_connections: AtomicUsize::new(2),
            total_connections: AtomicU64::new(5),
            bytes_up: Arc::new(AtomicU64::new(0)),
            bytes_down: Arc::new(AtomicU64::new(0)),
            last_sample_totals: Mutex::new((0, 0)),
            history: Mutex::new(VecDeque::new()),
            device_stats: Mutex::new(HashMap::new()),
            visitor_nets: Mutex::new(HashMap::new()),
            started: Instant::now(),
        })
    }

    #[test]
    fn template_has_both_placeholders_and_is_valid_json_once_filled() {
        assert!(SINGBOX_TEMPLATE.contains("__TUNNEL_HOST__"));
        assert!(SINGBOX_TEMPLATE.contains("__ACCESS_KEY__"));
        let filled = SINGBOX_TEMPLATE
            .replace("__TUNNEL_HOST__", "vpn.abc.opentunnel.xyz")
            .replace("__ACCESS_KEY__", &json_escape("p\"a\\ss"));
        let value: serde_json::Value = serde_json::from_str(&filled).unwrap();
        assert_eq!(value["outbounds"][0]["server"], "vpn.abc.opentunnel.xyz");
        assert_eq!(value["outbounds"][0]["password"], "p\"a\\ss");
    }

    #[test]
    fn singbox_template_rejects_ipv6_and_relays_udp_after_dns_hijack() {
        // The exit has no IPv6 route, so IPv6 destinations are still rejected.
        // UDP (including QUIC/HTTP3) now travels through Trojan UDP ASSOCIATE
        // and the OpenTunnel TCP bridge, so it must not be rejected.
        let value: serde_json::Value = serde_json::from_str(SINGBOX_TEMPLATE).unwrap();
        let rules = value["route"]["rules"].as_array().expect("route rules");
        let position = |predicate: &dyn Fn(&serde_json::Value) -> bool| rules.iter().position(|rule| predicate(rule));
        let sniff = position(&|r| r["action"] == "sniff").expect("sniff rule");
        let hijack = position(&|r| r["protocol"] == "dns" && r["action"] == "hijack-dns").expect("hijack-dns rule");
        let reject_v6 = position(&|r| r["ip_version"] == 6 && r["action"] == "reject").expect("reject IPv6 rule");
        assert!(sniff < hijack, "sniff must run before hijack-dns");
        assert!(hijack < reject_v6, "DNS hijack must run before the reject rules so DNS keeps working");
        assert!(
            !rules.iter().any(|r| r["network"] == "udp" && r["action"] == "reject"),
            "UDP must no longer be rejected"
        );
        assert!(
            !rules.iter().any(|r| r["protocol"] == "quic"),
            "QUIC must not be rejected"
        );
        assert_eq!(value["route"]["final"], "proxy");
        assert_eq!(value["dns"]["strategy"], "ipv4_only");
        let networks = value["outbounds"][0]["network"]
            .as_array()
            .expect("trojan network should list tcp and udp");
        assert!(networks.iter().any(|network| network == "tcp"));
        assert!(networks.iter().any(|network| network == "udp"));
    }

    #[tokio::test]
    async fn relay_udp_round_trips_datagrams_to_the_phone() {
        let state = test_state();
        let device_key = password_key("old-password");
        let (mut client, server) = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = TcpStream::connect(address).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            (client, server)
        };
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_address = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let Ok((length, from)) = echo.recv_from(&mut buffer).await else {
                    break;
                };
                if echo.send_to(&buffer[..length], from).await.is_err() {
                    break;
                }
            }
        });

        let relay_state = Arc::clone(&state);
        let relay_handle = tokio::spawn(async move {
            relay_udp(
                BufReader::new(server),
                &relay_state,
                "dev00001",
                &device_key,
                relay_state.enabled.subscribe(),
                relay_state.profiles_revision.subscribe(),
            )
            .await
        });

        let payloads: [&[u8]; 2] = [b"ping-quic", b"second-datagram"];
        for payload in payloads {
            write_udp_frame(&mut client, "127.0.0.1", echo_address.port(), payload)
                .await
                .unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), read_udp_frame(&mut client))
                .await
                .expect("UDP relay reply timed out")
                .unwrap();
            assert_eq!(reply.host, "127.0.0.1");
            assert_eq!(reply.port, echo_address.port());
            assert_eq!(reply.payload, payload);
        }
        client.shutdown().await.unwrap();
        let stats = tokio::time::timeout(Duration::from_secs(5), relay_handle)
            .await
            .expect("UDP relay task timed out")
            .unwrap()
            .unwrap();
        let total_bytes: u64 = payloads.iter().map(|payload| payload.len() as u64).sum();
        assert_eq!(stats.packets_up, 2);
        assert_eq!(stats.packets_down, 2);
        assert_eq!(stats.bytes_up, total_bytes);
        assert_eq!(stats.bytes_down, total_bytes);
        assert_eq!(state.bytes_up.load(Ordering::Relaxed), total_bytes);
        assert_eq!(state.bytes_down.load(Ordering::Relaxed), total_bytes);
        echo_task.abort();
    }

    #[test]
    fn parses_flags_and_values() {
        let args = parse_args(
            [
                "--listen",
                "127.0.0.1:9999",
                "--profile",
                "vpn2",
                "--route",
                "exit",
                "--name",
                "office",
                "--ui",
                "0.0.0.0:8787",
                "--ui-password",
                "dashboard-secret",
                "--no-open",
                "--write-singbox",
                "out.json",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(args.listen.as_deref(), Some("127.0.0.1:9999"));
        assert_eq!(args.profile.as_deref(), Some("vpn2"));
        assert_eq!(args.route.as_deref(), Some("exit"));
        assert_eq!(args.name.as_deref(), Some("office"));
        assert_eq!(args.ui.as_deref(), Some("0.0.0.0:8787"));
        assert_eq!(args.ui_password.as_deref(), Some("dashboard-secret"));
        assert!(args.no_open);
        assert_eq!(args.write_singbox, Some(PathBuf::from("out.json")));
        assert!(parse_args(["--nope".to_string()].into_iter()).is_err());
        assert!(parse_args(["--listen".to_string()].into_iter()).is_err());
    }

    #[test]
    fn json_escape_handles_quotes_and_backslashes() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
    }

    #[test]
    fn percent_encode_keeps_unreserved_and_escapes_the_rest() {
        assert_eq!(
            percent_encode("https://vpn-setup.abc.opentunnel.xyz/tok_123"),
            "https%3A%2F%2Fvpn-setup.abc.opentunnel.xyz%2Ftok_123"
        );
    }

    #[test]
    fn setup_import_link_matches_the_sing_box_url_scheme_and_carries_the_name() {
        let url = "https://vpn-setup.abc.opentunnel.xyz/0123456789abcdef0123456789abcdef";
        assert_eq!(
            build_import_link(url, "vpn"),
            "sing-box://import-remote-profile?url=https%3A%2F%2Fvpn-setup.abc.opentunnel.xyz%2F0123456789abcdef0123456789abcdef#vpn"
        );
        assert_eq!(build_import_link(url, "vpn-home").split('#').nth(1), Some("vpn-home"));
        assert_eq!(build_import_link(url, "work pc").split('#').nth(1), Some("work%20pc"));
    }

    #[tokio::test]
    async fn counting_io_counts_reads_and_writes() {
        let (client, mut server) = tokio::io::duplex(64);
        let reads = Arc::new(AtomicU64::new(0));
        let writes = Arc::new(AtomicU64::new(0));
        let mut counted = CountingIo {
            inner: client,
            read_bytes: Arc::clone(&reads),
            write_bytes: Arc::clone(&writes),
        };
        counted.write_all(b"hello").await.unwrap();
        counted.flush().await.unwrap();
        assert_eq!(writes.load(Ordering::Relaxed), 5);
        assert_eq!(reads.load(Ordering::Relaxed), 0);

        let mut got = [0u8; 5];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        server.write_all(b"world!").await.unwrap();
        server.flush().await.unwrap();

        let mut got = [0u8; 6];
        counted.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"world!");
        assert_eq!(reads.load(Ordering::Relaxed), 6);
        assert_eq!(writes.load(Ordering::Relaxed), 5);
    }

    #[test]
    fn vpn_switch_toggles_enabled_state_and_records_activity() {
        let state = test_state();
        assert!(state.is_enabled());
        assert_eq!(state.set_vpn_enabled(true), Ok(())); // no-op when already on
        assert!(mutex_lock(&state.activity).is_empty());

        state.set_vpn_enabled(false).unwrap();
        assert!(!state.is_enabled());
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["enabled"], false);
        assert_eq!(value["bridge"], "off");
        {
            let a = mutex_lock(&state.activity);
            assert_eq!(a.len(), 1);
            assert_eq!(a.back().unwrap().text, "VPN turned off");
        }
        // A connection arriving while off is refused (here: no handshake bytes at all
        // would be needed; handle_connection returns before reading when disabled).
        state.set_vpn_enabled(true).unwrap();
        assert!(state.is_enabled());
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["enabled"], true);
        assert_eq!(value["bridge"], "connecting");
        {
            let a = mutex_lock(&state.activity);
            assert_eq!(a.len(), 2);
            assert_eq!(a.back().unwrap().text, "VPN turned on");
        }
    }

    #[test]
    fn sample_traffic_records_rates_history_and_totals() {
        let state = test_state();
        let guard = state.begin_device_connection("dev00001", Some("203.0.113.9"));
        state.bytes_up.store(1_500, Ordering::Relaxed);
        state.bytes_down.store(9_000, Ordering::Relaxed);
        state.sample_traffic();
        state.bytes_up.store(2_000, Ordering::Relaxed);
        state.bytes_down.store(10_500, Ordering::Relaxed);
        state.sample_traffic();

        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["name"], "home");
        assert_eq!(value["traffic"]["bytes_up"], 2_000);
        assert_eq!(value["traffic"]["bytes_down"], 10_500);
        assert_eq!(value["traffic"]["up_bps"], 500);
        assert_eq!(value["traffic"]["down_bps"], 1_500);
        assert_eq!(value["traffic"]["total_connections"], 5);
        let history = value["history"].as_array().unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0]["up"], 1_500);
        assert_eq!(history[0]["down"], 9_000);
        assert_eq!(history[1]["up"], 500);
        assert_eq!(history[1]["down"], 1_500);
        assert_eq!(history[1]["conns"], 2);
        assert_eq!(history[1]["devices"], 1);

        // History is capped at HISTORY_LEN samples, dropping the oldest.
        for _ in 0..(HISTORY_LEN + 5) {
            state.sample_traffic();
        }
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["history"].as_array().unwrap().len(), HISTORY_LEN);
        drop(guard);
    }

    #[test]
    fn qr_code_renders_for_the_import_link() {
        let link = "sing-box://import-remote-profile?url=https%3A%2F%2Fvpn-setup.abc.opentunnel.xyz%2F0123456789abcdef0123456789abcdef#vpn";
        let code = QrCode::new(link.as_bytes()).unwrap();
        let art = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .quiet_zone(true)
            .build();
        assert!(art.lines().count() > 20);
        assert!(art.chars().any(|c| c == '█'));
    }

    #[test]
    fn setup_token_is_32_hex_chars_and_unique() {
        let first = random_token().unwrap();
        let second = random_token().unwrap();
        assert_eq!(first.len(), 32);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn persisted_setup_token_is_stable_and_repaired() {
        let dir = std::env::temp_dir().join(format!("oxidetunnel-token-test-{}", std::process::id()));
        let path = dir.join("setup-token");
        let _ = fs::remove_file(&path);
        let first = load_or_create_setup_token(&path).unwrap();
        assert_eq!(first.len(), 32);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        let second = load_or_create_setup_token(&path).unwrap();
        assert_eq!(first, second, "token must stay the same across restarts");
        // A corrupted or truncated token file is replaced.
        fs::write(&path, "not-a-token").unwrap();
        let repaired = load_or_create_setup_token(&path).unwrap();
        assert_eq!(repaired.len(), 32);
        assert!(repaired.chars().all(|c| c.is_ascii_hexdigit()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn random_password_is_long_and_uses_the_alphabet() {
        let first = random_password().unwrap();
        let second = random_password().unwrap();
        assert_eq!(first.len(), 32);
        assert!(first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_ne!(first, second);
    }

    #[test]
    fn render_singbox_config_fills_placeholders() {
        let config = render_singbox_config("vpn.abc.opentunnel.xyz", "secret").unwrap();
        let value: serde_json::Value = serde_json::from_str(&config).unwrap();
        assert_eq!(value["outbounds"][0]["server"], "vpn.abc.opentunnel.xyz");
        assert_eq!(value["outbounds"][0]["password"], "secret");
        assert!(!config.contains("__TUNNEL_HOST__"));
        assert!(!config.contains("__ACCESS_KEY__"));
    }

    #[test]
    fn rotating_one_device_updates_only_its_key_and_profile() {
        let state = test_state();
        let other = state.add_device("tablet").unwrap();
        let other_key = other.handshake_key();
        state.rotate_device("dev00001").unwrap();
        let profiles = read_lock(&state.profiles).clone();
        let primary = profiles.iter().find(|d| d.id == "dev00001").unwrap();
        let new_password = primary.password.clone().unwrap();
        assert_eq!(new_password.len(), 32);
        assert_ne!(new_password, "old-password");
        assert_eq!(primary.handshake_key(), password_key(&new_password));
        assert_eq!(primary.token.as_deref(), Some("0123456789abcdef0123456789abcdef"));
        let body = state.render_profile_for(primary).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["outbounds"][0]["password"], new_password.as_str());
        assert_eq!(value["outbounds"][0]["server"], "vpn.abc.opentunnel.xyz");
        // The other device is untouched by this rotation.
        let tablet = profiles.iter().find(|d| d.id == other.id).unwrap();
        assert_eq!(tablet.handshake_key(), other_key);
        assert_eq!(mutex_lock(&state.activity).len(), 2);
    }

    #[test]
    fn status_json_exposes_dashboard_fields() {
        let state = test_state();
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["bridge"], "connected");
        assert_eq!(value["public_url"], "https://vpn.abc.opentunnel.xyz");
        assert_eq!(value["access_key"], "old-password");
        assert_eq!(value["active_connections"], 2);
        assert_eq!(value["active_devices"], 0);
        let devices = value["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0]["name"], "home");
        assert_eq!(devices[0]["access_key"], "old-password");
        assert_eq!(
            devices[0]["url"],
            "https://vpn-setup.abc.opentunnel.xyz/0123456789abcdef0123456789abcdef"
        );
        assert_eq!(devices[0]["active"], 0);
        assert!(value["visitors"].is_array());
        assert_eq!(value["name"], "home");
        assert_eq!(value["enabled"], true);
        assert!(value["traffic"].is_object());
        assert!(value["history"].is_array());
        assert_eq!(value["qr_available"], true);
        assert_eq!(value["api"], DEFAULT_API);
        assert!(value["activity"].is_array());
        assert!(value["uptime_secs"].is_number());
    }

    #[test]
    fn qr_svg_is_served_for_a_device_setup_link() {
        let state = test_state();
        let svg = qr_svg(&state, "dev00001").unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("viewBox"));
        assert!(qr_svg(&state, "missing").is_none());
    }

    #[test]
    fn visitor_networks_group_mobile_ip_churn() {
        assert_eq!(visitor_network("203.0.113.9").as_deref(), Some("203.0.0.0/16"));
        assert_eq!(visitor_network("72.50.7.53").as_deref(), Some("72.50.0.0/16"));
        assert_eq!(
            visitor_network("2606:5f00:9001:df0e::19").as_deref(),
            Some("2606:5f00:9001::/48")
        );
        assert_eq!(visitor_network("::ffff:198.51.100.7").as_deref(), Some("198.51.0.0/16"));
        assert_eq!(visitor_network("not-an-ip"), None);
    }

    #[test]
    fn tracks_connections_per_device_key_not_per_visitor_ip() {
        let state = test_state();
        let tablet = state.add_device("tablet").unwrap();
        assert_eq!(tablet.name, "tablet");
        assert_eq!(tablet.token.as_deref().map(str::len), Some(32));
        assert_ne!(tablet.token, Some("0123456789abcdef0123456789abcdef".to_string()));
        // Two connections on the phone's key from two rotating carrier IPs,
        // plus one on the tablet's key: two devices, three visitor networks.
        let phone_a = state.begin_device_connection("dev00001", Some("72.50.4.68"));
        let phone_b = state.begin_device_connection("dev00001", Some("172.56.163.202"));
        let tablet_a = state.begin_device_connection(&tablet.id, Some("72.50.4.68"));

        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["active_devices"], 2);
        let devices = value["devices"].as_array().unwrap();
        let phone = devices.iter().find(|d| d["name"] == "home").unwrap();
        assert_eq!(phone["active"], 2);
        assert_eq!(phone["total"], 2);
        assert_eq!(phone["last_ip"], "172.56.163.202");
        let tablet_entry = devices.iter().find(|d| d["name"] == "tablet").unwrap();
        assert_eq!(tablet_entry["active"], 1);
        let visitors = value["visitors"].as_array().unwrap();
        assert_eq!(visitors.len(), 2);
        let shared = visitors.iter().find(|v| v["network"] == "72.50.0.0/16").unwrap();
        assert_eq!(shared["active"], 2);
        assert_eq!(shared["total"], 2);

        // Dropping the guard closes one connection without underflowing.
        drop(phone_a);
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        let phone = value["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == "home")
            .cloned()
            .unwrap();
        assert_eq!(phone["active"], 1);
        assert_eq!(phone["total"], 2);
        drop(phone_b);
        drop(tablet_a);
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["active_devices"], 0);
        assert!(value["devices"].as_array().unwrap().iter().all(|d| d["active"] == 0));
    }

    #[test]
    fn device_profiles_round_trip_and_can_be_removed() {
        let dir = std::env::temp_dir().join(format!("oxidetunnel-devices-test-{}", std::process::id()));
        let path = dir.join("devices.json");
        let _ = fs::remove_dir_all(&dir);
        let mut state = test_state();
        Arc::get_mut(&mut state).unwrap().profiles_file = Some(path.clone());
        let added = state.add_device("phone").unwrap();
        assert!(state.add_device("PHONE").is_err());
        state.rename_device(&added.id, "pixel").unwrap();
        state.rotate_device(&added.id).unwrap();
        let loaded = load_devices(&path);
        assert_eq!(loaded.len(), 2);
        let pixel = loaded.iter().find(|d| d.id == added.id).unwrap();
        assert_eq!(pixel.name, "pixel");
        assert!(pixel.password.is_some());
        assert_ne!(pixel.handshake_key(), added.handshake_key());
        // Removing one device works, and the last device can be removed too.
        state.remove_device(&added.id).unwrap();
        assert_eq!(read_lock(&state.profiles).len(), 1);
        state.remove_device("dev00001").unwrap();
        assert!(read_lock(&state.profiles).is_empty());
        assert!(state.remove_device("dev00001").is_err());
        // The saved file now explicitly lists zero devices.
        let text = fs::read_to_string(&path).unwrap();
        let file: DevicesFile = serde_json::from_str(&text).unwrap();
        assert!(file.devices.is_empty());
        assert!(load_devices(&path).is_empty());
        // Adding a fresh device after removing all of them works.
        let fresh = state.add_device("new phone").unwrap();
        assert_eq!(load_devices(&path).len(), 1);
        assert_eq!(load_devices(&path)[0].id, fresh.id);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn proxy_v1_preamble_reports_visitor_ip_and_keeps_payload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(b"PROXY TCP4 203.0.113.9 0.0.0.0 51234 443\r\nhello")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let (stream, _) = listener.accept().await.unwrap();
        let (ip, mut reader) = read_proxy_v1(stream).await.unwrap();
        assert_eq!(ip.as_deref(), Some("203.0.113.9"));
        let mut payload = [0u8; 5];
        reader.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"hello");
        client.await.unwrap();
    }

    fn http_request_with_auth(header: Option<&str>) -> HttpRequest {
        let mut headers = vec![("host".to_string(), "127.0.0.1".to_string())];
        if let Some(value) = header {
            headers.push(("authorization".to_string(), value.to_string()));
        }
        HttpRequest {
            method: "GET".into(),
            path: "/".into(),
            headers,
            body: Vec::new(),
        }
    }

    #[test]
    fn ui_auth_checks_basic_password_and_ignores_username() {
        let encode = |raw: &str| base64::engine::general_purpose::STANDARD.encode(raw);
        // No password configured: loopback dashboard stays open.
        assert!(ui_authorized(&http_request_with_auth(None), None));

        // Password configured: credentials are required.
        assert!(!ui_authorized(&http_request_with_auth(None), Some("s3cret")));
        let good = format!("Basic {}", encode("vpn:s3cret"));
        assert!(ui_authorized(&http_request_with_auth(Some(&good)), Some("s3cret")));
        let other_user = format!("Basic {}", encode("anyone:s3cret"));
        assert!(ui_authorized(&http_request_with_auth(Some(&other_user)), Some("s3cret")));
        let bad = format!("Basic {}", encode("vpn:wrong"));
        assert!(!ui_authorized(&http_request_with_auth(Some(&bad)), Some("s3cret")));
        let no_colon = format!("Basic {}", encode("s3cret"));
        assert!(!ui_authorized(&http_request_with_auth(Some(&no_colon)), Some("s3cret")));
        assert!(!ui_authorized(&http_request_with_auth(Some("Bearer s3cret")), Some("s3cret")));
        assert!(!ui_authorized(&http_request_with_auth(Some("Basic !!!notbase64")), Some("s3cret")));
    }

    #[tokio::test]
    async fn parses_http_request_line_and_headers() {
        let (mut writer, mut reader) = tokio::io::duplex(512);
        tokio::spawn(async move {
            writer
                .write_all(b"POST /api/rotate-password?x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-OxideTunnel: 1\r\n\r\n")
                .await
                .unwrap();
        });
        let request = read_http_request(&mut reader).await.unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/api/rotate-password");
        assert_eq!(request.header("x-oxidetunnel"), Some("1"));
        assert_eq!(request.header("missing"), None);
    }

    fn dashboard_request(headers: &[(&str, &str)]) -> HttpRequest {
        HttpRequest {
            method: "GET".into(),
            path: "/api/status".into(),
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
                .collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn dashboard_request_validation_blocks_dns_rebinding_and_cross_site_requests() {
        let good = dashboard_request(&[("Host", "127.0.0.1:8787")]);
        assert!(validate_dashboard_request(&good).is_ok());

        let local_name = dashboard_request(&[("Host", "localhost:8787"), ("Origin", "http://localhost:8787")]);
        assert!(validate_dashboard_request(&local_name).is_ok());

        let lan_ip = dashboard_request(&[("Host", "192.168.1.20:8787")]);
        assert!(validate_dashboard_request(&lan_ip).is_ok());

        let single_label = dashboard_request(&[("Host", "homeserver:8787")]);
        assert!(validate_dashboard_request(&single_label).is_ok());

        let ipv6 = dashboard_request(&[("Host", "[::1]:8787")]);
        assert!(validate_dashboard_request(&ipv6).is_ok());

        assert_eq!(
            validate_dashboard_request(&dashboard_request(&[("Host", "attacker.example.com")])),
            Err(("400 Bad Request", "dashboard Host header is not a local address"))
        );
        assert_eq!(
            validate_dashboard_request(&dashboard_request(&[])),
            Err(("400 Bad Request", "missing Host header"))
        );
        let bad_origin = dashboard_request(&[("Host", "127.0.0.1:8787"), ("Origin", "https://attacker.example.com")]);
        assert_eq!(
            validate_dashboard_request(&bad_origin),
            Err(("403 Forbidden", "Origin does not match Host"))
        );
        let null_origin = dashboard_request(&[("Host", "127.0.0.1:8787"), ("Origin", "null")]);
        assert!(validate_dashboard_request(&null_origin).is_err());
        let cross_site = dashboard_request(&[("Host", "127.0.0.1:8787"), ("Sec-Fetch-Site", "cross-site")]);
        assert_eq!(
            validate_dashboard_request(&cross_site),
            Err(("403 Forbidden", "cross-site request rejected"))
        );
        let same_origin = dashboard_request(&[("Host", "127.0.0.1:8787"), ("Sec-Fetch-Site", "same-origin")]);
        assert!(validate_dashboard_request(&same_origin).is_ok());
    }

    #[test]
    fn login_throttle_locks_with_backoff_and_resets_on_success() {
        let state = test_state();
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(state.login_retry_after(ip).is_none());

        let first = state.record_login_failure(ip);
        assert!(first <= 1);
        assert!(state.login_retry_after(ip).is_some());

        // Further failures escalate the backoff, capped at 300 seconds.
        let mut last = first;
        for _ in 0..12 {
            last = state.record_login_failure(ip);
        }
        assert!(last >= 299 && last <= 300, "expected capped backoff, got {last}");
        assert!(state.login_retry_after(ip).is_some());

        state.record_login_success(ip);
        assert!(state.login_retry_after(ip).is_none());

        // A failure after a reset starts again from a short lockout.
        let reset = state.record_login_failure(ip);
        assert!(reset <= 1);
    }

    #[test]
    fn revocation_detects_rotate_remove_revoke_all_and_expiry() {
        let state = test_state();
        let old_key = read_lock(&state.profiles)[0].handshake_key();
        assert!(state.device_key_is_current("dev00001", &old_key));
        let revision = |state: &Arc<AppState>| *state.profiles_revision.borrow();

        let before = revision(&state);
        state.rotate_device("dev00001").unwrap();
        assert!(!state.device_key_is_current("dev00001", &old_key));
        assert!(revision(&state) > before);
        let rotated_key = read_lock(&state.profiles)[0].handshake_key();
        assert!(state.device_key_is_current("dev00001", &rotated_key));

        let tablet = state.add_device("tablet").unwrap();
        let tablet_key = tablet.handshake_key();
        let before = revision(&state);
        state.remove_device(&tablet.id).unwrap();
        assert!(!state.device_key_is_current(&tablet.id, &tablet_key));
        assert!(revision(&state) > before);

        let before = revision(&state);
        let count = state.revoke_all_devices().unwrap();
        assert_eq!(count, 1);
        assert!(!state.device_key_is_current("dev00001", &rotated_key));
        assert!(revision(&state) > before);
        let new_key = read_lock(&state.profiles)[0].handshake_key();
        assert!(state.device_key_is_current("dev00001", &new_key));

        // An expired key is no longer current, and the sampler bumps the
        // revision so active connections are closed.
        {
            let mut profiles = write_lock(&state.profiles);
            profiles[0].expires_at = Some(unix_now().saturating_sub(1));
        }
        assert!(!state.device_key_is_current("dev00001", &new_key));
        let before = revision(&state);
        state.sample_traffic();
        assert!(revision(&state) > before);
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["devices"][0]["expired"], true);
        assert!(value["devices"][0]["expires_at"].is_number());
        assert!(value["device_ttl_secs"].is_null());
    }
}
