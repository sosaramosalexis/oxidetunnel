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

use std::collections::{HashMap, VecDeque};
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use opentunnel::{Client, ClientOptions, Event, Route, Routes, State, Storage, Tunnel};
use qrcode::QrCode;
use qrcode::render::{svg, unicode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast::error::RecvError, watch};

use wire::{CMD_TCP, KEY_LEN, constant_time_eq, parse_key, password_key, read_handshake};

type AnyError = Box<dyn Error + Send + Sync>;

const DEFAULT_LISTEN: &str = "127.0.0.1:1080";
const DEFAULT_PROFILE: &str = "vpn";
const DEFAULT_ROUTE: &str = "vpn";
const DEFAULT_API: &str = "https://opentunnel.xyz";

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ACTIVITY: usize = 200;
/// Number of one-second samples kept for the dashboard graphs (60 seconds).
const HISTORY_LEN: usize = 60;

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

/// One visitor device (identified by its public IP as seen by the relay).
struct DeviceEntry {
    /// Visitor connections currently open from this device.
    active: usize,
    /// Visitor connections opened from this device since oxidetunnel started.
    total: u64,
    first_seen: u64,
    last_seen: u64,
}

struct AppState {
    /// Label for the phone profile and dashboard (e.g. "home" or "work").
    name: String,
    /// When set, the dashboard requires HTTP Basic auth with this password.
    ui_password: Option<String>,
    /// On/off switch: while false the tunnel claims no routes, so the relay
    /// refuses visitors, and active relayed connections are cut.
    enabled: watch::Sender<bool>,
    /// Routes claimed on the tunnel while the VPN is on (ROUTE and ROUTE-setup).
    routes: RwLock<Routes>,
    /// The running tunnel client, once connected (absent in --local-only mode).
    tunnel: RwLock<Option<Arc<Tunnel>>>,
    key: RwLock<[u8; KEY_LEN]>,
    password: RwLock<Option<String>>,
    /// Rendered sing-box profile served at the setup URL.
    setup_body: RwLock<Option<Arc<Vec<u8>>>>,
    setup_token: Option<String>,
    setup_url: Option<String>,
    import_link: Option<String>,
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
    /// Tunnel connection id -> visitor device key (its IP), for open connections.
    open_connections: Mutex<HashMap<u32, String>>,
    /// Every visitor device seen on ROUTE, keyed by visitor IP.
    devices: Mutex<HashMap<String, DeviceEntry>>,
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
    fn key(&self) -> [u8; KEY_LEN] {
        *read_lock(&self.key)
    }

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

    /// Records a visitor connection opened on ROUTE. `peer` comes from the
    /// OpenTunnel `ConnectionOpened` event and is the visitor's real address as
    /// seen by the relay (the local TCP peer is always the tunnel client).
    fn note_connection_opened(&self, conn: u32, peer: &str) {
        let device = device_key(peer);
        if device.is_empty() {
            return;
        }
        let now = unix_now();
        mutex_lock(&self.open_connections).insert(conn, device.clone());
        let mut devices = mutex_lock(&self.devices);
        let entry = devices.entry(device).or_insert(DeviceEntry {
            active: 0,
            total: 0,
            first_seen: now,
            last_seen: now,
        });
        entry.active += 1;
        entry.total += 1;
        entry.last_seen = now;
    }

    fn note_connection_closed(&self, conn: u32) {
        let device = mutex_lock(&self.open_connections).remove(&conn);
        if let Some(device) = device {
            let mut devices = mutex_lock(&self.devices);
            if let Some(entry) = devices.get_mut(&device) {
                entry.active = entry.active.saturating_sub(1);
                entry.last_seen = unix_now();
            }
        }
    }

    /// Called when the event stream lagged and closes may have been missed:
    /// forget which connections are open so counts rebuild from new events.
    fn reset_open_connections(&self) {
        mutex_lock(&self.open_connections).clear();
        for entry in mutex_lock(&self.devices).values_mut() {
            entry.active = 0;
        }
    }

    /// Takes one graph sample: current connection/device counts and the bytes
    /// relayed since the previous sample.
    fn sample_traffic(&self) {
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
            let devices = mutex_lock(&self.devices);
            devices.values().filter(|entry| entry.active > 0).count()
        };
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

    /// Generates a new access key and applies it live: new handshakes use the
    /// new key, and the profile served at the setup URL is re-rendered.
    fn rotate_password(&self) -> Result<String, String> {
        let new_password = random_password()?;
        let host = {
            let info = read_lock(&self.info);
            info.public_url.trim_start_matches("https://").to_string()
        };
        let new_key = password_key(&new_password);
        {
            let mut body = write_lock(&self.setup_body);
            if body.is_some() {
                let rendered = render_singbox_config(&host, &new_password)
                    .map_err(|error| error.to_string())?;
                *body = Some(Arc::new(rendered.into_bytes()));
            }
        }
        if let Some(path) = &self.write_singbox {
            write_singbox_config(path, &host, &new_password).map_err(|error| error.to_string())?;
        }
        *write_lock(&self.key) = new_key;
        *write_lock(&self.password) = Some(new_password.clone());
        self.push_activity("info", "Access key rotated".to_string());
        Ok(new_password)
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Reduces a visitor `peer` ("203.0.113.9:51234", "[2001:db8::1]:443", a bare
/// address, or an IPv4-mapped IPv6 address) to the device key: its IP without
/// the port, with IPv4-mapped IPv6 addresses folded to plain IPv4.
fn device_key(peer: &str) -> String {
    let trimmed = peer.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest).to_string()
    } else if let Some((before, _port)) = trimmed.rsplit_once(':') {
        // More than one colon means a bare IPv6 address, not host:port.
        if before.contains(':') {
            trimmed.to_string()
        } else {
            before.to_string()
        }
    } else {
        trimmed.to_string()
    };
    let host = host.to_ascii_lowercase();
    match host.strip_prefix("::ffff:") {
        Some(v4) if v4.contains('.') => v4.to_string(),
        _ => host,
    }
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
        let state = Arc::new(AppState {
            name: options.name.clone(),
            ui_password: options.ui_password.clone(),
            enabled: watch::channel(true).0,
            routes: RwLock::new(Routes::new()),
            tunnel: RwLock::new(None),
            key: RwLock::new(options.key),
            password: RwLock::new(options.password_plain.clone()),
            setup_body: RwLock::new(None),
            setup_token: None,
            setup_url: None,
            import_link: None,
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
            open_connections: Mutex::new(HashMap::new()),
            devices: Mutex::new(HashMap::new()),
            started: Instant::now(),
        });
        spawn_sampler(&state);
        let accept_state = Arc::clone(&state);
        tokio::spawn(async move { accept_loop(listener, accept_state).await });
        if let Some(ui_addr) = options.ui {
            spawn_ui(ui_addr, &state, options.open_browser)?;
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
    routes.insert(options.route.clone(), Route::new(target));

    let public_host = format!("{}.{}", options.route, identity.hostname);
    let public_url = format!("https://{public_host}");

    // 4. Phone setup: serve the sing-box profile on ROUTE-setup and describe how
    //    to import it with one QR scan. The profile contains the access key,
    //    so the URL carries a random per-run token and works only while we run.
    let mut setup_listener = None;
    let mut setup_url = None;
    let mut import_link = None;
    let mut setup_token = None;
    let mut setup_body = None;
    let mut no_setup_reason = None;
    if options.no_qr {
        no_setup_reason = Some("--no-qr was given, so the phone setup link is disabled.".into());
    } else {
        match options.password_plain.as_deref() {
            Some(password) => {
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
                // The setup token is persisted in the tunnel identity folder so
                // the QR / setup URL stays the same across restarts: sing-box's
                // Remote profile keeps refreshing and picks up updated profiles.
                let token = load_or_create_setup_token(&data_root.join(&options.profile).join("setup-token"))?;
                let body = Arc::new(render_singbox_config(&public_host, password)?.into_bytes());
                routes.insert(setup_route, Route::new(format!("127.0.0.1:{setup_port}")));
                let url = format!("https://{setup_host}/{token}");
                let link = build_import_link(&url, &options.name);
                setup_url = Some(url);
                import_link = Some(link);
                setup_token = Some(token);
                setup_body = Some(body);
                setup_listener = Some(listener);
            }
            None => {
                eprintln!(
                    "oxidetunnel: note: not offering the phone setup link/QR because only the password hash was given (it needs the plain password)"
                );
                no_setup_reason = Some(
                    "Only the password hash was given, so the setup profile cannot be generated.".into(),
                );
            }
        }
    }

    let state = Arc::new(AppState {
        name: options.name.clone(),
        ui_password: options.ui_password.clone(),
        enabled: watch::channel(true).0,
        routes: RwLock::new(routes.clone()),
        tunnel: RwLock::new(None),
        key: RwLock::new(options.key),
        password: RwLock::new(options.password_plain.clone()),
        setup_body: RwLock::new(setup_body),
        setup_token,
        setup_url: setup_url.clone(),
        import_link: import_link.clone(),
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
        open_connections: Mutex::new(HashMap::new()),
        devices: Mutex::new(HashMap::new()),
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
        spawn_ui(ui_addr, &state, options.open_browser)?;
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
                        Event::ConnectionOpened { conn, peer, .. } => {
                            event_state.note_connection_opened(*conn, peer)
                        }
                        Event::ConnectionClosed { conn, .. } => {
                            event_state.note_connection_closed(*conn)
                        }
                        _ => {}
                    }
                    if let Some(message) = describe_event(&event) {
                        eprintln!("oxidetunnel: [{event_url}] {message}");
                    }
                }
                Err(RecvError::Lagged(skipped)) => {
                    eprintln!("oxidetunnel: dropped {skipped} tunnel event(s)");
                    event_state.reset_open_connections();
                }
                Err(RecvError::Closed) => break,
            }
        }
    });

    println!();
    println!("oxidetunnel: tunnel ready");
    println!("  public URL   : {public_url}");
    println!("  local exit   : {local} (password auth)");
    println!("  tunnel data  : {}", data_root.join(&options.profile).display());
    if let Some(setup_url) = &setup_url {
        println!("  phone setup  : {setup_url}");
    }
    println!("  profile name : {}", options.name);
    if let Some(path) = &options.write_singbox {
        println!("  sing-box file: {}", path.display());
    }
    if let Some(setup) = &setup_url {
        let link = import_link.as_deref().unwrap_or_default();
        println!();
        println!("Scan this QR code in sing-box for Android (Dashboard -> Profiles -> + -> Scan QR code),");
        println!("then start the VPN:");
        println!();
        if let Err(error) = print_qr(link) {
            eprintln!(
                "oxidetunnel: could not render the QR code ({error}); in sing-box add a Remote profile with the phone setup URL above instead ({setup})"
            );
        }
        println!();
        println!("The setup link works only while this window is open; it contains the access key.");
    } else {
        println!();
        println!("Import the sing-box profile into sing-box for Android and start the VPN.");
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

/// Starts the localhost dashboard and, unless disabled, opens it in a browser.
fn spawn_ui(ui_addr: SocketAddr, state: &Arc<AppState>, open_browser: bool) -> Result<String, AnyError> {
    if !ui_addr.ip().is_loopback() && state.ui_password.is_none() {
        return Err(format!(
            "refusing to serve the dashboard on non-loopback address {ui_addr} without a login: pass --ui-password <PW> (or set OXIDETUNNEL_UI_PASSWORD), or keep --ui on 127.0.0.1 and reach it through an SSH tunnel"
        )
        .into());
    }
    let listener = std::net::TcpListener::bind(ui_addr)
        .map_err(|error| format!("cannot listen for the dashboard on {ui_addr}: {error}"))?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?;
    let listener = TcpListener::from_std(listener)?;
    let ui_state = Arc::clone(state);
    tokio::spawn(async move { ui_accept_loop(listener, ui_state).await });
    // An unspecified bind (0.0.0.0 / ::) is opened locally via loopback.
    let open_host = if bound.ip().is_unspecified() {
        format!("127.0.0.1:{}", bound.port())
    } else {
        bound.to_string()
    };
    let url = format!("http://{open_host}/");
    println!("oxidetunnel: dashboard on {url}");
    if bound.ip().is_unspecified() {
        println!(
            "oxidetunnel: dashboard also reachable at http://<this-pc-lan-ip>:{}/ from other devices{}",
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

async fn handle_connection(mut inbound: TcpStream, state: Arc<AppState>) {
    let peer = inbound
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| "?".into());
    let _ = inbound.set_nodelay(true);

    // While the VPN switch is off, refuse connections outright.
    let mut enabled_rx = state.enabled.subscribe();
    if !*enabled_rx.borrow() {
        return;
    }

    // Snapshot the key: rotating the password applies to new connections only.
    let key = state.key();
    let request = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_handshake(&mut inbound, &key))
        .await
    {
        Ok(Ok(request)) => request,
        Ok(Err(error)) => {
            let message = format!("handshake failed: {error}");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("error", format!("{peer}: {message}"));
            return;
        }
        Err(_) => {
            let message = "handshake timed out".to_string();
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("error", format!("{peer}: {message}"));
            return;
        }
    };

    if request.command != CMD_TCP {
        let message = format!(
            "rejected command 0x{:02x} (only TCP CONNECT is supported; UDP does not travel over OpenTunnel)",
            request.command
        );
        eprintln!("oxidetunnel: [local exit {peer}] {message}");
        state.push_activity("error", message);
        return;
    }

    let target_text = if request.host.contains(':') {
        format!("[{}]:{}", request.host, request.port)
    } else {
        format!("{}:{}", request.host, request.port)
    };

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
            state.push_activity("error", message);
            return;
        }
        Err(_) => {
            let message = format!("CONNECT {target_text} timed out");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("error", message);
            return;
        }
    };
    let _ = outbound.set_nodelay(true);

    // No response header: sing-box's client expects the relayed bytes right
    // away on the TCP path (its `trojan` outbound wire format).
    state.active_connections.fetch_add(1, Ordering::Relaxed);
    state.total_connections.fetch_add(1, Ordering::Relaxed);
    eprintln!("oxidetunnel: [local exit {peer}] CONNECT {target_text}");
    state.push_activity("open", format!("CONNECT {target_text}"));

    // Count bytes as they flow: inbound reads are uploads (phone -> target),
    // inbound writes are downloads (target -> phone).
    let mut counted_inbound = CountingIo {
        inner: inbound,
        read_bytes: Arc::clone(&state.bytes_up),
        write_bytes: Arc::clone(&state.bytes_down),
    };
    // Switching the VPN off aborts every connection that is being relayed.
    let result = tokio::select! {
        result = tokio::io::copy_bidirectional(&mut counted_inbound, &mut outbound) => result,
        _ = enabled_rx.wait_for(|enabled| !*enabled) => Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "VPN turned off",
        )),
    };

    state.active_connections.fetch_sub(1, Ordering::Relaxed);
    match result {
        Ok((sent, received)) => {
            let message = format!("{target_text} closed (sent {sent} B, received {received} B)");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("closed", message);
        }
        Err(error) => {
            let message = format!("{target_text} relay error: {error}");
            eprintln!("oxidetunnel: [local exit {peer}] {message}");
            state.push_activity("error", message);
        }
    }
}

// ---------------------------------------------------------------------------
// Tiny HTTP helpers shared by the setup server and the dashboard
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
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
    loop {
        if head.len() > 16384 {
            return None;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(read)) => {
                head.extend_from_slice(&chunk[..read]);
                if head.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }

    let text = String::from_utf8_lossy(&head);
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
    Some(HttpRequest {
        method,
        path,
        headers,
    })
}

async fn write_http_response(
    mut stream: TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
    extra_headers: &str,
) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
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

async fn handle_setup_connection(mut stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    let Some(request) = read_http_request(&mut stream).await else {
        return;
    };
    let head_only = request.method == "HEAD";
    if request.method != "GET" && request.method != "HEAD" {
        write_http_response(
            stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed\n",
            false,
            "",
        )
        .await;
        return;
    }

    let token_matches = state
        .setup_token
        .as_deref()
        .is_some_and(|token| request.path.strip_prefix('/') == Some(token));
    let body = { read_lock(&state.setup_body).clone() };
    match (token_matches, body) {
        (true, Some(body)) => {
            write_http_response(
                stream,
                "200 OK",
                "application/json; charset=utf-8",
                &body,
                head_only,
                "",
            )
            .await;
        }
        _ => {
            write_http_response(
                stream,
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

async fn ui_accept_loop(listener: TcpListener, state: Arc<AppState>) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let state = Arc::clone(&state);
                tokio::spawn(async move { handle_ui_connection(stream, state).await });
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

async fn handle_ui_connection(mut stream: TcpStream, state: Arc<AppState>) {
    let _ = stream.set_nodelay(true);
    // Requests from this computer (loopback) never need the login: that is how
    // the desktop app window and local browsers open the dashboard. Devices on
    // the network do need it when it is set.
    let from_loopback = stream
        .peer_addr()
        .map(|address| address.ip().is_loopback())
        .unwrap_or(false);
    let Some(request) = read_http_request(&mut stream).await else {
        return;
    };
    if !from_loopback && !ui_authorized(&request, state.ui_password.as_deref()) {
        write_http_response(
            stream,
            "401 Unauthorized",
            "text/plain; charset=utf-8",
            b"login required\n",
            false,
            "WWW-Authenticate: Basic realm=\"oxidetunnel\"\r\n",
        )
        .await;
        return;
    }
    let head_only = request.method == "HEAD";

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
            ("GET", "/api/qr.svg") => match qr_svg(&state) {
                Some(svg) => ("200 OK", "image/svg+xml; charset=utf-8", svg.into_bytes()),
                None => (
                    "404 Not Found",
                    "application/json; charset=utf-8",
                    br#"{"ok":false,"error":"no phone setup link is active in this run"}"#.to_vec(),
                ),
            },
            ("POST", "/api/rotate-password") => {
                // Requiring a custom header makes cross-origin browser POSTs fail
                // their CORS preflight, so other websites cannot rotate the password.
                if request.header("x-oxidetunnel") != Some("1") {
                    (
                        "403 Forbidden",
                        "application/json; charset=utf-8",
                        br#"{"ok":false,"error":"missing X-OxideTunnel header"}"#.to_vec(),
                    )
                } else {
                    match state.rotate_password() {
                        Ok(_) => (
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
            ("POST", "/api/vpn/on") | ("POST", "/api/vpn/off") => {
                if request.header("x-oxidetunnel") != Some("1") {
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
    let password = read_lock(&state.password).clone();
    let qr_available = read_lock(&state.setup_body).is_some() && state.import_link.is_some();
    let activity: Vec<serde_json::Value> = {
        let activity = mutex_lock(&state.activity);
        activity
            .iter()
            .map(|entry| {
                serde_json::json!({ "ts": entry.ts, "kind": entry.kind, "text": entry.text })
            })
            .collect()
    };
    let (active_devices, devices): (usize, Vec<serde_json::Value>) = {
        let devices = mutex_lock(&state.devices);
        let mut entries: Vec<(&String, &DeviceEntry)> = devices.iter().collect();
        entries.sort_by(|a, b| {
            b.1.active
                .cmp(&a.1.active)
                .then_with(|| b.1.last_seen.cmp(&a.1.last_seen))
                .then_with(|| a.0.cmp(b.0))
        });
        let active = entries.iter().filter(|(_, entry)| entry.active > 0).count();
        let list = entries
            .into_iter()
            .map(|(device, entry)| {
                serde_json::json!({
                    "device": device,
                    "active": entry.active,
                    "total": entry.total,
                    "first_seen": entry.first_seen,
                    "last_seen": entry.last_seen,
                })
            })
            .collect();
        (active, list)
    };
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
        "setup_url": state.setup_url,
        "import_link": state.import_link,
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
        "devices": devices,
        "traffic": traffic,
        "history": history,
        "access_key": password,
        "activity": activity,
    })
    .to_string()
}

fn qr_svg(state: &AppState) -> Option<String> {
    let link = state.import_link.as_deref()?;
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

    fn test_state() -> AppState {
        let link = build_import_link(
            "https://vpn-setup.abc.opentunnel.xyz/0123456789abcdef0123456789abcdef",
            "home",
        );
        AppState {
            name: "home".into(),
            ui_password: None,
            enabled: watch::channel(true).0,
            routes: RwLock::new(Routes::new()),
            tunnel: RwLock::new(None),
            key: RwLock::new(password_key("old-password")),
            password: RwLock::new(Some("old-password".into())),
            setup_body: RwLock::new(Some(Arc::new(
                render_singbox_config("vpn.abc.opentunnel.xyz", "old-password")
                    .unwrap()
                    .into_bytes(),
            ))),
            setup_token: Some("0123456789abcdef0123456789abcdef".into()),
            setup_url: Some("https://vpn-setup.abc.opentunnel.xyz/0123456789abcdef0123456789abcdef".into()),
            import_link: Some(link),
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
            open_connections: Mutex::new(HashMap::new()),
            devices: Mutex::new(HashMap::new()),
            started: Instant::now(),
        }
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
    fn singbox_template_rejects_ipv6_and_udp_after_dns_hijack() {
        // The exit host has no IPv6 route and OpenTunnel carries TCP only, so
        // the phone profile must reject IPv6 destinations and non-DNS UDP
        // immediately (apps then fall back to IPv4/TCP without stalling).
        let value: serde_json::Value = serde_json::from_str(SINGBOX_TEMPLATE).unwrap();
        let rules = value["route"]["rules"].as_array().expect("route rules");
        let position = |predicate: &dyn Fn(&serde_json::Value) -> bool| rules.iter().position(|rule| predicate(rule));
        let sniff = position(&|r| r["action"] == "sniff").expect("sniff rule");
        let hijack = position(&|r| r["protocol"] == "dns" && r["action"] == "hijack-dns").expect("hijack-dns rule");
        let reject_v6 = position(&|r| r["ip_version"] == 6 && r["action"] == "reject").expect("reject IPv6 rule");
        let reject_udp = position(&|r| r["network"] == "udp" && r["action"] == "reject").expect("reject UDP rule");
        assert!(sniff < hijack, "sniff must run before hijack-dns");
        assert!(hijack < reject_v6 && hijack < reject_udp, "DNS hijack must run before the reject rules so DNS keeps working");
        assert_eq!(value["route"]["final"], "proxy");
        assert_eq!(value["dns"]["strategy"], "ipv4_only");
        assert_eq!(value["outbounds"][0]["network"], "tcp");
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
        state.note_connection_opened(1, "203.0.113.9:51234");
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
    fn rotating_the_password_updates_key_and_served_profile() {
        let state = test_state();
        let new_password = state.rotate_password().unwrap();
        assert_eq!(new_password.len(), 32);
        assert_eq!(state.key(), password_key(&new_password));
        assert_eq!(
            read_lock(&state.password).as_deref(),
            Some(new_password.as_str())
        );
        let body = { read_lock(&state.setup_body).clone().unwrap() };
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["outbounds"][0]["password"], new_password.as_str());
        assert_eq!(value["outbounds"][0]["server"], "vpn.abc.opentunnel.xyz");
        assert_ne!(state.key(), password_key("old-password"));
        assert_eq!(mutex_lock(&state.activity).len(), 1);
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
        assert!(value["devices"].is_array());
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
    fn qr_svg_is_served_for_the_setup_link() {
        let state = test_state();
        let svg = qr_svg(&state).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("viewBox"));
    }

    #[test]
    fn device_key_strips_the_port_and_normalizes_addresses() {
        assert_eq!(device_key("203.0.113.9:51234"), "203.0.113.9");
        assert_eq!(device_key("203.0.113.9"), "203.0.113.9");
        assert_eq!(device_key("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(device_key("2001:DB8::1"), "2001:db8::1");
        assert_eq!(device_key("::ffff:198.51.100.7"), "198.51.100.7");
        assert_eq!(device_key("[::ffff:198.51.100.7]:8080"), "198.51.100.7");
        assert_eq!(device_key(""), "");
    }

    #[test]
    fn tracks_active_devices_by_visitor_ip() {
        let state = test_state();
        // Two connections from the same phone (different source ports) = one device.
        state.note_connection_opened(1, "203.0.113.9:51234");
        state.note_connection_opened(2, "203.0.113.9:51235");
        state.note_connection_opened(3, "[2001:db8::1]:443");
        state.note_connection_opened(4, "::ffff:198.51.100.7");

        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["active_devices"], 3);
        let devices = value["devices"].as_array().unwrap();
        assert_eq!(devices.len(), 3);
        let phone = devices
            .iter()
            .find(|d| d["device"] == "203.0.113.9")
            .expect("phone device");
        assert_eq!(phone["active"], 2);
        assert_eq!(phone["total"], 2);
        assert!(devices.iter().any(|d| d["device"] == "198.51.100.7"));

        // Closing one of the phone's connections keeps the device active.
        state.note_connection_closed(1);
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["active_devices"], 3);
        let phone = value["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["device"] == "203.0.113.9")
            .cloned()
            .unwrap();
        assert_eq!(phone["active"], 1);
        assert_eq!(phone["total"], 2);

        // Closing the rest leaves the device listed with zero active connections.
        state.note_connection_closed(2);
        state.note_connection_closed(3);
        state.note_connection_closed(4);
        state.note_connection_closed(4); // unknown id: must not underflow or panic
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["active_devices"], 0);
        assert_eq!(value["devices"].as_array().unwrap().len(), 3);
        assert!(value["devices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["active"] == 0));

        // Reopening counts up again, and a lagging event stream resets open counts.
        state.note_connection_opened(5, "203.0.113.9:60000");
        state.reset_open_connections();
        let value: serde_json::Value = serde_json::from_str(&status_json(&state)).unwrap();
        assert_eq!(value["active_devices"], 0);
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
}
