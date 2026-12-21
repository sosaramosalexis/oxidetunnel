//! OxideTunnel desktop app (Windows): a native window that hosts the local
//! dashboard served by the OxideTunnel engine in a WebView2 view.
//!
//! - Reads `%APPDATA%\oxidetunnel\oxidetunnel.env` (override with `OXIDETUNNEL_CONFIG`),
//!   creating it with a random access key on first run.
//! - If the engine is not already running (for example from the background task
//!   installed at logon), starts `oxidetunnel.exe` from the same folder, hidden,
//!   and stops it again when the window closes.
//! - If the engine is already running, it simply attaches to its dashboard and
//!   closing the window leaves the background service running.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::fs::{self, OpenOptions};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop};
use tao::window::WindowBuilder;
use wry::WebViewBuilder;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn main() {
    let config_path = config_path();
    let mut settings = read_env_file(&config_path);
    let first_run = settings.is_empty();
    if first_run {
        settings = create_default_config(&config_path);
    }

    let get = |key: &str, fallback: &str| -> String {
        settings
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| fallback.to_string())
    };
    let name = get("OXIDETUNNEL_NAME", "vpn");
    let ui_addr = get("OXIDETUNNEL_UI", "127.0.0.1:8787");
    let (host, port) = split_ui_addr(&ui_addr);
    let probe_host = if host.is_empty() || host == "0.0.0.0" || host == "::" {
        "127.0.0.1".to_string()
    } else {
        host
    };
    let dashboard_url = format!("http://{probe_host}:{port}/");

    // Attach to a running engine, or start one ourselves.
    let mut child: Option<Child> = None;
    let page_html = if engine_ready(&probe_host, port) {
        None
    } else {
        match start_engine(&settings) {
            Ok(spawned) => {
                child = Some(spawned);
                Some(splash_html(&dashboard_url))
            }
            Err(error) => Some(error_html(&error)),
        }
    };

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title(format!("OxideTunnel - {name}"))
        .with_inner_size(LogicalSize::new(1260.0, 900.0))
        .with_min_inner_size(LogicalSize::new(880.0, 620.0))
        .build(&event_loop)
        .expect("failed to create the application window");

    let builder = match &page_html {
        Some(html) => WebViewBuilder::new().with_html(html),
        None => WebViewBuilder::new().with_url(&dashboard_url),
    };
    let _webview = match builder.build(&window) {
        Ok(webview) => webview,
        Err(error) => {
            if let Some(child) = child.as_mut() {
                let _ = child.kill();
            }
            eprintln!("oxidetunnel-app: cannot create the WebView2 view: {error}");
            std::process::exit(1);
        }
    };

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            if let Some(child) = child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            *control_flow = ControlFlow::Exit;
        }
    });
}

fn config_path() -> PathBuf {
    if let Some(path) = env::var_os("OXIDETUNNEL_CONFIG").filter(|value| !value.is_empty()) {
        return PathBuf::from(path);
    }
    let base = env::var_os("APPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
                .unwrap_or_else(env::temp_dir)
        });
    base.join("oxidetunnel").join("oxidetunnel.env")
}

fn read_env_file(path: &Path) -> Vec<(String, String)> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut settings = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let mut value = value.trim().to_string();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = value[1..value.len() - 1].to_string();
        }
        if !key.is_empty() {
            settings.push((key.to_string(), value));
        }
    }
    settings
}

fn create_default_config(path: &Path) -> Vec<(String, String)> {
    let settings = vec![
        ("OXIDETUNNEL_ACCESS_KEY".to_string(), random_access_key()),
        ("OXIDETUNNEL_NAME".to_string(), "vpn".to_string()),
        ("OXIDETUNNEL_ROUTE".to_string(), "vpn".to_string()),
        ("OXIDETUNNEL_PROFILE".to_string(), "vpn".to_string()),
        ("OXIDETUNNEL_LISTEN".to_string(), "127.0.0.1:1080".to_string()),
        ("OXIDETUNNEL_UI".to_string(), "127.0.0.1:8787".to_string()),
    ];
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut text = String::from("# OxideTunnel configuration (created on first run; keep this file private).\n");
    for (key, value) in &settings {
        text.push_str(&format!("{key}={value}\n"));
    }
    let _ = fs::write(path, text);
    settings
}

fn random_access_key() -> String {
    const ALPHABET: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    let mut bytes = [0u8; 32];
    let _ = getrandom::fill(&mut bytes);
    bytes
        .iter()
        .map(|byte| ALPHABET[(*byte & 63) as usize] as char)
        .collect()
}

fn split_ui_addr(ui_addr: &str) -> (String, u16) {
    let trimmed = ui_addr.trim();
    // Accept host:port, [v6]:port, and :port forms.
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return (host.to_string(), port.parse().unwrap_or(8787));
        }
    }
    match trimmed.rsplit_once(':') {
        Some((host, port)) => (host.to_string(), port.parse().unwrap_or(8787)),
        None => (trimmed.to_string(), 8787),
    }
}

fn engine_ready(host: &str, port: u16) -> bool {
    let Ok(mut addresses) = (host, port).to_socket_addrs() else {
        return false;
    };
    let Some(address) = addresses.next() else {
        return false;
    };
    TcpStream::connect_timeout(&address, Duration::from_millis(400)).is_ok()
}

fn engine_path() -> Option<PathBuf> {
    if let Some(path) = env::var_os("OXIDETUNNEL_ENGINE").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(path));
    }
    let exe = env::current_exe().ok()?;
    let candidate = exe.parent()?.join("oxidetunnel.exe");
    candidate.is_file().then_some(candidate)
}

fn start_engine(settings: &[(String, String)]) -> Result<Child, String> {
    let engine = engine_path().ok_or_else(|| {
        "oxidetunnel.exe (the engine) was not found next to this app. Reinstall OxideTunnel.".to_string()
    })?;
    let log_dir = env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
        .join("oxidetunnel");
    fs::create_dir_all(&log_dir).map_err(|error| format!("cannot create {}: {error}", log_dir.display()))?;
    let out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_dir.join("oxidetunnel.log"))
        .map_err(|error| format!("cannot open the log file: {error}"))?;
    let err = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_dir.join("oxidetunnel.err.log"))
        .map_err(|error| format!("cannot open the log file: {error}"))?;

    let mut command = Command::new(&engine);
    if let Some(dir) = engine.parent() {
        command.current_dir(dir);
    }
    for (key, value) in settings {
        command.env(key, value);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    command
        .spawn()
        .map_err(|error| format!("could not start {}: {error}", engine.display()))
}

fn splash_html(target: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="1;url={target}"><title>OxideTunnel</title>
<style>body{{margin:0;height:100vh;display:grid;place-items:center;background:#0a0a0a;color:#e8e8e8;font:13px "Cascadia Mono",Consolas,monospace}}
.box{{text-align:center}}.logo{{width:42px;height:42px;margin:0 auto 16px;border-radius:2px;display:grid;place-items:center;
background:#e8e8e8;color:#0a0a0a;font-weight:700;font-size:22px}}
p{{color:#747474;font-size:12px}}</style></head>
<body><div class="box"><div class="logo">O</div><div>starting oxidetunnel...</div><p>connecting to the local dashboard</p></div></body></html>"#
    )
}

fn error_html(message: &str) -> String {
    let escaped = message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>OxideTunnel</title>
<style>body{{margin:0;height:100vh;display:grid;place-items:center;background:#0a0a0a;color:#e8e8e8;font:13px "Cascadia Mono",Consolas,monospace}}
.box{{max-width:560px;text-align:center;padding:24px}}h1{{font-size:16px;font-weight:600}}p{{color:#f87171;font-size:12px;white-space:pre-wrap}}</style></head>
<body><div class="box"><h1>OxideTunnel could not start</h1><p>{escaped}</p></div></body></html>"#
    )
}

// Silences the unused warning when SocketAddr is only needed for type inference above.
const _: fn() -> Option<SocketAddr> = || None;
