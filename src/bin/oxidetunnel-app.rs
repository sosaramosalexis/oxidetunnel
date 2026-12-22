//! OxideTunnel desktop app (Windows): a native window that hosts the local
//! dashboard served by the OxideTunnel engine in a WebView2 view, plus a
//! system-tray button on the taskbar to start/stop the VPN.
//!
//! - Reads `%APPDATA%\oxidetunnel\oxidetunnel.env` (override with `OXIDETUNNEL_CONFIG`),
//!   creating it with a random access key on first run.
//! - If the engine is not already running (for example from the background task
//!   installed at logon), starts `oxidetunnel.exe` from the same folder, hidden.
//!   Quitting the app stops an engine it started itself; an engine owned by the
//!   background task keeps running.
//! - Closing the window hides it to the tray. The tray button (notification area):
//!   left click opens the window; right click: Open, Start VPN (on), Stop VPN (off),
//!   Quit. Start/Stop call the engine's local API (`/api/vpn/on`, `/api/vpn/off`).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop};
use tao::window::{Window, WindowBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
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
        host.clone()
    };
    let dashboard_url = format!("http://{probe_host}:{port}/");

    // Attach to a running engine, or start one ourselves. If the background
    // service was just (re)started - at logon or after an update - give it a
    // few seconds to begin listening so the app attaches to it instead of
    // spawning a second, competing engine.
    let mut engine_up = engine_ready(&probe_host, port);
    for _ in 0..10 {
        if engine_up {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
        engine_up = engine_ready(&probe_host, port);
    }
    let mut child: Option<Child> = None;
    let page_html = if engine_up {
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

    // --- system tray button (taskbar notification area) ----------------------
    let open_item = MenuItem::with_id("open", "Open OxideTunnel", true, None);
    let start_item = MenuItem::with_id("start", "Start VPN  (on)", true, None);
    let stop_item = MenuItem::with_id("stop", "Stop VPN  (off)", true, None);
    let update_item = MenuItem::with_id("update", "Check for updates...", true, None);
    let quit_item = MenuItem::with_id("quit", "Quit OxideTunnel", true, None);
    let separator_one = PredefinedMenuItem::separator();
    let separator_two = PredefinedMenuItem::separator();
    let separator_three = PredefinedMenuItem::separator();
    let menu = Menu::with_items(&[
        &open_item,
        &separator_one,
        &start_item,
        &stop_item,
        &separator_two,
        &update_item,
        &separator_three,
        &quit_item,
    ])
    .expect("failed to build the tray menu");

    // Update checks run on background threads and report back through this channel.
    let (update_tx, update_rx): (Sender<UpdateMsg>, Receiver<UpdateMsg>) = mpsc::channel();
    spawn_update_check(update_tx.clone(), false);

    let _tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip(format!("OxideTunnel - {name}"))
        .with_icon(build_tray_icon())
        .with_menu_on_left_click(false)
        .build()
        .ok();

    let api_host = probe_host.clone();
    let api_port = port;

    event_loop.run(move |event, _, control_flow| {
        // Poll the tray/menu channels a few times per second; this keeps the
        // event loop responsive to the taskbar button without extra threads.
        *control_flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(120));

        while let Ok(message) = update_rx.try_recv() {
            match message {
                UpdateMsg::Checked { manual, available, message } => {
                    if available {
                        let prompt = format!(
                            "{message}\n\nDownload and install it now?\nOxideTunnel will close, install, and reopen."
                        );
                        if message_box(&prompt, "OxideTunnel - update", true) {
                            spawn_update_run(update_tx.clone());
                        }
                    } else if manual {
                        message_box(&message, "OxideTunnel - updates", false);
                    }
                }
                UpdateMsg::Failed { manual, message } => {
                    if manual {
                        message_box(
                            &format!("Could not check for updates:\n{message}"),
                            "OxideTunnel - updates",
                            false,
                        );
                    }
                }
                UpdateMsg::Updated(Ok(_)) => {
                    // The updater closes this app, installs, and reopens it.
                    stop_owned_engine(&mut child);
                    *control_flow = ControlFlow::Exit;
                }
                UpdateMsg::Updated(Err(message)) => {
                    message_box(&format!("Update failed:\n{message}"), "OxideTunnel - update", false);
                }
            }
        }

        while let Ok(menu_event) = MenuEvent::receiver().try_recv() {
            match menu_event.id.0.as_str() {
                "open" => show_window(&window),
                "start" => {
                    if let Err(error) = post_vpn(&api_host, api_port, true) {
                        eprintln!("oxidetunnel-app: could not start the VPN: {error}");
                    }
                }
                "stop" => {
                    if let Err(error) = post_vpn(&api_host, api_port, false) {
                        eprintln!("oxidetunnel-app: could not stop the VPN: {error}");
                    }
                }
                "update" => spawn_update_check(update_tx.clone(), true),
                "quit" => {
                    stop_owned_engine(&mut child);
                    *control_flow = ControlFlow::Exit;
                }
                _ => {}
            }
        }

        while let Ok(tray_event) = TrayIconEvent::receiver().try_recv() {
            match tray_event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => show_window(&window),
                _ => {}
            }
        }

        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            // Hide to the tray instead of quitting, so the taskbar button stays.
            let _ = window.set_visible(false);
        }
    });
}

fn show_window(window: &Window) {
    let _ = window.set_minimized(false);
    let _ = window.set_visible(true);
    let _ = window.set_focus();
}

fn stop_owned_engine(child: &mut Option<Child>) {
    if let Some(child) = child.as_mut() {
        let _ = child.kill();
        let _ = child.wait();
    }
    *child = None;
}

// --- updates (engine --check-update / --update talk to GitHub Releases) -----

enum UpdateMsg {
    Checked { manual: bool, available: bool, message: String },
    Failed { manual: bool, message: String },
    Updated(Result<String, String>),
}

/// Runs `oxidetunnel.exe --check-update` and reports the result.
fn spawn_update_check(sender: Sender<UpdateMsg>, manual: bool) {
    thread::spawn(move || {
        let Some(engine) = engine_path() else {
            let _ = sender.send(UpdateMsg::Failed {
                manual,
                message: "oxidetunnel.exe was not found next to the app".to_string(),
            });
            return;
        };
        let mut command = Command::new(&engine);
        command.arg("--check-update").stdin(Stdio::null());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        match command.output() {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                match output.status.code() {
                    Some(10) => {
                        let _ = sender.send(UpdateMsg::Checked { manual, available: true, message: stdout });
                    }
                    Some(0) => {
                        let _ = sender.send(UpdateMsg::Checked { manual, available: false, message: stdout });
                    }
                    code => {
                        let message = if !stderr.is_empty() {
                            stderr
                        } else if !stdout.is_empty() {
                            stdout
                        } else {
                            format!("--check-update exited with {code:?}")
                        };
                        let _ = sender.send(UpdateMsg::Failed { manual, message });
                    }
                }
            }
            Err(error) => {
                let _ = sender.send(UpdateMsg::Failed {
                    manual,
                    message: format!("could not run --check-update: {error}"),
                });
            }
        }
    });
}

/// Runs `oxidetunnel.exe --update` (downloads, verifies, installs) and reports.
fn spawn_update_run(sender: Sender<UpdateMsg>) {
    thread::spawn(move || {
        let Some(engine) = engine_path() else {
            let _ = sender.send(UpdateMsg::Updated(Err(
                "oxidetunnel.exe was not found next to the app".to_string(),
            )));
            return;
        };
        let mut command = Command::new(&engine);
        command.arg("--update").stdin(Stdio::null());
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        match command.output() {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                if output.status.success() {
                    let _ = sender.send(UpdateMsg::Updated(Ok(stdout)));
                } else {
                    let message = if !stderr.is_empty() {
                        stderr
                    } else if !stdout.is_empty() {
                        stdout
                    } else {
                        format!("--update exited with {}", output.status)
                    };
                    let _ = sender.send(UpdateMsg::Updated(Err(message)));
                }
            }
            Err(error) => {
                let _ = sender.send(UpdateMsg::Updated(Err(format!("could not run --update: {error}"))));
            }
        }
    });
}

/// Native message box; returns true when the user pressed Yes.
fn message_box(text: &str, title: &str, yes_no: bool) -> bool {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn MessageBoxW(
                hwnd: *mut core::ffi::c_void,
                text: *const u16,
                caption: *const u16,
                utype: u32,
            ) -> i32;
        }
        let text_w: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        // MB_YESNO (0x04) / MB_OK (0x00) + MB_ICONINFORMATION (0x40)
        let flags = if yes_no { 0x44 } else { 0x40 };
        let result = unsafe { MessageBoxW(std::ptr::null_mut(), text_w.as_ptr(), title_w.as_ptr(), flags) };
        result == 6 // IDYES
    }
    #[cfg(not(windows))]
    {
        let _ = (text, title, yes_no);
        false
    }
}

// --- engine control from the tray (talks to the local dashboard API) --------

fn post_vpn(host: &str, port: u16, enable: bool) -> Result<(), String> {
    let path = if enable { "/api/vpn/on" } else { "/api/vpn/off" };
    let response = http_request(host, port, "POST", path)?;
    let status_line = response.lines().next().unwrap_or_default();
    if status_line.contains(" 200 ") {
        Ok(())
    } else {
        Err(status_line.to_string())
    }
}

fn http_request(host: &str, port: u16, method: &str, path: &str) -> Result<String, String> {
    let address = resolve_address(host, port)?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(800))
        .map_err(|error| format!("cannot reach the local engine on {host}:{port}: {error}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nX-OxideTunnel: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("cannot send the request: {error}"))?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&chunk[..read]);
                if response.len() > 64 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

fn build_tray_icon() -> tray_icon::Icon {
    // 32x32 RGBA pixels rendered from the OxideTunnel logo by
    // packaging/windows/make-icon.ps1.
    const SIZE: u32 = 32;
    let rgba = include_bytes!("../../assets/tray-32.rgba");
    tray_icon::Icon::from_rgba(rgba.to_vec(), SIZE, SIZE).expect("tray icon is valid")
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

fn resolve_address(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve {host}: {error}"))?
        .next()
        .ok_or_else(|| format!("cannot resolve {host}"))
}

fn engine_ready(host: &str, port: u16) -> bool {
    let Ok(address) = resolve_address(host, port) else {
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
    const LOGO_B64: &str = include_str!("../../assets/logo-64.b64");
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="1;url={target}"><title>OxideTunnel</title>
<style>body{{margin:0;height:100vh;display:grid;place-items:center;background:#0a0a0a;color:#e8e8e8;font:13px "Cascadia Mono",Consolas,monospace}}
.box{{text-align:center}}.logo{{width:56px;height:56px;margin:0 auto 16px;border-radius:4px;display:block}}
p{{color:#747474;font-size:12px}}</style></head>
<body><div class="box"><img class="logo" src="data:image/png;base64,{logo}" alt=""><div>starting oxidetunnel...</div><p>connecting to the local dashboard</p></div></body></html>"#,
        logo = LOGO_B64.trim()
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
