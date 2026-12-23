//! Self-update from GitHub Releases.
//!
//! - `check()` asks the GitHub API for the latest release and compares its tag
//!   with this binary's version.
//! - `perform()` downloads that release's installer (Windows `.exe`, Ubuntu/Debian
//!   `.deb`, or the signed source tarball for server installs), verifies its
//!   Ed25519 signature with the key compiled into this binary, verifies its
//!   SHA-256 against the digest published by GitHub, and applies it.
//!
//! Only std processes + curl are used so it works from both the engine and the
//! Windows tray app without extra dependencies.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const API_LATEST: &str = "https://api.github.com/repos/sosaramosalexis/oxidetunnel/releases/latest";
/// Ed25519 public key for release assets; the matching private key is kept
/// outside the repository and only used by `oxidetunnel-sign` at release time.
pub const RELEASE_PUBLIC_KEY_HEX: &str =
    "8e67b2570713060a0ca4ed68e2c1ce042eeb9cfc7764a95989e048154c32acdc";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    /// Normalized version without the leading `v` (e.g. "0.2.2").
    pub version_text: String,
    pub version: (u64, u64, u64),
    pub installer_url: Option<String>,
    pub installer_name: Option<String>,
    pub installer_digest: Option<String>,
    pub installer_sig_url: Option<String>,
    pub deb_url: Option<String>,
    pub deb_name: Option<String>,
    pub deb_digest: Option<String>,
    pub deb_sig_url: Option<String>,
    /// Custom release asset `oxidetunnel-src-<version>.tar.gz` used by the
    /// server installer; GitHub's auto-generated tag archive is not accepted
    /// because it has no signature asset.
    pub source_url: Option<String>,
    pub source_name: Option<String>,
    pub source_digest: Option<String>,
    pub source_sig_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub available: bool,
    pub message: String,
    pub release: Release,
}

/// Parses "v0.2.2" or "0.2.2" (ignoring any "-pre" suffix) into (major, minor, patch).
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let trimmed = text.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split('-').next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parses the JSON of the GitHub "latest release" API response.
pub fn parse_release(json: &str) -> Result<Release, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|error| format!("GitHub returned invalid JSON: {error}"))?;
    let tag = value["tag_name"]
        .as_str()
        .ok_or_else(|| "release has no tag_name".to_string())?
        .to_string();
    let version_text = tag.trim_start_matches(['v', 'V']).to_string();
    let version = parse_version(&tag).ok_or_else(|| format!("cannot parse release tag '{tag}'"))?;

    let arch = if cfg!(target_arch = "x86_64") {
        "amd64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        ""
    };
    let expected_installer = format!("oxidetunnel-setup-{version_text}.exe");
    let mut installer_url = None;
    let mut installer_name = None;
    let mut installer_digest = None;
    let mut installer_sig_url = None;
    let mut deb_url = None;
    let mut deb_name = None;
    let mut deb_digest = None;
    let mut deb_sig_url = None;
    let mut source_url = None;
    let mut source_name = None;
    let mut source_digest = None;
    let mut source_sig_url = None;
    let assets: &[serde_json::Value] = value["assets"].as_array().map(Vec::as_slice).unwrap_or(&[]);

    // Prefer the exact installer for this release; fall back to any setup exe.
    let chosen = find_asset(assets, &expected_installer).or_else(|| {
        assets.iter().find(|asset| {
            asset["name"]
                .as_str()
                .is_some_and(|name| name.starts_with("oxidetunnel-setup-") && name.ends_with(".exe"))
        })
    });
    if let Some(asset) = chosen {
        installer_url = asset_url(asset);
        installer_name = asset_name(asset);
        installer_digest = asset_digest(asset);
        installer_sig_url = installer_name.as_deref().and_then(|name| find_sig_url(assets, name));
    }

    let expected_deb = format!("oxidetunnel_{version_text}_{arch}.deb");
    let chosen_deb = assets.iter().find(|asset| {
        asset["name"].as_str().is_some_and(|name| {
            name == expected_deb || (name.starts_with("oxidetunnel_") && name.ends_with(".deb"))
        })
    });
    if let Some(asset) = chosen_deb {
        deb_url = asset_url(asset);
        deb_name = asset_name(asset);
        deb_digest = asset_digest(asset);
        deb_sig_url = deb_name.as_deref().and_then(|name| find_sig_url(assets, name));
    }

    let expected_source = format!("oxidetunnel-src-{version_text}.tar.gz");
    if let Some(asset) = find_asset(assets, &expected_source) {
        source_url = asset_url(asset);
        source_name = asset_name(asset);
        source_digest = asset_digest(asset);
        source_sig_url = source_name.as_deref().and_then(|name| find_sig_url(assets, name));
    }

    Ok(Release {
        tag,
        version_text,
        version,
        installer_url,
        installer_name,
        installer_digest,
        installer_sig_url,
        deb_url,
        deb_name,
        deb_digest,
        deb_sig_url,
        source_url,
        source_name,
        source_digest,
        source_sig_url,
    })
}

fn find_asset<'a>(assets: &'a [serde_json::Value], name: &str) -> Option<&'a serde_json::Value> {
    assets.iter().find(|asset| asset["name"].as_str() == Some(name))
}

fn asset_name(asset: &serde_json::Value) -> Option<String> {
    asset["name"].as_str().map(str::to_string)
}

fn asset_url(asset: &serde_json::Value) -> Option<String> {
    asset["browser_download_url"].as_str().map(str::to_string)
}

fn asset_digest(asset: &serde_json::Value) -> Option<String> {
    asset["digest"]
        .as_str()
        .filter(|digest| !digest.is_empty())
        .map(str::to_string)
}

fn find_sig_url(assets: &[serde_json::Value], asset_name: &str) -> Option<String> {
    let sig_name = format!("{asset_name}.sig");
    find_asset(assets, &sig_name).and_then(asset_url)
}

/// Verifies an Ed25519 signature (base64) over exact bytes against a hex public key.
pub fn verify_signature_bytes(
    data: &[u8],
    signature_base64: &str,
    public_key_hex: &str,
) -> Result<(), String> {
    use base64::Engine as _;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(signature_base64.trim())
        .map_err(|error| format!("release signature is not valid base64: {error}"))?;
    let public_key = hex::decode(public_key_hex.trim())
        .map_err(|error| format!("release public key is not valid hex: {error}"))?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public_key)
        .verify(data, &signature)
        .map_err(|_| "release signature verification failed".to_string())
}

/// Verifies a downloaded file against its detached `<file>.sig` asset.
pub fn verify_release_signature(file: &Path, sig_path: &Path) -> Result<(), String> {
    let data = fs::read(file).map_err(|error| format!("cannot read {}: {error}", file.display()))?;
    let sig_text = fs::read_to_string(sig_path)
        .map_err(|error| format!("cannot read {}: {error}", sig_path.display()))?;
    verify_signature_bytes(&data, &sig_text, RELEASE_PUBLIC_KEY_HEX)
        .map_err(|error| format!("{error} for {}; update cancelled", file.display()))
}

/// Downloads a release asset and its detached signature, refusing to return
/// success unless the signature verifies. The signature stays alongside the
/// file for diagnostics only when verification fails; successful downloads
/// remove it.
fn download_release_asset(url: &str, sig_url: Option<&str>, dest: &Path) -> Result<(), String> {
    let _ = fs::remove_file(dest);
    let dest_text = dest.to_string_lossy().to_string();
    run_curl(&[
        "-fsSL",
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        "--max-time",
        "600",
        "-o",
        &dest_text,
        url,
    ])?;

    let Some(sig_url) = sig_url else {
        let _ = fs::remove_file(dest);
        return Err(format!(
            "release asset {} has no Ed25519 signature (.sig); update cancelled",
            dest.display()
        ));
    };
    let mut sig_os = dest.as_os_str().to_os_string();
    sig_os.push(".sig");
    let sig_path = PathBuf::from(sig_os);
    let sig_text = sig_path.to_string_lossy().to_string();
    if let Err(error) = run_curl(&[
        "-fsSL",
        "--retry",
        "2",
        "--connect-timeout",
        "15",
        "--max-time",
        "60",
        "-o",
        &sig_text,
        sig_url,
    ]) {
        let _ = fs::remove_file(dest);
        let _ = fs::remove_file(&sig_path);
        return Err(format!("could not download the release signature: {error}"));
    }
    if let Err(error) = verify_release_signature(dest, &sig_path) {
        let _ = fs::remove_file(dest);
        let _ = fs::remove_file(&sig_path);
        return Err(error);
    }
    let _ = fs::remove_file(&sig_path);
    Ok(())
}

fn run_curl(args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("curl")
        .args(args)
        .output()
        .map_err(|error| format!("could not run curl: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("curl failed ({}): {}", output.status, stderr.trim()));
    }
    Ok(output.stdout)
}

/// Fetches the latest release from the GitHub API.
pub fn fetch_latest() -> Result<Release, String> {
    let body = run_curl(&[
        "-fsSL",
        "--connect-timeout",
        "10",
        "--max-time",
        "25",
        "-H",
        "User-Agent: OxideTunnel-Updater",
        "-H",
        "Accept: application/vnd.github+json",
        API_LATEST,
    ])?;
    parse_release(&String::from_utf8_lossy(&body))
}

/// Compares the latest GitHub release with this binary's version.
pub fn check() -> Result<Check, String> {
    let current_text = env!("CARGO_PKG_VERSION").to_string();
    let current = parse_version(&current_text).ok_or("invalid built-in version")?;
    let release = fetch_latest()?;
    let available = release.version > current;
    let message = if available {
        format!(
            "Update available: {current_text} -> {} (tag {})",
            release.version_text, release.tag
        )
    } else {
        format!("OxideTunnel {current_text} is up to date (latest release: {}).", release.tag)
    };
    Ok(Check {
        available,
        message,
        release,
    })
}

/// Downloads the latest release and applies it.
pub fn perform() -> Result<String, String> {
    let found = check()?;
    if !found.available {
        return Ok(found.message);
    }
    if cfg!(windows) {
        update_windows(&found.release)
    } else {
        update_unix(&found.release)
    }
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = fs::File::open(path).map_err(|error| format!("cannot open {}: {error}", path.display()))?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Ok(hex::encode(hasher.finalize()))
}

fn updates_dir() -> PathBuf {
    if cfg!(windows) {
        env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir)
            .join("oxidetunnel")
            .join("updates")
    } else {
        env::temp_dir().join("oxidetunnel-updates")
    }
}

fn update_windows(release: &Release) -> Result<String, String> {
    let url = release
        .installer_url
        .as_deref()
        .ok_or_else(|| format!("release {} has no Windows installer asset", release.tag))?;
    let name = release
        .installer_name
        .clone()
        .unwrap_or_else(|| format!("oxidetunnel-setup-{}.exe", release.version_text));
    let dir = updates_dir();
    fs::create_dir_all(&dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let installer = dir.join(&name);
    download_release_asset(url, release.installer_sig_url.as_deref(), &installer)?;

    if let Some(expected) = release.installer_digest.as_deref() {
        let expected = expected.trim_start_matches("sha256:").to_ascii_lowercase();
        let actual = sha256_file(&installer)?;
        if actual != expected {
            let _ = fs::remove_file(&installer);
            return Err(format!(
                "downloaded installer failed its SHA-256 check (expected {expected}, got {actual}); update cancelled"
            ));
        }
    }

    // Let PowerShell wait for the installer, then reopen the app. Running it
    // detached means this process (or the app that called us) can exit first,
    // so the installer can replace the executables without file locks.
    let app = env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("oxidetunnel-app.exe")))
        .filter(|path| path.is_file());
    let ps_quote = |value: &str| value.replace('\'', "''");
    // Close the running tray app first so the installer can replace its
    // executable without a file lock, then install silently. Wait until the
    // task-restarted engine answers on the local dashboard before reopening
    // the app, so the app attaches to the background service instead of
    // starting a competing engine of its own.
    let mut script = format!(
        "Get-Process -Name 'oxidetunnel-app' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 700; Start-Process -FilePath '{}' -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/TASKS=\"autostart\"' -Wait; for ($i = 0; $i -lt 60; $i++) {{ try {{ Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8787/api/status' -TimeoutSec 2 | Out-Null; break }} catch {{ Start-Sleep -Milliseconds 500 }} }}",
        ps_quote(&installer.to_string_lossy())
    );
    if let Some(app) = &app {
        script.push_str(&format!(
            "; Start-Process -FilePath '{}'",
            ps_quote(&app.to_string_lossy())
        ));
    }
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|unit| unit.to_le_bytes()).collect();
    {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&utf16);
        Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &encoded,
            ])
            .spawn()
            .map_err(|error| format!("could not start the installer helper: {error}"))?;
    }

    Ok(format!(
        "Installing OxideTunnel {}: the installer is running in the background and the app will reopen.",
        release.version_text
    ))
}

fn update_unix(release: &Release) -> Result<String, String> {
    // Both the .deb and the systemd installer write to /usr, so they need root.
    let uid = Command::new("id").arg("-u").output().ok();
    if let Some(uid) = uid {
        if uid.status.success() && String::from_utf8_lossy(&uid.stdout).trim() != "0" {
            return Err("updating needs root: run `sudo oxidetunnel --update`".to_string());
        }
    }
    // A server install has /etc/oxidetunnel/oxidetunnel.env and the system
    // unit; keep updating it through the server installer so /usr/local/bin
    // and the service stay in sync. A desktop .deb install updates via .deb.
    let server_install = Path::new("/etc/oxidetunnel/oxidetunnel.env").is_file()
        || Path::new("/etc/systemd/system/oxidetunnel.service").is_file();
    if !server_install {
        if let (Some(url), Some(name)) = (release.deb_url.as_deref(), release.deb_name.as_deref()) {
            return update_deb(release, url, name);
        }
    }
    let url = release
        .source_url
        .as_deref()
        .ok_or_else(|| format!("release {} has no source archive", release.tag))?;
    let dir = updates_dir().join(format!("src-{}", release.version_text));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let archive = dir.join(
        release
            .source_name
            .as_deref()
            .unwrap_or("oxidetunnel-src.tar.gz"),
    );
    download_release_asset(url, release.source_sig_url.as_deref(), &archive)?;
    if let Some(expected) = release.source_digest.as_deref() {
        let expected = expected.trim_start_matches("sha256:").to_ascii_lowercase();
        let actual = sha256_file(&archive)?;
        if actual != expected {
            let _ = fs::remove_file(&archive);
            let _ = fs::remove_dir_all(&dir);
            return Err(format!(
                "downloaded source archive failed its SHA-256 check (expected {expected}, got {actual}); update cancelled"
            ));
        }
    }
    let archive_text = archive.to_string_lossy().to_string();

    let tar_status = Command::new("tar")
        .args(["-xzf", &archive_text, "-C", &dir.to_string_lossy()])
        .status()
        .map_err(|error| format!("could not run tar: {error}"))?;
    if !tar_status.success() {
        return Err("could not extract the release source archive".to_string());
    }

    let source_root = fs::read_dir(&dir)
        .map_err(|error| format!("cannot read {}: {error}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .find(|path| path.join("packaging/ubuntu/install.sh").is_file())
        .ok_or_else(|| "release archive does not contain packaging/ubuntu/install.sh".to_string())?;
    let installer = source_root.join("packaging/ubuntu/install.sh");

    // Inherit stdio so the installer's progress and summary are shown.
    let status = Command::new("bash")
        .arg(&installer)
        .status()
        .map_err(|error| format!("could not run the installer: {error}"))?;
    let _ = fs::remove_dir_all(&dir);
    if !status.success() {
        return Err(format!(
            "the installer exited with {} - the service was not updated",
            status
        ));
    }
    Ok(format!(
        "OxideTunnel {} installed. The service was restarted; open the dashboard to see the new version.",
        release.version_text
    ))
}

fn update_deb(release: &Release, url: &str, name: &str) -> Result<String, String> {
    let dir = updates_dir().join(format!("deb-{}", release.version_text));
    fs::create_dir_all(&dir).map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    let deb = dir.join(name);
    let deb_text = deb.to_string_lossy().to_string();
    download_release_asset(url, release.deb_sig_url.as_deref(), &deb)?;

    if let Some(expected) = release.deb_digest.as_deref() {
        let expected = expected.trim_start_matches("sha256:").to_ascii_lowercase();
        let actual = sha256_file(&deb)?;
        if actual != expected {
            let _ = fs::remove_file(&deb);
            return Err(format!(
                "downloaded .deb failed its SHA-256 check (expected {expected}, got {actual}); update cancelled"
            ));
        }
    }

    let status = Command::new("apt")
        .args(["install", "-y", "--reinstall", &deb_text])
        .status()
        .map_err(|error| format!("could not run apt install: {error}"))?;
    let _ = fs::remove_dir_all(&dir);
    if !status.success() {
        return Err(format!("apt install exited with {status}; update cancelled"));
    }
    Ok(format!(
        "OxideTunnel {} installed from {name}. If running as a server, restart with `sudo systemctl restart oxidetunnel`; otherwise restart the user service or reopen the dashboard.",
        release.version_text
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version("v0.2.2"), Some((0, 2, 2)));
        assert_eq!(parse_version("0.2.2"), Some((0, 2, 2)));
        assert_eq!(parse_version("v1.0.0-rc.1"), Some((1, 0, 0)));
        assert_eq!(parse_version("v0.10"), Some((0, 10, 0)));
        assert_eq!(parse_version("garbage"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
    }

    #[test]
    fn sha256_matches_known_vector() {
        let path = env::temp_dir().join(format!("oxidetunnel-sha-test-{}.txt", std::process::id()));
        fs::write(&path, b"abc").unwrap();
        let digest = sha256_file(&path).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn parses_github_release_json() {
        let json = r#"{
            "tag_name": "v0.2.3",
            "assets": [
                { "name": "oxidetunnel-setup-0.2.3.exe",
                  "browser_download_url": "https://github.com/x/y/releases/download/v0.2.3/oxidetunnel-setup-0.2.3.exe",
                  "digest": "sha256:abc123" },
                { "name": "oxidetunnel-setup-0.2.3.exe.sig",
                  "browser_download_url": "https://github.com/x/y/releases/download/v0.2.3/oxidetunnel-setup-0.2.3.exe.sig" },
                { "name": "oxidetunnel_0.2.3_amd64.deb",
                  "browser_download_url": "https://github.com/x/y/releases/download/v0.2.3/oxidetunnel_0.2.3_amd64.deb",
                  "digest": "sha256:def456" },
                { "name": "oxidetunnel_0.2.3_amd64.deb.sig",
                  "browser_download_url": "https://github.com/x/y/releases/download/v0.2.3/oxidetunnel_0.2.3_amd64.deb.sig" },
                { "name": "oxidetunnel-src-0.2.3.tar.gz",
                  "browser_download_url": "https://github.com/x/y/releases/download/v0.2.3/oxidetunnel-src-0.2.3.tar.gz",
                  "digest": "sha256:src789" },
                { "name": "oxidetunnel-src-0.2.3.tar.gz.sig",
                  "browser_download_url": "https://github.com/x/y/releases/download/v0.2.3/oxidetunnel-src-0.2.3.tar.gz.sig" }
            ]
        }"#;
        let release = parse_release(json).unwrap();
        assert_eq!(release.tag, "v0.2.3");
        assert_eq!(release.version_text, "0.2.3");
        assert_eq!(release.version, (0, 2, 3));
        assert_eq!(release.installer_name.as_deref(), Some("oxidetunnel-setup-0.2.3.exe"));
        assert_eq!(release.installer_digest.as_deref(), Some("sha256:abc123"));
        assert!(release.installer_url.unwrap().ends_with("oxidetunnel-setup-0.2.3.exe"));
        assert!(release.installer_sig_url.unwrap().ends_with("oxidetunnel-setup-0.2.3.exe.sig"));
        assert_eq!(release.deb_name.as_deref(), Some("oxidetunnel_0.2.3_amd64.deb"));
        assert_eq!(release.deb_digest.as_deref(), Some("sha256:def456"));
        assert!(release.deb_url.unwrap().ends_with("oxidetunnel_0.2.3_amd64.deb"));
        assert!(release.deb_sig_url.unwrap().ends_with("oxidetunnel_0.2.3_amd64.deb.sig"));
        assert_eq!(release.source_name.as_deref(), Some("oxidetunnel-src-0.2.3.tar.gz"));
        assert_eq!(release.source_digest.as_deref(), Some("sha256:src789"));
        assert!(release.source_url.unwrap().ends_with("oxidetunnel-src-0.2.3.tar.gz"));
        assert!(release.source_sig_url.unwrap().ends_with("oxidetunnel-src-0.2.3.tar.gz.sig"));
    }

    #[test]
    fn release_without_installer_is_parsed_but_has_no_asset() {
        let release = parse_release(r#"{"tag_name":"v0.2.3","assets":[]}"#).unwrap();
        assert!(release.installer_url.is_none());
        assert!(release.installer_digest.is_none());
        assert!(release.installer_sig_url.is_none());
        assert!(release.deb_url.is_none());
        assert!(release.deb_digest.is_none());
        assert!(release.deb_sig_url.is_none());
        assert!(release.source_url.is_none());
        assert!(release.source_sig_url.is_none());
    }

    #[test]
    fn verifies_ed25519_release_signatures() {
        use base64::Engine as _;
        use ring::signature::{Ed25519KeyPair, KeyPair as _};

        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public_key_hex = hex::encode(key_pair.public_key().as_ref());
        let payload = b"oxidetunnel release payload";
        let signature =
            base64::engine::general_purpose::STANDARD.encode(key_pair.sign(payload).as_ref());

        assert!(verify_signature_bytes(payload, &signature, &public_key_hex).is_ok());
        assert!(verify_signature_bytes(b"tampered payload", &signature, &public_key_hex).is_err());
        assert!(verify_signature_bytes(payload, "not base64", &public_key_hex).is_err());
    }
}
