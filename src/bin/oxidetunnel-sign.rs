//! Release signing helper for OxideTunnel.
//!
//! The updater verifies Ed25519 signatures over the exact release asset bytes
//! with the public key compiled into `src/update.rs`. Keep the private key
//! outside the repository (mode 0600 on Unix) and never upload it.
//!
//! Usage:
//!   oxidetunnel-sign keygen <private-key-file>
//!   oxidetunnel-sign sign <private-key-file> <file>...
//!   oxidetunnel-sign verify <public-key-hex> <file> [sig-file]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oxidetunnel-sign: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let path = args.get(1).ok_or("usage: oxidetunnel-sign keygen <private-key-file>")?;
            keygen(Path::new(path))
        }
        Some("sign") => {
            if args.len() < 3 {
                return Err("usage: oxidetunnel-sign sign <private-key-file> <file>...".into());
            }
            sign(Path::new(&args[1]), &args[2..])
        }
        Some("verify") => {
            if args.len() < 3 || args.len() > 4 {
                return Err("usage: oxidetunnel-sign verify <public-key-hex> <file> [sig-file]".into());
            }
            let signature = args.get(3).map(PathBuf::from);
            verify(&args[1], &args[2], signature.as_deref())
        }
        Some("-h") | Some("--help") | None => {
            println!("{}", env!("CARGO_PKG_DESCRIPTION"));
            println!("Usage:");
            println!("  oxidetunnel-sign keygen <private-key-file>");
            println!("  oxidetunnel-sign sign <private-key-file> <file>...");
            println!("  oxidetunnel-sign verify <public-key-hex> <file> [sig-file]");
            Ok(())
        }
        Some(other) => Err(format!("unknown command '{other}' (try --help)")),
    }
}

fn keygen(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "{} already exists; refusing to overwrite the signing key",
            path.display()
        ));
    }
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|error| format!("cannot generate the Ed25519 key: {error}"))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|error| format!("cannot load the generated key: {error}"))?;
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    fs::write(path, pkcs8.as_ref()).map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("cannot set permissions on {}: {error}", path.display()))?;
    }
    println!("{}", hex::encode(key_pair.public_key().as_ref()));
    Ok(())
}

fn sign(key_path: &Path, files: &[String]) -> Result<(), String> {
    let key = fs::read(key_path).map_err(|error| format!("cannot read {}: {error}", key_path.display()))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(&key)
        .map_err(|error| format!("invalid private key {}: {error}", key_path.display()))?;
    for file in files {
        let path = Path::new(file);
        let data = fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let signature = key_pair.sign(&data);
        let encoded = base64::engine::general_purpose::STANDARD.encode(signature.as_ref());
        let mut sig_path = path.as_os_str().to_os_string();
        sig_path.push(".sig");
        let sig_path = PathBuf::from(sig_path);
        fs::write(&sig_path, format!("{encoded}\n"))
            .map_err(|error| format!("cannot write {}: {error}", sig_path.display()))?;
        println!("signed {}", path.display());
    }
    Ok(())
}

fn verify(public_key_hex: &str, file: &str, sig_path: Option<&Path>) -> Result<(), String> {
    let public_key = hex::decode(public_key_hex.trim())
        .map_err(|error| format!("invalid public key hex: {error}"))?;
    let path = Path::new(file);
    let data = fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let default_sig;
    let sig_path = match sig_path {
        Some(path) => path,
        None => {
            let mut value = path.as_os_str().to_os_string();
            value.push(".sig");
            default_sig = PathBuf::from(value);
            &default_sig
        }
    };
    let encoded = fs::read_to_string(sig_path)
        .map_err(|error| format!("cannot read {}: {error}", sig_path.display()))?;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|error| format!("invalid signature file {}: {error}", sig_path.display()))?;
    UnparsedPublicKey::new(&ED25519, &public_key)
        .verify(&data, &signature)
        .map_err(|_| format!("signature verification failed for {}", path.display()))?;
    println!("verified {}", path.display());
    Ok(())
}
