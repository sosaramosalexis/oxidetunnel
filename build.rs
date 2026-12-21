//! Embeds the app icon and version information into the Windows executables.

fn main() {
    println!("cargo:rerun-if-changed=assets/oxidetunnel.ico");
    #[cfg(target_os = "windows")]
    embed_windows_resources();
}

#[cfg(target_os = "windows")]
fn embed_windows_resources() {
    let mut resource = winresource::WindowsResource::new();
    resource.set_icon("assets/oxidetunnel.ico");
    resource.set("ProductName", "OxideTunnel");
    resource.set("FileDescription", "OxideTunnel - OpenTunnel exit proxy");
    resource.set("CompanyName", "OxideTunnel contributors");
    resource.set("LegalCopyright", "MIT License");

    // rc.exe is not always on PATH; point winresource at the newest Windows SDK
    // toolkit directory when that is the case.
    if !on_path("rc.exe") {
        if let Some(toolkit) = find_windows_kit_bin() {
            resource.set_toolkit_path(&toolkit.to_string_lossy());
        }
    }
    resource
        .compile()
        .expect("failed to compile Windows resources (is the Windows SDK installed?)");
}

#[cfg(target_os = "windows")]
fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(program).is_file()))
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn find_windows_kit_bin() -> Option<std::path::PathBuf> {
    let kits = std::path::Path::new("C:/Program Files (x86)/Windows Kits/10/bin");
    let mut candidates: Vec<std::path::PathBuf> = std::fs::read_dir(kits)
        .ok()?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .map(|version| version.join("x64"))
        .filter(|dir| dir.join("rc.exe").is_file())
        .collect();
    candidates.sort();
    candidates.pop()
}
