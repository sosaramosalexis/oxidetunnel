//! Lists devices recently seen on the local network by reading the computer's
//! ARP / neighbor table (`arp -a` on Windows and macOS, `ip neigh show` on
//! Linux). Read-only: it sends no packets and does no scanning.

use std::net::IpAddr;
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    /// Neighbor state as reported by the OS ("reachable", "stale", "dynamic", ...).
    pub state: String,
    /// Interface name when the OS reports one (Linux/macOS), otherwise empty.
    pub interface: String,
}

/// Reads the neighbor table using the platform's command. Returns an empty
/// list when the command is unavailable or fails.
pub fn list() -> Vec<LanDevice> {
    #[cfg(target_os = "windows")]
    let output = Command::new("arp").arg("-a").output();
    #[cfg(target_os = "linux")]
    let output = Command::new("ip")
        .args(["neigh", "show"])
        .output()
        .or_else(|_| Command::new("arp").arg("-an").output());
    #[cfg(target_os = "macos")]
    let output = Command::new("arp").arg("-an").output();
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    let output: std::io::Result<std::process::Output> =
        Err(std::io::Error::other("unsupported platform"));

    match output {
        Ok(output) => parse(&String::from_utf8_lossy(&output.stdout)),
        Err(_) => Vec::new(),
    }
}

/// Parses Windows `arp -a`, Linux `ip neigh show` / `arp -an`, and macOS
/// `arp -an` output. Lines from any of the formats are accepted.
pub fn parse(text: &str) -> Vec<LanDevice> {
    let mut devices: Vec<LanDevice> = Vec::new();
    for line in text.lines() {
        if let Some(device) = parse_line(line) {
            if !devices.iter().any(|existing| existing.ip == device.ip) {
                devices.push(device);
            }
        }
    }
    devices.sort_by_key(|device| device.ip.parse::<IpAddr>().ok());
    devices
}

fn parse_line(line: &str) -> Option<LanDevice> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }

    // Linux: "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
    if let (Some(dev_index), Some(lladdr_index)) = (
        tokens.iter().position(|token| *token == "dev"),
        tokens.iter().position(|token| *token == "lladdr"),
    ) {
        let ip = *tokens.first()?;
        let interface = tokens.get(dev_index + 1).copied().unwrap_or_default();
        let mac = tokens.get(lladdr_index + 1)?;
        let state = tokens.get(lladdr_index + 2).copied().unwrap_or_default();
        return make(ip, mac, interface, state);
    }

    // macOS: "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]"
    if let Some(at_index) = tokens.iter().position(|token| *token == "at") {
        let ip_token = tokens
            .iter()
            .find(|token| token.starts_with('(') && token.ends_with(')'))?;
        let mac = tokens.get(at_index + 1)?;
        let interface = tokens
            .iter()
            .position(|token| *token == "on")
            .and_then(|index| tokens.get(index + 1))
            .copied()
            .unwrap_or_default();
        return make(ip_token, mac, interface, "");
    }

    // Windows: "192.168.1.1          00-11-22-33-44-55     dynamic"
    if tokens.len() >= 2 && tokens[0].parse::<IpAddr>().is_ok() {
        let state = tokens.get(2).copied().unwrap_or_default();
        return make(tokens[0], tokens[1], "", state);
    }

    None
}

fn make(ip_token: &str, mac_token: &str, interface: &str, state: &str) -> Option<LanDevice> {
    let ip_text = ip_token.trim_matches(|c| c == '(' || c == ')');
    let ip: IpAddr = ip_text.parse().ok()?;
    // Skip loopback, unspecified, multicast, and IPv6 link-local entries.
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    if let IpAddr::V6(v6) = ip {
        if (v6.segments()[0] & 0xffc0) == 0xfe80 {
            return None;
        }
    }
    let mac = normalize_mac(mac_token)?;
    if !is_unicast_mac(&mac) {
        return None;
    }
    let state = if state.is_empty() {
        "dynamic".to_string()
    } else {
        state.to_ascii_lowercase()
    };
    Some(LanDevice {
        ip: ip.to_string(),
        mac,
        state,
        interface: interface.to_string(),
    })
}

/// Normalizes `50-c7-bf-11-22-33`, `50:c7:bf:11:22:33`, and macOS-style
/// `0:11:32:aa:bb:cc` (single-digit octets) to six lower-case two-digit octets.
fn normalize_mac(raw: &str) -> Option<String> {
    let parts: Vec<String> = raw
        .replace('-', ":")
        .to_ascii_lowercase()
        .split(':')
        .map(|part| {
            if part.len() == 1 && part.chars().all(|c| c.is_ascii_hexdigit()) {
                format!("0{part}")
            } else {
                part.to_string()
            }
        })
        .collect();
    if parts.len() != 6
        || !parts
            .iter()
            .all(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(parts.join(":"))
}

/// Six hex octets, not all-zero, and not multicast/broadcast (LSB of the first octet clear).
fn is_unicast_mac(mac: &str) -> bool {
    let octets: Vec<&str> = mac.split(':').collect();
    if octets.len() != 6
        || !octets
            .iter()
            .all(|octet| octet.len() == 2 && octet.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return false;
    }
    if mac == "00:00:00:00:00:00" {
        return false;
    }
    let first = u8::from_str_radix(octets[0], 16).unwrap_or(1);
    first & 1 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_arp_output() {
        let text = "\
Interface: 192.168.1.20 --- 0x8
  Internet Address      Physical Address      Type
  192.168.1.1           50-c7-bf-11-22-33     dynamic
  192.168.1.50          00-11-32-aa-bb-cc     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  192.168.1.77          00-00-00-00-00-00     static
";
        let devices = parse(text);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].ip, "192.168.1.1");
        assert_eq!(devices[0].mac, "50:c7:bf:11:22:33");
        assert_eq!(devices[0].state, "dynamic");
        assert_eq!(devices[1].ip, "192.168.1.50");
        assert_eq!(devices[1].mac, "00:11:32:aa:bb:cc");
    }

    #[test]
    fn parses_linux_ip_neigh_output() {
        let text = "\
192.168.1.1 dev eth0 lladdr 50:c7:bf:11:22:33 REACHABLE
192.168.1.50 dev eth0 lladdr 00:11:32:aa:bb:cc STALE
192.168.1.99 dev eth0  FAILED
fe80::1 dev eth0 lladdr 50:c7:bf:11:22:33 router REACHABLE
";
        let devices = parse(text);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].ip, "192.168.1.1");
        assert_eq!(devices[0].interface, "eth0");
        assert_eq!(devices[0].state, "reachable");
        assert_eq!(devices[1].state, "stale");
    }

    #[test]
    fn parses_macos_arp_output() {
        let text = "\
? (192.168.1.1) at 50:c7:bf:11:22:33 on en0 ifscope [ethernet]
? (192.168.1.50) at 0:11:32:aa:bb:cc on en0 ifscope [ethernet]
? (192.168.1.60) at (incomplete) on en0 ifscope [ethernet]
";
        let devices = parse(text);
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].ip, "192.168.1.1");
        assert_eq!(devices[0].interface, "en0");
        assert_eq!(devices[1].ip, "192.168.1.50");
        assert_eq!(devices[1].mac, "00:11:32:aa:bb:cc");
    }

    #[test]
    fn rejects_garbage_and_multicast_macs() {
        assert!(parse("not an arp line at all").is_empty());
        assert!(parse("192.168.1.5  01:00:5e:00:00:01  static").is_empty());
        assert!(is_unicast_mac("aa:bb:cc:dd:ee:ff"));
        assert!(!is_unicast_mac("aa:bb:cc:dd:ee"));
        assert!(!is_unicast_mac("zz:bb:cc:dd:ee:ff"));
    }
}
