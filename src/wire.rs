//! Minimal server-side implementation of the Trojan protocol handshake.
//!
//! Wire format (client -> server), as used by sing-box's `trojan` outbound:
//!
//! ```text
//! +--------------------+------+-----+---------------------+------+---------+
//! | hex(SHA224(pass))  | CRLF | CMD | SOCKS address       | CRLF | payload |
//! | 56 ASCII hex chars | 2 B  | 1 B | ATYP + addr + port  | 2 B  | ...     |
//! +--------------------+------+-----+---------------------+------+---------+
//! ```
//!
//! OpenTunnel terminates TLS before forwarding the stream to this process, so
//! this module only deals with the plaintext inner protocol. On a successful
//! TCP CONNECT the server starts relaying immediately (sing-box, our client,
//! does not read a response header on the TCP path).

use std::fmt;
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Length of `hex(SHA-224(password))`, the authentication key Trojan clients send.
pub const KEY_LEN: usize = 56;

pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// A decoded Trojan request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub command: u8,
    /// Domain name or IP literal (IPv6 without brackets).
    pub host: String,
    pub port: u16,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The 56-byte key did not match the configured password.
    BadKey,
    /// The header was understood but not valid Trojan.
    Malformed(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(error) => write!(f, "connection error: {error}"),
            Error::BadKey => write!(f, "authentication failed (password mismatch)"),
            Error::Malformed(reason) => write!(f, "malformed request: {reason}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Error::Io(error)
    }
}

/// `hex(SHA-224(password))`, exactly the 56 bytes a Trojan client sends first.
pub fn password_key(password: &str) -> [u8; KEY_LEN] {
    use sha2::{Digest, Sha224};

    let digest = Sha224::digest(password.as_bytes());
    let mut key = [0u8; KEY_LEN];
    hex::encode_to_slice(digest, &mut key).expect("SHA-224 is 28 bytes = 56 hex characters");
    key
}

/// Parses a pre-computed `hex(SHA-224(password))` key (case-insensitive).
pub fn parse_key(hex_key: &str) -> Result<[u8; KEY_LEN], String> {
    let trimmed = hex_key.trim().as_bytes();
    if trimmed.len() != KEY_LEN {
        return Err(format!(
            "expected {KEY_LEN} hex characters for the password hash, got {}",
            trimmed.len()
        ));
    }
    if !trimmed.iter().all(u8::is_ascii_hexdigit) {
        return Err("the password hash must only contain hex characters".into());
    }
    let mut key = [0u8; KEY_LEN];
    for (out, byte) in key.iter_mut().zip(trimmed) {
        *out = byte.to_ascii_lowercase();
    }
    Ok(key)
}

/// Compares two keys without short-circuiting on the first mismatching byte.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Reads and validates the Trojan handshake, leaving the stream positioned at
/// the start of the payload.
#[cfg(test)]
pub async fn read_handshake<R>(reader: &mut R, expected_key: &[u8; KEY_LEN]) -> Result<Request, Error>
where
    R: AsyncRead + Unpin,
{
    let (request, _) = read_handshake_any(reader, std::slice::from_ref(expected_key)).await?;
    Ok(request)
}

/// Like `read_handshake`, but accepts any of several device keys and also
/// returns the index of the key that matched (so the caller can attribute the
/// connection to a device profile). Every key is compared in constant time.
pub async fn read_handshake_any<R>(
    reader: &mut R,
    expected_keys: &[[u8; KEY_LEN]],
) -> Result<(Request, usize), Error>
where
    R: AsyncRead + Unpin,
{
    let mut key = [0u8; KEY_LEN];
    reader.read_exact(&mut key).await?;
    let mut matched = None;
    for (index, expected_key) in expected_keys.iter().enumerate() {
        if constant_time_eq(&key, expected_key) {
            matched = Some(index);
        }
    }
    let Some(index) = matched else {
        return Err(Error::BadKey);
    };
    read_crlf(reader).await?;

    let command = reader.read_u8().await?;
    let (host, port) = read_addr_port(reader).await?;
    read_crlf(reader).await?;

    Ok((Request { command, host, port }, index))
}

/// One datagram inside a Trojan UDP ASSOCIATE stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFrame {
    pub host: String,
    pub port: u16,
    pub payload: Vec<u8>,
}

/// Reads one Trojan UDP packet: SOCKS5 address/port, u16 payload length,
/// CRLF, then the payload bytes.
pub async fn read_udp_frame<R>(reader: &mut R) -> Result<UdpFrame, Error>
where
    R: AsyncRead + Unpin,
{
    let (host, port) = read_addr_port(reader).await?;
    let length = reader.read_u16().await?;
    read_crlf(reader).await?;
    let mut payload = vec![0u8; length as usize];
    reader.read_exact(&mut payload).await?;
    Ok(UdpFrame {
        host,
        port,
        payload,
    })
}

/// Writes one Trojan UDP packet, accepting either an IP literal or a domain.
pub async fn write_udp_frame<W>(
    writer: &mut W,
    host: &str,
    port: u16,
    payload: &[u8],
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload exceeds 65535 bytes",
        ));
    }
    let mut frame = Vec::with_capacity(1 + 256 + 2 + 2 + 2 + payload.len());
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(address)) => {
            frame.push(ATYP_IPV4);
            frame.extend_from_slice(&address.octets());
        }
        Ok(std::net::IpAddr::V6(address)) => {
            frame.push(ATYP_IPV6);
            frame.extend_from_slice(&address.octets());
        }
        Err(_) => {
            let bytes = host.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UDP destination domain must be 1-255 bytes",
                ));
            }
            frame.push(ATYP_DOMAIN);
            frame.push(bytes.len() as u8);
            frame.extend_from_slice(bytes);
        }
    }
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await
}

async fn read_addr_port<R>(reader: &mut R) -> Result<(String, u16), Error>
where
    R: AsyncRead + Unpin,
{
    let host = match reader.read_u8().await? {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            std::net::Ipv4Addr::from(octets).to_string()
        }
        ATYP_DOMAIN => {
            let len = reader.read_u8().await? as usize;
            if len == 0 {
                return Err(Error::Malformed("empty domain name"));
            }
            let mut name = vec![0u8; len];
            reader.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| Error::Malformed("domain name is not UTF-8"))?
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => return Err(Error::Malformed("unknown address type")),
    };
    let port = reader.read_u16().await?;
    Ok((host, port))
}

async fn read_crlf<R>(reader: &mut R) -> Result<(), Error>
where
    R: AsyncRead + Unpin,
{
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(Error::Malformed("expected CRLF"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    const KEY: [u8; KEY_LEN] = *b"0123456789abcdef0123456789abcdef0123456789abcdef01234567";

    fn request_bytes(command: u8, atyp: u8, addr: &[u8], port: u16) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&KEY);
        bytes.extend_from_slice(b"\r\n");
        bytes.push(command);
        bytes.push(atyp);
        bytes.extend_from_slice(addr);
        bytes.extend_from_slice(&port.to_be_bytes());
        bytes.extend_from_slice(b"\r\n");
        bytes.extend_from_slice(b"payload");
        bytes
    }

    async fn parse(bytes: Vec<u8>, key: &[u8; KEY_LEN]) -> Result<Request, Error> {
        let (mut writer, mut reader) = tokio::io::duplex(256);
        let feeder = tokio::spawn(async move {
            let _ = writer.write_all(&bytes).await;
            // Keep the writing half open until the parser is done.
            std::future::pending::<()>().await;
        });
        let result = read_handshake(&mut reader, key).await;
        feeder.abort();
        result
    }

    #[test]
    fn password_key_is_hex_sha224() {
        // SHA-224("abc") = 23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7
        assert_eq!(
            &password_key("abc"),
            b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
    }

    #[test]
    fn parse_key_normalizes_and_validates() {
        let mut upper = [0u8; KEY_LEN];
        for (out, byte) in upper.iter_mut().zip(KEY) {
            *out = byte.to_ascii_uppercase();
        }
        let upper = std::str::from_utf8(&upper).unwrap();
        assert_eq!(parse_key(upper).unwrap(), KEY);
        assert!(parse_key("abcd").is_err());
        assert!(parse_key(&"z".repeat(KEY_LEN)).is_err());
    }

    #[tokio::test]
    async fn parses_domain_connect() {
        let bytes = request_bytes(CMD_TCP, ATYP_DOMAIN, b"\x0bexample.com", 443);
        let request = parse(bytes, &KEY).await.unwrap();
        assert_eq!(
            request,
            Request {
                command: CMD_TCP,
                host: "example.com".into(),
                port: 443,
            }
        );
    }

    #[tokio::test]
    async fn parses_ipv4_connect() {
        let bytes = request_bytes(CMD_TCP, ATYP_IPV4, &[192, 168, 1, 20], 8080);
        let request = parse(bytes, &KEY).await.unwrap();
        assert_eq!(request.host, "192.168.1.20");
        assert_eq!(request.port, 8080);
    }

    #[tokio::test]
    async fn parses_ipv6_connect() {
        let addr = std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets();
        let bytes = request_bytes(CMD_TCP, ATYP_IPV6, &addr, 53);
        let request = parse(bytes, &KEY).await.unwrap();
        assert_eq!(request.host, "fd00::1");
        assert_eq!(request.port, 53);
    }

    #[tokio::test]
    async fn parses_udp_command_for_relay() {
        let bytes = request_bytes(CMD_UDP, ATYP_IPV4, &[1, 1, 1, 1], 53);
        let request = parse(bytes, &KEY).await.unwrap();
        assert_eq!(request.command, CMD_UDP);
        assert_eq!(request.host, "1.1.1.1");
        assert_eq!(request.port, 53);
    }

    #[tokio::test]
    async fn udp_frame_round_trips_ipv4_ipv6_and_domain() {
        for (host, port, payload) in [
            ("203.0.113.7", 443, &b"quic-v4"[..]),
            ("2001:db8::1", 8443, &b"quic-v6"[..]),
            ("example.com", 53, &b"dns-query"[..]),
        ] {
            let (mut writer, mut reader) = tokio::io::duplex(4096);
            let expected_host = host.to_string();
            let expected_payload = payload.to_vec();
            let feeder = tokio::spawn(async move {
                write_udp_frame(&mut writer, host, port, payload)
                    .await
                    .unwrap();
            });
            let frame = read_udp_frame(&mut reader).await.unwrap();
            feeder.await.unwrap();
            assert_eq!(frame.host, expected_host);
            assert_eq!(frame.port, port);
            assert_eq!(frame.payload, expected_payload);
        }
    }

    #[tokio::test]
    async fn rejects_malformed_udp_frame() {
        let (mut writer, mut reader) = tokio::io::duplex(512);
        let feeder = tokio::spawn(async move {
            // IPv4 127.0.0.1:80, length 3, then bad CRLF bytes.
            writer
                .write_all(&[ATYP_IPV4, 127, 0, 0, 1, 0, 80, 0, 3, b'X', b'X', b'X'])
                .await
                .unwrap();
        });
        let error = read_udp_frame(&mut reader).await.unwrap_err();
        feeder.await.unwrap();
        assert!(matches!(error, Error::Malformed(_)));

        let (mut writer, mut reader) = tokio::io::duplex(512);
        let feeder = tokio::spawn(async move {
            writer.write_all(&[0x09, 0, 0]).await.unwrap();
        });
        let error = read_udp_frame(&mut reader).await.unwrap_err();
        feeder.await.unwrap();
        assert!(matches!(error, Error::Malformed(_)));
    }

    #[tokio::test]
    async fn rejects_wrong_key() {
        let bytes = request_bytes(CMD_TCP, ATYP_IPV4, &[127, 0, 0, 1], 80);
        let mut wrong = KEY;
        wrong[0] = b'f';
        let error = parse(bytes, &wrong).await.unwrap_err();
        assert!(matches!(error, Error::BadKey));
    }

    #[tokio::test]
    async fn selects_the_matching_device_key() {
        let bytes = request_bytes(CMD_TCP, ATYP_DOMAIN, b"\x0bexample.com", 443);
        let (mut writer, mut reader) = tokio::io::duplex(256);
        let feeder = tokio::spawn(async move {
            let _ = writer.write_all(&bytes).await;
            std::future::pending::<()>().await;
        });
        let other = password_key("some other device");
        let (request, index) = read_handshake_any(&mut reader, &[other, KEY])
            .await
            .unwrap();
        feeder.abort();
        assert_eq!(index, 1);
        assert_eq!(request.host, "example.com");
        assert_eq!(request.port, 443);
    }

    #[tokio::test]
    async fn rejects_malformed_crlf() {
        let mut bytes = request_bytes(CMD_TCP, ATYP_IPV4, &[127, 0, 0, 1], 80);
        bytes[KEY_LEN] = b'X';
        let error = parse(bytes, &KEY).await.unwrap_err();
        assert!(matches!(error, Error::Malformed(_)));
    }
}
