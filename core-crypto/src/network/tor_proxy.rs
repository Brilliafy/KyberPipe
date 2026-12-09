//! Embedded Tor Metadata Shield powered by `arti-client` + `tor-rtcompat`.
//!
//! Exposes a tightly scoped loopback-only HTTP `CONNECT` proxy (`127.0.0.1:0`)
//! consumed exclusively by `iroh::EndpointBuilder::proxy_url(...)` when Tor
//! Metadata Shield is enabled (`AddrFilter::relay_only()`).
//!
//! Because `iroh-relay` establishes outbound HTTPS/WebSocket TLS connections via
//! HTTP `CONNECT`, routing `CONNECT` through `arti_client::TorClient` strips
//! source IP / ISP metadata from relay connections across Linux, Windows, macOS,
//! and Android without spawning `/usr/bin/tor` or configuring hidden services.

use crate::error::KyberError;
use arti_client::TorClient;
use arti_client::config::TorClientConfigBuilder;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tor_rtcompat::tokio::TokioRustlsRuntime;
use tracing::{info, warn};
use zeroize::Zeroizing;

const MAX_CONNECT_HEADER_BYTES: usize = 8192;
const CONNECT_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const MAX_TOR_PROXY_TUNNELS: usize = 64;
const PROXY_AUTH_USER: &str = "kyberpipe";

/// Standard RFC 4648 base64 encoder for HTTP `Proxy-Authorization: Basic ...`.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn generate_proxy_auth_credentials() -> Result<(Zeroizing<String>, Zeroizing<String>), KyberError> {
    let mut secret = Zeroizing::new([0u8; 16]);
    SystemRandom::new()
        .fill(&mut *secret)
        .map_err(|_| KyberError::CryptoError("CSPRNG failure".into()))?;
    let password = Zeroizing::new(hex::encode(*secret));
    let raw = Zeroizing::new(format!("{PROXY_AUTH_USER}:{}", *password));
    let header = Zeroizing::new(format!("Basic {}", base64_encode(raw.as_bytes())));
    Ok((password, header))
}

/// Strip embedded credentials from a proxy URL before exposing it to UI/logs.
#[must_use]
pub fn sanitize_proxy_url(url: &url::Url) -> url::Url {
    let mut clean = url.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean
}

static GLOBAL_TOR_PROXY: LazyLock<tokio::sync::Mutex<Option<ArtiTorProxy>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));
static GLOBAL_PROXY_URL: LazyLock<Mutex<Option<url::Url>>> = LazyLock::new(|| Mutex::new(None));

/// Default state & cache directories under the KyberPipe application data dir.
#[must_use]
pub fn default_arti_dirs() -> (PathBuf, PathBuf) {
    if let Some(proj) = directories::ProjectDirs::from("io", "github", "KyberPipe") {
        let state_dir = proj.data_local_dir().join("arti_state");
        let cache_dir = proj.cache_dir().join("arti_cache");
        return (state_dir, cache_dir);
    }
    let base = if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".local/share/kyberpipe/arti")
    } else {
        let mut dir_bytes = [0u8; 8];
        let _ = SystemRandom::new().fill(&mut dir_bytes);
        std::env::temp_dir().join(format!("kyberpipe_arti_{}", hex::encode(dir_bytes)))
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let _ = std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base);
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::create_dir_all(&base);
    }
    (base.join("state"), base.join("cache"))
}

/// Parse an HTTP `CONNECT host:port HTTP/1.1\r\n...\r\n\r\n` request line.
///
/// Rejects non-`CONNECT` methods, malformed targets, zero ports, and local/LAN IP
/// literals so the loopback listener can never act as an SSRF pivot.
pub(crate) fn parse_connect_target(header_block: &str) -> Result<(String, u16), KyberError> {
    let first_line = header_block
        .lines()
        .next()
        .ok_or_else(|| KyberError::NetworkError("Empty proxy request".into()))?
        .trim_end_matches('\r');

    let mut parts = first_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| KyberError::NetworkError("Missing HTTP method".into()))?;
    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err(KyberError::NetworkError(format!(
            "Unsupported proxy method '{method}'; only CONNECT is permitted"
        )));
    }
    let authority = parts
        .next()
        .ok_or_else(|| KyberError::NetworkError("Missing CONNECT target".into()))?;
    let version = parts
        .next()
        .ok_or_else(|| KyberError::NetworkError("Missing HTTP version".into()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(KyberError::NetworkError(
            "Unsupported HTTP proxy protocol version".into(),
        ));
    }

    let (host_raw, port_str) = authority
        .rsplit_once(':')
        .ok_or_else(|| KyberError::NetworkError("CONNECT authority must include port".into()))?;
    let host = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(KyberError::NetworkError("Invalid proxy target host".into()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| KyberError::NetworkError("Invalid proxy target port".into()))?;
    if port == 0 || (port < 1024 && port != 443) {
        return Err(KyberError::NetworkError(format!(
            "Target port {port} is not permitted for Tor relay exit"
        )));
    }

    if is_disallowed_exit_host(&host) {
        return Err(KyberError::NetworkError(format!(
            "Refusing Tor CONNECT to local/restricted host '{host}'"
        )));
    }

    Ok((host, port))
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
                || (v4.octets()[0] & 0xF0) == 240
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
            {
                return true;
            }
            if let Some(v4_mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(v4_mapped));
            }
            if v6.segments()[..6] == [0, 0, 0, 0, 0, 0] {
                let v4 = std::net::Ipv4Addr::new(
                    (v6.segments()[6] >> 8) as u8,
                    (v6.segments()[6] & 0xFF) as u8,
                    (v6.segments()[7] >> 8) as u8,
                    (v6.segments()[7] & 0xFF) as u8,
                );
                return is_disallowed_ip(IpAddr::V4(v4));
            }
            // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) embedded IPv4
            if v6.segments()[0] == 0x0064 && v6.segments()[1] == 0xff9b {
                let v4 = std::net::Ipv4Addr::new(
                    (v6.segments()[6] >> 8) as u8,
                    (v6.segments()[6] & 0xFF) as u8,
                    (v6.segments()[7] >> 8) as u8,
                    (v6.segments()[7] & 0xFF) as u8,
                );
                return is_disallowed_ip(IpAddr::V4(v4));
            }
            // 6to4 (2002::/16) embedded IPv4
            if v6.segments()[0] == 0x2002 {
                let v4 = std::net::Ipv4Addr::new(
                    (v6.segments()[1] >> 8) as u8,
                    (v6.segments()[1] & 0xFF) as u8,
                    (v6.segments()[2] >> 8) as u8,
                    (v6.segments()[2] & 0xFF) as u8,
                );
                return is_disallowed_ip(IpAddr::V4(v4));
            }
            // Teredo (2001:0000::/32), Documentation (2001:0db8::/32), Benchmarking (2001:0002::/48), Discard (0100::/64)
            if (v6.segments()[0] == 0x2001
                && (v6.segments()[1] == 0x0000
                    || v6.segments()[1] == 0x0DB8
                    || v6.segments()[1] == 0x0002))
                || (v6.segments()[0] == 0x0100 && v6.segments()[1] == 0)
            {
                return true;
            }
            false
        }
    }
}

/// Reject single-integer, 2/3-part shorthand, octal, and hex IPv4 literals
/// (e.g. `2130706433`, `127.1`, `127.0.1`, `0177.0.0.1`, `0x7f000001`).
pub(crate) fn is_noncanonical_ipv4(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.contains(':') {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    let all_numeric_parts = parts.iter().all(|p| {
        !p.is_empty()
            && (p.starts_with("0x") || p.starts_with("0X") || p.chars().all(|c| c.is_ascii_digit()))
    });
    if !all_numeric_parts {
        return false;
    }
    // Any 1/2/3-part numeric host is shorthand IPv4; 4-part is non-canonical if any octet has hex or leading zero.
    parts.len() < 4
        || parts.iter().any(|p| {
            p.starts_with("0x") || p.starts_with("0X") || (p.len() > 1 && p.starts_with('0'))
        })
}

fn is_disallowed_exit_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    let lower = normalized.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "onion"
        || lower.ends_with(".onion")
        || is_noncanonical_ipv4(&lower)
    {
        return true;
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return is_disallowed_ip(ip);
    }
    false
}

/// Verify HTTP `Proxy-Authorization` header in constant time.
pub(crate) fn verify_proxy_auth(header_block: &str, expected_auth_header: &str) -> bool {
    let expected = expected_auth_header.as_bytes();
    for line in header_block.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("proxy-authorization")
        {
            let got = val.trim().as_bytes();
            if got.len() == expected.len() && bool::from(got.ct_eq(expected)) {
                return true;
            }
        }
    }
    false
}

/// In-process `arti-client` HTTP `CONNECT` proxy bound on loopback.
pub struct ArtiTorProxy {
    local_addr: SocketAddr,
    auth_password: Zeroizing<String>,
    shutdown_tx: watch::Sender<bool>,
}

impl ArtiTorProxy {
    /// Bootstrap Arti using KyberPipe's default state/cache directories and bind
    /// a loopback `CONNECT` listener.
    pub async fn start() -> Result<Self, KyberError> {
        let (state_dir, cache_dir) = default_arti_dirs();
        Self::start_with_dirs(&state_dir, &cache_dir).await
    }

    /// Bootstrap Arti with explicit `state_dir` and `cache_dir` (e.g. Android `filesDir`).
    pub async fn start_with_dirs(state_dir: &Path, cache_dir: &Path) -> Result<Self, KyberError> {
        let _ = std::fs::create_dir_all(state_dir);
        let _ = std::fs::create_dir_all(cache_dir);

        let config = TorClientConfigBuilder::from_directories(state_dir, cache_dir)
            .build()
            .map_err(|e| KyberError::NetworkError(format!("Arti config build failed: {e}")))?;

        let runtime = TokioRustlsRuntime::current()
            .map_err(|e| KyberError::NetworkError(format!("Arti Tokio runtime error: {e}")))?;

        let tor_client = TorClient::with_runtime(runtime)
            .config(config)
            .create_bootstrapped()
            .await
            .map_err(|e| KyberError::NetworkError(format!("Arti Tor bootstrap failed: {e}")))?;

        let (auth_password, auth_header) = generate_proxy_auth_credentials()?;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| KyberError::NetworkError(format!("Tor proxy bind failed: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| KyberError::NetworkError(format!("Tor proxy local_addr failed: {e}")))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let client_arc = tor_client;
        let expected_auth = Arc::new(auth_header);
        let tunnel_sem = Arc::new(tokio::sync::Semaphore::new(MAX_TOR_PROXY_TUNNELS));
        info!(
            "[Tor Shield] Arti bootstrapped; authenticated loopback CONNECT proxy on {local_addr}"
        );

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut stream, _peer)) => {
                                let Ok(permit) = tunnel_sem.clone().try_acquire_owned() else {
                                    warn!("[Tor Shield] Loopback CONNECT tunnel budget exhausted");
                                    let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\n\r\n").await;
                                    continue;
                                };
                                let tor = client_arc.clone();
                                let auth = expected_auth.clone();
                                let mut tunnel_shutdown = shutdown_rx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = handle_connect_tunnel(
                                        stream,
                                        tor,
                                        &auth,
                                        &mut tunnel_shutdown,
                                    )
                                    .await
                                    {
                                        warn!("[Tor Shield] CONNECT tunnel failed: {e}");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!("[Tor Shield] Accept error: {e}");
                                break;
                            }
                        }
                    }
                }
            }
            info!("[Tor Shield] Loopback CONNECT proxy stopped");
        });

        Ok(Self {
            local_addr,
            auth_password,
            shutdown_tx,
        })
    }

    #[must_use]
    pub fn proxy_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub fn proxy_url(&self) -> url::Url {
        url::Url::parse(&format!(
            "http://{PROXY_AUTH_USER}:{}@{}",
            *self.auth_password, self.local_addr
        ))
        .unwrap_or_else(|_| {
            url::Url::parse(&format!("http://{}", self.local_addr))
                .unwrap_or_else(|_| unreachable!("loopback SocketAddr is valid URL"))
        })
    }

    #[must_use]
    pub fn sanitized_proxy_url(&self) -> url::Url {
        sanitize_proxy_url(&self.proxy_url())
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for ArtiTorProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn handle_connect_tunnel(
    mut stream: TcpStream,
    tor_client: Arc<TorClient<TokioRustlsRuntime>>,
    expected_auth_header: &str,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), KyberError> {
    let mut header_buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    let header_deadline = tokio::time::Instant::now() + CONNECT_IO_TIMEOUT;
    loop {
        if header_buf.len() >= MAX_CONNECT_HEADER_BYTES {
            let _ = stream
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                .await;
            return Err(KyberError::NetworkError("CONNECT headers too large".into()));
        }
        let n = tokio::time::timeout_at(header_deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| KyberError::NetworkError("Proxy header read timeout".into()))?
            .map_err(|e| KyberError::NetworkError(format!("Proxy read error: {e}")))?;
        if n == 0 {
            return Err(KyberError::NetworkError(
                "Proxy client closed before completing headers".into(),
            ));
        }
        header_buf.extend_from_slice(&chunk[..n]);
        if header_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let header_end = header_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(header_buf.len());
    let header_str = String::from_utf8_lossy(&header_buf[..header_end]);
    let leftover = &header_buf[header_end..];
    if !verify_proxy_auth(&header_str, expected_auth_header) {
        let _ = stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"kyberpipe\"\r\n\r\n")
            .await;
        return Err(KyberError::NetworkError(
            "Rejected unauthenticated Tor proxy CONNECT attempt".into(),
        ));
    }
    let (host, port) = match parse_connect_target(&header_str) {
        Ok(target) => target,
        Err(e) => {
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            return Err(e);
        }
    };

    let mut tor_stream = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tor_client.connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| KyberError::NetworkError("Tor exit connect timeout".into()))?
    .map_err(|e| KyberError::NetworkError(format!("Tor circuit connect failed: {e}")))?;

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| KyberError::NetworkError(format!("Proxy 200 write error: {e}")))?;

    if !leftover.is_empty() {
        tor_stream
            .write_all(leftover)
            .await
            .map_err(|e| KyberError::NetworkError(format!("Proxy pipeline write error: {e}")))?;
    }

    tokio::select! {
        changed = shutdown_rx.changed() => {
            if changed.is_ok() && *shutdown_rx.borrow() {
                info!("[Tor Shield] Closed active CONNECT tunnel on shutdown");
            }
        }
        _ = tokio::io::copy_bidirectional(&mut stream, &mut tor_stream) => {}
    }
    Ok(())
}

/// Start (or reuse) the process-wide Tor Metadata Shield loopback proxy.
pub async fn ensure_tor_shield_started(
    custom_dirs: Option<(PathBuf, PathBuf)>,
) -> Result<url::Url, KyberError> {
    let mut guard = GLOBAL_TOR_PROXY.lock().await;
    if let Some(proxy) = guard.as_ref() {
        return Ok(proxy.proxy_url());
    }
    let proxy = match custom_dirs {
        Some((s, c)) => ArtiTorProxy::start_with_dirs(&s, &c).await?,
        None => ArtiTorProxy::start().await?,
    };
    let url = proxy.proxy_url();
    *GLOBAL_PROXY_URL.lock().unwrap_or_else(|e| e.into_inner()) = Some(proxy.sanitized_proxy_url());
    *guard = Some(proxy);
    Ok(url)
}

/// Stop the process-wide Tor Metadata Shield loopback proxy.
pub async fn stop_tor_shield() {
    *GLOBAL_PROXY_URL.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let old = GLOBAL_TOR_PROXY.lock().await.take();
    if let Some(proxy) = old {
        proxy.shutdown();
    }
}

/// Return the currently active Tor loopback proxy URL, if started.
#[must_use]
pub fn active_tor_proxy_url() -> Option<url::Url> {
    GLOBAL_PROXY_URL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_connect_target_accepts_public_relay_and_rejects_abuse() {
        let ok = parse_connect_target(
            "CONNECT euc1-1.relay.n0.iroh-canary.iroh.link:443 HTTP/1.1\r\nHost: euc1-1.relay.n0.iroh-canary.iroh.link:443\r\n\r\n",
        )
        .expect("public HTTPS relay must be allowed");
        assert_eq!(
            ok,
            ("euc1-1.relay.n0.iroh-canary.iroh.link".to_string(), 443)
        );

        assert!(parse_connect_target("GET https://example.com HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 127.0.0.1:9876 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 192.168.1.10:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT localhost:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT example.com:0 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT [::ffff:127.0.0.1]:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT [::ffff:192.168.1.1]:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 100.64.0.1:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(
            parse_connect_target("CONNECT metadata.google.internal:443 HTTP/1.1\r\n\r\n").is_err()
        );
        assert!(parse_connect_target("CONNECT secret.onion:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 2130706433:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 127.1:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 127.0.1:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 0177.0.0.1:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT 0x7f000001:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT localhost.:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(
            parse_connect_target("CONNECT metadata.google.internal.:443 HTTP/1.1\r\n\r\n").is_err()
        );
        assert!(parse_connect_target("CONNECT [64:ff9b::127.0.0.1]:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT [2002:7f00:1::]:443 HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_connect_target("CONNECT relay.example.org:22 HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn proxy_auth_header_verification_works() {
        let (_pass, expected) = generate_proxy_auth_credentials().expect("csprng ok");
        let valid_req = format!(
            "CONNECT relay.example.org:443 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\n",
            *expected
        );
        assert!(verify_proxy_auth(&valid_req, &expected));
        assert!(!verify_proxy_auth(
            "CONNECT relay.example.org:443 HTTP/1.1\r\n\r\n",
            &expected
        ));
        assert!(!verify_proxy_auth(
            "CONNECT relay.example.org:443 HTTP/1.1\r\nProxy-Authorization: Basic dXNlcjp3cm9uZw==\r\n\r\n",
            &expected
        ));
    }
}
