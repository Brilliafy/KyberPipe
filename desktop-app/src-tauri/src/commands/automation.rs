use crate::executor::{
    resolve_allowed_fallback_script, run_boa_sandboxed_script, run_fallback_subprocess,
    ScriptExecutionResult,
};
use crate::state::AppState;
use core_crypto::packets::SensorPacket;
use tauri::State;

/// RFC 1918 private networks, link-local, loopback, CGNAT ranges
fn is_private_or_restricted(addr: &std::net::IpAddr) -> bool {
    match addr {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
                || (v4.octets()[0] & 0xF0 == 240) // Reserved/Class E 240.0.0.0/4
        }
        std::net::IpAddr::V6(v6) => {
            // ::1 (loopback), :: (unspecified), or ff00::/8 (multicast)
            if *v6 == std::net::Ipv6Addr::LOCALHOST
                || *v6 == std::net::Ipv6Addr::UNSPECIFIED
                || v6.is_multicast()
            {
                return true;
            }
            // Extract and validate IPv4-mapped IPv6 addresses (::ffff:a.b.c.d)
            if let Some(v4_mapped) = v6.to_ipv4_mapped() {
                return is_private_or_restricted(&std::net::IpAddr::V4(v4_mapped));
            }
            // IPv4-compatible IPv6 (deprecated ::a.b.c.d)
            if v6.segments()[..6] == [0, 0, 0, 0, 0, 0] {
                let v4 = std::net::Ipv4Addr::new(
                    (v6.segments()[6] >> 8) as u8,
                    (v6.segments()[6] & 0xFF) as u8,
                    (v6.segments()[7] >> 8) as u8,
                    (v6.segments()[7] & 0xFF) as u8,
                );
                return is_private_or_restricted(&std::net::IpAddr::V4(v4));
            }
            // fe80::/10 (link-local)
            let segments = v6.segments();
            if segments[0] & 0xFFC0 == 0xFE80 {
                return true;
            }
            // fc00::/7 / fd00::/8 (unique local)
            if segments[0] & 0xFE00 == 0xFC00 {
                return true;
            }
            // 2001:db8::/32 (documentation)
            if segments[0] == 0x2001 && segments[1] == 0x0DB8 {
                return true;
            }
            // 100::/64 (discard-only)
            if segments[0] == 0x0100 && segments[1] == 0 {
                return true;
            }
            false
        }
    }
}

/// Resolve + validate a feed host against the SSRF guard. Returns the
/// validated `(host, port, path)` and the concrete address to connect to.
/// The connect targets the VALIDATED IP — never a re-resolution of the
/// hostname — so a DNS rebinding after this point cannot redirect the socket
/// to a private/link-local/metadata target (AUDIT #18).
fn resolve_feed_endpoint(url: &str) -> Result<(String, u16, String, std::net::SocketAddr), String> {
    let url_str = url.trim();
    if url_str.contains('\r') || url_str.contains('\n') {
        return Err("URL contains forbidden CRLF characters".into());
    }
    let https = url_str.starts_with("https://");
    let http = url_str.starts_with("http://");
    if !http && !https {
        return Err("Only HTTP(S) URLs allowed for feed source".into());
    }
    let without_proto = url_str
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let (authority, path) = match without_proto.find('/') {
        Some(pos) => (&without_proto[..pos], &without_proto[pos..]),
        None => (without_proto, "/"),
    };
    if authority.is_empty() {
        return Err("Feed URL has no host".into());
    }
    // Support an explicit `host:port` authority.
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            let port: u16 = p.parse().map_err(|_| "Invalid feed port".to_string())?;
            (h, port)
        }
        _ => (authority, if https { 443 } else { 80 }),
    };
    let addr = format!("{host}:{port}");
    let socket_addrs: Vec<std::net::SocketAddr> = addr
        .parse::<std::net::SocketAddr>()
        .map(|a| vec![a])
        .or_else(|_| {
            std::net::ToSocketAddrs::to_socket_addrs(&addr)
                .map(|iter| iter.collect())
                .map_err(|e| format!("DNS resolution failed: {e}"))
        })?;
    // SSRF protection: reject private/link-local/loopback addresses.
    for addr in &socket_addrs {
        if is_private_or_restricted(&addr.ip()) {
            return Err(format!(
                "SSRF blocked: connection to private/internal address {} is not allowed",
                addr.ip()
            ));
        }
    }
    let first_addr = *socket_addrs
        .first()
        .ok_or_else(|| "No address resolved".to_string())?;
    if is_private_or_restricted(&first_addr.ip()) {
        return Err(format!(
            "SSRF guard: refusing connect to {} (private/link-local/loopback)",
            first_addr.ip()
        ));
    }
    Ok((host.to_string(), port, path.to_string(), first_addr))
}

/// Maximum allowed automation feed response body (512 KiB) to prevent memory exhaustion (DoS).
const MAX_FEED_RESPONSE_BYTES: usize = 512 * 1024;

/// Plaintext HTTP fetch (legacy path, kept for `http://` feeds).
fn native_http_fetch_plain(
    host: &str,
    port: u16,
    path: &str,
    addr: std::net::SocketAddr,
) -> Result<String, String> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("Connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("Set read timeout failed: {e}"))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nUser-Agent: KyberPipe/0.1\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("Write failed: {e}"))?;

    let mut response = Vec::new();
    (&mut stream)
        .take((MAX_FEED_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut response)
        .map_err(|e| format!("Read failed: {e}"))?;

    if response.len() > MAX_FEED_RESPONSE_BYTES {
        return Err(format!(
            "Automation feed response exceeded maximum allowed limit of {MAX_FEED_RESPONSE_BYTES} bytes"
        ));
    }

    extract_http_body(&response)
}

/// HTTPS feed fetch with REAL certificate validation (audit F17 fix). The
/// legacy path rejected `https://` outright, leaving the feed plaintext-only
/// and MITM-able on hostile networks. This path performs the rustls handshake
/// over the SSRF-validated address (SNI + cert verification against the
/// hostname; the TCP connect targets the validated IP), then reads the HTTP
/// response over the encrypted channel.
fn native_https_fetch(
    host: &str,
    port: u16,
    path: &str,
    addr: std::net::SocketAddr,
) -> Result<String, String> {
    use rustls::pki_types::ServerName;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid HTTPS hostname: {host}"))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS setup failed: {e}"))?;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("Connect failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("Set read timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("Set write timeout failed: {e}"))?;

    // Complete the TLS handshake (cert validation happens here).
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nUser-Agent: KyberPipe/0.1\r\n\r\n"
    );
    conn.writer()
        .write_all(request.as_bytes())
        .map_err(|e| format!("Write failed: {e}"))?;
    conn.writer()
        .flush()
        .map_err(|e| format!("Flush failed: {e}"))?;

    let mut response = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        // Drain any plaintext the TLS layer has already buffered. The loop
        // exits only on a clean TLS close (Ok(0)) or a WouldBlock (no more
        // buffered plaintext right now).
        loop {
            match conn.reader().read(&mut buf) {
                Ok(0) => return extract_http_body(&response), // clean TLS close
                Ok(n) => {
                    if response.len().saturating_add(n) > MAX_FEED_RESPONSE_BYTES {
                        return Err(format!(
                            "Automation feed response exceeded maximum allowed limit of {MAX_FEED_RESPONSE_BYTES} bytes"
                        ));
                    }
                    response.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return extract_http_body(&response);
                }
                Err(e) => return Err(format!("HTTPS read error: {e}")),
            }
        }
        // Drive the TLS state machine. This blocks on the socket up to the
        // read timeout; a timeout (WouldBlock) means no further data arrived
        // within the window — treat the (connection-close) response as done.
        match conn.complete_io(&mut stream) {
            Ok((0, 0)) => {
                return extract_http_body(&response);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return extract_http_body(&response);
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return extract_http_body(&response);
            }
            Err(e) => return Err(format!("HTTPS I/O error: {e}")),
        }
    }
}

fn extract_http_body(response: &[u8]) -> Result<String, String> {
    let response_str = String::from_utf8_lossy(response);
    let status_line = response_str.lines().next().unwrap_or("");
    let status_code: Option<u16> = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok());

    match status_code {
        Some(code) if (200..=299).contains(&code) => {}
        Some(code) => return Err(format!("HTTP request failed with status {code}")),
        None => return Err("Invalid HTTP status line".into()),
    }

    if let Some(body_start) = response_str.find("\r\n\r\n") {
        Ok(response_str[body_start + 4..].trim().to_string())
    } else {
        Err("No HTTP body found in response".into())
    }
}

fn native_http_fetch(url: &str) -> Result<String, String> {
    let (host, port, path, addr) = resolve_feed_endpoint(url)?;
    if url.trim().starts_with("https://") {
        native_https_fetch(&host, port, &path, addr)
    } else {
        native_http_fetch_plain(&host, port, &path, addr)
    }
}

/// AUDIT F22: the `is_sandboxed` flag is GONE — both branches previously ran
/// `run_boa_sandboxed_script` (the flag was ignored), so the command now has a
/// single, always-enforced sandboxed path. The UI toggle that sent it is
/// removed with it (see useAutomation.ts).
#[tauri::command]
pub async fn execute_boa_script(
    script_code: String,
    lux: f64,
    feed_source_command: String,
    token: String,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<ScriptExecutionResult, String> {
    // Tier-2 destructive command (arbitrary JS execution) — uniform
    // user-gesture token gate (audit finding #20).
    crate::commands::gate_tier2("execute_boa_script", &token)?;
    let mut feed_value = String::new();
    if !feed_source_command.trim().is_empty() {
        state.add_log(format!(
            "[Automation] Querying feed source: {}",
            feed_source_command
        ));
        feed_value = native_http_fetch(&feed_source_command).unwrap_or_else(|e| {
            state.add_log(format!("[Automation] Feed fetch failed: {e}"));
            String::new()
        });
        // AUDIT #18: NEVER log the feed BODY — a user pointing a feed at an
        // authenticated endpoint could leak credentials/tokens into the in-app
        // log pane. Log only the URL host and the body length.
        let feed_host = feed_source_command
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("<unknown>");
        state.add_log(format!(
            "[Automation] Resolved feed data from host {feed_host} ({} bytes)",
            feed_value.len()
        ));
    }

    state.add_log(format!(
        "[Sandbox-Enforced] Running Boa script (lux = {lux})"
    ));
    let res = run_boa_sandboxed_script(&script_code, lux, &feed_value);
    state.add_log(format!(
        "[Sandbox-Enforced] Result: success={}, output={}",
        res.success, res.output
    ));
    Ok(res)
}

#[tauri::command]
pub fn execute_fallback_script(
    script_path: String,
    lux: f64,
    token: String,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<ScriptExecutionResult, String> {
    // Tier-2 command (subprocess code execution) — uniform user-gesture token
    // gate, matching execute_boa_script (audit finding #20).
    crate::commands::gate_tier2("execute_fallback_script", &token)?;
    // Resolve against the SINGLE shared allowlist (audit finding #19). The
    // resolved value is the same relative key `run_fallback_subprocess` uses,
    // so the command layer and the executor can never disagree.
    let allowed_path = resolve_allowed_fallback_script(&script_path)?;
    state.add_log(format!(
        "[Subprocess] Executing fallback script: {allowed_path} (lux = {lux})"
    ));
    let res = run_fallback_subprocess(&allowed_path, lux);
    state.add_log(format!(
        "[Subprocess] Result: success={}, output={}",
        res.success, res.output
    ));
    Ok(res)
}

#[tauri::command]
pub fn push_sensor_reading(
    lux: f64,
    timestamp: u64,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Vec<SensorPacket> {
    let pkt = SensorPacket { lux, timestamp };
    state.add_sensor_packet(pkt);
    state.get_sensor_history()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_http_body_success_200() {
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello world";
        assert_eq!(extract_http_body(resp).unwrap(), "hello world");
    }

    #[test]
    fn test_extract_http_body_rejects_non_2xx() {
        let resp_404 = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n<html>404</html>";
        assert!(extract_http_body(resp_404).is_err());
        let resp_500 = b"HTTP/1.1 500 Internal Server Error\r\n\r\nerror";
        assert!(extract_http_body(resp_500).is_err());
    }

    #[test]
    fn test_resolve_feed_endpoint_rejects_crlf() {
        assert!(resolve_feed_endpoint("https://example.com/api\r\nHost: evil.com").is_err());
        assert!(resolve_feed_endpoint("http://example.com/api\nHost: evil.com").is_err());
    }
}
