use crate::executor::{
    ScriptExecutionResult, resolve_allowed_fallback_script, run_boa_sandboxed_script,
    run_fallback_subprocess,
};
use crate::state::AppState;
use core_crypto::packets::SensorPacket;
use tauri::State;

/// RFC 1918 private networks, link-local, loopback, CGNAT, NAT64, 6to4 ranges.
fn is_private_or_restricted(addr: &std::net::IpAddr) -> bool {
    if core_crypto::network::is_disallowed_ip(*addr) {
        return true;
    }
    if let std::net::IpAddr::V6(v6) = addr {
        let segments = v6.segments();
        // 2001:db8::/32 (documentation), 100::/64 (discard-only)
        if (segments[0] == 0x2001 && segments[1] == 0x0DB8)
            || (segments[0] == 0x0100 && segments[1] == 0)
        {
            return true;
        }
    }
    false
}

/// Resolve + validate a feed host against the SSRF guard. Returns the
/// validated `(host, port, path)` and the concrete address to connect to.
/// The connect targets the VALIDATED IP — never a re-resolution of the
/// hostname — so a DNS rebinding after this point cannot redirect the socket
/// to a private/link-local/metadata target (AUDIT #18).
fn resolve_feed_endpoint(url: &str) -> Result<(String, u16, String, std::net::SocketAddr), String> {
    let url_str = url.trim();
    if url_str.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("URL contains forbidden whitespace or control characters".into());
    }
    let parsed = url::Url::parse(url_str).map_err(|e| format!("Invalid HTTPS URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("Only HTTPS URLs are permitted for automation feed sources".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Feed URL cannot contain embedded credentials".into());
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "Feed URL has invalid or missing host".to_string())?;
    let host = host_raw.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err("Feed URL has invalid or missing host".into());
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    if port == 0 || (port < 1024 && port != 443) {
        return Err(format!("Feed port {port} is not permitted"));
    }
    let path = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };
    let lookup_host = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let socket_addrs: Vec<std::net::SocketAddr> = lookup_host
        .parse::<std::net::SocketAddr>()
        .map(|a| vec![a])
        .or_else(|_| {
            std::net::ToSocketAddrs::to_socket_addrs(&lookup_host)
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

/// HTTPS feed fetch with REAL certificate validation (audit F17 fix). Performs
/// the rustls handshake over the SSRF-validated address (SNI + cert verification
/// against the hostname; the TCP connect targets the validated IP), then reads
/// the HTTP response over the encrypted channel.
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

    let host_header = format_host_header(host, port);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept-Encoding: identity\r\nConnection: close\r\nUser-Agent: KyberPipe/0.1\r\n\r\n"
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
                    return Err("HTTPS stream terminated unexpectedly before TLS close".into());
                }
                Err(e) => return Err(format!("HTTPS read error: {e}")),
            }
        }
        // Drive the TLS state machine. Fail closed on read timeout or
        // ungraceful EOF instead of returning a truncated response.
        match conn.complete_io(&mut stream) {
            Ok((0, 0)) => {
                return extract_http_body(&response);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return Err("HTTPS response timed out before completion".into());
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err("HTTPS connection closed before TLS close_notify".into());
            }
            Err(e) => return Err(format!("HTTPS I/O error: {e}")),
        }
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn extract_http_body_inner(response: &[u8]) -> Result<String, String> {
    let header_end = find_bytes(response, b"\r\n\r\n")
        .ok_or_else(|| "No HTTP body found in response".to_string())?;
    let header_str = String::from_utf8_lossy(&response[..header_end]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code: Option<u16> = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok());

    match status_code {
        Some(code) if (200..=299).contains(&code) => {}
        Some(code) => return Err(format!("HTTP request failed with status {code}")),
        None => return Err("Invalid HTTP status line".into()),
    }

    let is_chunked = header_str.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, val)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &response[header_end + 4..];
    if is_chunked {
        decode_chunked_body_bytes(raw_body)
    } else {
        Ok(String::from_utf8_lossy(raw_body).trim().to_string())
    }
}

fn extract_http_body(response: &[u8]) -> Result<String, String> {
    crate::executor::run_parser_extract_http_body(response)
}

fn decode_chunked_body_bytes(raw: &[u8]) -> Result<String, String> {
    let mut out = Vec::new();
    let mut rest = raw;
    while !rest.is_empty() {
        let line_end = find_bytes(rest, b"\r\n")
            .ok_or_else(|| "Malformed chunked HTTP response".to_string())?;
        let size_line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| "Non-UTF-8 chunk size in HTTP response".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "Invalid chunk size in HTTP response".to_string())?;
        if size == 0 {
            return Ok(String::from_utf8_lossy(&out).trim().to_string());
        }
        let after_line = &rest[line_end + 2..];
        let end = size
            .checked_add(2)
            .ok_or_else(|| "Chunk size overflow in HTTP response".to_string())?;
        if after_line.len() < end {
            return Err("Truncated chunked HTTP response".into());
        }
        if &after_line[size..end] != b"\r\n" {
            return Err("Malformed chunk terminator in HTTP response".into());
        }
        if out.len().saturating_add(size) > MAX_FEED_RESPONSE_BYTES {
            return Err(format!(
                "Chunked feed response exceeded limit of {MAX_FEED_RESPONSE_BYTES} bytes"
            ));
        }
        out.extend_from_slice(&after_line[..size]);
        rest = &after_line[end..];
    }
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

fn native_http_fetch(url: &str) -> Result<String, String> {
    let (host, port, path, addr) = resolve_feed_endpoint(url)?;
    native_https_fetch(&host, port, &path, addr)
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
        let tor_active = state.settings.lock().tor_shield_enabled
            || core_crypto::network::active_tor_proxy_url().is_some();
        if tor_active {
            return Err(
                "External automation feed fetch is blocked while Tor Metadata Shield is enabled to prevent direct IP/DNS leaks"
                    .into(),
            );
        }
        let feed_host = feed_source_command
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("<unknown>")
            .to_string();
        state.add_log(format!("[Automation] Querying feed host: {feed_host}"));
        let feed_url = feed_source_command.clone();
        feed_value = tokio::task::spawn_blocking(move || native_http_fetch(&feed_url))
            .await
            .map_err(|e| format!("Feed fetch task failed: {e}"))?
            .unwrap_or_else(|e| {
                state.add_log(format!("[Automation] Feed fetch failed: {e}"));
                String::new()
            });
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

/// Format an HTTP `Host` header value, bracketing bare IPv6 literals per RFC 9110.
fn format_host_header(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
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
    fn test_resolve_feed_endpoint_rejects_crlf_and_plaintext_http() {
        assert!(resolve_feed_endpoint("https://example.com/api\r\nHost: evil.com").is_err());
        assert!(resolve_feed_endpoint("https://example.com/api\nHost: evil.com").is_err());
        assert!(resolve_feed_endpoint("https://example.com/api HTTP/1.1").is_err());
        assert!(resolve_feed_endpoint("http://example.com/api").is_err());
        assert!(resolve_feed_endpoint("https://[::1]:443/api").is_err());
        assert!(resolve_feed_endpoint("https://[64:ff9b::127.0.0.1]:443/api").is_err());
        assert!(resolve_feed_endpoint("https://1.1.1.1:22/api").is_err());
    }

    #[test]
    fn test_chunked_decode_handles_multibyte_utf8_and_overflow_safely() {
        // Multi-byte UTF-8 ("é" is 2 bytes) + invalid UTF-8 byte 0xFF split across chunks
        // must never panic on char boundary checks.
        let mut resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        resp.extend_from_slice(b"2\r\n\xc3\xa9\r\n1\r\n\xff\r\n0\r\n\r\n");
        let decoded = extract_http_body(&resp).expect("chunked utf-8/lossy bytes");
        assert!(decoded.starts_with('é'));

        // Huge chunk size (usize::MAX) must return an Err cleanly rather than wrap or panic.
        let overflow = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n";
        assert!(extract_http_body(overflow).is_err());
    }

    #[test]
    fn test_format_host_header_brackets_ipv6() {
        assert_eq!(format_host_header("example.com", 443), "example.com:443");
        assert_eq!(format_host_header("1.1.1.1", 8443), "1.1.1.1:8443");
        assert_eq!(format_host_header("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(
            format_host_header("[2001:db8::1]", 443),
            "[2001:db8::1]:443"
        );
    }
}
