use crate::error::KyberError;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// Normalize a STUN host string so it always includes a port for DNS resolution.
/// Defaults to standard STUN port 19302 if omitted.
pub(crate) fn normalize_stun_host(stun_host: &str) -> String {
    let trimmed = stun_host.trim();
    if trimmed.parse::<SocketAddr>().is_ok() {
        return trimmed.to_string();
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => format!("{v4}:19302"),
            std::net::IpAddr::V6(v6) => format!("[{v6}]:19302"),
        };
    }
    if trimmed.starts_with('[') {
        if let Some(closing) = trimmed.find(']') {
            let after = &trimmed[closing + 1..];
            if after.starts_with(':') {
                return trimmed.to_string();
            } else {
                return format!("{trimmed}:19302");
            }
        }
    }
    if let Some((_host, port)) = trimmed.rsplit_once(':') {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return trimmed.to_string();
        }
    }
    format!("{trimmed}:19302")
}

pub async fn query_stun_server(stun_host: &str) -> Result<SocketAddr, KyberError> {
    let normalized = normalize_stun_host(stun_host);
    let addrs = tokio::net::lookup_host(&normalized).await.map_err(|e| {
        KyberError::NetworkError(format!("STUN host lookup failed for {stun_host}: {e}"))
    })?;

    let stun_addr = addrs.into_iter().next().ok_or_else(|| {
        KyberError::NetworkError(format!("No IP address found for STUN host {stun_host}"))
    })?;

    let socket = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| {
        KyberError::NetworkError(format!("Failed to bind UDP socket for STUN: {e}"))
    })?;

    // STUN Binding Request (RFC 5389) header - 20 bytes
    let mut request = [0u8; 20];
    request[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    request[2..4].copy_from_slice(&0x0000u16.to_be_bytes());
    request[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());

    // Generate random 12-byte Transaction ID and cache it for response verification
    let tx_id_raw: [u8; 12] = rand::random();
    request[8..20].copy_from_slice(&tx_id_raw);
    let cached_tx_id = tx_id_raw;

    socket
        .send_to(&request, stun_addr)
        .await
        .map_err(|e| KyberError::NetworkError(format!("Failed to send STUN request: {e}")))?;

    let mut buf = [0u8; 512];
    let (len, src_addr) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        socket.recv_from(&mut buf),
    )
    .await
    .map_err(|_| KyberError::NetworkError("STUN response timeout".to_string()))?
    .map_err(|e| KyberError::NetworkError(format!("Failed to receive STUN response: {e}")))?;

    // Audit KYP-2026-02 #5: the response must come from the resolved STUN
    // server address we sent the request to. STUN Binding is unauthenticated
    // and the transaction ID travels in cleartext, so an on-path attacker who
    // observes the request can inject a spoofed response carrying a fabricated
    // XOR-MAPPED-ADDRESS — unless the source address is verified. A response
    // from any other source is rejected outright.
    if src_addr.ip() != stun_addr.ip() || src_addr.port() != stun_addr.port() {
        return Err(KyberError::NetworkError(format!(
            "STUN response source mismatch: got {src_addr}, expected {stun_addr} — rejecting spoofed response"
        )));
    }

    parse_stun_response(&buf[..len], &cached_tx_id)
}

pub(crate) fn parse_stun_response(
    buf: &[u8],
    cached_tx_id: &[u8; 12],
) -> Result<SocketAddr, KyberError> {
    let len = buf.len();
    if len < 20 {
        return Err(KyberError::NetworkError(
            "STUN response too short".to_string(),
        ));
    }
    // Validate STUN message length field (bytes 2-4) against actual payload
    let msg_length = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if !msg_length.is_multiple_of(4) {
        return Err(KyberError::NetworkError(format!(
            "STUN message length ({}) is not a multiple of 4 (RFC 5389 §6)",
            msg_length
        )));
    }
    if msg_length + 20 > len {
        return Err(KyberError::NetworkError(format!(
            "STUN message length field ({}) exceeds actual payload ({})",
            msg_length + 20,
            len
        )));
    }

    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != 0x0101 {
        return Err(KyberError::NetworkError(format!(
            "STUN response was not success: {msg_type:04x}"
        )));
    }

    // Validate transaction ID matches our request (constant-time)
    if subtle::ConstantTimeEq::ct_ne(&cached_tx_id[..], &buf[8..20]).into() {
        return Err(KyberError::NetworkError(
            "STUN transaction ID mismatch".to_string(),
        ));
    }

    let effective_len = msg_length + 20;
    let mut pos = 20;
    let mut mapped_addr: Option<SocketAddr> = None;
    let mut fingerprint_ok: Option<bool> = None;

    while pos < effective_len {
        if pos + 4 > effective_len {
            return Err(KyberError::NetworkError(
                "Truncated STUN attribute header".to_string(),
            ));
        }
        let attr_start = pos;
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let attr_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;

        // Validate attr_len before accessing attr_value — attacker-controlled
        // length values could cause out-of-bounds reads.
        if attr_len > 512 || pos + attr_len > effective_len {
            return Err(KyberError::NetworkError(format!(
                "Malformed STUN attribute length {attr_len} exceeds message bounds"
            )));
        }
        let attr_value = &buf[pos..pos + attr_len];
        pos += attr_len;

        // 4-byte alignment padding per RFC 5389 §15
        // (STUN attributes are 4-byte aligned in the message)
        let padded_len = (attr_len + 3) & !3;
        let padding = padded_len - attr_len;
        if pos + padding > effective_len {
            return Err(KyberError::NetworkError(
                "STUN attribute padding exceeds message bounds".to_string(),
            ));
        }
        pos += padding;

        match attr_type {
            0x0001 => {
                // MAPPED-ADDRESS (RFC 5389 §15.1)
                if attr_len >= 8 {
                    let family = attr_value[1];
                    let port = u16::from_be_bytes([attr_value[2], attr_value[3]]);
                    if family == 1 {
                        let ip = std::net::Ipv4Addr::new(
                            attr_value[4],
                            attr_value[5],
                            attr_value[6],
                            attr_value[7],
                        );
                        mapped_addr = Some(SocketAddr::new(std::net::IpAddr::V4(ip), port));
                    } else if family == 2 && attr_len >= 20 {
                        let mut ip_bytes = [0u8; 16];
                        ip_bytes.copy_from_slice(&attr_value[4..20]);
                        let ip = std::net::Ipv6Addr::from(ip_bytes);
                        mapped_addr = Some(SocketAddr::new(std::net::IpAddr::V6(ip), port));
                    }
                }
            }
            0x0020 => {
                // XOR-MAPPED-ADDRESS (preferred over MAPPED-ADDRESS, RFC 5389 §15.2)
                if attr_len >= 8 {
                    let family = attr_value[1];
                    let xport = u16::from_be_bytes([attr_value[2], attr_value[3]]);
                    let port = xport ^ 0x2112; // XOR port with magic cookie high 16 bits
                    let cookie_bytes = 0x2112A442u32.to_be_bytes();
                    if family == 1 {
                        let xip = [attr_value[4], attr_value[5], attr_value[6], attr_value[7]];
                        let ip = std::net::Ipv4Addr::new(
                            xip[0] ^ cookie_bytes[0],
                            xip[1] ^ cookie_bytes[1],
                            xip[2] ^ cookie_bytes[2],
                            xip[3] ^ cookie_bytes[3],
                        );
                        mapped_addr = Some(SocketAddr::new(std::net::IpAddr::V4(ip), port));
                    } else if family == 2 && attr_len >= 20 {
                        let mut ip_bytes = [0u8; 16];
                        for i in 0..16 {
                            let xor_key = if i < 4 {
                                cookie_bytes[i]
                            } else {
                                cached_tx_id[i - 4]
                            };
                            ip_bytes[i] = attr_value[4 + i] ^ xor_key;
                        }
                        let ip = std::net::Ipv6Addr::from(ip_bytes);
                        mapped_addr = Some(SocketAddr::new(std::net::IpAddr::V6(ip), port));
                    }
                }
            }
            0x8028
                // FINGERPRINT attribute (RFC 5389 §15.5)
                if attr_len == 4 => {
                    let claimed_crc32 = u32::from_be_bytes([
                        attr_value[0],
                        attr_value[1],
                        attr_value[2],
                        attr_value[3],
                    ]);
                    // RFC 5389 §15.5: "The value of the attribute is computed as the CRC-32
                    // of the STUN message up to (but excluding) the FINGERPRINT attribute itself,
                    // XOR'd with the 32-bit value 0x5354554e... So, the 32-bit CRC covers the STUN
                    // message up to, but not including, the FINGERPRINT attribute header."
                    let computed_crc32 = crc32fast::hash(&buf[..attr_start]) ^ 0x5354554e;
                    let is_valid = computed_crc32 == claimed_crc32;
                    fingerprint_ok = Some(is_valid);
                    if !is_valid {
                        tracing::warn!("STUN FINGERPRINT validation failed");
                    }
                }
            _ => {
                // Unknown attribute — skip per RFC 5389
            }
        }
    }

    if pos != effective_len {
        return Err(KyberError::NetworkError(format!(
            "STUN message length mismatch: parsed {pos} bytes, expected {effective_len}"
        )));
    }

    // Audit KYP-2026-02 #5: a FINGERPRINT MISMATCH is FATAL — the CRC32
    // FINGERPRINT is not a MAC, but a mismatch still proves the response was
    // corrupted or synthesized, and must never be accepted "with a warning".
    // (A response without a FINGERPRINT attribute is still accepted: it is
    // optional under RFC 5389, and legacy servers omit it.)
    if fingerprint_ok == Some(false) {
        return Err(KyberError::NetworkError(
            "STUN FINGERPRINT validation failed — rejecting response".to_string(),
        ));
    }

    // Prefer XOR-MAPPED-ADDRESS over MAPPED-ADDRESS per RFC 5389
    if let Some(addr) = mapped_addr {
        return Ok(addr);
    }

    Err(KyberError::NetworkError(
        "No valid mapped address found in STUN response".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_normalize_stun_host() {
        assert_eq!(
            normalize_stun_host("stun.l.google.com"),
            "stun.l.google.com:19302"
        );
        assert_eq!(
            normalize_stun_host("stun.l.google.com:3478"),
            "stun.l.google.com:3478"
        );
        assert_eq!(normalize_stun_host("192.0.2.1"), "192.0.2.1:19302");
        assert_eq!(normalize_stun_host("192.0.2.1:3478"), "192.0.2.1:3478");
        assert_eq!(normalize_stun_host("2001:db8::1"), "[2001:db8::1]:19302");
        assert_eq!(
            normalize_stun_host("[2001:db8::1]:3478"),
            "[2001:db8::1]:3478"
        );
    }

    #[test]
    fn test_parse_stun_response_truncated_attribute_fails() {
        let tx_id = [7u8; 12];
        let mut msg = create_test_stun_message(&tx_id, Ipv4Addr::new(1, 2, 3, 4), 1234, false);
        // Append a 2-byte truncated attribute header and increment message length field by 4
        let orig_len = u16::from_be_bytes([msg[2], msg[3]]);
        msg[2..4].copy_from_slice(&(orig_len + 4).to_be_bytes());
        msg.extend_from_slice(&[0x00, 0x01]); // only 2 bytes instead of 4

        let err = parse_stun_response(&msg, &tx_id).unwrap_err();
        assert!(matches!(err, KyberError::NetworkError(_)));
    }

    #[test]
    fn test_parse_stun_response_attribute_length_overflow_fails() {
        let tx_id = [7u8; 12];
        let mut msg = create_test_stun_message(&tx_id, Ipv4Addr::new(1, 2, 3, 4), 1234, false);
        // Append an attribute with length greater than effective_len
        let orig_len = u16::from_be_bytes([msg[2], msg[3]]);
        msg[2..4].copy_from_slice(&(orig_len + 8).to_be_bytes());
        msg.extend_from_slice(&0x0001u16.to_be_bytes()); // attr type
        msg.extend_from_slice(&100u16.to_be_bytes()); // attr len exceeds remaining 4 bytes
        msg.extend_from_slice(&[0u8; 4]);

        let err = parse_stun_response(&msg, &tx_id).unwrap_err();
        assert!(matches!(err, KyberError::NetworkError(_)));
        assert!(err.to_string().contains("exceeds message bounds"));
    }

    fn create_test_stun_message(
        tx_id: &[u8; 12],
        ip: Ipv4Addr,
        port: u16,
        include_fingerprint: bool,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        // STUN Success Response: 0x0101
        msg.extend_from_slice(&0x0101u16.to_be_bytes());
        // Length field placeholder (2 bytes)
        msg.extend_from_slice(&0x0000u16.to_be_bytes());
        // Magic Cookie: 0x2112A442
        msg.extend_from_slice(&0x2112A442u32.to_be_bytes());
        // Transaction ID (12 bytes)
        msg.extend_from_slice(tx_id);

        // XOR-MAPPED-ADDRESS attribute:
        // Type: 0x0020, Length: 8
        msg.extend_from_slice(&0x0020u16.to_be_bytes());
        msg.extend_from_slice(&0x0008u16.to_be_bytes());
        msg.push(0x00); // reserved
        msg.push(0x01); // IPv4 family
        let xport = port ^ 0x2112;
        msg.extend_from_slice(&xport.to_be_bytes());
        let ip_octets = ip.octets();
        let cookie_bytes = 0x2112A442u32.to_be_bytes();
        let xip = [
            ip_octets[0] ^ cookie_bytes[0],
            ip_octets[1] ^ cookie_bytes[1],
            ip_octets[2] ^ cookie_bytes[2],
            ip_octets[3] ^ cookie_bytes[3],
        ];
        msg.extend_from_slice(&xip);

        if include_fingerprint {
            // Include FINGERPRINT attribute:
            // STUN length field in header must include all attributes including FINGERPRINT (8 bytes)
            let total_attr_len = (msg.len() - 20 + 8) as u16;
            msg[2..4].copy_from_slice(&total_attr_len.to_be_bytes());

            // Type 0x8028, Length 4
            msg.extend_from_slice(&0x8028u16.to_be_bytes());
            msg.extend_from_slice(&0x0004u16.to_be_bytes());
            // Compute CRC-32 over message up to (excluding) FINGERPRINT header
            let crc = crc32fast::hash(&msg[..msg.len() - 4]) ^ 0x5354554e;
            msg.extend_from_slice(&crc.to_be_bytes());
        } else {
            let total_attr_len = (msg.len() - 20) as u16;
            msg[2..4].copy_from_slice(&total_attr_len.to_be_bytes());
        }

        msg
    }

    #[test]
    fn test_parse_stun_response_with_valid_fingerprint() {
        let tx_id = [7u8; 12];
        let expected_ip = Ipv4Addr::new(203, 0, 113, 195);
        let expected_port = 54321;
        let msg = create_test_stun_message(&tx_id, expected_ip, expected_port, true);

        let parsed =
            parse_stun_response(&msg, &tx_id).expect("valid stun response with fingerprint");
        assert_eq!(
            parsed,
            SocketAddr::new(IpAddr::V4(expected_ip), expected_port)
        );
    }

    #[test]
    fn test_parse_stun_response_without_fingerprint() {
        let tx_id = [42u8; 12];
        let expected_ip = Ipv4Addr::new(198, 51, 100, 1);
        let expected_port = 12345;
        let msg = create_test_stun_message(&tx_id, expected_ip, expected_port, false);

        let parsed =
            parse_stun_response(&msg, &tx_id).expect("valid stun response without fingerprint");
        assert_eq!(
            parsed,
            SocketAddr::new(IpAddr::V4(expected_ip), expected_port)
        );
    }

    #[test]
    fn test_parse_stun_response_tampered_fingerprint_rejected() {
        let tx_id = [9u8; 12];
        let mut msg = create_test_stun_message(&tx_id, Ipv4Addr::new(1, 2, 3, 4), 8080, true);
        // Tamper with last byte of CRC32
        let last = msg.len() - 1;
        msg[last] ^= 0xFF;

        let err = parse_stun_response(&msg, &tx_id).unwrap_err();
        assert!(matches!(err, KyberError::NetworkError(_)));
        assert!(err.to_string().contains("FINGERPRINT validation failed"));
    }

    #[test]
    fn test_parse_stun_response_tx_id_mismatch() {
        let tx_id = [1u8; 12];
        let wrong_tx_id = [2u8; 12];
        let msg = create_test_stun_message(&tx_id, Ipv4Addr::new(10, 0, 0, 1), 9000, true);

        let err = parse_stun_response(&msg, &wrong_tx_id).unwrap_err();
        assert!(matches!(err, KyberError::NetworkError(_)));
        assert!(err.to_string().contains("transaction ID mismatch"));
    }

    #[test]
    fn test_parse_stun_response_ipv6_xor_mapped() {
        use std::net::Ipv6Addr;
        let tx_id = [0x55u8; 12];
        let expected_ip = Ipv6Addr::new(
            0x2001, 0x0db8, 0x85a3, 0x0000, 0x0000, 0x8a2e, 0x0370, 0x7334,
        );
        let expected_port = 45678;

        let mut msg = Vec::new();
        msg.extend_from_slice(&0x0101u16.to_be_bytes());
        msg.extend_from_slice(&0x0018u16.to_be_bytes()); // length: 24 bytes (header 4 + value 20)
        msg.extend_from_slice(&0x2112A442u32.to_be_bytes());
        msg.extend_from_slice(&tx_id);

        // XOR-MAPPED-ADDRESS (0x0020), length 20
        msg.extend_from_slice(&0x0020u16.to_be_bytes());
        msg.extend_from_slice(&0x0014u16.to_be_bytes());
        msg.push(0x00); // reserved
        msg.push(0x02); // IPv6 family
        let xport: u16 = expected_port ^ 0x2112;
        msg.extend_from_slice(&xport.to_be_bytes());

        let cookie_bytes = 0x2112A442u32.to_be_bytes();
        let raw_ip = expected_ip.octets();
        let mut xip = [0u8; 16];
        for i in 0..16 {
            let xor_key = if i < 4 { cookie_bytes[i] } else { tx_id[i - 4] };
            xip[i] = raw_ip[i] ^ xor_key;
        }
        msg.extend_from_slice(&xip);

        let parsed = parse_stun_response(&msg, &tx_id).expect("valid IPv6 STUN response");
        assert_eq!(
            parsed,
            SocketAddr::new(IpAddr::V6(expected_ip), expected_port)
        );
    }
}
