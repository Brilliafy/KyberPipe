//! Hardened on-demand mDNS LAN discovery (`_kyberpipe._udp.local.`).
//!
//! Replaces the legacy 30-second cleartext UDP broadcast beacon (port 9877).
//! Key security properties:
//! - On-demand only: started explicitly during pairing/LAN discovery and stopped
//!   when discovery completes or is disabled.
//! - Rotating privacy-preserving tokens: TXT records carry `tok=<32-hex>` =
//!   truncated `HMAC-SHA256(key, "kyberpipe-mdns-token-v1:" || bucket_be)`
//!   rotated every 5 minutes (`unix_secs / 300`).
//! - Zero PII on the LAN wire: never advertises device names, usernames, OS
//!   metadata, or raw long-lived public keys in mDNS instance names or TXT.

use crate::error::KyberError;
use aws_lc_rs::hmac;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Service type registered/browsed on the local link only during active discovery.
pub const MDNS_SERVICE_TYPE: &str = "_kyberpipe._udp.local.";
/// Length of a mDNS discovery token epoch bucket in seconds (5 minutes).
pub const MDNS_TOKEN_BUCKET_SECS: u64 = 300;
/// Protocol version tag emitted in TXT records.
const MDNS_PROTO_VERSION: &str = "2";

/// Compute the 5-minute epoch bucket for the current wall clock.
#[must_use]
pub fn current_epoch_bucket() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / MDNS_TOKEN_BUCKET_SECS
}

/// Compute a 16-byte (32-hex-char) rotating HMAC-SHA256 token for `bucket`.
///
/// The `token_key` should be derived from the paired session key or pairing
/// nonce (`[u8; 32]`) so passive LAN sniffers cannot correlate the host across
/// epochs without holding the pairing secret.
#[must_use]
pub fn compute_rotating_token(token_key: &[u8], bucket: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, token_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"kyberpipe-mdns-token-v1:");
    ctx.update(&bucket.to_be_bytes());
    let tag = ctx.sign();
    hex::encode(&tag.as_ref()[..16])
}

/// Verify an observed TXT `tok` against `token_key` across `[bucket-1, bucket, bucket+1]`
/// using constant-time comparison to allow ±5 min clock skew across devices.
#[must_use]
pub fn verify_rotating_token(token_key: &[u8], observed_token: &str, now_bucket: u64) -> bool {
    if observed_token.len() != 32 || !observed_token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let observed_bytes = observed_token.as_bytes();
    let buckets = [
        now_bucket.saturating_sub(1),
        now_bucket,
        now_bucket.saturating_add(1),
    ];
    let mut matched = 0u8;
    for b in buckets {
        let expected = compute_rotating_token(token_key, b);
        if bool::from(expected.as_bytes().ct_eq(observed_bytes)) {
            matched = 1;
        }
    }
    matched == 1
}

/// Peer candidate discovered over on-demand mDNS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredMdnsPeer {
    pub addrs: Vec<SocketAddr>,
    pub token: String,
}

/// Active on-demand mDNS responder/browser guard. Dropping this handle shuts
/// down the underlying `ServiceDaemon` thread cleanly.
pub struct MdnsDiscoveryHandle {
    daemon: Mutex<Option<ServiceDaemon>>,
}

impl MdnsDiscoveryHandle {
    /// Advertise an anonymous rotating token on the local network while pairing
    /// or active LAN sync is open. Instance name is the short token prefix so no
    /// host name or public key leaks over multicast.
    pub fn advertise(
        token_key: &[u8],
        local_ip: IpAddr,
        quic_port: u16,
    ) -> Result<Self, KyberError> {
        let daemon = ServiceDaemon::new()
            .map_err(|e| KyberError::NetworkError(format!("mDNS daemon start failed: {e}")))?;
        let token = compute_rotating_token(token_key, current_epoch_bucket());
        let instance_name = format!("kp-{}", &token[..12]);
        let host_label = format!("kp-{}.local.", &token[..8]);
        let ip_str = local_ip.to_string();
        let port_str = quic_port.to_string();
        let props = [
            ("v", MDNS_PROTO_VERSION),
            ("tok", token.as_str()),
            ("p", port_str.as_str()),
        ];

        let info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_label,
            ip_str.as_str(),
            quic_port,
            &props[..],
        )
        .map_err(|e| KyberError::NetworkError(format!("mDNS ServiceInfo error: {e}")))?;

        daemon
            .register(info)
            .map_err(|e| KyberError::NetworkError(format!("mDNS register failed: {e}")))?;

        Ok(Self {
            daemon: Mutex::new(Some(daemon)),
        })
    }

    /// Perform a bounded one-shot browse for `_kyberpipe._udp.local.` services
    /// whose rotating TXT token matches `expected_token_key` (mandatory).
    pub async fn browse_once(
        expected_token_key: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Vec<DiscoveredMdnsPeer>, KyberError> {
        let token_key = expected_token_key
            .filter(|k| !k.is_empty())
            .ok_or_else(|| {
                KyberError::NetworkError(
                    "mDNS discovery requires a non-empty pairing token key".into(),
                )
            })?;
        let daemon = ServiceDaemon::new()
            .map_err(|e| KyberError::NetworkError(format!("mDNS browse start failed: {e}")))?;
        let receiver = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|e| KyberError::NetworkError(format!("mDNS browse failed: {e}")))?;

        let deadline = tokio::time::Instant::now() + timeout;
        let seen = Arc::new(Mutex::new(HashSet::<SocketAddr>::new()));
        let mut results = Vec::new();
        let now_bucket = current_epoch_bucket();

        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, receiver.recv_async()).await {
                Ok(Ok(ServiceEvent::ServiceResolved(info))) => {
                    let token = info.get_property_val_str("tok").unwrap_or_default();
                    let version = info.get_property_val_str("v").unwrap_or_default();
                    if version != MDNS_PROTO_VERSION {
                        continue;
                    }
                    if !verify_rotating_token(token_key, token, now_bucket) {
                        continue;
                    }
                    let port = info.get_port();
                    if port == 0 {
                        continue;
                    }
                    let mut peer_addrs = Vec::new();
                    let mut guard = seen.lock().unwrap_or_else(|e| e.into_inner());
                    for scoped in info.get_addresses() {
                        let ip = scoped.to_ip_addr();
                        let sock = SocketAddr::new(ip, port);
                        if !crate::network::iroh_mesh::is_allowed_direct_candidate(&sock, false) {
                            continue;
                        }
                        if guard.insert(sock) {
                            peer_addrs.push(sock);
                        }
                    }
                    if !peer_addrs.is_empty() {
                        results.push(DiscoveredMdnsPeer {
                            addrs: peer_addrs,
                            token: token.to_string(),
                        });
                    }
                }
                Ok(Ok(_other)) => {}
                Ok(Err(_)) | Err(_) => break,
            }
        }

        let _ = daemon.shutdown();
        Ok(results)
    }

    /// Stop advertising immediately.
    pub fn shutdown(&self) {
        if let Some(daemon) = self.daemon.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = daemon.shutdown();
        }
    }
}

impl Drop for MdnsDiscoveryHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotating_token_verifies_across_adjacent_buckets_only() {
        let key_a = b"pairing-secret-key-material-32b!";
        let key_b = b"different-secret-key-material-32";
        let bucket = 5_800_000u64;

        let tok_curr = compute_rotating_token(key_a, bucket);
        let tok_prev = compute_rotating_token(key_a, bucket - 1);
        let tok_next = compute_rotating_token(key_a, bucket + 1);
        let tok_old = compute_rotating_token(key_a, bucket - 2);

        assert_eq!(tok_curr.len(), 32);
        assert_ne!(tok_curr, tok_prev);
        assert!(verify_rotating_token(key_a, &tok_curr, bucket));
        assert!(verify_rotating_token(key_a, &tok_prev, bucket));
        assert!(verify_rotating_token(key_a, &tok_next, bucket));

        assert!(!verify_rotating_token(key_a, &tok_old, bucket));
        assert!(!verify_rotating_token(key_b, &tok_curr, bucket));
        assert!(!verify_rotating_token(key_a, "not-valid-hex", bucket));
    }

    #[tokio::test]
    async fn browse_once_requires_non_empty_token_key() {
        assert!(
            MdnsDiscoveryHandle::browse_once(None, Duration::from_millis(50))
                .await
                .is_err()
        );
        assert!(
            MdnsDiscoveryHandle::browse_once(Some(b""), Duration::from_millis(50))
                .await
                .is_err()
        );
    }
}
