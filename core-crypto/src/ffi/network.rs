//! Blocking FFI network adapters delegating to the `iroh` mesh, hardened mDNS,
//! and embedded `arti-client` Tor Metadata Shield.

use crate::error::KyberError;
use crate::network::iroh_mesh::{MeshConfig, MobileSyncPolicy};
use crate::network::mdns::MdnsDiscoveryHandle;
use crate::network::tor_proxy;
use crate::quic_bridge;
use crate::records::{ConnectionInfo, DiscoveredLanPeer, MeshIdentity};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const QUIC_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const QUIC_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

/// Validate an optional custom `iroh-relay` HTTPS URL (rejecting plaintext HTTP,
/// loopback/private targets, or malformed hosts).
pub(crate) fn validate_custom_relay_url(raw: &str) -> Result<String, KyberError> {
    crate::network::validate_relay_url(raw)
}

pub fn generate_mesh_identity_impl() -> Result<MeshIdentity, KyberError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(&mut *seed)
        .map_err(|_| KyberError::CryptoError("CSPRNG failure".into()))?;
    let sk = iroh::SecretKey::from(*seed);
    Ok(MeshIdentity {
        endpoint_id: sk.public().to_string(),
        secret_key_hex: hex::encode(*seed),
    })
}

pub fn mesh_configure_client_impl(
    secret_key_hex: String,
    direct_p2p_enabled: bool,
    tor_shield_enabled: bool,
    custom_relay_url: String,
    always_on_low_latency: bool,
    arti_state_dir: String,
    arti_cache_dir: String,
) -> Result<String, KyberError> {
    let sk_bytes: Option<[u8; 32]> = if secret_key_hex.trim().is_empty() {
        None
    } else {
        let decoded = Zeroizing::new(
            hex::decode(secret_key_hex.trim())
                .map_err(|_| KyberError::NetworkError("Invalid mesh secret key hex".into()))?,
        );
        Some(
            <[u8; 32]>::try_from(decoded.as_slice())
                .map_err(|_| KyberError::NetworkError("Mesh secret key must be 32 bytes".into()))?,
        )
    };

    let validated_relay = validate_custom_relay_url(&custom_relay_url)?;
    let arti_dirs = if !arti_state_dir.trim().is_empty() && !arti_cache_dir.trim().is_empty() {
        Some((
            PathBuf::from(arti_state_dir.trim()),
            PathBuf::from(arti_cache_dir.trim()),
        ))
    } else {
        None
    };

    let cfg = MeshConfig {
        direct_p2p_enabled,
        tor_shield_enabled,
        custom_relay_url: if validated_relay.is_empty() {
            None
        } else {
            Some(validated_relay)
        },
        personal_relay_enabled: false,
        sync_policy: if always_on_low_latency {
            MobileSyncPolicy::AlwaysOnLowLatency
        } else {
            MobileSyncPolicy::PushToWake
        },
        arti_dirs,
        disable_relays_for_test: false,
    };

    crate::block_on_io(async move {
        let node = quic_bridge::configure_client_mesh(cfg, sk_bytes).await?;
        Ok(node.endpoint_id_string())
    })
}

pub fn mesh_connect_impl(
    endpoint_id: String,
    relay_url: Option<String>,
    direct_addrs: Vec<String>,
) -> Result<bool, KyberError> {
    let parsed_addrs: Vec<SocketAddr> = direct_addrs
        .into_iter()
        .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
        .collect();
    let eid = endpoint_id.trim().to_string();
    let relay_clean = relay_url.and_then(|r| {
        let t = r.trim().to_string();
        if t.is_empty() { None } else { Some(t) }
    });

    crate::block_on_io(async move {
        let fut = async {
            let node = quic_bridge::ensure_client_mesh_node().await?;
            if let Some(ref relay) = relay_clean
                && !node.config().tor_shield_enabled
                && !node.config().disable_relays_for_test
            {
                crate::network::verify_relay_dns_public(relay).await?;
            }
            let _ = node.register_peer_hints(&eid, relay_clean.as_deref(), &parsed_addrs)?;
            let conn = node.connect_peer(&eid).await?;
            quic_bridge::store_connection(conn, eid, relay_clean, parsed_addrs);
            Ok::<bool, KyberError>(true)
        };
        match tokio::time::timeout(QUIC_CONNECT_TIMEOUT, fut).await {
            Ok(res) => res,
            Err(_) => Err(KyberError::NetworkError(format!(
                "iroh mesh connect timed out after {}s",
                QUIC_CONNECT_TIMEOUT.as_secs()
            ))),
        }
    })
}

pub fn quic_send_and_recv_impl(stream_type: u8, body_json: String) -> Result<String, KyberError> {
    let conn = quic_bridge::get_or_reconnect()?;
    let peer = quic_bridge::active_peer_key();
    let _permit = peer
        .as_deref()
        .map(quic_bridge::acquire_in_flight_permit)
        .transpose()?;
    crate::block_on_io(async move {
        match tokio::time::timeout(
            QUIC_SEND_TIMEOUT,
            quic_bridge::quic_send_and_recv_impl(conn, stream_type, body_json),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                if let Some(p) = peer {
                    quic_bridge::close_peer(&p);
                }
                Err(KyberError::NetworkError(format!(
                    "Mesh send/recv timed out after {}s — connection reset for reconnect",
                    QUIC_SEND_TIMEOUT.as_secs()
                )))
            }
        }
    })
}

pub fn quic_send_and_recv_to_impl(
    peer_key: String,
    stream_type: u8,
    body_json: String,
) -> Result<String, KyberError> {
    let conn = quic_bridge::get_or_reconnect_for(&peer_key)?;
    let _permit = quic_bridge::acquire_in_flight_permit(&peer_key)?;
    crate::block_on_io(async move {
        match tokio::time::timeout(
            QUIC_SEND_TIMEOUT,
            quic_bridge::quic_send_and_recv_impl(conn, stream_type, body_json),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                quic_bridge::close_peer(&peer_key);
                Err(KyberError::NetworkError(format!(
                    "Mesh send/recv timed out for peer '{peer_key}' after {}s",
                    QUIC_SEND_TIMEOUT.as_secs()
                )))
            }
        }
    })
}

pub fn mesh_connection_info_impl(endpoint_id: String) -> Result<ConnectionInfo, KyberError> {
    let target = if endpoint_id.trim().is_empty() {
        quic_bridge::active_peer_key()
            .ok_or_else(|| KyberError::NetworkError("No active peer".into()))?
    } else {
        endpoint_id.trim().to_string()
    };

    let tor_shield_active = tor_proxy::active_tor_proxy_url().is_some();
    if let Some(telemetry) = quic_bridge::peer_connection_telemetry(&target) {
        let relay = quic_bridge::client_mesh_node()
            .and_then(|n| n.relay_url_string())
            .unwrap_or_default();
        return Ok(ConnectionInfo {
            is_direct_ip: telemetry.is_direct_ip,
            is_relay: telemetry.is_relay,
            tor_shield_active,
            active_path_description: telemetry.path_description,
            latency_ms: telemetry.rtt_ms,
            endpoint_id: telemetry.remote_endpoint_id,
            relay_url: relay,
        });
    }

    Ok(ConnectionInfo {
        is_direct_ip: false,
        is_relay: false,
        tor_shield_active,
        active_path_description: "Disconnected".into(),
        latency_ms: 0.0,
        endpoint_id: target,
        relay_url: String::new(),
    })
}

pub fn mdns_discover_once_impl(
    expected_token_key: Option<Vec<u8>>,
    timeout_ms: u64,
) -> Result<Vec<DiscoveredLanPeer>, KyberError> {
    if let Some(node) = quic_bridge::client_mesh_node()
        && (node.config().tor_shield_enabled || !node.config().direct_p2p_enabled)
    {
        return Err(KyberError::NetworkError(
            "mDNS LAN discovery is disabled while Direct P2P is off or Tor Shield is enabled"
                .into(),
        ));
    }
    let clamped = timeout_ms.clamp(250, 10_000);
    crate::block_on_io(async move {
        let peers = MdnsDiscoveryHandle::browse_once(
            expected_token_key.as_deref(),
            Duration::from_millis(clamped),
        )
        .await?;
        let mut flat = Vec::new();
        for p in peers {
            for addr in p.addrs {
                flat.push(DiscoveredLanPeer {
                    addr: addr.to_string(),
                    token: p.token.clone(),
                });
            }
        }
        Ok(flat)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_relay_url_rejects_plaintext_and_local_targets() {
        assert!(validate_custom_relay_url("https://relay.example.org").is_ok());
        assert!(validate_custom_relay_url("").is_ok());
        assert!(validate_custom_relay_url("http://relay.example.org").is_err());
        assert!(validate_custom_relay_url("https://127.0.0.1:443").is_err());
        assert!(validate_custom_relay_url("https://192.168.1.1:443").is_err());
        assert!(validate_custom_relay_url("https://localhost:8443").is_err());
    }
}
