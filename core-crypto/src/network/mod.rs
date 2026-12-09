pub const DEFAULT_KYBERPIPE_PORT: u16 = 9876;

pub mod iroh_mesh;
pub mod mdns;
pub mod path_migration;
pub mod tor_proxy;

pub use iroh_mesh::{
    CandidateExchangePayload, IrohMeshNode, KYBERPIPE_ALPN, MAX_MESH_FRAME_BYTES, MeshConfig,
    MeshPathInfo, MobileSyncPolicy, RelayForwardEnvelope, STREAM_CANDIDATES, STREAM_CLIPBOARD,
    STREAM_FILE, STREAM_MEDIA, STREAM_PAIRING, STREAM_POLL, STREAM_REKEY_ACK, STREAM_RELAY_DELIVER,
    STREAM_RELAY_FORWARD, STREAM_SMS, STREAM_UNPAIR, forward_attributed_envelope,
    forward_blind_envelope, is_allowed_relay_inner_stream, recv_mesh_body, recv_mesh_header,
    send_mesh_frame, validate_relay_url, verify_relay_dns_public,
};
pub use mdns::{
    DiscoveredMdnsPeer, MDNS_SERVICE_TYPE, MdnsDiscoveryHandle, compute_rotating_token,
    current_epoch_bucket, verify_rotating_token,
};
pub use path_migration::PathMigrationManager;
pub use tor_proxy::{
    ArtiTorProxy, active_tor_proxy_url, default_arti_dirs, ensure_tor_shield_started,
    is_disallowed_ip, sanitize_proxy_url, stop_tor_shield,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_migration_challenge_response() {
        let sk = b"test-session-key-0123456789";
        let (challenge, response) = PathMigrationManager::create_path_challenge(sk);
        assert!(PathMigrationManager::verify_path_response(
            sk, &challenge, &response
        ));
        assert!(!PathMigrationManager::verify_path_response(
            sk,
            &challenge,
            "invalid-token"
        ));
    }
}
