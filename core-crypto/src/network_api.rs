//! UniFFI Network, `iroh` Mesh, Embedded Tor Shield, mDNS, Hybrid Noise E2E,
//! and Flight Recorder API.

use crate::crypto::noise::NoiseE2eSession;
use crate::error::KyberError;
use crate::{
    ConnectionInfo, DiscoveredLanPeer, MeshIdentity, ensure_panic_hook_installed, ffi, network,
    quic_bridge,
};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

// ── Noise E2E Handle Registry (for Android / cross-platform E2E streams) ──

static NOISE_SESSIONS: LazyLock<Mutex<HashMap<u64, NoiseE2eSession>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_NOISE_HANDLE: AtomicU64 = AtomicU64::new(1);

#[uniffi::export]
pub fn noise_xxhfs_new(
    initiator: bool,
    local_x25519_sk: Vec<u8>,
    prologue: Vec<u8>,
) -> Result<u64, KyberError> {
    ensure_panic_hook_installed();
    let sk: [u8; 32] =
        local_x25519_sk
            .as_slice()
            .try_into()
            .map_err(|_| KyberError::InvalidKeyLength {
                expected: 32,
                got: local_x25519_sk.len() as u64,
            })?;
    let session = NoiseE2eSession::new_xxhfs(initiator, &sk, &prologue, None)?;
    let id = NEXT_NOISE_HANDLE.fetch_add(1, Ordering::Relaxed);
    NOISE_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, session);
    Ok(id)
}

#[uniffi::export]
pub fn noise_ikhfs_new(
    initiator: bool,
    local_x25519_sk: Vec<u8>,
    remote_x25519_pk: Option<Vec<u8>>,
    prologue: Vec<u8>,
) -> Result<u64, KyberError> {
    ensure_panic_hook_installed();
    let sk: [u8; 32] =
        local_x25519_sk
            .as_slice()
            .try_into()
            .map_err(|_| KyberError::InvalidKeyLength {
                expected: 32,
                got: local_x25519_sk.len() as u64,
            })?;
    let remote_arr: Option<[u8; 32]> = remote_x25519_pk
        .as_deref()
        .map(|s| {
            <[u8; 32]>::try_from(s).map_err(|_| KyberError::InvalidKeyLength {
                expected: 32,
                got: s.len() as u64,
            })
        })
        .transpose()?;
    let session = NoiseE2eSession::new_ikhfs(initiator, &sk, remote_arr.as_ref(), &prologue, None)?;
    let id = NEXT_NOISE_HANDLE.fetch_add(1, Ordering::Relaxed);
    NOISE_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(id, session);
    Ok(id)
}

#[uniffi::export]
pub fn noise_write_message(handle: u64, payload: Vec<u8>) -> Result<Vec<u8>, KyberError> {
    ensure_panic_hook_installed();
    let mut map = NOISE_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    let s = map
        .get_mut(&handle)
        .ok_or_else(|| KyberError::CryptoError("Invalid Noise handle".into()))?;
    s.write_message(&payload)
}

#[uniffi::export]
pub fn noise_read_message(handle: u64, message: Vec<u8>) -> Result<Vec<u8>, KyberError> {
    ensure_panic_hook_installed();
    let mut map = NOISE_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    let s = map
        .get_mut(&handle)
        .ok_or_else(|| KyberError::CryptoError("Invalid Noise handle".into()))?;
    s.read_message(&message)
}

#[uniffi::export]
pub fn noise_is_transport(handle: u64) -> bool {
    let map = NOISE_SESSIONS.lock().unwrap_or_else(|e| e.into_inner());
    map.get(&handle).is_some_and(NoiseE2eSession::is_transport)
}

#[uniffi::export]
pub fn noise_destroy(handle: u64) {
    let _ = NOISE_SESSIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&handle);
}

// ── iroh Mesh Transport ──

#[uniffi::export]
pub fn generate_mesh_identity() -> Result<MeshIdentity, KyberError> {
    ensure_panic_hook_installed();
    ffi::network::generate_mesh_identity_impl()
}

#[uniffi::export]
pub fn mesh_configure_client(
    secret_key_hex: String,
    direct_p2p_enabled: bool,
    tor_shield_enabled: bool,
    custom_relay_url: String,
    always_on_low_latency: bool,
    arti_state_dir: String,
    arti_cache_dir: String,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::network::mesh_configure_client_impl(
        secret_key_hex,
        direct_p2p_enabled,
        tor_shield_enabled,
        custom_relay_url,
        always_on_low_latency,
        arti_state_dir,
        arti_cache_dir,
    )
}

#[uniffi::export]
pub fn mesh_connect(
    endpoint_id: String,
    relay_url: Option<String>,
    direct_addrs: Vec<String>,
) -> Result<bool, KyberError> {
    ensure_panic_hook_installed();
    ffi::network::mesh_connect_impl(endpoint_id, relay_url, direct_addrs)
}

#[uniffi::export]
pub fn quic_note_peer_candidate_address(peer_key: String, addr: String) -> bool {
    ensure_panic_hook_installed();
    let Ok(sock_addr) = addr.trim().parse::<std::net::SocketAddr>() else {
        return false;
    };
    quic_bridge::note_peer_candidate_address(&peer_key, sock_addr)
}

#[uniffi::export]
pub fn quic_send_and_recv(stream_type: u8, body_json: String) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::network::quic_send_and_recv_impl(stream_type, body_json)
}

#[uniffi::export]
pub fn quic_send_and_recv_to(
    peer_key: String,
    stream_type: u8,
    body_json: String,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::network::quic_send_and_recv_to_impl(peer_key, stream_type, body_json)
}

#[uniffi::export]
pub fn mesh_send_relay_forward(
    relay_peer_id: String,
    target_endpoint_id: String,
    inner_stream_type: u8,
    encrypted_payload: Vec<u8>,
) -> Result<Vec<u8>, KyberError> {
    ensure_panic_hook_installed();
    crate::block_on_io(async move {
        quic_bridge::quic_send_relay_forward_impl(
            &relay_peer_id,
            &target_endpoint_id,
            inner_stream_type,
            &encrypted_payload,
        )
        .await
    })
}

/// Seal the relayed request E2E with the target peer's `relay_e2e_key`, forward
/// it blindly through `relay_peer_id`, and fail closed unless the response
/// decrypts and authenticates for the exact `(sender, target, stream, request_id)`.
#[uniffi::export]
pub fn mesh_send_e2e_relay_forward(
    relay_peer_id: String,
    target_peer_identity: String,
    target_endpoint_id: String,
    inner_stream_type: u8,
    plaintext_payload: Vec<u8>,
) -> Result<Vec<u8>, KyberError> {
    ensure_panic_hook_installed();
    crate::block_on_io(async move {
        quic_bridge::quic_send_e2e_relay_forward_impl(
            &relay_peer_id,
            &target_peer_identity,
            &target_endpoint_id,
            inner_stream_type,
            &plaintext_payload,
        )
        .await
    })
}

#[uniffi::export]
pub fn mesh_connection_info(endpoint_id: String) -> Result<ConnectionInfo, KyberError> {
    ensure_panic_hook_installed();
    ffi::network::mesh_connection_info_impl(endpoint_id)
}

#[uniffi::export]
pub fn quic_is_connected() -> bool {
    quic_bridge::is_quic_connected()
}

#[uniffi::export]
pub fn quic_registered_peers() -> Vec<String> {
    quic_bridge::peer_keys()
}

#[uniffi::export]
pub fn quic_bridge_touch() -> Result<(), KyberError> {
    ensure_panic_hook_installed();
    quic_bridge::touch_connection();
    let _ = quic_bridge::get_or_reconnect()?;
    Ok(())
}

#[uniffi::export]
pub fn mesh_pause_for_doze() {
    quic_bridge::pause_for_doze();
}

#[uniffi::export]
pub fn quic_close() {
    quic_bridge::close_connection();
}

#[uniffi::export]
pub fn quic_close_peer(peer_key: String) {
    quic_bridge::close_peer(&peer_key);
}

// ── Hardened On-Demand mDNS & Embedded Arti Tor Shield ──

#[uniffi::export]
pub fn mdns_discover_once(
    expected_token_key: Option<Vec<u8>>,
    timeout_ms: u64,
) -> Result<Vec<DiscoveredLanPeer>, KyberError> {
    ensure_panic_hook_installed();
    ffi::network::mdns_discover_once_impl(expected_token_key, timeout_ms)
}

#[uniffi::export]
pub fn tor_shield_start(
    arti_state_dir: String,
    arti_cache_dir: String,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    let custom = if !arti_state_dir.trim().is_empty() && !arti_cache_dir.trim().is_empty() {
        Some((
            PathBuf::from(arti_state_dir.trim()),
            PathBuf::from(arti_cache_dir.trim()),
        ))
    } else {
        None
    };
    crate::block_on_io(async move {
        let url = network::ensure_tor_shield_started(custom).await?;
        Ok(network::active_tor_proxy_url()
            .unwrap_or_else(|| network::sanitize_proxy_url(&url))
            .to_string())
    })
}

#[uniffi::export]
pub fn tor_shield_stop() {
    crate::block_on_io(async {
        network::stop_tor_shield().await;
    });
}

#[uniffi::export]
pub fn tor_shield_active() -> bool {
    network::active_tor_proxy_url().is_some()
}

// ── Diagnostic Flight Recorder (AUDIT F21) ──

const MAX_RECENT_EVENTS: usize = 32;

static FLIGHT_RECORDER: LazyLock<Mutex<VecDeque<String>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)));

fn record_event(msg: String) {
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let entry = format!("{ts_ms} {msg}");
    let mut guard = FLIGHT_RECORDER.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_RECENT_EVENTS {
        guard.pop_front();
    }
    guard.push_back(entry);
}

#[uniffi::export]
pub fn quic_record_decrypt_outcome(label: String, outcome: String) {
    ensure_panic_hook_installed();
    record_event(format!("DECRYPT {label} outcome={outcome}"));
}

#[uniffi::export]
pub fn quic_recent_events() -> Vec<String> {
    ensure_panic_hook_installed();
    FLIGHT_RECORDER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .cloned()
        .collect()
}
