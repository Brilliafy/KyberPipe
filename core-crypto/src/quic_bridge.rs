//! Persistent `iroh` QUIC peer connection registry, bounded candidate tracking,
//! per-peer reconnect coordination, and multi-hop relay forwarding.

use crate::error::KyberError;
use crate::network::iroh_mesh::{
    IrohMeshNode, MAX_MESH_FRAME_BYTES, MeshConfig, MeshPathInfo, RelayForwardEnvelope,
    STREAM_RELAY_FORWARD, forward_attributed_envelope, is_allowed_direct_candidate,
    is_allowed_relay_inner_stream, recv_mesh_body, recv_mesh_header, send_mesh_frame,
};
use crate::network::tor_proxy;
use iroh::endpoint::Connection;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, LazyLock, Mutex};

/// Per-peer connection state keyed by cryptographic `EndpointId`.
pub struct ManagedConnection {
    pub conn: Option<Connection>,
    pub config: Option<ConnConfig>,
    pub last_activity: std::time::Instant,
}

#[derive(Clone)]
pub struct ConnConfig {
    pub endpoint_id: String,
    pub relay_url: Option<String>,
    pub candidates: Vec<SocketAddr>,
}

/// Cap on per-peer direct IP candidates (defense against beacon/mDNS bloat).
const MAX_CANDIDATE_ADDRESSES: usize = 4;

/// Shared singleton mesh endpoint and its 32-byte secret seed.
type ClientMeshEntry = (Arc<IrohMeshNode>, Option<[u8; 32]>);

static CLIENT_MESH_NODE: LazyLock<Mutex<Option<ClientMeshEntry>>> =
    LazyLock::new(|| Mutex::new(None));

static QUIC_CONNECTIONS: LazyLock<Mutex<HashMap<String, ManagedConnection>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static ACTIVE_PEER: LazyLock<Mutex<Option<String>>> = LazyLock::new(|| Mutex::new(None));

static ACTIVE_SERVER_PEERS: LazyLock<Mutex<HashMap<String, std::time::Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Record an active authenticated inbound server connection/activity for `peer_key`.
pub fn note_server_peer_active(peer_key: &str) {
    if peer_key.trim().is_empty() {
        return;
    }
    let mut guard = ACTIVE_SERVER_PEERS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.insert(peer_key.to_string(), std::time::Instant::now());
}

/// Remove an inbound server peer from the active connection registry on close/unpair.
pub fn note_server_peer_closed(peer_key: &str) {
    if peer_key.trim().is_empty() {
        return;
    }
    if let Ok(mut guard) = ACTIVE_SERVER_PEERS.lock() {
        guard.remove(peer_key);
    }
}

/// Clear all tracked active server peers.
pub fn clear_server_peers() {
    if let Ok(mut guard) = ACTIVE_SERVER_PEERS.lock() {
        guard.clear();
    }
}

#[derive(PartialEq, Clone, Copy)]
enum ReconnectState {
    Idle,
    Reconnecting,
}

struct ReconnectGuard {
    state: ReconnectState,
    last_attempt: std::time::Instant,
}

const RECONNECT_BACKOFF: std::time::Duration = std::time::Duration::from_secs(1);
const RECONNECT_CANDIDATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
const RECONNECT_TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);
const IN_FLIGHT_ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

type ReconnectStateHandle = Arc<(Mutex<ReconnectGuard>, Condvar)>;

/// Per-peer IN-FLIGHT stream gate (max 4 concurrent streams per peer).
const MAX_IN_FLIGHT_STREAMS_PER_PEER: usize = 4;

struct InFlightGateState {
    in_flight: usize,
    paused: bool,
}

type InFlightGateHandle = Arc<(Mutex<InFlightGateState>, Condvar)>;

static IN_FLIGHT_GATES: LazyLock<Mutex<HashMap<String, InFlightGateHandle>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn in_flight_gate_for(peer_key: &str) -> InFlightGateHandle {
    let mut map = IN_FLIGHT_GATES.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(peer_key.to_string())
        .or_insert_with(|| {
            Arc::new((
                Mutex::new(InFlightGateState {
                    in_flight: 0,
                    paused: false,
                }),
                Condvar::new(),
            ))
        })
        .clone()
}

pub struct InFlightPermit {
    gate: InFlightGateHandle,
}

impl Drop for InFlightPermit {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.gate;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight = guard.in_flight.saturating_sub(1);
        cvar.notify_all();
    }
}

pub fn acquire_in_flight_permit(peer_key: &str) -> Result<InFlightPermit, KyberError> {
    let gate = in_flight_gate_for(peer_key);
    let (lock, cvar) = &*gate;
    let deadline = std::time::Instant::now() + IN_FLIGHT_ACQUIRE_TIMEOUT;
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        if guard.paused {
            return Err(KyberError::NetworkError(
                "Connection suspended for power saving or reconnect".into(),
            ));
        }
        if guard.in_flight < MAX_IN_FLIGHT_STREAMS_PER_PEER {
            guard.in_flight += 1;
            return Ok(InFlightPermit { gate: gate.clone() });
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(KyberError::NetworkError(format!(
                "In-flight stream budget exhausted for peer '{peer_key}'"
            )));
        }
        let (g, timed_out) = cvar
            .wait_timeout(guard, deadline - now)
            .unwrap_or_else(|e| e.into_inner());
        guard = g;
        if timed_out.timed_out()
            && (guard.paused || guard.in_flight >= MAX_IN_FLIGHT_STREAMS_PER_PEER)
        {
            return Err(KyberError::NetworkError(format!(
                "Timed out waiting for in-flight stream slot for peer '{peer_key}'"
            )));
        }
    }
}

pub fn drop_in_flight_state(peer_key: &str) {
    if let Ok(mut map) = IN_FLIGHT_GATES.lock() {
        map.remove(peer_key);
    }
}

static RECONNECT_STATES: LazyLock<Mutex<HashMap<String, ReconnectStateHandle>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn reconnect_state_for(peer_key: &str) -> ReconnectStateHandle {
    let mut map = RECONNECT_STATES.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(peer_key.to_string())
        .or_insert_with(|| {
            Arc::new((
                Mutex::new(ReconnectGuard {
                    state: ReconnectState::Idle,
                    last_attempt: std::time::Instant::now() - std::time::Duration::from_secs(60),
                }),
                Condvar::new(),
            ))
        })
        .clone()
}

pub fn drop_reconnect_state(peer_key: &str) {
    if let Ok(mut map) = RECONNECT_STATES.lock() {
        map.remove(peer_key);
    }
}

fn connections() -> &'static Mutex<HashMap<String, ManagedConnection>> {
    &QUIC_CONNECTIONS
}

/// Bind or reconfigure the shared client-side `IrohMeshNode`.
pub async fn configure_client_mesh(
    config: MeshConfig,
    secret_key: Option<[u8; 32]>,
) -> Result<Arc<IrohMeshNode>, KyberError> {
    if !config.tor_shield_enabled {
        tor_proxy::stop_tor_shield().await;
    }
    let node = Arc::new(IrohMeshNode::bind(config, secret_key).await?);
    let old = {
        let mut guard = CLIENT_MESH_NODE.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.take().map(|(n, _)| n);
        *guard = Some((node.clone(), secret_key));
        prev
    };
    if let Some(prev) = old {
        prev.endpoint().close().await;
    }
    Ok(node)
}

#[must_use]
pub fn client_mesh_node() -> Option<Arc<IrohMeshNode>> {
    CLIENT_MESH_NODE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|(n, _)| n.clone())
}

/// Ensure a client `IrohMeshNode` exists (creates a default one if callers
/// connect without calling `mesh_configure_client` first).
pub async fn ensure_client_mesh_node() -> Result<Arc<IrohMeshNode>, KyberError> {
    if let Some(existing) = client_mesh_node() {
        return Ok(existing);
    }
    configure_client_mesh(MeshConfig::default(), None).await
}

pub fn is_quic_connected() -> bool {
    let client_connected = {
        let map = connections().lock().unwrap_or_else(|e| e.into_inner());
        map.values().any(|c| {
            c.conn
                .as_ref()
                .is_some_and(|conn| conn.close_reason().is_none())
                && c.last_activity.elapsed() < std::time::Duration::from_secs(45)
        })
    };
    if client_connected {
        return true;
    }
    let server_guard = ACTIVE_SERVER_PEERS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    server_guard
        .values()
        .any(|at| at.elapsed() < std::time::Duration::from_secs(45))
}

pub fn peer_keys() -> Vec<String> {
    connections()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .keys()
        .cloned()
        .collect()
}

pub fn store_connection(
    conn: Connection,
    endpoint_id: String,
    relay_url: Option<String>,
    direct_addrs: Vec<SocketAddr>,
) {
    let mut map = connections().lock().unwrap_or_else(|e| e.into_inner());
    let mut candidates = Vec::new();
    for addr in direct_addrs {
        if !candidates.contains(&addr) && candidates.len() < MAX_CANDIDATE_ADDRESSES {
            candidates.push(addr);
        }
    }
    map.insert(
        endpoint_id.clone(),
        ManagedConnection {
            conn: Some(conn),
            config: Some(ConnConfig {
                endpoint_id: endpoint_id.clone(),
                relay_url,
                candidates,
            }),
            last_activity: std::time::Instant::now(),
        },
    );
    *ACTIVE_PEER.lock().unwrap_or_else(|e| e.into_inner()) = Some(endpoint_id);
}

/// Register an updated direct UDP candidate address (`Ip:port`) for `peer_key`
/// into both our reconnect config and `iroh`'s `MemoryLookup`.
pub fn note_peer_candidate_address(peer_key: &str, addr: SocketAddr) -> bool {
    if !is_allowed_direct_candidate(&addr, false) {
        return false;
    }
    let relay_url = {
        let mut map = connections().lock().unwrap_or_else(|e| e.into_inner());
        let Some(mc) = map.get_mut(peer_key) else {
            return false;
        };
        let Some(config) = mc.config.as_mut() else {
            return false;
        };
        if config.candidates.contains(&addr) {
            return false;
        }
        config.candidates.push(addr);
        while config.candidates.len() > MAX_CANDIDATE_ADDRESSES {
            config.candidates.remove(1);
        }
        config.relay_url.clone()
    };

    if let Some(node) = client_mesh_node() {
        let _ = node.register_peer_hints(peer_key, relay_url.as_deref(), &[addr]);
    }
    true
}

/// Suspend active UDP sockets for mobile Doze/standby while keeping reconnect
/// configs (`EndpointId`, relay URL) intact for instant 0-RTT/1-RTT wakeup.
pub fn pause_for_doze() {
    close_connection();
}

pub fn close_connection() {
    let mut map = connections().lock().unwrap_or_else(|e| e.into_inner());
    for mc in map.values_mut() {
        if let Some(conn) = mc.conn.take() {
            conn.close(0u8.into(), b"client pause or disconnect");
        }
        mc.last_activity = std::time::Instant::now() - std::time::Duration::from_secs(60);
    }
    *ACTIVE_PEER.lock().unwrap_or_else(|e| e.into_inner()) = None;
    clear_server_peers();
}

pub fn close_peer(peer_key: &str) {
    let mut map = connections().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mc) = map.get_mut(peer_key) {
        if let Some(conn) = mc.conn.take() {
            conn.close(0u8.into(), b"peer disconnect");
        }
        mc.last_activity = std::time::Instant::now() - std::time::Duration::from_secs(60);
    }
    if let Ok(mut active) = ACTIVE_PEER.lock()
        && active.as_deref() == Some(peer_key)
    {
        *active = None;
    }
    drop_reconnect_state(peer_key);
    drop_in_flight_state(peer_key);
    note_server_peer_closed(peer_key);
}

pub fn touch_connection() {
    let active = ACTIVE_PEER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(key) = active
        && let Ok(mut map) = connections().lock()
        && let Some(mc) = map.get_mut(&key)
    {
        mc.last_activity = std::time::Instant::now();
    }
}

pub fn active_connection() -> Option<Connection> {
    let active = ACTIVE_PEER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()?;
    let map = connections().lock().unwrap_or_else(|e| e.into_inner());
    let mc = map.get(&active)?;
    mc.conn.clone()
}

pub fn active_peer_key() -> Option<String> {
    ACTIVE_PEER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

pub fn peer_connection_telemetry(peer_key: &str) -> Option<MeshPathInfo> {
    let map = connections().lock().unwrap_or_else(|e| e.into_inner());
    let mc = map.get(peer_key)?;
    let conn = mc.conn.as_ref()?;
    Some(IrohMeshNode::inspect_connection_path(conn))
}

pub fn get_or_reconnect() -> Result<Connection, KyberError> {
    let active = ACTIVE_PEER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or_else(|| {
            KyberError::NetworkError("No active mesh peer registered — connect first".into())
        })?;
    get_or_reconnect_for(&active)
}

pub fn get_or_reconnect_for(peer_key: &str) -> Result<Connection, KyberError> {
    {
        let map = connections().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mc) = map.get(peer_key) {
            if let Some(conn) = &mc.conn
                && conn.close_reason().is_none()
            {
                return Ok(conn.clone());
            }
        } else {
            return Err(KyberError::NetworkError(format!(
                "No mesh connection registered for peer '{peer_key}'"
            )));
        }
    }

    let (lock, cvar) = &*reconnect_state_for(peer_key);
    {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.state == ReconnectState::Reconnecting {
            let (g, timed_out) = cvar
                .wait_timeout(guard, std::time::Duration::from_secs(5))
                .unwrap_or_else(|e| e.into_inner());
            guard = g;
            if timed_out.timed_out() {
                return Err(KyberError::NetworkError(
                    "Mesh reconnect in progress — timed out waiting".into(),
                ));
            }
        }
        {
            let map = connections().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mc) = map.get(peer_key)
                && let Some(conn) = &mc.conn
                && conn.close_reason().is_none()
            {
                guard.state = ReconnectState::Idle;
                return Ok(conn.clone());
            }
        }
        if guard.last_attempt.elapsed() < RECONNECT_BACKOFF {
            return Err(KyberError::NetworkError(
                "Mesh reconnect rate-limited (backoff)".into(),
            ));
        }
        guard.state = ReconnectState::Reconnecting;
        guard.last_attempt = std::time::Instant::now();
    }

    let (tx, rx) = std::sync::mpsc::channel::<Result<Connection, KyberError>>();
    let worker_key = peer_key.to_string();
    let handle = crate::spawn_blocking_on_ffi(move || {
        let result = run_reconnect_blocking(&worker_key);
        let _ = tx.send(result);
    });
    let result = match rx.recv_timeout(RECONNECT_TOTAL_TIMEOUT) {
        Ok(r) => r,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            handle.abort();
            Err(KyberError::NetworkError(format!(
                "Mesh reconnect for peer '{peer_key}' timed out after {}s",
                RECONNECT_TOTAL_TIMEOUT.as_secs()
            )))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(KyberError::NetworkError(
            "Mesh reconnect worker exited without a result".into(),
        )),
    };

    if let Ok(ref conn) = result {
        let mut map = connections().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mc) = map.get_mut(peer_key) {
            mc.conn = Some(conn.clone());
            mc.last_activity = std::time::Instant::now();
        }
    }

    {
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.state = ReconnectState::Idle;
    }
    cvar.notify_all();
    result
}

fn run_reconnect_blocking(peer_key: &str) -> Result<Connection, KyberError> {
    let config = {
        let map = connections().lock().unwrap_or_else(|e| e.into_inner());
        map.get(peer_key)
            .and_then(|mc| mc.config.clone())
            .ok_or_else(|| {
                KyberError::NetworkError(format!("No reconnect info for peer '{peer_key}'"))
            })?
    };

    crate::block_on_io(async move {
        tokio::time::timeout(RECONNECT_CANDIDATE_TIMEOUT, async move {
            let node = ensure_client_mesh_node().await?;
            if let Some(ref relay) = config.relay_url
                && !node.config().tor_shield_enabled
                && !node.config().disable_relays_for_test
            {
                crate::network::verify_relay_dns_public(relay).await?;
            }
            let _ = node.register_peer_hints(
                &config.endpoint_id,
                config.relay_url.as_deref(),
                &config.candidates,
            )?;
            node.connect_peer(&config.endpoint_id).await
        })
        .await
        .map_err(|_| KyberError::NetworkError("iroh reconnect timed out".into()))?
    })
}

pub async fn quic_send_and_recv_impl(
    conn: Connection,
    stream_type: u8,
    body_json: String,
) -> Result<String, KyberError> {
    let (mut send, mut recv) =
        crate::quic_app::QuicAppManager::open_stream(&conn, stream_type).await?;

    let body = body_json.into_bytes();
    send_mesh_frame(&mut send, stream_type, &body).await?;
    send.finish()
        .map_err(|e| KyberError::NetworkError(format!("Stream finish failed: {e}")))?;

    let (_rtype, rlen) = recv_mesh_header(&mut recv).await?;
    let rbody = recv_mesh_body(&mut recv, rlen).await?;
    String::from_utf8(rbody)
        .map_err(|e| KyberError::NetworkError(format!("Response UTF-8 decode error: {e}")))
}

/// Send an E2E-encrypted payload via an intermediate Home PC personal relay
/// (`PC A -> Home PC -> Phone`) without exposing plaintext to the relay node.
pub async fn quic_send_relay_forward_impl(
    relay_peer_id: &str,
    target_endpoint_id: &str,
    inner_stream_type: u8,
    encrypted_payload: &[u8],
) -> Result<Vec<u8>, KyberError> {
    if !is_allowed_relay_inner_stream(inner_stream_type) {
        return Err(KyberError::NetworkError(
            "Stream type is not permitted for blind relay forwarding".into(),
        ));
    }
    let node = ensure_client_mesh_node().await?;
    let env = RelayForwardEnvelope {
        target_endpoint_id: target_endpoint_id.to_string(),
        sender_endpoint_id: node.endpoint_id_string(),
        inner_stream_type,
        e2e_payload_hex: hex::encode(encrypted_payload),
    };
    let encoded =
        serde_json::to_vec(&env).map_err(|e| KyberError::SerializationError(e.to_string()))?;
    if encoded.len() > MAX_MESH_FRAME_BYTES {
        return Err(KyberError::NetworkError(format!(
            "RelayForwardEnvelope ({} bytes) exceeds {MAX_MESH_FRAME_BYTES}-byte frame cap",
            encoded.len()
        )));
    }
    let conn = node.connect_peer(relay_peer_id).await?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| KyberError::NetworkError(format!("Relay forward open_bi failed: {e}")))?;
    send_mesh_frame(&mut send, STREAM_RELAY_FORWARD, &encoded).await?;
    send.finish()
        .map_err(|e| KyberError::NetworkError(format!("Relay forward finish failed: {e}")))?;
    let (_rt, len) = recv_mesh_header(&mut recv).await?;
    recv_mesh_body(&mut recv, len).await
}

/// Seal a payload under the target peer's relay E2E key, forward it blindly
/// through a personal relay node, and authenticate & decrypt the response.
pub async fn quic_send_e2e_relay_forward_impl(
    relay_peer_id: &str,
    target_peer_identity: &str,
    target_endpoint_id: &str,
    inner_stream_type: u8,
    plaintext_payload: &[u8],
) -> Result<Vec<u8>, KyberError> {
    if !is_allowed_relay_inner_stream(inner_stream_type) {
        return Err(KyberError::NetworkError(
            "Stream type is not permitted for blind relay forwarding".into(),
        ));
    }
    let node = ensure_client_mesh_node().await?;
    let sender_eid = node.endpoint_id_string();
    let (request_id, sealed_req) = crate::ratchet_ffi::ratchet_seal_relayed_request_impl(
        target_peer_identity,
        &sender_eid,
        target_endpoint_id,
        inner_stream_type,
        plaintext_payload,
    )?;
    let sealed_resp = quic_send_relay_forward_impl(
        relay_peer_id,
        target_endpoint_id,
        inner_stream_type,
        &sealed_req,
    )
    .await?;
    crate::ratchet_ffi::ratchet_open_relayed_response_impl(
        target_peer_identity,
        &sender_eid,
        target_endpoint_id,
        inner_stream_type,
        &request_id,
        &sealed_resp,
    )
}

/// Helper used by desktop server/relay handlers for forwarding incoming envelopes.
pub async fn forward_envelope_on_server(
    node: &IrohMeshNode,
    envelope: &RelayForwardEnvelope,
) -> Result<Vec<u8>, KyberError> {
    forward_attributed_envelope(node, envelope).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_candidate_address_rotation_and_cap() {
        let key = "test-endpoint-id-candidate-cap";
        {
            let mut map = connections().lock().unwrap_or_else(|e| e.into_inner());
            map.insert(
                key.to_string(),
                ManagedConnection {
                    conn: None,
                    config: Some(ConnConfig {
                        endpoint_id: key.to_string(),
                        relay_url: Some("https://relay.example.com".into()),
                        candidates: vec!["192.168.1.50:9876".parse().unwrap()],
                    }),
                    last_activity: std::time::Instant::now(),
                },
            );
        }
        let b: SocketAddr = "192.168.1.60:9876".parse().unwrap();
        let c: SocketAddr = "10.0.0.5:9876".parse().unwrap();
        let d: SocketAddr = "10.0.0.6:9876".parse().unwrap();
        let e: SocketAddr = "10.0.0.7:9876".parse().unwrap();
        assert!(note_peer_candidate_address(key, b));
        assert!(note_peer_candidate_address(key, c));
        assert!(note_peer_candidate_address(key, d));
        assert!(note_peer_candidate_address(key, e));
        assert!(!note_peer_candidate_address(key, c));
        let map = connections().lock().unwrap_or_else(|e| e.into_inner());
        let config = map.get(key).unwrap().config.as_ref().unwrap();
        assert_eq!(config.candidates.len(), 4);
        assert!(config.candidates.contains(&e));
        drop(map);
        assert!(!note_peer_candidate_address("unknown-peer", b));
        let mut map = connections().lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
    }

    #[test]
    fn test_server_peer_active_tracking() {
        clear_server_peers();
        note_server_peer_active("server-test-peer");
        assert!(is_quic_connected());
        note_server_peer_closed("server-test-peer");
        // Clear any leftover client connections to assert clean state.
        connections()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        assert!(!is_quic_connected());
    }
}
