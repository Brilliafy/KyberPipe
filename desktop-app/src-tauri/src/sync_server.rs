//! `iroh` QUIC-backed sync server.
//!
//! Binds a key-addressed `IrohMeshNode` endpoint (TLS 1.3 `X25519MLKEM768` via
//! `aws-lc-rs`) and dispatches incoming streams to handlers, including blind
//! `STREAM_RELAY_FORWARD` multi-hop forwarding and `STREAM_CANDIDATES` P2P
//! candidate registration.

use crate::handlers::{
    handle_clipboard, handle_file, handle_media, handle_pairing, handle_poll, handle_relayed_poll,
    handle_sms, handle_unpair,
};
use crate::state::AppState;
use core_crypto::network::{
    CandidateExchangePayload, IrohMeshNode, MeshConfig, MobileSyncPolicy, RelayForwardEnvelope,
};
use core_crypto::quic_app::{
    BoxFuture, QuicFrame, STREAM_CANDIDATES, STREAM_CLIPBOARD, STREAM_FILE, STREAM_MEDIA,
    STREAM_PAIRING, STREAM_POLL, STREAM_RELAY_DELIVER, STREAM_RELAY_FORWARD, STREAM_SMS,
    STREAM_UNPAIR,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tracing::info;

const MAX_CONCURRENT_CONNECTIONS: usize = 16;
const MAX_PRE_HANDSHAKE_TASKS: usize = 24;
const MAX_UNAUTHORIZED_CONNECTIONS: usize = 8;
const MAX_UNAUTHORIZED_PER_PEER: usize = 1;
const MAX_STREAMS_PER_CONNECTION: usize = 16;
const MAX_GLOBAL_STREAMS: usize = 256;
const MAX_CANDIDATE_ADDRESSES: usize = 4;
const PAIRING_MAX_BODY_BYTES: usize = 16 * 1024;
const STREAM_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const UNAUTH_STREAM_HEADER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const STREAM_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const UNAUTH_STREAM_BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
const UNAUTHORIZED_STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const UNPAIRED_STREAM_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const HANDSHAKE_ACCEPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

struct UnauthorizedPeerTracker {
    counts: Mutex<HashMap<String, usize>>,
}

impl UnauthorizedPeerTracker {
    fn new() -> Self {
        Self {
            counts: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(self: &Arc<Self>, peer_id: &str) -> Option<UnauthorizedPeerGuard> {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = guard.entry(peer_id.to_string()).or_insert(0);
        if *count >= MAX_UNAUTHORIZED_PER_PEER {
            return None;
        }
        *count += 1;
        Some(UnauthorizedPeerGuard {
            tracker: Arc::clone(self),
            peer_id: peer_id.to_string(),
        })
    }
}

struct UnauthorizedPeerGuard {
    tracker: Arc<UnauthorizedPeerTracker>,
    peer_id: String,
}

impl Drop for UnauthorizedPeerGuard {
    fn drop(&mut self) {
        let mut guard = self
            .tracker
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(c) = guard.get_mut(&self.peer_id) {
            if *c <= 1 {
                guard.remove(&self.peer_id);
            } else {
                *c -= 1;
            }
        }
    }
}

fn authorize_stream(
    state: &AppState,
    peer_endpoint_id: &str,
    _peer_ip: &str,
    stream_type: u8,
) -> Result<(), &'static str> {
    let is_paired = state.settings.lock().is_paired;
    match stream_type {
        STREAM_PAIRING => {
            if is_paired {
                return Err("Already paired — unpair first");
            }
            Ok(())
        }
        STREAM_RELAY_FORWARD => {
            if !is_paired {
                return Err("Not paired");
            }
            if peer_endpoint_id.is_empty() || !state.is_authorized_peer_cert(peer_endpoint_id) {
                return Err("Peer EndpointId not authorized");
            }
            if !state.settings.lock().personal_relay_enabled {
                return Err("Personal Home-Node Relay disabled on this host");
            }
            Ok(())
        }
        _ => {
            if !is_paired {
                return Err("Not paired");
            }
            if peer_endpoint_id.is_empty() || !state.is_authorized_peer_cert(peer_endpoint_id) {
                return Err("Peer EndpointId not authorized");
            }
            Ok(())
        }
    }
}

pub fn build_server_mesh_config(state: &AppState) -> MeshConfig {
    let s = state.settings.lock();
    MeshConfig {
        direct_p2p_enabled: s.direct_p2p_enabled,
        tor_shield_enabled: s.tor_shield_enabled,
        custom_relay_url: if s.custom_relay_url.trim().is_empty() {
            None
        } else {
            Some(s.custom_relay_url.trim().to_string())
        },
        personal_relay_enabled: s.personal_relay_enabled,
        sync_policy: MobileSyncPolicy::AlwaysOnLowLatency,
        arti_dirs: None,
        disable_relays_for_test: false,
    }
}

pub fn start_local_sync_server(state: Arc<AppState>) {
    std::thread::spawn(move || {
        core_crypto::block_on_io(async move {
            let cfg = build_server_mesh_config(&state);
            let node =
                match core_crypto::quic_app::QuicAppManager::bind_server_with_config(cfg).await {
                    Ok(ep) => {
                        eprintln!(
                            "[iroh Mesh] Listening as EndpointId {}",
                            ep.endpoint_id_string()
                        );
                        ep
                    }
                    Err(e) => {
                        eprintln!("[iroh Mesh] Failed to bind: {e}");
                        return;
                    }
                };

            run_server_dispatch(node, state, None).await;
        });
    });
}

pub async fn run_server_dispatch(
    node: Arc<IrohMeshNode>,
    state: Arc<AppState>,
    stop: Option<tokio::sync::oneshot::Receiver<()>>,
) {
    let mut stop_rx = stop;
    let pairing_state = state.clone();
    let on_pairing = move |body: Vec<u8>,
                           peer_ip: Option<IpAddr>,
                           peer_endpoint_id: String|
          -> BoxFuture<Vec<u8>> {
        let state = pairing_state.clone();
        Box::pin(async move { handle_pairing(body, peer_ip, peer_endpoint_id, state).await })
    };

    let s = state.clone();
    let on_clipboard = move |body: Vec<u8>, peer_id: String| -> BoxFuture<Vec<u8>> {
        let s = s.clone();
        Box::pin(handle_clipboard(body, peer_id, s))
    };

    let s = state.clone();
    let on_media = move |body: Vec<u8>, peer_id: String| -> BoxFuture<Vec<u8>> {
        let s = s.clone();
        Box::pin(handle_media(body, peer_id, s))
    };

    let s = state.clone();
    let on_sms = move |body: Vec<u8>, peer_id: String| -> BoxFuture<Vec<u8>> {
        let s = s.clone();
        Box::pin(handle_sms(body, peer_id, s))
    };

    let s = state.clone();
    let on_file = move |body: Vec<u8>, peer_id: String| -> BoxFuture<Vec<u8>> {
        let s = s.clone();
        Box::pin(handle_file(body, peer_id, s))
    };

    let s = state.clone();
    let on_poll = move |body: Vec<u8>, peer_id: String| -> BoxFuture<Vec<u8>> {
        let s = s.clone();
        Box::pin(handle_poll(body, peer_id, s))
    };

    let s = state.clone();
    let on_relayed_poll = move |body: Vec<u8>, peer_id: String| -> BoxFuture<Vec<u8>> {
        let s = s.clone();
        Box::pin(handle_relayed_poll(body, peer_id, s))
    };

    let s = state.clone();
    let on_unpair = move |peer_endpoint_id: String, peer_ip: String| -> BoxFuture<()> {
        let s = s.clone();
        Box::pin(async move { handle_unpair(s, peer_endpoint_id, peer_ip).await })
    };

    let pairing_cb = Arc::new(on_pairing);
    let clipboard_cb = Arc::new(on_clipboard);
    let media_cb = Arc::new(on_media);
    let poll_cb = Arc::new(on_poll);
    let relayed_poll_cb = Arc::new(on_relayed_poll);
    let unpair_cb = Arc::new(on_unpair);
    let sms_cb = Arc::new(on_sms);
    let file_cb = Arc::new(on_file);

    let connection_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let pre_handshake_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_PRE_HANDSHAKE_TASKS));
    let unauthorized_semaphore =
        Arc::new(tokio::sync::Semaphore::new(MAX_UNAUTHORIZED_CONNECTIONS));
    let unauthorized_peer_tracker = Arc::new(UnauthorizedPeerTracker::new());
    let global_stream_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_GLOBAL_STREAMS));

    let mut seeded_node: Option<Arc<IrohMeshNode>> = Some(node);
    loop {
        let active_node =
            match core_crypto::quic_app::get_server_mesh_node().or_else(|| seeded_node.take()) {
                Some(ep) => ep,
                None => {
                    info!("[iroh Mesh] Server endpoint unavailable (rebind window) — waiting");
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    continue;
                }
            };
        let incoming = match stop_rx.as_mut() {
            Some(rx) => {
                tokio::select! {
                    inc = active_node.endpoint().accept() => inc,
                    _ = rx => break,
                }
            }
            None => active_node.endpoint().accept().await,
        };

        match incoming {
            Some(connecting) => {
                let Ok(handshake_guard) = pre_handshake_semaphore.clone().try_acquire_owned()
                else {
                    info!(
                        "[iroh Mesh] Dropping incoming handshake: pre-handshake task budget exhausted"
                    );
                    drop(connecting);
                    continue;
                };
                let state = state.clone();
                let active_node = active_node.clone();
                let pairing_cb = pairing_cb.clone();
                let clipboard_cb = clipboard_cb.clone();
                let media_cb = media_cb.clone();
                let poll_cb = poll_cb.clone();
                let relayed_poll_cb = relayed_poll_cb.clone();
                let unpair_cb = unpair_cb.clone();
                let sms_cb = sms_cb.clone();
                let file_cb = file_cb.clone();
                let conn_sem = connection_semaphore.clone();
                let unauth_sem = unauthorized_semaphore.clone();
                let unauth_tracker = unauthorized_peer_tracker.clone();
                let global_stream = global_stream_semaphore.clone();
                tokio::spawn(async move {
                    let conn_res = tokio::time::timeout(HANDSHAKE_ACCEPT_TIMEOUT, connecting).await;
                    drop(handshake_guard);
                    let connection = match conn_res {
                        Ok(Ok(c)) => c,
                        Ok(Err(e)) => {
                            info!("[iroh Mesh] Connection accept failed: {e}");
                            return;
                        }
                        Err(_) => {
                            info!("[iroh Mesh] Connection TLS handshake timed out");
                            return;
                        }
                    };

                    let peer_endpoint_id = core_crypto::quic_app::connection_peer_id(&connection);
                    let is_paired = state.settings.lock().is_paired;
                    let is_authorized =
                        is_paired && state.is_authorized_peer_cert(&peer_endpoint_id);
                    let is_pending_sas_peer = !is_paired
                        && state.pairing_phase() == crate::state::PairingPhase::SasPending
                        && peer_endpoint_id == state.get_pending_client_cert_hash();

                    // Only already-paired & allowlisted peers (or the active
                    // SAS-pending pairing peer polling for confirmation) may
                    // bypass the unauthenticated connection pool.
                    let (_conn_guard, _unauth_peer_guard, max_streams, first_stream_timeout) =
                        if is_authorized {
                            let Ok(p) = conn_sem.try_acquire_owned() else {
                                info!(
                                    "[iroh Mesh] Refusing connection: authorized budget exhausted"
                                );
                                connection.close(0u32.into(), b"busy");
                                return;
                            };
                            core_crypto::quic_bridge::note_server_peer_active(&peer_endpoint_id);
                            (p, None, usize::MAX, None)
                        } else if is_pending_sas_peer {
                            let Ok(p) = conn_sem.try_acquire_owned() else {
                                connection.close(0u32.into(), b"busy");
                                return;
                            };
                            (p, None, 2usize, Some(UNPAIRED_STREAM_IDLE_TIMEOUT))
                        } else {
                            let Some(peer_guard) = unauth_tracker.try_acquire(&peer_endpoint_id)
                            else {
                                info!(
                                    "[iroh Auth] Dropping unauthenticated peer {peer_endpoint_id}: per-peer unauth limit reached"
                                );
                                connection.close(0u32.into(), b"rate_limited");
                                return;
                            };
                            let Ok(p) = unauth_sem.try_acquire_owned() else {
                                info!(
                                    "[iroh Auth] Dropping unauthenticated peer {peer_endpoint_id}: unauth budget exhausted"
                                );
                                connection.close(0u32.into(), b"unauthorized");
                                return;
                            };
                            if !is_paired {
                                (
                                    p,
                                    Some(peer_guard),
                                    2usize,
                                    Some(UNPAIRED_STREAM_IDLE_TIMEOUT),
                                )
                            } else {
                                (
                                    p,
                                    Some(peer_guard),
                                    1usize,
                                    Some(UNAUTHORIZED_STREAM_TIMEOUT),
                                )
                            }
                        };

                    info!("[iroh Mesh] Accepted connection from EndpointId {peer_endpoint_id}");
                    let per_conn_streams =
                        Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS_PER_CONNECTION));

                    let mut handled_streams = 0usize;
                    loop {
                        let now_paired = state.settings.lock().is_paired;
                        let now_authorized =
                            now_paired && state.is_authorized_peer_cert(&peer_endpoint_id);
                        if !now_authorized && handled_streams >= max_streams {
                            break;
                        }
                        if now_paired && !now_authorized && handled_streams >= 1 {
                            break;
                        }
                        let stream_timeout = if now_authorized {
                            None
                        } else {
                            first_stream_timeout
                        };
                        let accept_res = match stream_timeout {
                            Some(t) => {
                                match tokio::time::timeout(t, connection.accept_bi()).await {
                                    Ok(r) => r,
                                    Err(_) => break,
                                }
                            }
                            None => connection.accept_bi().await,
                        };
                        let Ok((mut send, mut recv)) = accept_res else {
                            break;
                        };
                        handled_streams += 1;

                        if now_authorized {
                            core_crypto::quic_bridge::note_server_peer_active(&peer_endpoint_id);
                        }
                        let stream_task = {
                            let state = state.clone();
                            let active_node = active_node.clone();
                            let pairing_cb = pairing_cb.clone();
                            let clipboard_cb = clipboard_cb.clone();
                            let media_cb = media_cb.clone();
                            let poll_cb = poll_cb.clone();
                            let relayed_poll_cb = relayed_poll_cb.clone();
                            let unpair_cb = unpair_cb.clone();
                            let sms_cb = sms_cb.clone();
                            let file_cb = file_cb.clone();
                            let peer_endpoint_id = peer_endpoint_id.clone();
                            let per_conn = per_conn_streams.clone();
                            let global_stream = global_stream.clone();

                            tokio::spawn(async move {
                                let _local_guard = match per_conn.try_acquire_owned() {
                                    Ok(g) => g,
                                    Err(_) => return,
                                };
                                let _global_guard = match global_stream.try_acquire_owned() {
                                    Ok(g) => g,
                                    Err(_) => return,
                                };
                                let header_timeout = if now_authorized {
                                    STREAM_HEADER_TIMEOUT
                                } else {
                                    UNAUTH_STREAM_HEADER_TIMEOUT
                                };
                                let (stream_type, body_len) = match tokio::time::timeout(
                                    header_timeout,
                                    core_crypto::quic_app::QuicAppManager::recv_frame_header(
                                        &mut recv,
                                    ),
                                )
                                .await
                                {
                                    Ok(Ok(h)) => h,
                                    _ => return,
                                };
                                // Allow the pending SAS-verified peer to poll
                                // for two-phase confirmation without leaking
                                // any desktop data while SasPending is active.
                                let is_pending_poll = stream_type == STREAM_POLL
                                    && !state.settings.lock().is_paired
                                    && state.pairing_phase()
                                        == crate::state::PairingPhase::SasPending
                                    && peer_endpoint_id == state.get_pending_client_cert_hash();
                                if is_pending_poll {
                                    let _ = core_crypto::quic_app::QuicAppManager::send_frame(
                                        &mut send,
                                        &QuicFrame {
                                            stream_type: STREAM_POLL,
                                            body: br#"{"status":"pending_sas"}"#.to_vec(),
                                        },
                                    )
                                    .await;
                                    let _ = send.finish();
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_millis(500),
                                        send.stopped(),
                                    )
                                    .await;
                                    return;
                                }
                                if let Err(reason) = authorize_stream(
                                    &state,
                                    &peer_endpoint_id,
                                    &peer_endpoint_id,
                                    stream_type,
                                ) {
                                    info!(
                                        "[iroh Auth] Rejected stream 0x{:02x} from {}: {}",
                                        stream_type, peer_endpoint_id, reason
                                    );
                                    let err_body = serde_json::json!({
                                        "status": "error",
                                        "reason": reason,
                                    })
                                    .to_string()
                                    .into_bytes();
                                    let _ = core_crypto::quic_app::QuicAppManager::send_frame(
                                        &mut send,
                                        &QuicFrame {
                                            stream_type,
                                            body: err_body,
                                        },
                                    )
                                    .await;
                                    let _ = send.finish();
                                    if !now_authorized {
                                        let _ = tokio::time::timeout(
                                            std::time::Duration::from_millis(500),
                                            send.stopped(),
                                        )
                                        .await;
                                    }
                                    return;
                                }
                                if stream_type == STREAM_PAIRING
                                    && body_len > PAIRING_MAX_BODY_BYTES
                                {
                                    let _ = core_crypto::quic_app::QuicAppManager::send_frame(
                                    &mut send,
                                    &QuicFrame {
                                        stream_type,
                                        body: br#"{"status":"error","reason":"Pairing payload too large"}"#.to_vec(),
                                    },
                                )
                                .await;
                                    let _ = send.finish();
                                    return;
                                }
                                let body_timeout = if now_authorized {
                                    STREAM_BODY_TIMEOUT
                                } else {
                                    UNAUTH_STREAM_BODY_TIMEOUT
                                };
                                let body = match tokio::time::timeout(
                                    body_timeout,
                                    core_crypto::quic_app::QuicAppManager::recv_frame_body(
                                        &mut recv, body_len,
                                    ),
                                )
                                .await
                                {
                                    Ok(Ok(b)) => b,
                                    _ => return,
                                };
                                let peer_id = state.resolve_peer_for_cert_hash(&peer_endpoint_id);
                                let mut ack_peer_id: Option<String> =
                                    if stream_type == STREAM_POLL && !peer_id.is_empty() {
                                        Some(peer_id.clone())
                                    } else {
                                        None
                                    };
                                let response = match stream_type {
                                    STREAM_PAIRING => QuicFrame {
                                        stream_type: STREAM_PAIRING,
                                        body: pairing_cb(body, None, peer_endpoint_id.clone())
                                            .await,
                                    },
                                    STREAM_CLIPBOARD => QuicFrame {
                                        stream_type: STREAM_CLIPBOARD,
                                        body: clipboard_cb(body, peer_id.clone()).await,
                                    },
                                    STREAM_MEDIA => QuicFrame {
                                        stream_type: STREAM_MEDIA,
                                        body: media_cb(body, peer_id.clone()).await,
                                    },
                                    STREAM_POLL => QuicFrame {
                                        stream_type: STREAM_POLL,
                                        body: poll_cb(body, peer_id.clone()).await,
                                    },
                                    STREAM_UNPAIR => {
                                        unpair_cb(
                                            peer_endpoint_id.clone(),
                                            peer_endpoint_id.clone(),
                                        )
                                        .await;
                                        QuicFrame {
                                            stream_type: STREAM_UNPAIR,
                                            body: vec![],
                                        }
                                    }
                                    STREAM_SMS => QuicFrame {
                                        stream_type: STREAM_SMS,
                                        body: sms_cb(body, peer_id.clone()).await,
                                    },
                                    STREAM_FILE => QuicFrame {
                                        stream_type: STREAM_FILE,
                                        body: file_cb(body, peer_id.clone()).await,
                                    },
                                    STREAM_CANDIDATES => {
                                        let allow_candidates = {
                                            let s = state.settings.lock();
                                            s.direct_p2p_enabled && !s.tor_shield_enabled
                                        };
                                        let resp_body = if !allow_candidates {
                                            br#"{"status":"error","reason":"Direct P2P candidates disabled by privacy settings"}"#.to_vec()
                                        } else {
                                            match serde_json::from_slice::<CandidateExchangePayload>(
                                            &body,
                                        ) {
                                            Ok(cand)
                                                if cand.direct_addrs.len()
                                                    > MAX_CANDIDATE_ADDRESSES =>
                                            {
                                                br#"{"status":"error","reason":"Too many candidate addresses"}"#.to_vec()
                                            }
                                            Ok(cand) => {
                                                let socks: Vec<SocketAddr> = cand
                                                    .direct_addrs
                                                    .iter()
                                                    .take(MAX_CANDIDATE_ADDRESSES)
                                                    .filter_map(|s| s.parse().ok())
                                                    .collect();
                                                let relay_dns_ok = if let Some(ref relay) =
                                                    cand.relay_url
                                                    && !relay.trim().is_empty()
                                                    && !active_node.config().tor_shield_enabled
                                                    && !active_node.config().disable_relays_for_test
                                                {
                                                    core_crypto::network::verify_relay_dns_public(
                                                        relay,
                                                    )
                                                    .await
                                                } else {
                                                    Ok(())
                                                };
                                                match relay_dns_ok.and_then(|()| {
                                                    active_node.register_peer_hints(
                                                        &peer_endpoint_id,
                                                        cand.relay_url.as_deref(),
                                                        &socks,
                                                    )
                                                }) {
                                                    Ok(_) => br#"{"status":"ok"}"#.to_vec(),
                                                    Err(e) => serde_json::json!({
                                                        "status": "error",
                                                        "reason": e.to_string(),
                                                    })
                                                    .to_string()
                                                    .into_bytes(),
                                                }
                                            }
                                            Err(_) => br#"{"status":"error","reason":"Invalid candidate payload"}"#.to_vec(),
                                        }
                                        };
                                        QuicFrame {
                                            stream_type: STREAM_CANDIDATES,
                                            body: resp_body,
                                        }
                                    }
                                    STREAM_RELAY_FORWARD => {
                                        let resp_body = match serde_json::from_slice::<
                                        RelayForwardEnvelope,
                                    >(&body)
                                    {
                                        Ok(env)
                                            if !core_crypto::network::is_allowed_relay_inner_stream(
                                                env.inner_stream_type,
                                            ) =>
                                        {
                                            br#"{"status":"error","reason":"Stream type not allowed for relay forwarding"}"#.to_vec()
                                        }
                                        Ok(env)
                                            if env.sender_endpoint_id.trim()
                                                != peer_endpoint_id =>
                                        {
                                            br#"{"status":"error","reason":"Relay envelope sender mismatch"}"#.to_vec()
                                        }
                                        Ok(env)
                                            if env.target_endpoint_id.trim()
                                                == active_node.endpoint_id_string() =>
                                        {
                                            br#"{"status":"error","reason":"Self-targeted relay forward rejected"}"#.to_vec()
                                        }
                                        Ok(env)
                                            if state.is_authorized_peer_cert(
                                                &env.target_endpoint_id,
                                            ) =>
                                        {
                                            core_crypto::quic_bridge::forward_envelope_on_server(
                                                &active_node,
                                                &env,
                                            )
                                            .await
                                            .unwrap_or_else(|e| {
                                                serde_json::json!({
                                                    "status": "error",
                                                    "reason": e.to_string(),
                                                })
                                                .to_string()
                                                .into_bytes()
                                            })
                                        }
                                        Ok(_) => br#"{"status":"error","reason":"Forward target is not a paired mesh peer"}"#.to_vec(),
                                        Err(_) => br#"{"status":"error","reason":"Invalid relay forward envelope"}"#.to_vec(),
                                    };
                                        QuicFrame {
                                            stream_type: STREAM_RELAY_FORWARD,
                                            body: resp_body,
                                        }
                                    }
                                    STREAM_RELAY_DELIVER => {
                                        let resp_body = match serde_json::from_slice::<
                                        RelayForwardEnvelope,
                                    >(&body)
                                    {
                                        Ok(env)
                                            if !core_crypto::network::is_allowed_relay_inner_stream(
                                                env.inner_stream_type,
                                            ) =>
                                        {
                                            br#"{"status":"error","reason":"Stream type not allowed for relay delivery"}"#.to_vec()
                                        }
                                        Ok(env)
                                            if env.target_endpoint_id.trim()
                                                != active_node.endpoint_id_string() =>
                                        {
                                            br#"{"status":"error","reason":"Relay delivery target mismatch"}"#.to_vec()
                                        }
                                        Ok(env)
                                            if env.sender_endpoint_id.trim()
                                                == active_node.endpoint_id_string() =>
                                        {
                                            br#"{"status":"error","reason":"Self-spoofed relay delivery sender rejected"}"#.to_vec()
                                        }
                                        Ok(env)
                                            if !state.is_authorized_peer_cert(
                                                env.sender_endpoint_id.trim(),
                                            ) =>
                                        {
                                            br#"{"status":"error","reason":"Relay origin peer is not paired"}"#.to_vec()
                                        }
                                        Ok(env) => {
                                            let sender_eid = env.sender_endpoint_id.trim();
                                            let target_eid = env.target_endpoint_id.trim();
                                            let origin_peer_id =
                                                state.resolve_peer_for_cert_hash(sender_eid);
                                            match hex::decode(&env.e2e_payload_hex) {
                                                Ok(sealed_req)
                                                    if sealed_req.len()
                                                        <= core_crypto::network::MAX_MESH_FRAME_BYTES =>
                                                {
                                                    match core_crypto::ratchet_ffi::ratchet_open_relayed_request_impl(
                                                        &origin_peer_id,
                                                        sender_eid,
                                                        target_eid,
                                                        env.inner_stream_type,
                                                        &sealed_req,
                                                    ) {
                                                        Ok(opened) => {
                                                            let inner_body = opened.plaintext;
                                                            let request_id = opened.request_id;
                                                            let plain_resp = match env.inner_stream_type {
                                                                STREAM_CLIPBOARD => {
                                                                    clipboard_cb(inner_body, origin_peer_id.clone())
                                                                        .await
                                                                }
                                                                STREAM_MEDIA => {
                                                                    media_cb(inner_body, origin_peer_id.clone())
                                                                        .await
                                                                }
                                                                STREAM_POLL => {
                                                                    if !origin_peer_id.is_empty() {
                                                                        ack_peer_id = Some(origin_peer_id.clone());
                                                                    }
                                                                    relayed_poll_cb(inner_body, origin_peer_id.clone())
                                                                        .await
                                                                }
                                                                STREAM_SMS => {
                                                                    sms_cb(inner_body, origin_peer_id.clone()).await
                                                                }
                                                                STREAM_FILE => {
                                                                    file_cb(inner_body, origin_peer_id.clone())
                                                                        .await
                                                                }
                                                                _ => br#"{"status":"error","reason":"Unsupported relayed stream"}"#.to_vec(),
                                                            };
                                                            match core_crypto::ratchet_ffi::ratchet_seal_relayed_response_impl(
                                                                &origin_peer_id,
                                                                sender_eid,
                                                                target_eid,
                                                                env.inner_stream_type,
                                                                &request_id,
                                                                &plain_resp,
                                                            ) {
                                                                Ok(sealed_resp) => sealed_resp,
                                                                Err(e) => {
                                                                    state.add_log(format!(
                                                                        "[QUIC] Failed to E2E-seal relayed response for {origin_peer_id}: {e}"
                                                                    ));
                                                                    br#"{"status":"error","reason":"Relay response E2E seal failed"}"#.to_vec()
                                                                }
                                                            }
                                                        }
                                                        Err(e) => {
                                                            state.add_log(format!(
                                                                "[QUIC] Rejected unauthenticated/replayed relayed request from {origin_peer_id}: {e}"
                                                            ));
                                                            br#"{"status":"error","reason":"Relay E2E authentication failed"}"#.to_vec()
                                                        }
                                                    }
                                                }
                                                _ => br#"{"status":"error","reason":"Invalid relayed payload"}"#.to_vec(),
                                            }
                                        }
                                        Err(_) => br#"{"status":"error","reason":"Invalid relay delivery envelope"}"#.to_vec(),
                                    };
                                        QuicFrame {
                                            stream_type: STREAM_RELAY_DELIVER,
                                            body: resp_body,
                                        }
                                    }
                                    _ => QuicFrame {
                                        stream_type,
                                        body: vec![],
                                    },
                                };
                                let sent = core_crypto::quic_app::QuicAppManager::send_frame(
                                    &mut send, &response,
                                )
                                .await;
                                let _ = send.finish();
                                if !now_authorized {
                                    let _ = tokio::time::timeout(
                                        std::time::Duration::from_millis(500),
                                        send.stopped(),
                                    )
                                    .await;
                                }
                                if sent.is_ok()
                                    && let Some(ack_peer) = ack_peer_id
                                {
                                    #[derive(serde::Deserialize)]
                                    struct StatusOnly {
                                        status: Option<String>,
                                    }
                                    let poll_ok =
                                        crate::bounded_json::parse_bounded_json::<StatusOnly>(
                                            &response.body,
                                            crate::bounded_json::DEFAULT_MAX_JSON_BYTES,
                                            crate::bounded_json::DEFAULT_MAX_JSON_DEPTH,
                                        )
                                        .ok()
                                        .and_then(|v| v.status.map(|s| s != "error"))
                                        .unwrap_or(true);
                                    if poll_ok {
                                        let _ = core_crypto::ratchet_consume_rekey_ack(ack_peer);
                                    }
                                }
                            })
                        };

                        if !now_authorized {
                            let _ = stream_task.await;
                            let post_paired = state.settings.lock().is_paired;
                            let post_auth =
                                post_paired && state.is_authorized_peer_cert(&peer_endpoint_id);
                            if post_paired && !post_auth {
                                break;
                            }
                        }
                    }

                    core_crypto::quic_bridge::note_server_peer_closed(&peer_endpoint_id);
                    let still_authorized = state.settings.lock().is_paired
                        && state.is_authorized_peer_cert(&peer_endpoint_id);
                    if !still_authorized {
                        connection.close(0u32.into(), b"unauthorized");
                    }
                });
            }
            None => {
                info!("[iroh Mesh] Accept loop observed endpoint close — re-acquiring");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> Arc<AppState> {
        Arc::new(AppState::default())
    }

    #[test]
    fn authorize_stream_matrix() {
        let state = test_state();
        assert!(authorize_stream(&state, "", "", STREAM_PAIRING).is_ok());
        assert!(authorize_stream(&state, "", "", STREAM_POLL).is_err());
        assert!(authorize_stream(&state, "", "", STREAM_CLIPBOARD).is_err());
        assert!(authorize_stream(&state, "", "", STREAM_UNPAIR).is_err());
        assert!(authorize_stream(&state, "", "", STREAM_RELAY_FORWARD).is_err());

        {
            let mut settings = state.settings.lock();
            settings.is_paired = true;
        }
        state.set_paired_client_cert_hash("deadbeef".to_string());
        assert!(authorize_stream(&state, "deadbeef", "", STREAM_POLL).is_ok());
        assert!(authorize_stream(&state, "deadbeef", "", STREAM_CLIPBOARD).is_ok());
        assert!(authorize_stream(&state, "wronghash", "", STREAM_POLL).is_err());
        assert!(authorize_stream(&state, "", "", STREAM_POLL).is_err());

        // Relay forward requires personal_relay_enabled = true.
        assert!(authorize_stream(&state, "deadbeef", "", STREAM_RELAY_FORWARD).is_err());
        state.settings.lock().personal_relay_enabled = true;
        assert!(authorize_stream(&state, "deadbeef", "", STREAM_RELAY_FORWARD).is_ok());

        // Relay delivery is permitted for any paired peer without requiring
        // personal_relay_enabled, and must only target the local node.
        assert!(authorize_stream(&state, "deadbeef", "", STREAM_RELAY_DELIVER).is_ok());

        state.register_peer_cert_mapping("second-peer-ratchet-id", "second-device-eid");
        assert!(authorize_stream(&state, "second-device-eid", "", STREAM_POLL).is_ok());
        assert!(authorize_stream(&state, "second-device-eid", "", STREAM_CLIPBOARD).is_ok());
        assert!(authorize_stream(&state, "not-paired-eid", "", STREAM_POLL).is_err());
        assert!(authorize_stream(&state, "deadbeef", "", STREAM_PAIRING).is_err());
    }
}
