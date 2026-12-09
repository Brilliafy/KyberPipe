//! Scenario: FULL pairing + poll + ratchet clipboard round-trip (audit P5-3).
//!
//! Extracted from the former `e2e.rs` monolith; the QUIC send/recv harness and
//! the hermetic server-identity setup live in `super`.

use super::{block_on_io_pub, hex_encode, reset_server_mesh_identity, send_recv};
use crate::state::AppState;
use core_crypto::network::{IrohMeshNode, MeshConfig};
use core_crypto::quic_app::{QuicAppManager, STREAM_CLIPBOARD, STREAM_PAIRING, STREAM_POLL};
use std::sync::Arc;

#[test]
fn pairing_poll_clipboard_roundtrip() {
    let _store_guard = crate::ratchet_store::TEST_RATCHET_STORE_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_server_mesh_identity();
    if let Some(dirs) = directories::ProjectDirs::from("io", "github", "KyberPipe") {
        for name in [
            "settings.json",
            "ratchet_sessions.json",
            "ratchet_watermarks.json",
        ] {
            let _ = std::fs::remove_file(dirs.data_dir().join(name));
        }
    }
    crate::handlers::FORCE_EMPTY_CLIPBOARD.store(true, std::sync::atomic::Ordering::Release);

    let state = Arc::new(AppState::default());
    state.issue_fresh_pairing_nonce();
    let pairing_nonce = state.get_pending_pairing_nonce();
    assert_eq!(pairing_nonce.len(), 32);

    let server_pair = core_crypto::generate_pq_keypair().expect("server keypair");
    state.set_keypair(Some(server_pair.clone()));

    let srv_cfg = MeshConfig {
        disable_relays_for_test: true,
        ..Default::default()
    };
    let server_node =
        block_on_io_pub(QuicAppManager::bind_server_with_config(srv_cfg)).expect("server bind");
    let server_eid = server_node.endpoint_id_string();
    let server_direct_addrs = server_node.direct_addrs();
    assert!(!server_eid.is_empty());

    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let dispatch_state = state.clone();
    let dispatch_node = server_node.clone();
    let dispatch = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("dispatch runtime");
        rt.block_on(crate::sync_server::run_server_dispatch(
            dispatch_node,
            dispatch_state,
            Some(stop_rx),
        ));
    });
    std::thread::sleep(std::time::Duration::from_millis(200));

    let client_pair = core_crypto::generate_pq_keypair().expect("client keypair");
    let cli_cfg = MeshConfig {
        disable_relays_for_test: true,
        ..Default::default()
    };
    let client_node = block_on_io_pub(IrohMeshNode::bind(cli_cfg, None)).expect("client bind");
    client_node
        .register_peer_hints(&server_eid, None, &server_direct_addrs)
        .expect("register server hints");
    let client_eid = client_node.endpoint_id_string();

    let kem = core_crypto::encapsulate_pq_secret(
        server_pair.x25519_pk.clone(),
        server_pair.mlkem_pk.clone(),
    )
    .expect("client KEM");

    let conn = block_on_io_pub(client_node.connect_peer(&server_eid)).expect("client iroh connect");

    let sas = core_crypto::generate_sas_code(
        server_pair.mlkem_pk.clone(),
        client_pair.mlkem_pk.clone(),
        kem.shared_secret.clone(),
    )
    .expect("sas");
    let pairing_body = serde_json::json!({
        "name": "E2E Phone",
        "ciphertext_hex": hex_encode(&kem.ciphertext),
        "client_pk_hex": hex_encode(&client_pair.mlkem_pk),
        "client_x25519_pk_hex": hex_encode(&client_pair.x25519_pk),
        "cert_hash_hex": client_eid,
        "pairing_nonce_hex": pairing_nonce,
        "sas_hex": sas,
    })
    .to_string()
    .into_bytes();
    let resp = send_recv(&conn, STREAM_PAIRING, &pairing_body);
    let resp_json: serde_json::Value = serde_json::from_slice(&resp).expect("pairing response");
    assert_eq!(
        resp_json["status"].as_str(),
        Some("pairing_pending_sas"),
        "server must accept the KEM and move to SAS-pending, got: {resp_json}"
    );

    let stored_sas = state.get_sas_code();
    assert_eq!(sas, stored_sas);

    block_on_io_pub(crate::commands::pairing::perform_sas_confirmation(
        &state,
        sas,
        "E2E Phone".to_string(),
    ))
    .expect("SAS confirmation");
    assert!(state.settings.lock().is_paired);
    assert_eq!(state.get_paired_client_cert_hash(), client_eid);

    // Stranger EndpointId must be rejected by stream authorization post-pairing.
    {
        let stranger_cfg = MeshConfig {
            disable_relays_for_test: true,
            ..Default::default()
        };
        let stranger_node =
            block_on_io_pub(IrohMeshNode::bind(stranger_cfg, None)).expect("stranger bind");
        stranger_node
            .register_peer_hints(&server_eid, None, &server_direct_addrs)
            .expect("stranger hints");
        let stranger_conn = block_on_io_pub(stranger_node.connect_peer(&server_eid))
            .expect("stranger outer connect");
        let poll = send_recv(&stranger_conn, STREAM_POLL, b"");
        let poll_json: serde_json::Value =
            serde_json::from_slice(&poll).expect("stranger error response");
        assert_eq!(poll_json["status"].as_str(), Some("error"));
        drop(stranger_conn);
        block_on_io_pub(stranger_node.close());
    }

    core_crypto::ratchet_ffi::ratchet_init_session_with_keypair_impl(
        &hex_encode(&server_pair.mlkem_pk),
        &kem.shared_secret,
        false,
        Some((
            client_pair.x25519_pk.clone(),
            zeroize::Zeroizing::new(client_pair.x25519_sk.clone()),
            client_pair.mlkem_pk.clone(),
            zeroize::Zeroizing::new(client_pair.mlkem_sk.clone()),
        )),
        Some(&server_pair.x25519_pk),
        Some(&server_pair.mlkem_pk),
    )
    .expect("client ratchet init");

    // 8) STREAM_POLL: the paired peer may poll and receives pairing state.
    let poll = send_recv(&conn, STREAM_POLL, b"");
    let poll_json: serde_json::Value = serde_json::from_slice(&poll).expect("poll response");
    assert_eq!(
        poll_json["is_paired"].as_bool(),
        Some(true),
        "poll must report is_paired=true, got: {poll_json}"
    );

    // 8) Ratchet-encrypt a clipboard payload and send it over STREAM_CLIPBOARD.
    // Audit finding #12: the wire payload is a single base64-wrapped BINARY TLV.
    let plaintext = "e2e-clipboard-content-42";
    let bin = core_crypto::ratchet_encrypt_message_binary(
        hex_encode(&server_pair.mlkem_pk),
        plaintext.as_bytes().to_vec(),
    )
    .expect("client ratchet encrypt binary");
    let clip_body = serde_json::json!({
        "encrypted_ratchet": {
            "tlv_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bin),
        }
    })
    .to_string()
    .into_bytes();
    let clip_resp = send_recv(&conn, STREAM_CLIPBOARD, &clip_body);
    let clip_json: serde_json::Value =
        serde_json::from_slice(&clip_resp).expect("clipboard response");
    assert_eq!(
        clip_json["status"].as_str(),
        Some("synced"),
        "server must decrypt and accept the ratchet payload, got: {clip_json}"
    );

    // 9) The server's clipboard deduplicator must now hold the decrypted text's
    // hash — proof the plaintext was actually recovered, not merely acknowledged.
    // (AUDIT F14: `is_suppressed_duplicate` was removed with the ungated
    // `sync_clipboard` command; re-checking via `check_and_record` proves the
    // hash was already recorded — a second check reports it as a duplicate.)
    assert!(
        !state.check_and_record_clipboard(plaintext),
        "server must have recorded the decrypted clipboard text"
    );

    // ── 10) WIRE-LEVEL REKEY CROSSING (audit finding #1 regression) ──────────
    // The unit tests drive 250 messages per direction against in-memory
    // ratchets, but the e2e must prove the SAME property through the real
    // transport: the client sends ratchet-encrypted clipboard payloads over
    // STREAM_CLIPBOARD; at seq 100/200 the client's message carries a rekey
    // payload, the server derives the pending proposal, and the client commits
    // its outgoing rekey only after processing the server's RekeyAck (delivered
    // in the STREAM_POLL response). Each poll response also carries the
    // server's authenticated Synchronize packet, which the client must decrypt
    // to keep its receiving chain aligned with the server's send chain.
    let client_peer = hex_encode(&server_pair.mlkem_pk);
    let mut crossed_rekeys: u64 = 0;
    for i in 0..250 {
        let payload = format!("e2e-rekey-clipboard-{i}");
        let bin = core_crypto::ratchet_encrypt_message_binary(
            client_peer.clone(),
            payload.as_bytes().to_vec(),
        )
        .unwrap_or_else(|e| panic!("client encrypt {i} failed: {e}"));
        let clip_body = serde_json::json!({
            "encrypted_ratchet": {
                "tlv_b64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bin),
            }
        })
        .to_string()
        .into_bytes();
        let resp = send_recv(&conn, STREAM_CLIPBOARD, &clip_body);
        let resp_json: serde_json::Value =
            serde_json::from_slice(&resp).expect("clipboard response");
        assert_eq!(
            resp_json["status"].as_str(),
            Some("synced"),
            "clipboard msg {i} must decrypt on the wire, got: {resp_json}"
        );
        assert!(
            !state.check_and_record_clipboard(&payload),
            "server must have recovered plaintext of msg {i}"
        );

        // Poll for the server's RekeyAck + Synchronize (in server send order:
        // rekey_ack first, then sync). AUDIT FINDING #16: the Synchronize
        // carrier is now CONDITIONAL — the client must request it via
        // `need_sync` (mirroring the Android loop's heartbeat/decrypt-gap
        // logic) for the desktop to attach its carrier. The e2e requests a
        // sync on every poll so the wire-level alignment path is still fully
        // exercised.
        let poll_body = serde_json::json!({ "need_sync": true }).to_string();
        let poll = send_recv(&conn, STREAM_POLL, poll_body.as_bytes());
        let poll_json: serde_json::Value = serde_json::from_slice(&poll).expect("poll response");
        if let Some(ack) = poll_json.get("rekey_ack_encrypted") {
            let tlv_b64 = ack["tlv_b64"].as_str().expect("ack tlv_b64");
            let tlv = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, tlv_b64)
                .expect("ack tlv decode");
            let pt = core_crypto::ratchet_decrypt_message_binary(client_peer.clone(), tlv)
                .unwrap_or_else(|e| panic!("client decrypt of rekey ack failed: {e}"));
            let msg = core_crypto::packets::KyberMessage::from_json(&String::from_utf8_lossy(&pt))
                .expect("ack packet");
            if let core_crypto::packets::KyberMessage::RekeyAck { seq } = msg
                && core_crypto::ratchet_process_rekey_ack(client_peer.clone(), seq).unwrap_or(false)
            {
                crossed_rekeys += 1;
            }
        }
        // Keep the client's receive chain aligned with the server's send chain
        // by processing the server's authenticated Synchronize packet (binary
        // TLV; rekey-aware inside ratchet_process_synchronize). A stale target
        // (chain already aligned) is ignored by the core.
        if let Some(sync) = poll_json.get("sync") {
            let tlv_b64 = sync["tlv_b64"].as_str().expect("sync tlv_b64");
            let tlv = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, tlv_b64)
                .expect("sync tlv decode");
            let _ = core_crypto::ratchet_process_synchronize(client_peer.clone(), tlv);
        }
    }
    // The client must have committed its outgoing rekey at least once via the
    // wire RekeyAck (gen 0 seq 100; gen 1 seq 100 if it ran far enough). This
    // proves the full rekey round-trip — KEM keypairs matching end-to-end, the
    // pending-chain fallback, and the ACK-driven commit — over the real
    // transport, not just in-memory.
    assert!(
        crossed_rekeys >= 1,
        "the client must have committed an outgoing rekey via the wire RekeyAck, crossed={crossed_rekeys}"
    );

    // ── Teardown ────────────────────────────────────────────────────────────
    // Signal the dispatch loop to stop and join the thread so the test process
    // exits cleanly (no lingering runtime holding the binary open).
    let _ = stop_tx.send(());
    drop(conn);
    block_on_io_pub(client_node.close());
    let _ = core_crypto::quic_app::release_server_endpoint_for_tests();
    let _ = dispatch.join();
    if let Ok(n) = Arc::try_unwrap(server_node) {
        block_on_io_pub(n.close());
    }
    core_crypto::shutdown_io_runtime();
    core_crypto::shutdown_ffi_runtime();
    crate::state::shutdown_persist_for_tests();
}
