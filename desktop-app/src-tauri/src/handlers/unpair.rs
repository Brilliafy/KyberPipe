use crate::state::AppState;
use crate::state::SecureString;
use std::sync::Arc;

/// Verify the connecting peer is an authenticated paired peer (AUDIT F13).
/// Strictly require cryptographic client certificate hash verification (mTLS).
/// Insecure IP-only fallback is eliminated for destructive unpair operations (CWE-287).
fn peer_is_authorized(s: &AppState, peer_cert_hash: &str) -> bool {
    if peer_cert_hash.is_empty() {
        return false;
    }
    s.is_authorized_peer_cert(peer_cert_hash)
}

pub(crate) async fn handle_unpair(s: Arc<AppState>, peer_cert_hash: String, peer_ip: String) {
    // Unpair is a destructive operation — it must only be accepted from an
    // authenticated paired peer, never from an arbitrary LAN connection.
    if !peer_is_authorized(&s, &peer_cert_hash) {
        s.add_log(format!(
            "[Pairing] Unpair rejected: unauthenticated peer (cert={}, ip={})",
            if peer_cert_hash.is_empty() {
                "none"
            } else {
                "<hash>"
            },
            peer_ip
        ));
        return;
    }
    // AUDIT F13: unpair is now PER-PEER. Resolve the ratchet peer id this cert
    // belongs to (the cert→ratchet-id map, falling back to the single global
    // pairing identity for the primary device / legacy sessions). The primary
    // device (peer_id == the global pairing id) gets the full global teardown;
    // a SECOND paired device gets ONLY its own session/store/watermark removed
    // so the primary and any other peer keep working.
    let peer_id = s.resolve_peer_for_cert_hash(&peer_cert_hash);
    let is_primary = !peer_id.is_empty() && peer_id == s.get_pairing_initiator_pk();
    // Verify that a session exists — unauthenticated unpair is not allowed.
    let has_session = !s.get_session_key_string().is_empty() || !peer_id.is_empty();
    if !has_session {
        s.add_log("[Pairing] Unpair rejected: no active session".to_string());
        return;
    }

    // ── PER-PEER teardown (runs for primary AND secondary peers) ───────────
    // Remove ONLY this peer's ratchet session, its persisted snapshot and its
    // watermark entry, and its cert→ratchet-id mapping. The legacy code tore
    // down EVERY peer's sessions + the shared ratchet_sessions.json when ANY
    // device unpaired, silently "un-pairing" the other devices after restart.
    if !peer_id.is_empty() {
        core_crypto::ratchet_remove_session(peer_id.clone());
        crate::ratchet_store::remove_ratchet_session_for_peer(&peer_id);
        super::clear_last_persisted_state_for_peer(&peer_id);
        core_crypto::quic_bridge::close_peer(&peer_id);
    }
    if !peer_cert_hash.is_empty() {
        core_crypto::quic_bridge::close_peer(&peer_cert_hash);
    }
    s.remove_peer_cert_mapping(&peer_cert_hash);

    if is_primary {
        super::clear_all_last_persisted_state();
        core_crypto::quic_bridge::close_connection();
        // ── PRIMARY peer: full global teardown ─────────────────────────────
        // Audit KYP-2026-02 #15: unpair must ALSO clear the pairing keypair
        // REGISTRY (not just the in-memory AppState copy) and destroy every
        // opaque keypair/KEM handle so a later re-pair can never observe a
        // stale registered keypair or a secret-bearing handle.
        core_crypto::clear_pq_pairing_registry();
        core_crypto::destroy_all_pq_keypair_handles();
        core_crypto::destroy_all_kem_handles();
        let handle = super::DESKTOP_SESSION_KEY_HANDLE.swap(0, std::sync::atomic::Ordering::AcqRel);
        if handle != 0 {
            core_crypto::session_key_destroy(handle);
        }
        super::IS_SESSION_KEY_AUTHENTICATED.store(false, std::sync::atomic::Ordering::Release);
        // AUDIT F16: tear down any running tor daemon on unpair — its onion
        // service was created for THIS pairing and must not outlive it.
        // Await directly instead of calling `s.stop_tor()` -> `block_on_io`,
        // which would panic inside `IO_RUNTIME` and abort teardown mid-way.
        s.stop_tor_async().await;
        crate::commands::stop_mdns_internal(&s);
        // Clear all cryptographic state
        s.set_session_key(SecureString::new(String::new()));
        s.clear_all_pairing();
        let was_tor_enabled = {
            let mut settings = s.settings.lock();
            let tor = settings.tor_shield_enabled;
            settings.is_paired = false;
            settings.paired_device_name = None;
            settings.paired_device_picture = None;
            settings.tor_shield_enabled = false;
            tor
        };
        // AUDIT F1: clear the persisted pairing identity so a later boot cannot
        // rebuild a stale mTLS allowlist / peer map after an explicit unpair.
        s.clear_persisted_pairing_identity();
        // AUDIT F12 (MEDIUM): wipe the OS keyring. The legacy unpair path left
        // the master session key, the pairing keypair and the snapshot wrap key
        // in the OS keyring indefinitely — the next app start re-imported them
        // even though `is_paired=false`, so an attacker with a later
        // credential-store snapshot could decrypt historical ratchet snapshots
        // taken before the unpair. The SAME routine the panic self-destruct
        // uses now runs here, so unpair and self-destruct share one
        // wipe_keyring contract.
        crate::ratchet_store::wipe_keyring_entries();
        core_crypto::quic_app::clear_allowed_peer_ids();
        crate::ratchet_store::clear_ratchet_store();
        s.set_connection_status("DISCONNECTED".to_string());
        s.set_connection_method("None".to_string());
        s.set_connection_color("red".to_string());
        s.add_log("[Pairing] Primary device unpaired via QUIC — session state cleared".to_string());
        if was_tor_enabled && core_crypto::quic_app::get_server_mesh_node().is_some() {
            let cfg = crate::sync_server::build_server_mesh_config(&s);
            let _ = core_crypto::quic_app::QuicAppManager::rebind_server_with_config(cfg).await;
        }
    } else {
        // ── SECONDARY peer: keep the primary's global pairing + keyring ────
        // intact. Only this peer's session/store/watermark/mapping were removed
        // above. Log the per-peer scope explicitly.
        s.add_log(format!(
            "[Pairing] Unpaired secondary device (ratchet peer {}) via QUIC — primary pairing left intact (audit F13)",
            if peer_id.is_empty() { "<unknown>" } else { &peer_id }
        ));
    }
    s.save_settings();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_tor_async_on_io_runtime_completes_without_panic() {
        let state = Arc::new(AppState::default());
        core_crypto::block_on_io(async {
            state.stop_tor_async().await;
        });
    }

    #[test]
    fn secondary_unpair_on_io_runtime_completes_without_panic() {
        let state = Arc::new(AppState::default());
        {
            let mut s = state.settings.lock();
            s.is_paired = true;
        }
        state.set_paired_client_cert_hash("primary-eid".to_string());
        state.set_pairing_initiator_pk("primary-pk".to_string());
        state.register_peer_cert_mapping("secondary-pk", "secondary-eid");

        core_crypto::block_on_io(async {
            handle_unpair(
                state.clone(),
                "secondary-eid".to_string(),
                "secondary-eid".to_string(),
            )
            .await;
        });

        assert!(state.settings.lock().is_paired);
        assert!(!state.is_authorized_peer_cert("secondary-eid"));
        assert!(state.is_authorized_peer_cert("primary-eid"));
    }
}
