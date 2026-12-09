mod clipboard;
mod file;
mod media;
mod pairing;
/// AUDIT #20 (structural decomposition): the former `handlers/pairing.rs`
/// monolith is split into the wire codec (`pairing_wire`), the rate policy
/// (`pairing_policy`) and the remaining KEM/phase machine (`pairing`) — each
/// changes in isolation and can be tested/reused independently.
mod pairing_policy;
mod pairing_wire;
mod poll;
mod sms;
mod unpair;
#[cfg(test)]
mod wire_format_tests;

pub(crate) use clipboard::handle_clipboard;
pub(crate) use file::handle_file;
pub(crate) use media::handle_media;
pub(crate) use pairing::{DESKTOP_SESSION_KEY_HANDLE, handle_pairing};
#[cfg(test)]
pub(crate) use poll::FORCE_EMPTY_CLIPBOARD;
pub(crate) use poll::{
    clear_all_last_persisted_state, clear_last_persisted_state_for_peer, handle_poll,
    handle_relayed_poll,
};
pub(crate) use sms::handle_sms;
pub(crate) use unpair::handle_unpair;

pub(crate) static IS_SESSION_KEY_AUTHENTICATED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// THE single cross-platform wire format for ratchet payloads (audit F8 /
/// KYP-2026-02 #17): a JSON object `{"encrypted_ratchet": {"tlv_b64": ...}}`
/// wrapping a base64-encoded BINARY TLV ratchet message. Every inbound handler
/// (clipboard, SMS, media, rekey-ack) decrypts through this one helper so the
/// contract can never drift per stream. A body that does not carry the ratchet
/// TLV shape decrypts to `None` — the legacy session-key hex format
/// (`encrypted.nonce_hex` / `encrypted.ciphertext_hex`) is a protocol violation
/// and is NOT accepted anywhere.
#[derive(serde::Deserialize)]
struct RatchetTlvEnvelope {
    tlv_b64: String,
}

#[derive(serde::Deserialize)]
struct EncryptedRatchetBody {
    encrypted_ratchet: Option<RatchetTlvEnvelope>,
}

pub(crate) fn decrypt_json_payload(body: &[u8], peer_id: &str) -> Option<String> {
    if peer_id.is_empty() {
        return None;
    }
    let json = crate::bounded_json::parse_bounded_json::<EncryptedRatchetBody>(
        body,
        crate::bounded_json::DEFAULT_MAX_JSON_BYTES,
        crate::bounded_json::DEFAULT_MAX_JSON_DEPTH,
    )
    .ok()?;

    if let Some(enc) = json.encrypted_ratchet {
        let bin = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &enc.tlv_b64)
            .ok()?;
        match core_crypto::ratchet_decrypt_message_binary(peer_id.to_string(), bin) {
            Ok(pt) => return String::from_utf8(pt).ok(),
            Err(e) => {
                tracing::warn!("[Wire] Ratchet binary decrypt failed for {peer_id}: {e}")
            }
        }
    }
    None
}

/// Process-global Tauri AppHandle, set in `run()` setup. Used to push pairing
/// state transitions (sas-ready / complete / timeout) to the webview so the UI
/// can never drift from backend state (audit finding #7 / #13).
pub(crate) static APP_HANDLE: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();

/// Emit a Tauri event to every window. Safe no-op if the handle is not yet set.
pub(crate) fn emit_app_event(event: &str, payload: serde_json::Value) {
    use tauri::Emitter;
    if let Some(app) = APP_HANDLE.get() {
        let _ = app.emit(event, payload);
    }
}
