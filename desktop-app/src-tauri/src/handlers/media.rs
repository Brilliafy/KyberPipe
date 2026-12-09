use crate::state::AppState;
use std::sync::Arc;

use super::decrypt_json_payload;

/// Handle a media-state packet forwarded from the Android client over QUIC.
///
/// AUDIT F8 (CRITICAL): the body is the SHARED ratchet-TLV wire format
/// `{"encrypted_ratchet": {"tlv_b64": ...}}` — exactly what the Android
/// `NotificationHook` produces via `ratchetEncryptMessageBinary`. The legacy
/// session-key hex format (`encrypted.nonce_hex` / `encrypted.ciphertext_hex`)
/// is DELETED: no sender produces it, and the drift silently dropped every
/// forwarded media update. Decryption goes through the same
/// [`decrypt_json_payload`] helper as clipboard/SMS.
pub(crate) async fn handle_media(body: Vec<u8>, peer_id: String, s: Arc<AppState>) -> Vec<u8> {
    #[derive(serde::Deserialize)]
    struct MediaActionPayload {
        #[serde(default)]
        title: String,
        #[serde(default)]
        index: u32,
    }

    #[derive(serde::Deserialize)]
    struct MediaStatePayload {
        #[serde(default)]
        title: String,
        #[serde(default)]
        artist: String,
        #[serde(default)]
        album_art: String,
        #[serde(default)]
        is_playing: bool,
        #[serde(default)]
        actions: Vec<MediaActionPayload>,
    }

    let decrypted = decrypt_json_payload(&body, &peer_id);
    if let Some(json) = decrypted.and_then(|p| {
        crate::bounded_json::parse_bounded_json::<MediaStatePayload>(
            p.as_bytes(),
            crate::bounded_json::DEFAULT_MAX_JSON_BYTES,
            crate::bounded_json::DEFAULT_MAX_JSON_DEPTH,
        )
        .ok()
    }) {
        let actions = json
            .actions
            .into_iter()
            .map(|act| crate::state::MediaAction {
                title: act.title,
                index: act.index,
            })
            .collect();
        s.set_media_state(crate::state::MediaState {
            title: json.title,
            artist: json.artist,
            album_art: json.album_art,
            is_playing: json.is_playing,
            actions,
        });
    } else if !body.is_empty() {
        tracing::warn!(
            "[Media] Non-empty body could not be decrypted as a ratchet-TLV media packet"
        );
        return r#"{"status":"error","reason":"Decryption failed"}"#
            .to_string()
            .into_bytes();
    }
    r#"{"status":"synced"}"#.to_string().into_bytes()
}
