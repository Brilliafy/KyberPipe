//! Application-layer end-to-end AEAD sealing and replay protection for
//! multi-hop relayed streams (`STREAM_RELAY_FORWARD` / `STREAM_RELAY_DELIVER`).
//!
//! Uses a static per-pairing `relay_e2e_key` derived alongside the Double
//! Ratchet root key so concurrent or retried relayed requests never advance or
//! desynchronize the per-message Double Ratchet send/receive chains, while still
//! providing mutual authentication, ciphertext confidentiality, replay
//! defense, and request-response cryptographic binding against a compromised
//! or malicious home relay node.

use super::registry::with_ratchet_session;
use crate::crypto::ratchet::state::now_unix_secs;
use crate::crypto::{AeadAlgorithm, decrypt_aead, encrypt_aead};
use crate::error::KyberError;
use aws_lc_rs::rand as lc_rand;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use zeroize::Zeroizing;

const RELAY_REQ_MAGIC: [u8; 4] = *b"KPR1";
const RELAY_RESP_MAGIC: [u8; 4] = *b"KPR2";
const RELAY_NONCE_LEN: usize = 12;
const RELAY_REQUEST_ID_LEN: usize = 16;
/// `magic(4) + stream_type(1) + nonce(12) + request_id(16) + ts_unix_secs(8)`
const RELAY_REQ_HEADER_LEN: usize = 4 + 1 + RELAY_NONCE_LEN + RELAY_REQUEST_ID_LEN + 8;
/// `magic(4) + stream_type(1) + nonce(12) + request_id(16)`
const RELAY_RESP_HEADER_LEN: usize = 4 + 1 + RELAY_NONCE_LEN + RELAY_REQUEST_ID_LEN;
const AEAD_TAG_LEN: usize = 16;
const RELAY_MAX_CLOCK_SKEW_SECS: u64 = 120;
const MAX_RELAY_REPLAY_ENTRIES: usize = 4096;

/// Decrypted and authenticated relayed request alongside its bound `request_id`.
#[derive(Debug, Clone)]
pub struct RelayedRequestOpen {
    pub request_id: [u8; RELAY_REQUEST_ID_LEN],
    pub plaintext: Vec<u8>,
}

type RelayReplayKey = (String, [u8; RELAY_REQUEST_ID_LEN]);
type RelayReplayCache = HashMap<RelayReplayKey, u64>;

static RELAY_REPLAY_CACHE: LazyLock<Mutex<RelayReplayCache>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn push_len_prefixed(buf: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn build_relay_request_aad(
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    request_id: &[u8; RELAY_REQUEST_ID_LEN],
    ts_unix_secs: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        b"kyberpipe-relay-req-v1".len()
            + 8
            + sender_eid.len()
            + target_eid.len()
            + 1
            + RELAY_REQUEST_ID_LEN
            + 8,
    );
    aad.extend_from_slice(b"kyberpipe-relay-req-v1");
    push_len_prefixed(&mut aad, sender_eid);
    push_len_prefixed(&mut aad, target_eid);
    aad.push(stream_type);
    aad.extend_from_slice(request_id);
    aad.extend_from_slice(&ts_unix_secs.to_be_bytes());
    aad
}

fn build_relay_response_aad(
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    request_id: &[u8; RELAY_REQUEST_ID_LEN],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        b"kyberpipe-relay-resp-v1".len()
            + 8
            + sender_eid.len()
            + target_eid.len()
            + 1
            + RELAY_REQUEST_ID_LEN,
    );
    aad.extend_from_slice(b"kyberpipe-relay-resp-v1");
    push_len_prefixed(&mut aad, sender_eid);
    push_len_prefixed(&mut aad, target_eid);
    aad.push(stream_type);
    aad.extend_from_slice(request_id);
    aad
}

fn relay_key_for_peer(peer_identity: &str) -> Result<Zeroizing<[u8; 32]>, KyberError> {
    with_ratchet_session(peer_identity, |ratchet| {
        if ratchet.relay_e2e_key == [0u8; 32] {
            return Err(KyberError::CryptoError(
                "Relay E2E key unavailable for legacy ratchet session (re-pair required)".into(),
            ));
        }
        Ok(Zeroizing::new(ratchet.relay_e2e_key))
    })
}

fn check_and_record_replay(
    sender_eid: &str,
    request_id: [u8; RELAY_REQUEST_ID_LEN],
    ts_unix_secs: u64,
    now_unix: u64,
) -> Result<(), KyberError> {
    if now_unix.abs_diff(ts_unix_secs) > RELAY_MAX_CLOCK_SKEW_SECS {
        return Err(KyberError::DecryptionFailed(
            "Relayed request timestamp outside allowed freshness window".into(),
        ));
    }
    let mut guard = RELAY_REPLAY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, stored_ts| now_unix.abs_diff(*stored_ts) <= RELAY_MAX_CLOCK_SKEW_SECS);
    let key = (sender_eid.to_string(), request_id);
    if guard.contains_key(&key) {
        return Err(KyberError::DecryptionFailed(
            "Relayed request replay rejected".into(),
        ));
    }
    if guard.len() >= MAX_RELAY_REPLAY_ENTRIES {
        return Err(KyberError::DecryptionFailed(
            "Relayed replay cache capacity reached".into(),
        ));
    }
    guard.insert(key, ts_unix_secs);
    Ok(())
}

/// Seal a relayed request from `sender_eid` -> `target_eid` for `stream_type`.
/// Returns `(request_id, sealed_bytes)`.
pub fn ratchet_seal_relayed_request_impl(
    peer_identity: &str,
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    plaintext: &[u8],
) -> Result<([u8; RELAY_REQUEST_ID_LEN], Vec<u8>), KyberError> {
    ratchet_seal_relayed_request_with_ts(
        peer_identity,
        sender_eid,
        target_eid,
        stream_type,
        plaintext,
        now_unix_secs(),
    )
}

fn ratchet_seal_relayed_request_with_ts(
    peer_identity: &str,
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    plaintext: &[u8],
    ts_unix_secs: u64,
) -> Result<([u8; RELAY_REQUEST_ID_LEN], Vec<u8>), KyberError> {
    let key = relay_key_for_peer(peer_identity)?;
    let mut request_id = [0u8; RELAY_REQUEST_ID_LEN];
    let mut nonce = [0u8; RELAY_NONCE_LEN];
    lc_rand::fill(&mut request_id)
        .map_err(|_| KyberError::EncryptionFailed("Relay request ID RNG failure".into()))?;
    lc_rand::fill(&mut nonce)
        .map_err(|_| KyberError::EncryptionFailed("Relay nonce RNG failure".into()))?;

    let aad = build_relay_request_aad(
        sender_eid,
        target_eid,
        stream_type,
        &request_id,
        ts_unix_secs,
    );
    let ct = encrypt_aead(
        AeadAlgorithm::ChaCha20Poly1305,
        &key,
        &nonce,
        plaintext,
        &aad,
    )?;

    let mut out = Vec::with_capacity(RELAY_REQ_HEADER_LEN + ct.len());
    out.extend_from_slice(&RELAY_REQ_MAGIC);
    out.push(stream_type);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&request_id);
    out.extend_from_slice(&ts_unix_secs.to_be_bytes());
    out.extend_from_slice(&ct);
    Ok((request_id, out))
}

/// Authenticate, decrypt, and replay-check a relayed request on the receiver.
pub fn ratchet_open_relayed_request_impl(
    peer_identity: &str,
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    sealed: &[u8],
) -> Result<RelayedRequestOpen, KyberError> {
    ratchet_open_relayed_request_with_now(
        peer_identity,
        sender_eid,
        target_eid,
        stream_type,
        sealed,
        now_unix_secs(),
    )
}

fn ratchet_open_relayed_request_with_now(
    peer_identity: &str,
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    sealed: &[u8],
    now_unix: u64,
) -> Result<RelayedRequestOpen, KyberError> {
    if sealed.len() < RELAY_REQ_HEADER_LEN + AEAD_TAG_LEN {
        return Err(KyberError::DecryptionFailed(
            "Truncated relayed E2E request frame".into(),
        ));
    }
    if sealed[0..4] != RELAY_REQ_MAGIC || sealed[4] != stream_type {
        return Err(KyberError::DecryptionFailed(
            "Invalid relayed E2E request header or stream type".into(),
        ));
    }
    let mut nonce = [0u8; RELAY_NONCE_LEN];
    nonce.copy_from_slice(&sealed[5..17]);
    let mut request_id = [0u8; RELAY_REQUEST_ID_LEN];
    request_id.copy_from_slice(&sealed[17..33]);
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&sealed[33..41]);
    let ts_unix_secs = u64::from_be_bytes(ts_bytes);
    let ciphertext = &sealed[RELAY_REQ_HEADER_LEN..];

    let key = relay_key_for_peer(peer_identity)?;
    let aad = build_relay_request_aad(
        sender_eid,
        target_eid,
        stream_type,
        &request_id,
        ts_unix_secs,
    );
    let plaintext = decrypt_aead(
        AeadAlgorithm::ChaCha20Poly1305,
        &key,
        &nonce,
        ciphertext,
        &aad,
    )?;

    check_and_record_replay(sender_eid, request_id, ts_unix_secs, now_unix)?;
    Ok(RelayedRequestOpen {
        request_id,
        plaintext,
    })
}

/// Seal a relayed response bound to `(sender_eid, target_eid, stream_type, request_id)`.
pub fn ratchet_seal_relayed_response_impl(
    peer_identity: &str,
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    request_id: &[u8; RELAY_REQUEST_ID_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, KyberError> {
    let key = relay_key_for_peer(peer_identity)?;
    let mut nonce = [0u8; RELAY_NONCE_LEN];
    lc_rand::fill(&mut nonce)
        .map_err(|_| KyberError::EncryptionFailed("Relay response nonce RNG failure".into()))?;

    let aad = build_relay_response_aad(sender_eid, target_eid, stream_type, request_id);
    let ct = encrypt_aead(
        AeadAlgorithm::ChaCha20Poly1305,
        &key,
        &nonce,
        plaintext,
        &aad,
    )?;

    let mut out = Vec::with_capacity(RELAY_RESP_HEADER_LEN + ct.len());
    out.extend_from_slice(&RELAY_RESP_MAGIC);
    out.push(stream_type);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(request_id);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Authenticate and decrypt a relayed response, verifying stream and `request_id` binding.
pub fn ratchet_open_relayed_response_impl(
    peer_identity: &str,
    sender_eid: &str,
    target_eid: &str,
    stream_type: u8,
    expected_request_id: &[u8; RELAY_REQUEST_ID_LEN],
    sealed: &[u8],
) -> Result<Vec<u8>, KyberError> {
    if sealed.len() < RELAY_RESP_HEADER_LEN + AEAD_TAG_LEN {
        return Err(KyberError::DecryptionFailed(
            "Truncated relayed E2E response frame".into(),
        ));
    }
    if sealed[0..4] != RELAY_RESP_MAGIC || sealed[4] != stream_type {
        return Err(KyberError::DecryptionFailed(
            "Invalid relayed E2E response header or stream type".into(),
        ));
    }
    let mut nonce = [0u8; RELAY_NONCE_LEN];
    nonce.copy_from_slice(&sealed[5..17]);
    if &sealed[17..33] != expected_request_id {
        return Err(KyberError::DecryptionFailed(
            "Relayed E2E response request_id mismatch".into(),
        ));
    }
    let ciphertext = &sealed[RELAY_RESP_HEADER_LEN..];

    let key = relay_key_for_peer(peer_identity)?;
    let aad = build_relay_response_aad(sender_eid, target_eid, stream_type, expected_request_id);
    decrypt_aead(
        AeadAlgorithm::ChaCha20Poly1305,
        &key,
        &nonce,
        ciphertext,
        &aad,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_hybrid_keypair;
    use crate::network::{STREAM_CLIPBOARD, STREAM_POLL};
    use crate::ratchet_ffi::{ratchet_init_session_with_keypair_impl, ratchet_remove_session_impl};

    fn setup_pair(tag: &str) -> (String, String) {
        let alice = format!("relay-alice-{tag}");
        let bob = format!("relay-bob-{tag}");
        ratchet_remove_session_impl(&alice);
        ratchet_remove_session_impl(&bob);
        let a_kp = generate_hybrid_keypair();
        let b_kp = generate_hybrid_keypair();
        let shared = b"relay-e2e-shared-secret-0123456789abcdef";

        ratchet_init_session_with_keypair_impl(
            &alice,
            shared,
            false,
            Some((
                a_kp.x25519_pk.to_vec(),
                Zeroizing::new(a_kp.x25519_sk.to_vec()),
                a_kp.mlkem_pk.clone(),
                Zeroizing::new(a_kp.mlkem_sk.clone()),
            )),
            Some(&b_kp.x25519_pk),
            Some(&b_kp.mlkem_pk),
        )
        .unwrap();

        ratchet_init_session_with_keypair_impl(
            &bob,
            shared,
            true,
            Some((
                b_kp.x25519_pk.to_vec(),
                Zeroizing::new(b_kp.x25519_sk.to_vec()),
                b_kp.mlkem_pk.clone(),
                Zeroizing::new(b_kp.mlkem_sk.clone()),
            )),
            Some(&a_kp.x25519_pk),
            Some(&a_kp.mlkem_pk),
        )
        .unwrap();
        (alice, bob)
    }

    #[test]
    fn relay_e2e_roundtrip_binds_sender_target_stream_and_request_id() {
        let (alice, bob) = setup_pair("roundtrip");
        let sender_eid = "aaaa1111";
        let target_eid = "bbbb2222";
        let body = br#"{"need_sync":true}"#;

        let (req_id, sealed_req) =
            ratchet_seal_relayed_request_impl(&alice, sender_eid, target_eid, STREAM_POLL, body)
                .unwrap();
        // Ciphertext must not contain plaintext JSON markers.
        assert!(
            !sealed_req
                .windows(b"need_sync".len())
                .any(|w| w == b"need_sync")
        );

        let opened = ratchet_open_relayed_request_impl(
            &bob,
            sender_eid,
            target_eid,
            STREAM_POLL,
            &sealed_req,
        )
        .unwrap();
        assert_eq!(opened.request_id, req_id);
        assert_eq!(opened.plaintext, body);

        // Relay cannot replay the same request.
        assert!(
            ratchet_open_relayed_request_impl(
                &bob,
                sender_eid,
                target_eid,
                STREAM_POLL,
                &sealed_req,
            )
            .is_err()
        );

        let resp_body = br#"{"status":"ok","is_paired":true}"#;
        let sealed_resp = ratchet_seal_relayed_response_impl(
            &bob,
            sender_eid,
            target_eid,
            STREAM_POLL,
            &opened.request_id,
            resp_body,
        )
        .unwrap();
        assert!(
            !sealed_resp
                .windows(b"is_paired".len())
                .any(|w| w == b"is_paired")
        );

        let plain_resp = ratchet_open_relayed_response_impl(
            &alice,
            sender_eid,
            target_eid,
            STREAM_POLL,
            &req_id,
            &sealed_resp,
        )
        .unwrap();
        assert_eq!(plain_resp, resp_body);

        // Cross-stream or forged/swapped request_id response must fail closed.
        assert!(
            ratchet_open_relayed_response_impl(
                &alice,
                sender_eid,
                target_eid,
                STREAM_CLIPBOARD,
                &req_id,
                &sealed_resp,
            )
            .is_err()
        );
        let mut wrong_id = req_id;
        wrong_id[0] ^= 0xFF;
        assert!(
            ratchet_open_relayed_response_impl(
                &alice,
                sender_eid,
                target_eid,
                STREAM_POLL,
                &wrong_id,
                &sealed_resp,
            )
            .is_err()
        );
        assert!(
            ratchet_open_relayed_response_impl(
                &alice,
                sender_eid,
                target_eid,
                STREAM_POLL,
                &req_id,
                br#"{"status":"ok","is_paired":false}"#,
            )
            .is_err()
        );

        ratchet_remove_session_impl(&alice);
        ratchet_remove_session_impl(&bob);
    }

    #[test]
    fn relay_e2e_rejects_expired_timestamps_and_cross_peer_substitution() {
        let (alice, bob) = setup_pair("expiry");
        let sender_eid = "cccc3333";
        let target_eid = "dddd4444";

        let (_, sealed_stale) = ratchet_seal_relayed_request_with_ts(
            &alice,
            sender_eid,
            target_eid,
            STREAM_CLIPBOARD,
            b"clip",
            1_700_000_000,
        )
        .unwrap();

        // Wrong sender/target must fail AEAD authentication.
        assert!(
            ratchet_open_relayed_request_with_now(
                &bob,
                "spoofed-sender",
                target_eid,
                STREAM_CLIPBOARD,
                &sealed_stale,
                1_700_000_010,
            )
            .is_err()
        );
        // Outside +/-120s window must fail closed.
        assert!(
            ratchet_open_relayed_request_with_now(
                &bob,
                sender_eid,
                target_eid,
                STREAM_CLIPBOARD,
                &sealed_stale,
                1_700_000_500,
            )
            .is_err()
        );

        ratchet_remove_session_impl(&alice);
        ratchet_remove_session_impl(&bob);
    }
}
