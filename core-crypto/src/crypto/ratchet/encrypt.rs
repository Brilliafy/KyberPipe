use super::super::{
    KyberError, encapsulate_hybrid, encrypt_aead, generate_hybrid_keypair, generate_nonce_from_seq,
};
use super::policy::{REKEY_RETRY_TTL_SECS, carrier_effective_age, now_unix_secs};
use super::state::{DoubleRatchetState, RekeyCarrier, build_rekey_aad};
use super::tlv::RatchetEncryptedMessage;
use hkdf::Hkdf;
use sha2::Sha256;

/// How long an unacknowledged outgoing rekey proposal may sit before the
/// carrier is RE-SENT (attached to a later message). An unacknowledged
/// proposal is never committed — committing key material the peer has not
/// confirmed permanently desyncs the session (audit finding #1). The value
/// lives in `policy.rs` (structural decomposition) — this is the sole tuning
/// knob for the retry TTL.
const REKEY_RETRY_TTL: std::time::Duration = std::time::Duration::from_secs(REKEY_RETRY_TTL_SECS);

impl DoubleRatchetState {
    /// Advance sending symmetric chain key and encrypt plaintext payload.
    /// Every `rekey_interval` messages, generates a DH re-key payload attached to the message.
    /// The re-key does NOT take effect until the peer ACKs the carrier message — the current
    /// message is encrypted with the old chain, and the outgoing proposal is committed by
    /// `commit_outgoing_rekey()` when `process_rekey_ack()` matches (or TTL fallback).
    pub fn ratchet_encrypt(
        &mut self,
        plaintext: &[u8],
    ) -> Result<RatchetEncryptedMessage, KyberError> {
        let seq = self.send.message_count;
        self.send.message_count += 1;

        // Guard: generation must fit in u32 for nonce domain separation.
        // If this fires, the session has been rekeyed 4+ billion times —
        // re-pair instead of risking nonce reuse.
        if self.ratchet_generation == u32::MAX {
            return Err(KyberError::CryptoError(format!(
                "Ratchet generation {} reaches u32::MAX — nonce reuse risk. Re-pair required.",
                self.ratchet_generation
            )));
        }
        let nonce = generate_nonce_from_seq(seq, self.ratchet_generation);

        // Retry eviction: an outgoing proposal whose ACK never arrived after
        // REKEY_RETRY_TTL is RE-SENT on this message (the stored payload is
        // re-attached below). The proposal is NEVER committed unacknowledged —
        // that is what permanently desynchronized sessions in the field.
        //
        // AUDIT FINDING #8: the age is measured by `carrier_effective_age`
        // (MAX of the monotonic stamp and the PERSISTED wall-clock
        // attached_at_unix) — the SAME helper the resync staleness predicate
        // uses. The legacy code measured only `attached_at.elapsed()` (a
        // monotonic stamp that `from_snapshot` resets to `now`), so a carrier
        // pending for hours before a restart resurrected as "fresh" for the
        // resend path while the resync path (max wall/mono) considered it
        // stale — the two consumers disagreed about the same object.
        let now = std::time::Instant::now();
        let mut resend: Option<RekeyCarrier> = None;
        // AUDIT P1-2: a carrier staged by an API entry point (`dh_ratchet_rekey`)
        // but never attached to a wire message (`sent == false`) must be
        // transmitted on THIS message — a staged proposal must never sit
        // invisible while `should_rekey` is blocked by its own pending proposal.
        let mut unsent: Option<RekeyCarrier> = None;
        // AUDIT #2 (stale-carrier poison): DROP EVERY stale carrier, not just
        // the first. All queue entries belong to the single pending proposal, so
        // keeping a second stale entry (then re-pushing a fresh one) produced a
        // 2-entry queue whose survivor could outlive the peer's ACK and be
        // re-sent with the ALREADY-COMMITTED payload under the new generation.
        // Retaining only the first stale entry as the resend source keeps the
        // queue at exactly one carrier per proposal.
        self.rekey_pending_confirm_queue.retain(|carrier| {
            if !carrier.sent {
                if unsent.is_none() {
                    unsent = Some(carrier.clone());
                }
                false
            } else if carrier_effective_age(carrier) >= REKEY_RETRY_TTL {
                if resend.is_none() {
                    resend = Some(carrier.clone());
                }
                false
            } else {
                true
            }
        });

        // Serialization: never overwrite a still-pending proposal — either our
        // own outgoing one OR the peer's incoming one. A single pending slot +
        // explicit ACK-before-next-proposal prevents two racing one-sided rekeys
        // from clobbering each other and diverging generations.
        let proposal_pending =
            self.outgoing_proposal.root_key.is_some() || self.incoming_proposal.root_key.is_some();
        // AUDIT #2: a NEW proposal is only staged onto an EMPTY queue, so the
        // "one carrier per pending proposal" invariant is enforced at staging
        // time (the legacy `len() < 2` allowed a second carrier for the same
        // payload to accumulate).
        let should_rekey = seq > 0
            && seq.is_multiple_of(self.rekey_interval)
            && self.rekey_pending_confirm_queue.is_empty()
            && !proposal_pending;
        let (rekey_x25519_pk, rekey_mlkem_pk, rekey_ciphertext) = if let Some(carrier) = resend {
            // Re-send the pending proposal — same payload, updated carrier seq,
            // fresh retry timestamp. The peer re-derives the same pending proposal
            // (or updates its pending_rekey_ack_seq to this carrier).
            //
            // AUDIT F2: the FIRST-staged timestamps are carried over unchanged —
            // only the retry budget (`attached_at*`) is refreshed. The resync-
            // path staleness predicate measures the unacknowledged window from
            // `first_attached_at*`, so a live-but-unacked proposal can never
            // stay "fresh" forever by re-sending every `REKEY_RETRY_TTL`.
            self.rekey_pending_confirm_queue.push_back(RekeyCarrier {
                carrier_seq: seq,
                sent: true,
                attached_at: now,
                attached_at_unix: now_unix_secs(),
                first_attached_at: carrier.first_attached_at,
                first_attached_at_unix: carrier.first_attached_at_unix,
                rekey_x25519_pk: carrier.rekey_x25519_pk.clone(),
                rekey_mlkem_pk: carrier.rekey_mlkem_pk.clone(),
                rekey_ciphertext: carrier.rekey_ciphertext.clone(),
            });
            (
                Some(carrier.rekey_x25519_pk),
                Some(carrier.rekey_mlkem_pk),
                Some(carrier.rekey_ciphertext),
            )
        } else if let Some(carrier) = unsent {
            // AUDIT P1-2: FIRST transmission of an API-staged carrier that was
            // never attached (e.g. `dh_ratchet_rekey`). Same payload, live
            // carrier seq, retry budget starts now; the FIRST-staged wall-clock
            // floor is preserved so the resync-path staleness window still
            // measures from the original staging (AUDIT F2).
            self.rekey_pending_confirm_queue.push_back(RekeyCarrier {
                carrier_seq: seq,
                sent: true,
                attached_at: now,
                attached_at_unix: now_unix_secs(),
                first_attached_at: carrier.first_attached_at,
                first_attached_at_unix: carrier.first_attached_at_unix,
                rekey_x25519_pk: carrier.rekey_x25519_pk.clone(),
                rekey_mlkem_pk: carrier.rekey_mlkem_pk.clone(),
                rekey_ciphertext: carrier.rekey_ciphertext.clone(),
            });
            (
                Some(carrier.rekey_x25519_pk),
                Some(carrier.rekey_mlkem_pk),
                Some(carrier.rekey_ciphertext),
            )
        } else if should_rekey {
            if let (Some(peer_xpk), Some(ref peer_mpk)) =
                (self.peer_x25519_pk, self.peer_mlkem_pk.clone())
            {
                let our_new = generate_hybrid_keypair();
                let new_x25519_pk = our_new.x25519_pk;
                let new_mlkem_pk = our_new.mlkem_pk.clone();
                let kem_res = encapsulate_hybrid(&peer_xpk, peer_mpk)?;

                // Derive new root + chains but store as an OUTGOING proposal.
                let hk2 = Hkdf::<Sha256>::new(
                    Some(&self.root_key),
                    &kem_res.combined_shared_secret.clone(),
                );
                let mut new_root: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new([0u8; 32]);
                let mut new_send: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new([0u8; 32]);
                let mut new_recv: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new([0u8; 32]);
                hk2.expand(b"kyberpipe-next-root-key", &mut *new_root)
                    .map_err(|e| KyberError::CryptoError(e.to_string()))?;
                hk2.expand(b"kyberpipe-next-send-chain-from-rekey", &mut *new_send)
                    .map_err(|e| KyberError::CryptoError(e.to_string()))?;
                hk2.expand(b"kyberpipe-next-recv-chain-from-rekey", &mut *new_recv)
                    .map_err(|e| KyberError::CryptoError(e.to_string()))?;

                // Do NOT switch chains or swap our_hybrid_pair here — that only
                // happens on commit_outgoing_rekey() after the peer's ACK, avoiding
                // a lockout window where the sender can't decapsulate peer rekeys.
                self.outgoing_proposal.root_key = Some(*new_root);
                self.outgoing_proposal.sending_chain_key = Some(*new_send);
                self.outgoing_proposal.receiving_chain_key = Some(*new_recv);
                self.outgoing_proposal.hybrid_pair = Some(our_new);
                self.outgoing_proposal.rekey_payload = Some((
                    new_x25519_pk.to_vec(),
                    new_mlkem_pk.clone(),
                    kem_res.ciphertext_bytes.clone(),
                ));
                self.rekey_pending_confirm_queue.push_back(RekeyCarrier {
                    carrier_seq: seq,
                    // The boundary path attaches the payload on the very same
                    // message that stages the proposal — the carrier is sent.
                    sent: true,
                    attached_at: now,
                    attached_at_unix: now_unix_secs(),
                    // AUDIT F2: first staging — first-attached == attached.
                    first_attached_at: now,
                    first_attached_at_unix: now_unix_secs(),
                    rekey_x25519_pk: new_x25519_pk.to_vec(),
                    rekey_mlkem_pk: new_mlkem_pk.clone(),
                    rekey_ciphertext: kem_res.ciphertext_bytes.clone(),
                });

                (
                    Some(new_x25519_pk.to_vec()),
                    Some(new_mlkem_pk),
                    Some(kem_res.ciphertext_bytes.clone()),
                )
            } else {
                // AUDIT #26 (rekey skip when peer keys are absent): a session
                // that reached a rekey boundary WITHOUT exchangeable peer DH
                // keys silently degraded to no rekey — no error, no log, and
                // the session's rekey capability appeared permanently
                // deadlocked. The pairing path DOES populate peer keys (both
                // sides init from the KEM-exchanged keys), so reaching a
                // boundary without them is an invariant violation worth
                // surfacing loudly: log at WARN (the message still encrypts on
                // the symmetric-only chain) and record the gap in the snapshot
                // so a restore cannot silently resurrect a broken session.
                tracing::warn!(
                    "[Ratchet] Rekey boundary seq {seq} reached without peer DH keys (x25519={}, mlkem={}) — peer keys were never exchanged; symmetric-only ratchet continues (audit finding #26)",
                    self.peer_x25519_pk.is_some(),
                    self.peer_mlkem_pk.is_some(),
                );
                (None, None, None)
            }
        } else {
            (None, None, None)
        };
        // Build AAD from rekey parameters to bind them into the AEAD tag. The
        // three rekey fields are always set (or cleared) together here, so a
        // partial set cannot occur from this path — a Result-returning builder
        // still guards against future drift (audit KYP-2026-02 #19).
        let aad = build_rekey_aad(
            rekey_ciphertext.as_deref(),
            rekey_x25519_pk.as_deref(),
            rekey_mlkem_pk.as_deref(),
        )?;

        // Derive message key and next chain key from the current (or newly committed) chain.
        // The next-chain label is direction-agnostic: the sender's next chain key must
        // equal the receiver's next chain key, so both sides derive it with the SAME
        // label. Direction separation happens only at the root/chain split above.
        let hk = Hkdf::<Sha256>::new(Some(&self.send.key), b"step");
        let mut msg_key: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new([0u8; 32]);
        hk.expand(b"kyberpipe-msg-key", &mut *msg_key)
            .map_err(|e| KyberError::CryptoError(e.to_string()))?;
        hk.expand(b"kyberpipe-next-chain", &mut self.send.key)
            .map_err(|e| KyberError::CryptoError(e.to_string()))?;

        let ciphertext = encrypt_aead(self.aead_alg, &msg_key, &nonce, plaintext, &aad)?;

        self.assert_confirm_queue_invariant();

        Ok(RatchetEncryptedMessage {
            nonce: nonce.to_vec(),
            ciphertext,
            rekey_x25519_pk,
            rekey_mlkem_pk,
            rekey_ciphertext,
        })
    }
}
