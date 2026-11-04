//! PAIRING WIRE CODEC (audit #20 — structural decomposition). Extracted from
//! the former `handlers/pairing.rs` monolith so the binary-frame + JSON codec
//! can be fuzz-tested / reused independently of the KEM + rate-policy +
//! phase-machine logic. The `PairingFrame` tuple is the decoded binary shape;
//! `decode_binary_pairing_frame` is the ONLY binary decoder the pairing path
//! consumes (the wire-format tests pin its contract).

/// (ciphertext, mlkem_pk, x25519_pk, cert_hash, nonce_hex) of a binary pairing
/// frame. The nonce field was added (audit finding #12): the legacy binary
/// frame carried no nonce, so a binary pairing body could never satisfy the
/// QR-nonce check (which parsed the body as JSON first) and the binary
/// transport was unreachable dead code with a latent nonce-bypass. Both
/// formats now carry and validate the SAME QR-bound nonce.
/// The trailing SAS echo (audit finding #10) is optional length-prefixed so
/// legacy frames still decode (and are then rejected by the mandatory SAS-echo
/// check — exactly like a JSON body without `sas_hex`).
/// (ciphertext, client_pk, client_x25519_pk, cert_hash, nonce_hex, sas_hex)
pub(crate) type PairingFrame = (Vec<u8>, Vec<u8>, Vec<u8>, String, String, String);

/// Decode a binary pairing frame (audit finding #12: carries the QR nonce).
/// `pub(crate)` so the wire-format tests can pin the decoder contract.
pub(crate) fn decode_binary_pairing_frame(payload: &[u8]) -> Option<PairingFrame> {
    const MAX_PAYLOAD_LEN: usize = 65536;
    const MAX_CT_LEN: usize = 4096;
    const MAX_PK_LEN: usize = 4096;
    const MAX_X25519_LEN: usize = 256;
    const MAX_CERT_HASH_LEN: usize = 256;
    const MAX_NONCE_LEN: usize = 256;
    const MAX_SAS_LEN: usize = 256;

    if payload.len() < 4 || payload.len() > MAX_PAYLOAD_LEN {
        return None;
    }

    let mut cursor = 0;

    let read_field = |c: &mut usize, max_len: usize| -> Option<&[u8]> {
        let len_end = c.checked_add(4)?;
        if payload.len() < len_end {
            return None;
        }
        let len = u32::from_be_bytes(payload[*c..len_end].try_into().ok()?) as usize;
        if len > max_len {
            return None;
        }
        let data_start = len_end;
        let data_end = data_start.checked_add(len)?;
        if payload.len() < data_end {
            return None;
        }
        *c = data_end;
        Some(&payload[data_start..data_end])
    };

    let ct = read_field(&mut cursor, MAX_CT_LEN)?.to_vec();
    let pk = read_field(&mut cursor, MAX_PK_LEN)?.to_vec();
    let x25519_pk = read_field(&mut cursor, MAX_X25519_LEN)?.to_vec();
    let cert_hash = String::from_utf8(read_field(&mut cursor, MAX_CERT_HASH_LEN)?.to_vec()).ok()?;

    // Optional trailing nonce (audit finding #12): length-prefixed so a frame
    // written by a legacy client that never embedded the nonce still decodes
    // (with an empty nonce — which is then REJECTED by the per-format nonce
    // validation, exactly as a JSON body without a nonce is).
    let nonce_hex = if cursor < payload.len() {
        let nonce_bytes = read_field(&mut cursor, MAX_NONCE_LEN)?;
        String::from_utf8(nonce_bytes.to_vec()).ok()?
    } else {
        String::new()
    };

    // Optional trailing SAS echo (audit finding #10): length-prefixed, decoded
    // to String::new() when absent — the mandatory SAS-echo check then rejects
    // the pairing exactly as it does a JSON body without `sas_hex`.
    let sas_hex = if cursor < payload.len() {
        let sas_bytes = read_field(&mut cursor, MAX_SAS_LEN)?;
        String::from_utf8(sas_bytes.to_vec()).ok()?
    } else {
        String::new()
    };

    // Reject unparsed trailing garbage bytes
    if cursor != payload.len() {
        return None;
    }

    Some((ct, pk, x25519_pk, cert_hash, nonce_hex, sas_hex))
}
