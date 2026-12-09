use crate::error::KyberError;
use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

/// Selected symmetric AEAD algorithm.
///
/// Per NIST IR 8547 and mobile power analysis:
/// - `Aes256Gcm` is primary when hardware AES acceleration (`AES-NI` / ARMv8
///   Crypto Extensions) is available, giving multi-GB/s throughput with near-zero
///   battery cost.
/// - `ChaCha20Poly1305` is the constant-time fallback on devices without
///   hardware AES extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum AeadAlgorithm {
    Aes256Gcm = 0x01,
    ChaCha20Poly1305 = 0x02,
}

impl Default for AeadAlgorithm {
    fn default() -> Self {
        preferred_aead_algorithm()
    }
}

impl zeroize::Zeroize for AeadAlgorithm {
    fn zeroize(&mut self) {
        // Non-secret 1-byte algorithm selector tag; nothing to wipe.
    }
}

/// Detect whether the host CPU supports hardware AES acceleration.
#[must_use]
pub fn has_hardware_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Return the optimal AEAD cipher for this device's CPU capabilities.
#[must_use]
pub fn preferred_aead_algorithm() -> AeadAlgorithm {
    if has_hardware_aes() {
        AeadAlgorithm::Aes256Gcm
    } else {
        AeadAlgorithm::ChaCha20Poly1305
    }
}

/// Encrypt payload with the specified `aws-lc-rs` AEAD algorithm and optional AAD.
pub fn encrypt_aead(
    alg: AeadAlgorithm,
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    let lc_alg = match alg {
        AeadAlgorithm::Aes256Gcm => &AES_256_GCM,
        AeadAlgorithm::ChaCha20Poly1305 => &CHACHA20_POLY1305,
    };
    let unbound = UnboundKey::new(lc_alg, key)
        .map_err(|_| KyberError::EncryptionFailed("Invalid AEAD key".into()))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    less_safe
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| KyberError::EncryptionFailed(format!("{alg:?} encrypt error")))?;
    Ok(in_out)
}

/// Decrypt payload with the specified `aws-lc-rs` AEAD algorithm and optional AAD.
pub fn decrypt_aead(
    alg: AeadAlgorithm,
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    if ciphertext.len() < 16 {
        return Err(KyberError::DecryptionFailed("Ciphertext too short".into()));
    }
    let lc_alg = match alg {
        AeadAlgorithm::Aes256Gcm => &AES_256_GCM,
        AeadAlgorithm::ChaCha20Poly1305 => &CHACHA20_POLY1305,
    };
    let unbound = UnboundKey::new(lc_alg, key)
        .map_err(|_| KyberError::DecryptionFailed("Invalid AEAD key".into()))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut in_out = ciphertext.to_vec();
    let plain_len = less_safe
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| KyberError::DecryptionFailed(format!("{alg:?} decrypt error")))?
        .len();
    in_out.truncate(plain_len);
    Ok(in_out)
}

/// Encrypt using hardware-preferred AEAD (`AES-256-GCM` or `ChaCha20-Poly1305`)
/// with a 1-byte algorithm tag prefix (`0x01` / `0x02`) so peers can verify
/// whichever cipher the sender selected.
pub fn encrypt_adaptive(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    let alg = preferred_aead_algorithm();
    let ct = encrypt_aead(alg, key, nonce, plaintext, aad)?;
    let mut out = Vec::with_capacity(1 + ct.len());
    out.push(alg as u8);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a payload produced by [`encrypt_adaptive`].
pub fn decrypt_adaptive(
    key: &[u8; 32],
    nonce: &[u8; 12],
    tagged_ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    let Some((&tag, rest)) = tagged_ciphertext.split_first() else {
        return Err(KyberError::DecryptionFailed(
            "Empty adaptive ciphertext".into(),
        ));
    };
    let alg = match tag {
        0x01 => AeadAlgorithm::Aes256Gcm,
        0x02 => AeadAlgorithm::ChaCha20Poly1305,
        _ => {
            return Err(KyberError::DecryptionFailed(format!(
                "Unknown adaptive AEAD tag: 0x{tag:02x}"
            )));
        }
    };
    decrypt_aead(alg, key, nonce, rest, aad)
}

/// Encrypt payload data with AES-256-GCM AEAD (via `aws-lc-rs`) and optional AAD.
pub fn encrypt_aes256_gcm(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    encrypt_aead(AeadAlgorithm::Aes256Gcm, key, nonce, plaintext, aad)
}

/// Decrypt payload data with AES-256-GCM AEAD (via `aws-lc-rs`) and optional AAD.
pub fn decrypt_aes256_gcm(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    decrypt_aead(AeadAlgorithm::Aes256Gcm, key, nonce, ciphertext, aad)
}

/// Encrypt payload data with ChaCha20-Poly1305 AEAD (via `aws-lc-rs`) and optional AAD.
pub fn encrypt_chacha20(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    encrypt_aead(AeadAlgorithm::ChaCha20Poly1305, key, nonce, plaintext, aad)
}

/// Decrypt payload data with ChaCha20-Poly1305 AEAD (via `aws-lc-rs`) and optional AAD.
pub fn decrypt_chacha20(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, KyberError> {
    decrypt_aead(AeadAlgorithm::ChaCha20Poly1305, key, nonce, ciphertext, aad)
}

/// Generate a 96-bit nonce from a 64-bit sequence counter and a domain/generation identifier.
///
/// Wire layout (fixed, cross-platform — do NOT change without a protocol
/// version bump):
///   bytes 0..=3  — the `sid_or_generation` value as big-endian u32. Callers
///                  pass the RATCHET GENERATION, giving each rekey generation
///                  its own nonce sub-domain.
///   bytes 4..=11 — the monotonically increasing message counter as big-endian
///                  u64.
pub fn generate_nonce_from_seq(seq: u64, sid_or_generation: u32) -> [u8; 12] {
    let generation = if sid_or_generation == u32::MAX {
        tracing::error!(
            "Nonce generation {} is out of the valid domain (< u32::MAX) — clamping to {}; nonce domain separation otherwise compromised",
            sid_or_generation,
            u32::MAX - 1
        );
        debug_assert!(
            false,
            "Ratchet generation {sid_or_generation} exceeds u32::MAX — nonce domain separation compromised"
        );
        u32::MAX - 1
    } else {
        sid_or_generation
    };
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&generation.to_be_bytes());
    let seq_bytes = seq.to_be_bytes();
    nonce[4..12].copy_from_slice(&seq_bytes);
    nonce
}
