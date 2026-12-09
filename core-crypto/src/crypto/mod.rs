// KyberPipe crypto module — domain-specific submodules
pub mod aead;
pub mod crdt;
pub mod kem;
pub mod locked;
pub mod misc;
pub mod noise;
pub mod padding;
pub mod ratchet;
pub mod sas;
pub mod shamir;
pub mod signing;

#[allow(unused_imports)]
pub use aead::*;
#[allow(unused_imports)]
pub use crdt::*;
#[allow(unused_imports)]
pub use kem::*;
#[allow(unused_imports)]
pub use locked::*;
#[allow(unused_imports)]
pub use misc::*;
#[allow(unused_imports)]
pub use noise::*;
#[allow(unused_imports)]
pub use padding::*;
#[allow(unused_imports)]
pub use ratchet::*;
#[allow(unused_imports)]
pub use sas::*;
#[allow(unused_imports)]
pub use shamir::*;
#[allow(unused_imports)]
pub use signing::*;

use crate::error::KyberError;
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};

pub const CHUNKS_SIZE: usize = 64 * 1024;
pub const RATCHET_REKEY_INTERVAL: u64 = 100;

/// Canonical domain-separation salt for session-key derivation.
pub const SESSION_KEY_DERIVATION_SALT: &[u8] = b"kyberpipe-sync-v1";

struct OkmLen(usize);
impl aws_lc_rs::hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Derive a 256-bit (32-byte) symmetric key using `aws-lc-rs` HKDF-SHA256.
pub fn derive_session_key(
    shared_secret: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<[u8; 32], KyberError> {
    let salt = Salt::new(HKDF_SHA256, salt);
    let prk = salt.extract(shared_secret);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, OkmLen(32))
        .map_err(|_| KyberError::CryptoError("HKDF-SHA256 expand failed".into()))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| KyberError::CryptoError("HKDF-SHA256 fill failed".into()))?;
    Ok(out)
}

/// Fast cryptographic key derivation using `BLAKE3` derive-key mode.
pub fn blake3_derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, key_material)
}

/// Fast `BLAKE3` 256-bit digest.
pub fn blake3_hash(input: &[u8]) -> [u8; 32] {
    *blake3::hash(input).as_bytes()
}
