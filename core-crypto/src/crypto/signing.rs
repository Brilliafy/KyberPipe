use crate::error::KyberError;
use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of an ML-DSA-65 raw public key (1952 bytes, FIPS 204).
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
/// Length of an ML-DSA-65 expanded raw private key (4032 bytes, FIPS 204).
pub const MLDSA65_SECRET_KEY_BYTES: usize = 4032;
/// Length of an ML-DSA-65 signature (3309 bytes, FIPS 204).
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

/// Sign payload using NIST FIPS 204 ML-DSA-65 via `aws-lc-rs`.
pub fn sign_mldsa_payload(payload: &[u8], sk_bytes: &[u8]) -> Result<Vec<u8>, KyberError> {
    if payload.is_empty() {
        return Err(KyberError::CryptoError(
            "Empty payload for ML-DSA signing".into(),
        ));
    }
    let owned_sk = Zeroizing::new(sk_bytes.to_vec());
    let key_pair = PqdsaKeyPair::from_raw_private_key(&ML_DSA_65_SIGNING, &owned_sk)
        .map_err(|_| KyberError::CryptoError("Invalid ML-DSA-65 secret key bytes".into()))?;
    let mut sig = vec![0u8; ML_DSA_65_SIGNING.signature_len()];
    let sig_len = key_pair
        .sign(payload, &mut sig)
        .map_err(|_| KyberError::CryptoError("ML-DSA-65 signing failed".into()))?;
    sig.truncate(sig_len);
    Ok(sig)
}

/// Verify NIST FIPS 204 ML-DSA-65 digital signature via `aws-lc-rs`.
pub fn verify_mldsa_signature(payload: &[u8], signature: &[u8], pk_bytes: &[u8]) -> bool {
    if payload.is_empty() || signature.is_empty() || pk_bytes.is_empty() {
        return false;
    }
    UnparsedPublicKey::new(&ML_DSA_65, pk_bytes)
        .verify(payload, signature)
        .is_ok()
}

/// Generate an ML-DSA-65 keypair `(raw_public_key, raw_private_key)` via `aws-lc-rs`.
pub fn generate_mldsa_keypair() -> (Vec<u8>, Vec<u8>) {
    let key_pair =
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).expect("AWS-LC ML-DSA-65 keygen failed");
    let pk = key_pair.public_key().as_ref().to_vec();
    let sk = key_pair
        .private_key()
        .as_raw_bytes()
        .expect("AWS-LC ML-DSA-65 private key export failed")
        .as_ref()
        .to_vec();
    (pk, sk)
}

/// Hybrid long-lived device identity signing keypair combining classical
/// `Ed25519` + post-quantum `ML-DSA-65` (FIPS 204), per NIST IR 8547.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridSigningKeyPair {
    pub ed25519_pk: [u8; 32],
    pub ed25519_pkcs8: Vec<u8>,
    pub mldsa_pk: Vec<u8>,
    pub mldsa_sk: Vec<u8>,
}

/// Generate a Hybrid `Ed25519 + ML-DSA-65` device identity keypair.
pub fn generate_hybrid_signing_keypair() -> Result<HybridSigningKeyPair, KyberError> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| KyberError::CryptoError("Ed25519 PKCS#8 keygen failed".into()))?;
    let ed_pair = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref())
        .map_err(|_| KyberError::CryptoError("Ed25519 keypair parse failed".into()))?;
    let mut ed25519_pk = [0u8; 32];
    ed25519_pk.copy_from_slice(ed_pair.public_key().as_ref());

    let (mldsa_pk, mldsa_sk) = generate_mldsa_keypair();
    Ok(HybridSigningKeyPair {
        ed25519_pk,
        ed25519_pkcs8: ed_pkcs8.as_ref().to_vec(),
        mldsa_pk,
        mldsa_sk,
    })
}

/// Sign an identity attestation / certificate payload with BOTH `Ed25519` and `ML-DSA-65`.
///
/// Output format: `[ed25519_sig (64 B) || mldsa65_sig (3309 B)]`.
pub fn sign_hybrid_identity(
    payload: &[u8],
    keypair: &HybridSigningKeyPair,
) -> Result<Vec<u8>, KyberError> {
    if payload.is_empty() {
        return Err(KyberError::CryptoError(
            "Empty payload for hybrid identity signing".into(),
        ));
    }
    let ed_pair = Ed25519KeyPair::from_pkcs8(&keypair.ed25519_pkcs8)
        .map_err(|_| KyberError::CryptoError("Invalid Ed25519 PKCS#8 bytes".into()))?;
    let ed_sig = ed_pair.sign(payload);
    let mldsa_sig = sign_mldsa_payload(payload, &keypair.mldsa_sk)?;

    let mut out = Vec::with_capacity(ed_sig.as_ref().len() + mldsa_sig.len());
    out.extend_from_slice(ed_sig.as_ref());
    out.extend_from_slice(&mldsa_sig);
    Ok(out)
}

/// Verify a hybrid `Ed25519 + ML-DSA-65` signature. BOTH signatures must verify.
pub fn verify_hybrid_identity(
    payload: &[u8],
    hybrid_sig: &[u8],
    ed25519_pk: &[u8; 32],
    mldsa_pk: &[u8],
) -> bool {
    if payload.is_empty() || hybrid_sig.len() <= 64 {
        return false;
    }
    let (ed_sig, mldsa_sig) = hybrid_sig.split_at(64);
    let ed_ok = UnparsedPublicKey::new(&ED25519, ed25519_pk)
        .verify(payload, ed_sig)
        .is_ok();
    let pq_ok = verify_mldsa_signature(payload, mldsa_sig, mldsa_pk);
    ed_ok && pq_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa65_roundtrip() {
        let (pk, sk) = generate_mldsa_keypair();
        assert_eq!(pk.len(), MLDSA65_PUBLIC_KEY_BYTES);
        assert_eq!(sk.len(), MLDSA65_SECRET_KEY_BYTES);
        let msg = b"kyberpipe-fips204-test";
        let sig = sign_mldsa_payload(msg, &sk).unwrap();
        assert_eq!(sig.len(), MLDSA65_SIGNATURE_BYTES);
        assert!(verify_mldsa_signature(msg, &sig, &pk));
        assert!(!verify_mldsa_signature(b"tampered", &sig, &pk));
    }

    #[test]
    fn hybrid_ed25519_mldsa65_roundtrip() {
        let kp = generate_hybrid_signing_keypair().unwrap();
        let msg = b"kyberpipe-device-attestation-v2";
        let sig = sign_hybrid_identity(msg, &kp).unwrap();
        assert!(verify_hybrid_identity(
            msg,
            &sig,
            &kp.ed25519_pk,
            &kp.mldsa_pk
        ));
        let mut bad_sig = sig.clone();
        bad_sig[10] ^= 0xff;
        assert!(!verify_hybrid_identity(
            msg,
            &bad_sig,
            &kp.ed25519_pk,
            &kp.mldsa_pk
        ));
        let mut bad_pq = sig;
        let last = bad_pq.len() - 1;
        bad_pq[last] ^= 0xff;
        assert!(!verify_hybrid_identity(
            msg,
            &bad_pq,
            &kp.ed25519_pk,
            &kp.mldsa_pk
        ));
    }
}
