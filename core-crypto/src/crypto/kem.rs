use crate::error::KyberError;
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use aws_lc_rs::encoding::{AsBigEndian, Curve25519SeedBin};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// NIST FIPS 203 ML-KEM-768 canonical byte lengths.
pub const MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;
pub const MLKEM768_SECRET_KEY_BYTES: usize = 2400;
pub const MLKEM768_CIPHERTEXT_BYTES: usize = 1088;

/// Holds raw Hybrid (X25519 + ML-KEM-768) keypair backed by AWS-LC.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct HybridKeyPair {
    pub x25519_pk: [u8; 32],
    pub x25519_sk: [u8; 32],
    pub mlkem_pk: Vec<u8>,
    pub mlkem_sk: Vec<u8>,
}

/// Holds Hybrid encapsulation response.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemResult {
    pub ciphertext_bytes: Vec<u8>,
    pub combined_shared_secret: Vec<u8>,
}

/// Generate Hybrid (X25519 + NIST FIPS 203 ML-KEM-768) keypair using `aws-lc-rs`.
pub fn generate_hybrid_keypair() -> HybridKeyPair {
    let x_priv = PrivateKey::generate(&X25519).expect("AWS-LC X25519 keygen failed");
    let x_pub = x_priv
        .compute_public_key()
        .expect("AWS-LC X25519 public key derivation failed");
    let x_seed: Curve25519SeedBin<'static> = x_priv
        .as_be_bytes()
        .expect("AWS-LC X25519 private key export failed");

    let mut x25519_pk = [0u8; 32];
    x25519_pk.copy_from_slice(x_pub.as_ref());
    let mut x25519_sk = [0u8; 32];
    x25519_sk.copy_from_slice(x_seed.as_ref());

    let dk = DecapsulationKey::generate(&ML_KEM_768).expect("AWS-LC ML-KEM-768 keygen failed");
    let ek = dk.encapsulation_key().expect("AWS-LC ML-KEM-768 ek failed");
    let ek_bytes = ek.key_bytes().expect("AWS-LC ML-KEM-768 ek bytes failed");
    let dk_bytes = dk.key_bytes().expect("AWS-LC ML-KEM-768 dk bytes failed");

    HybridKeyPair {
        x25519_pk,
        x25519_sk,
        mlkem_pk: ek_bytes.as_ref().to_vec(),
        mlkem_sk: dk_bytes.as_ref().to_vec(),
    }
}

/// Reject the eight canonical low-order X25519 encodings (audit finding #21 / F14).
pub fn is_low_order_x25519_point(pk: &[u8; 32]) -> bool {
    let mut canonical = *pk;
    canonical[31] &= 0x7F;
    const LOW_ORDER: [&[u8; 32]; 4] = [
        // u = 0 (identity)
        &[0u8; 32],
        // u = 1 (order 2)
        &[
            1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        // 325606250916557431795983626356110631294008115727848805560023387167927233504
        &[
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        // 39382357235489614581723060781553021112529911719440698176882885853963445705823
        &[
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
    ];
    LOW_ORDER.contains(&&canonical)
}

/// Encapsulate shared secret using Hybrid Key Exchange (X25519 + FIPS 203 ML-KEM-768)
/// backed by `aws-lc-rs`.
pub fn encapsulate_hybrid(
    peer_x25519_pk_bytes: &[u8; 32],
    peer_mlkem_pk_bytes: &[u8],
) -> Result<HybridKemResult, KyberError> {
    if is_low_order_x25519_point(peer_x25519_pk_bytes) {
        return Err(KyberError::EncapsulationFailed(
            "Peer X25519 public key is a low-order point — shared secret rejected".into(),
        ));
    }

    let ephem_priv = PrivateKey::generate(&X25519).map_err(|_| {
        KyberError::EncapsulationFailed("AWS-LC ephemeral X25519 keygen failed".into())
    })?;
    let ephem_pub = ephem_priv.compute_public_key().map_err(|_| {
        KyberError::EncapsulationFailed("AWS-LC ephemeral X25519 pubkey failed".into())
    })?;
    let x25519_ss = agree(
        &ephem_priv,
        UnparsedPublicKey::new(&X25519, peer_x25519_pk_bytes),
        KyberError::EncapsulationFailed(
            "Peer X25519 public key failed contributory DH agreement".into(),
        ),
        |ss| {
            if ss.iter().all(|&b| b == 0) {
                return Err(KyberError::EncapsulationFailed(
                    "Peer X25519 public key yielded all-zero shared secret".into(),
                ));
            }
            Ok(ss.to_vec())
        },
    )?;

    let ek = EncapsulationKey::new(&ML_KEM_768, peer_mlkem_pk_bytes).map_err(|_| {
        KyberError::EncapsulationFailed("Invalid ML-KEM-768 public key bytes".into())
    })?;
    let (mlkem_ct, mlkem_ss) = ek.encapsulate().map_err(|_| {
        KyberError::EncapsulationFailed("AWS-LC ML-KEM-768 encapsulate failed".into())
    })?;

    let mut combined_ss = Vec::with_capacity(32 + mlkem_ss.as_ref().len() + 40);
    combined_ss.extend_from_slice(b"KyberPipe-X25519");
    combined_ss.extend_from_slice(&x25519_ss);
    combined_ss.extend_from_slice(b"KyberPipe-MLKEM");
    combined_ss.extend_from_slice(mlkem_ss.as_ref());

    let mut combined_ct = Vec::with_capacity(32 + mlkem_ct.as_ref().len());
    combined_ct.extend_from_slice(ephem_pub.as_ref());
    combined_ct.extend_from_slice(mlkem_ct.as_ref());

    Ok(HybridKemResult {
        ciphertext_bytes: combined_ct,
        combined_shared_secret: combined_ss,
    })
}

/// Decapsulate shared secret using Hybrid Key Exchange (`X25519 + ML-KEM-768`)
/// backed by `aws-lc-rs`.
pub fn decapsulate_hybrid(
    combined_ct_bytes: &[u8],
    my_x25519_sk_bytes: &[u8; 32],
    my_mlkem_sk_bytes: &[u8],
) -> Result<Vec<u8>, KyberError> {
    if combined_ct_bytes.len() != 32 + MLKEM768_CIPHERTEXT_BYTES {
        return Err(KyberError::DecapsulationFailed(
            "Ciphertext has unexpected length: expected 32 + ML-KEM-768 ct".into(),
        ));
    }
    let (ephem_x25519_pk_bytes, mlkem_ct_bytes) = combined_ct_bytes.split_at(32);
    let mut ephem_x25519_arr = [0u8; 32];
    ephem_x25519_arr.copy_from_slice(ephem_x25519_pk_bytes);
    if is_low_order_x25519_point(&ephem_x25519_arr) {
        return Err(KyberError::DecapsulationFailed(
            "Ephemeral X25519 public key is a low-order point".into(),
        ));
    }

    let my_priv = PrivateKey::from_private_key(&X25519, my_x25519_sk_bytes)
        .map_err(|_| KyberError::DecapsulationFailed("Invalid X25519 private key bytes".into()))?;
    let x25519_ss = agree(
        &my_priv,
        UnparsedPublicKey::new(&X25519, &ephem_x25519_arr),
        KyberError::DecapsulationFailed(
            "Ephemeral X25519 public key failed contributory DH agreement".into(),
        ),
        |ss| {
            if ss.iter().all(|&b| b == 0) {
                return Err(KyberError::DecapsulationFailed(
                    "Ephemeral X25519 public key yielded all-zero shared secret".into(),
                ));
            }
            Ok(ss.to_vec())
        },
    )?;

    let dk = DecapsulationKey::new(&ML_KEM_768, my_mlkem_sk_bytes).map_err(|_| {
        KyberError::DecapsulationFailed("Invalid ML-KEM-768 secret key bytes".into())
    })?;
    let mlkem_ss = dk
        .decapsulate(Ciphertext::from(mlkem_ct_bytes))
        .map_err(|_| {
            KyberError::DecapsulationFailed("AWS-LC ML-KEM-768 decapsulation failed".into())
        })?;

    let mut combined_ss = Vec::with_capacity(32 + mlkem_ss.as_ref().len() + 40);
    combined_ss.extend_from_slice(b"KyberPipe-X25519");
    combined_ss.extend_from_slice(&x25519_ss);
    combined_ss.extend_from_slice(b"KyberPipe-MLKEM");
    combined_ss.extend_from_slice(mlkem_ss.as_ref());
    Ok(combined_ss)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_order_sign_bit_variants_are_rejected() {
        let u0 = [0u8; 32];
        let mut u1 = [0u8; 32];
        u1[0] = 1;
        let u_small_a: [u8; 32] = [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ];
        let u_small_b: [u8; 32] = [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ];

        for base in [u0, u1, u_small_a, u_small_b] {
            assert!(is_low_order_x25519_point(&base));
            let mut sign_set = base;
            sign_set[31] |= 0x80;
            assert!(is_low_order_x25519_point(&sign_set));
        }

        let mut normal = [0u8; 32];
        normal[0] = 0x09;
        normal[31] = 0x40;
        assert!(!is_low_order_x25519_point(&normal));
    }

    #[test]
    fn encapsulate_rejects_sign_bit_low_order_peer_key() {
        let mut low_order = [0u8; 32];
        low_order[0] = 1;
        low_order[31] |= 0x80;
        let pair = generate_hybrid_keypair();
        let err = encapsulate_hybrid(&low_order, &pair.mlkem_pk).unwrap_err();
        assert!(
            matches!(err, KyberError::EncapsulationFailed(_)),
            "sign-bit low-order peer key must be rejected: {err:?}"
        );
    }
}
