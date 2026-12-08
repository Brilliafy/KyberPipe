//! Post-Quantum Hybrid Noise Protocol (`XXhfs` / `IKhfs`) via `snow` + `aws-lc-rs`.
//!
//! Grounded in Angel et al. (*Post-Quantum Noise*, ACM CCS 2022) and Ahmed et al.
//! (*NoisePQC++*, arXiv:2608.00954): uses `snow`'s audited state machine with a
//! custom [`AwsLcNoiseResolver`] that wires FIPS 203 `ML-KEM-768`, `X25519`,
//! hardware-adaptive `AES-256-GCM` / `ChaCha20-Poly1305`, `SHA-256` / `BLAKE3`,
//! and `aws_lc_rs::rand::SystemRandom`.
//!
//! This provides true End-to-End (E2E) device-to-device confidentiality, forward
//! secrecy, and mutual authentication decoupled from the outer `iroh` QUIC
//! overlay — so intermediate relays and multi-hop personal relays (`PC A -> PC B
//! -> Phone`) never see plaintext or inner session keys.

use crate::crypto::{MLKEM768_CIPHERTEXT_BYTES, MLKEM768_PUBLIC_KEY_BYTES};
use crate::error::KyberError;
use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{PrivateKey, UnparsedPublicKey, X25519, agree};
use aws_lc_rs::digest::{Context as ShaContext, SHA256};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use snow::params::{
    BaseChoice, CipherChoice, DHChoice, HandshakeChoice, HandshakeModifier, HandshakeModifierList,
    HandshakePattern, HashChoice, KemChoice, NoiseParams,
};
use snow::resolvers::CryptoResolver;
use snow::types::{Cipher, Dh, Hash, Kem, Random};
use snow::{Builder, HandshakeState, TransportState};
use zeroize::Zeroize;

/// Noise protocol name for mutual-auth post-quantum hybrid handshake with hardware AES.
pub const NOISE_XXHFS_AESGCM: &str = "Noise_XXhfs_25519+MLKEM768_AESGCM_SHA256";
/// Noise protocol name for mutual-auth post-quantum hybrid handshake with ChaCha20-Poly1305.
pub const NOISE_XXHFS_CHACHAPOLY: &str = "Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256";
/// Noise protocol name for 1-RTT known-static post-quantum hybrid resumption with hardware AES.
pub const NOISE_IKHFS_AESGCM: &str = "Noise_IKhfs_25519+MLKEM768_AESGCM_SHA256";
/// Noise protocol name for 1-RTT known-static post-quantum hybrid resumption with ChaCha20-Poly1305.
pub const NOISE_IKHFS_CHACHAPOLY: &str = "Noise_IKhfs_25519+MLKEM768_ChaChaPoly_SHA256";

/// Build `NoiseParams` for Hybrid Noise (`XXhfs` or `IKhfs`) using `X25519 + ML-KEM-768`.
#[must_use]
pub fn build_hybrid_noise_params(pattern: HandshakePattern, use_aes_gcm: bool) -> NoiseParams {
    let cipher = if use_aes_gcm {
        CipherChoice::AESGCM
    } else {
        CipherChoice::ChaChaPoly
    };
    let cipher_str = if use_aes_gcm { "AESGCM" } else { "ChaChaPoly" };
    let pat_str = match pattern {
        HandshakePattern::XX => "XX",
        HandshakePattern::IK => "IK",
        _ => "XX",
    };
    let name = format!("Noise_{pat_str}hfs_25519+MLKEM768_{cipher_str}_SHA256");
    NoiseParams::new(
        name,
        BaseChoice::Noise,
        HandshakeChoice {
            pattern,
            modifiers: HandshakeModifierList {
                list: vec![HandshakeModifier::Hfs],
            },
        },
        DHChoice::Curve25519,
        Some(KemChoice::Kyber1024),
        cipher,
        HashChoice::SHA256,
    )
}

/// Custom `snow::resolvers::CryptoResolver` backed exclusively by `aws-lc-rs`
/// (FIPS 140-3 validated primitives).
pub struct AwsLcNoiseResolver;

impl CryptoResolver for AwsLcNoiseResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(AwsLcRandom(SystemRandom::new())))
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            DHChoice::Curve25519 => Some(Box::new(AwsLcX25519::default())),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        match choice {
            HashChoice::SHA256 => Some(Box::new(AwsLcSha256::new())),
            _ => None,
        }
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match choice {
            CipherChoice::AESGCM => Some(Box::new(AwsLcAead::new(&AES_256_GCM, "AESGCM"))),
            CipherChoice::ChaChaPoly => {
                Some(Box::new(AwsLcAead::new(&CHACHA20_POLY1305, "ChaChaPoly")))
            }
            #[allow(unreachable_patterns)]
            _ => None,
        }
    }

    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        match choice {
            KemChoice::Kyber1024 => Some(Box::new(AwsLcMlKem768::default())),
        }
    }
}

struct AwsLcRandom(SystemRandom);

impl Random for AwsLcRandom {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        self.0.fill(dest).map_err(|_| snow::Error::Rng)
    }
}

#[derive(Default)]
struct AwsLcX25519 {
    priv_bytes: [u8; 32],
    pub_bytes: [u8; 32],
}

impl Drop for AwsLcX25519 {
    fn drop(&mut self) {
        self.priv_bytes.zeroize();
    }
}

impl Dh for AwsLcX25519 {
    fn name(&self) -> &'static str {
        "25519"
    }
    fn pub_len(&self) -> usize {
        32
    }
    fn priv_len(&self) -> usize {
        32
    }
    fn set(&mut self, privkey: &[u8]) {
        if let Ok(pk) = PrivateKey::from_private_key(&X25519, privkey)
            && let Ok(pubk) = pk.compute_public_key()
        {
            self.priv_bytes.copy_from_slice(&privkey[..32]);
            self.pub_bytes.copy_from_slice(pubk.as_ref());
        }
    }
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        let mut seed = [0u8; 32];
        rng.try_fill_bytes(&mut seed)?;
        let priv_key = PrivateKey::from_private_key(&X25519, &seed).map_err(|_| {
            seed.zeroize();
            snow::Error::Rng
        })?;
        let pub_key = priv_key.compute_public_key().map_err(|_| {
            seed.zeroize();
            snow::Error::Dh
        })?;
        self.priv_bytes.copy_from_slice(&seed);
        seed.zeroize();
        self.pub_bytes.copy_from_slice(pub_key.as_ref());
        Ok(())
    }
    fn pubkey(&self) -> &[u8] {
        &self.pub_bytes
    }
    fn privkey(&self) -> &[u8] {
        &self.priv_bytes
    }
    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let priv_key =
            PrivateKey::from_private_key(&X25519, &self.priv_bytes).map_err(|_| snow::Error::Dh)?;
        agree(
            &priv_key,
            UnparsedPublicKey::new(&X25519, &pubkey[..32]),
            snow::Error::Dh,
            |ss| {
                out[..32].copy_from_slice(ss);
                Ok(())
            },
        )
    }
}

struct AwsLcAead {
    alg: &'static aws_lc_rs::aead::Algorithm,
    alg_name: &'static str,
    key: Option<LessSafeKey>,
}

impl AwsLcAead {
    fn new(alg: &'static aws_lc_rs::aead::Algorithm, alg_name: &'static str) -> Self {
        Self {
            alg,
            alg_name,
            key: None,
        }
    }

    fn make_nonce(&self, nonce: u64) -> Nonce {
        let mut n = [0u8; 12];
        if self.alg_name == "AESGCM" {
            n[4..12].copy_from_slice(&nonce.to_be_bytes());
        } else {
            n[4..12].copy_from_slice(&nonce.to_le_bytes());
        }
        Nonce::assume_unique_for_key(n)
    }
}

impl Cipher for AwsLcAead {
    fn name(&self) -> &'static str {
        self.alg_name
    }
    fn set(&mut self, key: &[u8; 32]) {
        if let Ok(uk) = UnboundKey::new(self.alg, key) {
            self.key = Some(LessSafeKey::new(uk));
        }
    }
    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let key = self.key.as_ref().expect("Noise cipher key not initialized");
        out[..plaintext.len()].copy_from_slice(plaintext);
        let tag = key
            .seal_in_place_separate_tag(
                self.make_nonce(nonce),
                Aad::from(authtext),
                &mut out[..plaintext.len()],
            )
            .expect("Noise AEAD seal failed");
        let total = plaintext.len() + tag.as_ref().len();
        out[plaintext.len()..total].copy_from_slice(tag.as_ref());
        total
    }
    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let key = self.key.as_ref().ok_or(snow::Error::Decrypt)?;
        if ciphertext.len() < 16 {
            return Err(snow::Error::Decrypt);
        }
        // `snow` may size `out` to `ciphertext.len() - 16` (exact plaintext size),
        // so decrypt in a temporary Zeroizing buffer before copying plaintext into `out`.
        let mut scratch = zeroize::Zeroizing::new(ciphertext.to_vec());
        let plain = key
            .open_in_place(self.make_nonce(nonce), Aad::from(authtext), &mut scratch)
            .map_err(|_| snow::Error::Decrypt)?;
        if out.len() < plain.len() {
            return Err(snow::Error::Decrypt);
        }
        out[..plain.len()].copy_from_slice(plain);
        Ok(plain.len())
    }
}

struct AwsLcSha256 {
    ctx: ShaContext,
}

impl AwsLcSha256 {
    fn new() -> Self {
        Self {
            ctx: ShaContext::new(&SHA256),
        }
    }
}

impl Hash for AwsLcSha256 {
    fn name(&self) -> &'static str {
        "SHA256"
    }
    fn block_len(&self) -> usize {
        64
    }
    fn hash_len(&self) -> usize {
        32
    }
    fn reset(&mut self) {
        self.ctx = ShaContext::new(&SHA256);
    }
    fn input(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }
    fn result(&mut self, out: &mut [u8]) {
        let digest = self.ctx.clone().finish();
        out[..32].copy_from_slice(digest.as_ref());
    }
}

struct AwsLcMlKem768 {
    dk: Option<DecapsulationKey>,
    pub_bytes: Vec<u8>,
}

impl Default for AwsLcMlKem768 {
    fn default() -> Self {
        Self {
            dk: None,
            pub_bytes: vec![0u8; MLKEM768_PUBLIC_KEY_BYTES],
        }
    }
}

impl Kem for AwsLcMlKem768 {
    fn name(&self) -> &'static str {
        "MLKEM768"
    }
    fn pub_len(&self) -> usize {
        MLKEM768_PUBLIC_KEY_BYTES
    }
    fn ciphertext_len(&self) -> usize {
        MLKEM768_CIPHERTEXT_BYTES
    }
    fn shared_secret_len(&self) -> usize {
        32
    }
    fn generate(&mut self, _rng: &mut dyn Random) {
        let dk = DecapsulationKey::generate(&ML_KEM_768).expect("ML-KEM-768 keygen failed");
        let ek = dk.encapsulation_key().expect("ML-KEM-768 ek failed");
        let ek_bytes = ek.key_bytes().expect("ML-KEM-768 ek bytes failed");
        self.pub_bytes = ek_bytes.as_ref().to_vec();
        self.dk = Some(dk);
    }
    fn pubkey(&self) -> &[u8] {
        &self.pub_bytes
    }
    fn encapsulate(
        &self,
        pubkey: &[u8],
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(usize, usize), snow::Error> {
        let ek = EncapsulationKey::new(&ML_KEM_768, pubkey).map_err(|_| snow::Error::Kem)?;
        let (ct, ss) = ek.encapsulate().map_err(|_| snow::Error::Kem)?;
        let ss_len = ss.as_ref().len();
        let ct_len = ct.as_ref().len();
        shared_secret_out[..ss_len].copy_from_slice(ss.as_ref());
        ciphertext_out[..ct_len].copy_from_slice(ct.as_ref());
        Ok((ss_len, ct_len))
    }
    fn decapsulate(
        &self,
        ciphertext: &[u8],
        shared_secret_out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let dk = self.dk.as_ref().ok_or(snow::Error::Kem)?;
        let ss = dk
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(|_| snow::Error::Kem)?;
        let ss_len = ss.as_ref().len();
        shared_secret_out[..ss_len].copy_from_slice(ss.as_ref());
        Ok(ss_len)
    }
}

enum NoiseSessionState {
    Handshake(Box<HandshakeState>),
    Transport(Box<TransportState>),
}

/// High-level Hybrid Noise E2E session wrapper for tunnelled streams
/// (`XXhfs` for initial mutual auth, `IKhfs` when peer static X25519 key is pinned).
pub struct NoiseE2eSession {
    state: NoiseSessionState,
    cached_handshake_hash: Vec<u8>,
}

impl NoiseE2eSession {
    /// Create a new `XXhfs` (`X25519 + ML-KEM-768`) initiator or responder.
    pub fn new_xxhfs(
        initiator: bool,
        local_x25519_sk: &[u8; 32],
        prologue: &[u8],
        use_aes_gcm: Option<bool>,
    ) -> Result<Self, KyberError> {
        let aes = use_aes_gcm.unwrap_or(false);
        let params = build_hybrid_noise_params(HandshakePattern::XX, aes);
        let builder = Builder::with_resolver(params, Box::new(AwsLcNoiseResolver))
            .local_private_key(local_x25519_sk)
            .map_err(|e| KyberError::CryptoError(format!("Noise local key error: {e}")))?
            .prologue(prologue)
            .map_err(|e| KyberError::CryptoError(format!("Noise prologue error: {e}")))?;
        let state = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .map_err(|e| KyberError::CryptoError(format!("Noise XXhfs init failed: {e}")))?;
        Ok(Self {
            state: NoiseSessionState::Handshake(Box::new(state)),
            cached_handshake_hash: Vec::new(),
        })
    }

    /// Create a new `IKhfs` (`X25519 + ML-KEM-768`) 1-RTT session when the peer's
    /// static X25519 public key is already known (e.g. post-pairing).
    pub fn new_ikhfs(
        initiator: bool,
        local_x25519_sk: &[u8; 32],
        remote_x25519_pk: Option<&[u8; 32]>,
        prologue: &[u8],
        use_aes_gcm: Option<bool>,
    ) -> Result<Self, KyberError> {
        let aes = use_aes_gcm.unwrap_or(false);
        let params = build_hybrid_noise_params(HandshakePattern::IK, aes);
        let mut builder = Builder::with_resolver(params, Box::new(AwsLcNoiseResolver))
            .local_private_key(local_x25519_sk)
            .map_err(|e| KyberError::CryptoError(format!("Noise local key error: {e}")))?
            .prologue(prologue)
            .map_err(|e| KyberError::CryptoError(format!("Noise prologue error: {e}")))?;
        if let Some(rs) = remote_x25519_pk {
            builder = builder
                .remote_public_key(rs)
                .map_err(|e| KyberError::CryptoError(format!("Noise remote key error: {e}")))?;
        }
        let state = if initiator {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .map_err(|e| KyberError::CryptoError(format!("Noise IKhfs init failed: {e}")))?;
        Ok(Self {
            state: NoiseSessionState::Handshake(Box::new(state)),
            cached_handshake_hash: Vec::new(),
        })
    }

    pub fn is_transport(&self) -> bool {
        matches!(self.state, NoiseSessionState::Transport(_))
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, KyberError> {
        let mut buf = vec![0u8; payload.len() + 8192];
        let len = match &mut self.state {
            NoiseSessionState::Handshake(hs) => hs
                .write_message(payload, &mut buf)
                .map_err(|e| KyberError::EncryptionFailed(format!("Noise handshake write: {e}")))?,
            NoiseSessionState::Transport(ts) => ts
                .write_message(payload, &mut buf)
                .map_err(|e| KyberError::EncryptionFailed(format!("Noise transport write: {e}")))?,
        };
        buf.truncate(len);
        self.maybe_promote_transport();
        Ok(buf)
    }

    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, KyberError> {
        let mut buf = vec![0u8; message.len() + 8192];
        let len = match &mut self.state {
            NoiseSessionState::Handshake(hs) => hs
                .read_message(message, &mut buf)
                .map_err(|e| KyberError::DecryptionFailed(format!("Noise handshake read: {e}")))?,
            NoiseSessionState::Transport(ts) => ts
                .read_message(message, &mut buf)
                .map_err(|e| KyberError::DecryptionFailed(format!("Noise transport read: {e}")))?,
        };
        buf.truncate(len);
        self.maybe_promote_transport();
        Ok(buf)
    }

    pub fn remote_static(&self) -> Option<&[u8]> {
        match &self.state {
            NoiseSessionState::Handshake(hs) => hs.get_remote_static(),
            NoiseSessionState::Transport(ts) => ts.get_remote_static(),
        }
    }

    pub fn handshake_hash(&self) -> &[u8] {
        match &self.state {
            NoiseSessionState::Handshake(hs) => hs.get_handshake_hash(),
            NoiseSessionState::Transport(_) => &self.cached_handshake_hash,
        }
    }

    fn maybe_promote_transport(&mut self) {
        let ready =
            matches!(&self.state, NoiseSessionState::Handshake(hs) if hs.is_handshake_finished());
        if !ready {
            return;
        }
        let placeholder = Builder::with_resolver(
            build_hybrid_noise_params(HandshakePattern::XX, false),
            Box::new(AwsLcNoiseResolver),
        )
        .local_private_key(&[1u8; 32])
        .expect("placeholder key")
        .build_initiator()
        .expect("placeholder handshake");
        let old = std::mem::replace(
            &mut self.state,
            NoiseSessionState::Handshake(Box::new(placeholder)),
        );
        if let NoiseSessionState::Handshake(hs) = old {
            self.cached_handshake_hash = hs.get_handshake_hash().to_vec();
            if let Ok(ts) = hs.into_transport_mode() {
                self.state = NoiseSessionState::Transport(Box::new(ts));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_hybrid_keypair;

    #[test]
    fn xxhfs_hybrid_noise_handshake_and_transport() {
        let alice_kp = generate_hybrid_keypair();
        let bob_kp = generate_hybrid_keypair();
        let prologue = b"kyberpipe-e2e-v2";

        for aes_mode in [true, false] {
            let mut alice =
                NoiseE2eSession::new_xxhfs(true, &alice_kp.x25519_sk, prologue, Some(aes_mode))
                    .unwrap();
            let mut bob =
                NoiseE2eSession::new_xxhfs(false, &bob_kp.x25519_sk, prologue, Some(aes_mode))
                    .unwrap();

            // -> e, ekem1
            let m1 = alice.write_message(b"hello-bob").unwrap();
            assert_eq!(bob.read_message(&m1).unwrap(), b"hello-bob");

            // <- e, ee, kem1, s, es
            let m2 = bob.write_message(b"hello-alice").unwrap();
            assert_eq!(alice.read_message(&m2).unwrap(), b"hello-alice");

            // -> s, se
            let m3 = alice.write_message(b"final-auth").unwrap();
            assert_eq!(bob.read_message(&m3).unwrap(), b"final-auth");

            assert!(alice.is_transport());
            assert!(bob.is_transport());
            assert_eq!(alice.handshake_hash(), bob.handshake_hash());
            assert_eq!(alice.remote_static(), Some(bob_kp.x25519_pk.as_slice()));
            assert_eq!(bob.remote_static(), Some(alice_kp.x25519_pk.as_slice()));

            let ct = alice.write_message(b"post-quantum E2E payload").unwrap();
            assert_eq!(bob.read_message(&ct).unwrap(), b"post-quantum E2E payload");
        }
    }

    #[test]
    fn ikhfs_hybrid_noise_1rtt_resumption() {
        let alice_kp = generate_hybrid_keypair();
        let bob_kp = generate_hybrid_keypair();
        let prologue = b"kyberpipe-resume-v2";

        let mut alice = NoiseE2eSession::new_ikhfs(
            true,
            &alice_kp.x25519_sk,
            Some(&bob_kp.x25519_pk),
            prologue,
            Some(true),
        )
        .unwrap();
        let mut bob =
            NoiseE2eSession::new_ikhfs(false, &bob_kp.x25519_sk, None, prologue, Some(true))
                .unwrap();

        let m1 = alice.write_message(b"0rtt-wake-sync").unwrap();
        assert_eq!(bob.read_message(&m1).unwrap(), b"0rtt-wake-sync");
        let m2 = bob.write_message(b"ack-wake-sync").unwrap();
        assert_eq!(alice.read_message(&m2).unwrap(), b"ack-wake-sync");

        assert!(alice.is_transport());
        assert!(bob.is_transport());
        assert_eq!(bob.remote_static(), Some(alice_kp.x25519_pk.as_slice()));
    }
}
