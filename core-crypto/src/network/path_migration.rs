use aws_lc_rs::{hkdf, hmac};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Derive a domain-separated HMAC key for path challenges via `aws-lc-rs` HKDF-SHA256.
fn derive_path_challenge_key(session_key: &[u8]) -> Zeroizing<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"kyberpipe-path-challenge");
    let prk = salt.extract(session_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    let info = [b"path-challenge-hmac-key".as_slice()];
    if let Ok(holder) = prk.expand(&info, hkdf::HKDF_SHA256) {
        let _ = holder.fill(&mut *okm);
    }
    okm
}

/// Helper for Seamless Path Migration telemetry and session-bound path challenges.
pub struct PathMigrationManager;

impl PathMigrationManager {
    /// Generate a cryptographically secure PATH_CHALLENGE token and matching PATH_RESPONSE token.
    pub fn create_path_challenge(session_key: &[u8]) -> (String, String) {
        let challenge_key = derive_path_challenge_key(session_key);
        let mut challenge_bytes = [0u8; 16];
        let _ = aws_lc_rs::rand::SecureRandom::fill(
            &aws_lc_rs::rand::SystemRandom::new(),
            &mut challenge_bytes,
        );
        let challenge_token = hex::encode(challenge_bytes);

        let key = hmac::Key::new(hmac::HMAC_SHA256, &*challenge_key);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(b"kyberpipe-path-response:");
        ctx.update(challenge_token.as_bytes());
        let tag = ctx.sign();
        let response_token = hex::encode(&tag.as_ref()[..8]);

        (challenge_token, response_token)
    }

    /// Verify PATH_RESPONSE matches expected challenge (constant-time HMAC comparison).
    pub fn verify_path_response(
        session_key: &[u8],
        challenge_token: &str,
        response_token: &str,
    ) -> bool {
        let challenge_key = derive_path_challenge_key(session_key);
        let key = hmac::Key::new(hmac::HMAC_SHA256, &*challenge_key);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(b"kyberpipe-path-response:");
        ctx.update(challenge_token.as_bytes());
        let tag = ctx.sign();
        let expected = hex::encode(&tag.as_ref()[..8]);
        let expected_bytes = expected.as_bytes();
        let response_bytes = response_token.as_bytes();
        if expected_bytes.len() != response_bytes.len() {
            return false;
        }
        expected_bytes.ct_eq(response_bytes).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_challenge_verification_roundtrip() {
        let session_key = b"01234567890123456789012345678901";
        let (chal, resp) = PathMigrationManager::create_path_challenge(session_key);
        assert!(PathMigrationManager::verify_path_response(
            session_key,
            &chal,
            &resp
        ));

        let wrong_key = b"11234567890123456789012345678901";
        assert!(!PathMigrationManager::verify_path_response(
            wrong_key, &chal, &resp
        ));

        assert!(!PathMigrationManager::verify_path_response(
            session_key,
            "00000000000000000000000000000000",
            &resp
        ));

        assert!(!PathMigrationManager::verify_path_response(
            session_key,
            &chal,
            "0000000000000000"
        ));
    }
}
