//! Pairing, Authentication, and Path Migration API.
//!
//! Domain module grouping SAS code generation, pairing configuration,
//! path challenge verification, and hardware command packet creation.

use crate::error::KyberError;
use crate::{
    PairingConfig, PathChallengeResult, crypto, ensure_panic_hook_installed, ffi, network,
    system_net,
};

// ── SAS & Pairing ──

#[uniffi::export]
pub fn generate_sas_code(
    host_pk: Vec<u8>,
    client_pk: Vec<u8>,
    shared_secret: Vec<u8>,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    let shared_secret = zeroize::Zeroizing::new(shared_secret);
    crypto::generate_sas_code(&host_pk, &client_pk, &shared_secret)
}

#[uniffi::export]
pub fn generate_pairing_config(
    host_pk_hex: String,
    host_x25519_pk_hex: String,
    endpoint_id: String,
    relay_url: String,
    include_direct_ip: bool,
) -> Result<PairingConfig, KyberError> {
    ensure_panic_hook_installed();
    let host_pk = hex::decode(&host_pk_hex)
        .map_err(|e| KyberError::CryptoError(format!("Invalid host ML-KEM PK hex: {e}")))?;
    let host_x25519_pk = hex::decode(&host_x25519_pk_hex)
        .map_err(|e| KyberError::CryptoError(format!("Invalid host X25519 PK hex: {e}")))?;
    if host_x25519_pk.len() != 32 {
        return Err(KyberError::InvalidKeyLength {
            expected: 32,
            got: host_x25519_pk.len() as u64,
        });
    }
    let local_ip = if include_direct_ip {
        system_net::get_system_local_ip()
    } else {
        String::new()
    };
    let mut nonce = [0u8; 16];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut nonce)
        .map_err(|_| KyberError::CryptoError("CSPRNG failure".into()))?;
    Ok(PairingConfig {
        host_identity_pk_hex: hex::encode(&host_pk),
        host_x25519_pk_hex: hex::encode(&host_x25519_pk),
        endpoint_id: endpoint_id.trim().to_string(),
        relay_url: relay_url.trim().to_string(),
        local_ip,
        direct_port: if include_direct_ip {
            network::DEFAULT_KYBERPIPE_PORT
        } else {
            0
        },
        pairing_nonce_hex: hex::encode(nonce),
    })
}

// ── Path Migration ──

#[uniffi::export]
pub fn generate_path_challenge_tokens(
    session_key: Vec<u8>,
) -> Result<PathChallengeResult, KyberError> {
    ensure_panic_hook_installed();
    let session_key = zeroize::Zeroizing::new(session_key);
    if session_key.len() != 32 {
        return Err(KyberError::InvalidKeyLength {
            expected: 32,
            got: session_key.len() as u64,
        });
    }
    let (challenge, expected) = network::PathMigrationManager::create_path_challenge(&session_key);
    Ok(PathChallengeResult {
        challenge_token: challenge,
        expected_response: expected,
    })
}

#[uniffi::export]
pub fn verify_path_response_token(
    session_key: Vec<u8>,
    challenge_token: String,
    response_token: String,
) -> Result<bool, KyberError> {
    ensure_panic_hook_installed();
    let session_key = zeroize::Zeroizing::new(session_key);
    if session_key.len() != 32 {
        return Err(KyberError::InvalidKeyLength {
            expected: 32,
            got: session_key.len() as u64,
        });
    }
    Ok(network::PathMigrationManager::verify_path_response(
        &session_key,
        &challenge_token,
        &response_token,
    ))
}

// ── Packet Creation ──

#[uniffi::export]
pub fn create_sms_packet(
    sender: String,
    body: String,
    timestamp: u64,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::packets::create_sms_packet_impl(sender, body, timestamp)
}

#[uniffi::export]
pub fn create_outbound_sms_packet(
    recipient: String,
    body: String,
    timestamp: u64,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::packets::create_outbound_sms_packet_impl(recipient, body, timestamp)
}

#[uniffi::export]
pub fn create_notification_packet(
    title: String,
    text: String,
    app_package: String,
    timestamp: u64,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::packets::create_notification_packet_impl(title, text, app_package, timestamp)
}

#[uniffi::export]
pub fn create_notification_action_packet(
    sbn_key: String,
    action_index: u32,
    action_title: String,
    timestamp: u64,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::packets::create_notification_action_packet_impl(
        sbn_key,
        action_index,
        action_title,
        timestamp,
    )
}

#[uniffi::export]
pub fn create_hardware_command_packet(
    command_type: String,
    payload_json: String,
    timestamp: u64,
) -> Result<String, KyberError> {
    ensure_panic_hook_installed();
    ffi::packets::create_hardware_command_packet_impl(command_type, payload_json, timestamp)
}
