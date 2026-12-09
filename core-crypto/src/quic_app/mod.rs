//! `iroh`-backed QUIC Application Layer: key-addressed server binding, framed
//! stream multiplexing, and `EndpointId` peer authorization.

pub mod frame;

pub use frame::{
    MAX_MESSAGE_SIZE, QuicFrame, STREAM_CANDIDATES, STREAM_CLIPBOARD, STREAM_FILE, STREAM_MEDIA,
    STREAM_PAIRING, STREAM_POLL, STREAM_REKEY_ACK, STREAM_RELAY_DELIVER, STREAM_RELAY_FORWARD,
    STREAM_SMS, STREAM_UNPAIR,
};
pub use iroh::endpoint::Connection;

pub type BoxFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send>>;

use crate::error::KyberError;
use crate::network::iroh_mesh::{IrohMeshNode, MeshConfig};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use iroh::endpoint::{RecvStream, SendStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use subtle::ConstantTimeEq;
use tracing::{info, warn};
use zeroize::Zeroizing;

static SERVER_MESH_NODE: OnceLock<Mutex<Option<Arc<IrohMeshNode>>>> = OnceLock::new();
static ALLOWED_PEER_IDS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

const KEYRING_MESH_SERVICE: &str = "kyberpipe";
const KEYRING_MESH_KEY_ACCOUNT: &str = "iroh_secret_key_hex";

/// Test-only switch forcing file persistence for the `iroh` node secret key
/// when the host environment lacks a functional Secret Service keyring.
static FORCE_LEGACY_KEY_FILE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[doc(hidden)]
pub fn force_legacy_key_file_for_tests(force: bool) {
    FORCE_LEGACY_KEY_FILE.store(force, std::sync::atomic::Ordering::Relaxed);
}

fn mesh_data_dir() -> PathBuf {
    let dir = directories::ProjectDirs::from("io", "github", "KyberPipe")
        .map(|p| p.data_dir().to_path_buf())
        .unwrap_or_else(|| {
            if let Some(home) = std::env::var_os("HOME") {
                PathBuf::from(home).join(".local/share/kyberpipe")
            } else {
                std::env::temp_dir().join(format!("kyberpipe_mesh_{}", std::process::id()))
            }
        });
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

fn keyring_read_mesh_secret() -> Result<[u8; 32], KyberError> {
    let entry = keyring::Entry::new(KEYRING_MESH_SERVICE, KEYRING_MESH_KEY_ACCOUNT)
        .map_err(|e| KyberError::NetworkError(format!("Keyring init failed: {e}")))?;
    let hex_str = Zeroizing::new(
        entry
            .get_password()
            .map_err(|e| KyberError::NetworkError(format!("Keyring read failed: {e}")))?,
    );
    let raw = Zeroizing::new(
        hex::decode(hex_str.trim())
            .map_err(|_| KyberError::NetworkError("Corrupt mesh secret key in keyring".into()))?,
    );
    <[u8; 32]>::try_from(raw.as_slice())
        .map_err(|_| KyberError::NetworkError("Invalid mesh secret key length in keyring".into()))
}

fn keyring_store_mesh_secret(sk: &[u8; 32]) -> Result<(), KyberError> {
    let entry = keyring::Entry::new(KEYRING_MESH_SERVICE, KEYRING_MESH_KEY_ACCOUNT)
        .map_err(|e| KyberError::NetworkError(format!("Keyring init failed: {e}")))?;
    let hex_str = Zeroizing::new(hex::encode(sk));
    entry
        .set_password(&hex_str)
        .map_err(|e| KyberError::NetworkError(format!("Keyring store failed: {e}")))
}

/// Load or generate a persistent 32-byte `iroh` `SecretKey` (stored in OS keyring
/// with 0600 key-file fallback only when keyring is unavailable or test-forced).
pub fn load_or_generate_mesh_secret_key() -> Result<[u8; 32], KyberError> {
    let key_path = mesh_data_dir().join("iroh_secret_key.bin");
    let force_file = FORCE_LEGACY_KEY_FILE.load(std::sync::atomic::Ordering::Relaxed);

    if !force_file && let Ok(sk) = keyring_read_mesh_secret() {
        return Ok(sk);
    }

    if key_path.exists() {
        let raw = Zeroizing::new(
            std::fs::read(&key_path)
                .map_err(|e| KyberError::NetworkError(format!("Read mesh key failed: {e}")))?,
        );
        if let Ok(sk) = <[u8; 32]>::try_from(raw.as_slice()) {
            if !force_file
                && keyring_store_mesh_secret(&sk).is_ok()
                && keyring_read_mesh_secret().is_ok_and(|back| back == sk)
            {
                let _ = std::fs::remove_file(&key_path);
            }
            return Ok(sk);
        }
    }

    let mut sk = [0u8; 32];
    SystemRandom::new()
        .fill(&mut sk)
        .map_err(|_| KyberError::CryptoError("CSPRNG failure".into()))?;

    let keyring_ok = if force_file {
        false
    } else {
        keyring_store_mesh_secret(&sk).is_ok()
            && keyring_read_mesh_secret().is_ok_and(|back| back == sk)
    };

    if !keyring_ok {
        std::fs::write(&key_path, sk)
            .map_err(|e| KyberError::NetworkError(format!("Write mesh key failed: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        warn!(
            "[iroh] Keyring unavailable or bypassed — stored persistent EndpointId seed at {} (0600)",
            key_path.display()
        );
    }

    Ok(sk)
}

pub fn get_server_mesh_node() -> Option<Arc<IrohMeshNode>> {
    SERVER_MESH_NODE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn store_server_mesh_node(node: Arc<IrohMeshNode>) -> Option<Arc<IrohMeshNode>> {
    let cell = SERVER_MESH_NODE.get_or_init(|| Mutex::new(None));
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let old = guard.take();
    *guard = Some(node);
    old
}

#[doc(hidden)]
pub fn release_server_endpoint_for_tests() -> bool {
    match SERVER_MESH_NODE.get() {
        Some(cell) => match cell.lock() {
            Ok(mut guard) => guard.take().is_some(),
            Err(poisoned) => poisoned.into_inner().take().is_some(),
        },
        None => false,
    }
}

/// Register an authorized peer `EndpointId` (post-pairing allowlist).
pub fn register_allowed_peer_id(endpoint_id: String) {
    let normalized = endpoint_id.trim().to_string();
    if normalized.is_empty() {
        return;
    }
    let cell = ALLOWED_PEER_IDS.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.iter().any(|existing| existing == &normalized) {
        guard.push(normalized);
    }
}

/// Replace the entire authorized peer `EndpointId` allowlist atomically.
pub fn set_allowed_peer_ids(ids: Vec<String>) {
    let cell = ALLOWED_PEER_IDS.get_or_init(|| Mutex::new(Vec::new()));
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    guard.clear();
    for id in ids {
        let trimmed = id.trim().to_string();
        if !trimmed.is_empty() && !guard.iter().any(|existing| existing == &trimmed) {
            guard.push(trimmed);
        }
    }
}

/// Clear all authorized peers (called on unpair / panic wipe).
pub fn clear_allowed_peer_ids() {
    if let Some(cell) = ALLOWED_PEER_IDS.get() {
        cell.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Check whether `peer_endpoint_id` is in the paired allowlist (constant-time scan).
#[must_use]
pub fn is_peer_id_authorized(peer_endpoint_id: &str) -> bool {
    let trimmed = peer_endpoint_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some(cell) = ALLOWED_PEER_IDS.get() else {
        return false;
    };
    let guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    let mut matched = 0u8;
    for allowed in guard.iter() {
        if allowed.len() == trimmed.len()
            && bool::from(allowed.as_bytes().ct_eq(trimmed.as_bytes()))
        {
            matched = 1;
        }
    }
    matched == 1
}

/// Return the remote peer's TLS-verified `EndpointId` string.
#[must_use]
pub fn connection_peer_id(conn: &Connection) -> String {
    conn.remote_id().to_string()
}

pub struct QuicAppManager;

impl QuicAppManager {
    /// Bind the server `IrohMeshNode` with persistent `SecretKey` and store it globally.
    pub async fn bind_server_with_config(
        config: MeshConfig,
    ) -> Result<Arc<IrohMeshNode>, KyberError> {
        let sk = load_or_generate_mesh_secret_key()?;
        let node = Arc::new(IrohMeshNode::bind(config, Some(sk)).await?);
        let old = store_server_mesh_node(node.clone());
        if let Some(prev) = old {
            prev.endpoint().close().await;
        }
        info!("[iroh] Bound server node id={}", node.endpoint_id_string());
        Ok(node)
    }

    pub async fn bind_server(_port: u16) -> Result<Arc<IrohMeshNode>, KyberError> {
        Self::bind_server_with_config(MeshConfig::default()).await
    }

    /// Rebind the server endpoint cleanly when user settings change (e.g. toggling
    /// Tor Metadata Shield or Direct P2P Acceleration).
    pub async fn rebind_server_with_config(
        config: MeshConfig,
    ) -> Result<Arc<IrohMeshNode>, KyberError> {
        Self::bind_server_with_config(config).await
    }

    pub async fn open_stream(
        conn: &Connection,
        _stream_type: u8,
    ) -> Result<(SendStream, RecvStream), KyberError> {
        conn.open_bi()
            .await
            .map_err(|e| KyberError::NetworkError(format!("Open stream failed: {e}")))
    }

    pub async fn send_frame(send: &mut SendStream, frame: &QuicFrame) -> Result<(), KyberError> {
        frame::send_frame(send, frame).await
    }

    pub async fn recv_frame(recv: &mut RecvStream) -> Result<QuicFrame, KyberError> {
        frame::recv_frame(recv).await
    }

    pub async fn recv_frame_header(recv: &mut RecvStream) -> Result<(u8, usize), KyberError> {
        frame::recv_frame_header(recv).await
    }

    pub async fn recv_frame_body(
        recv: &mut RecvStream,
        body_len: usize,
    ) -> Result<Vec<u8>, KyberError> {
        frame::recv_frame_body(recv, body_len).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_body_size_cap_enforced() {
        let mut buf = vec![0u8; 5];
        buf[0] = STREAM_POLL;
        buf[1..5].copy_from_slice(&(MAX_MESSAGE_SIZE as u32 + 1).to_be_bytes());
        assert!(QuicFrame::decode(&buf).is_err());

        let frame = QuicFrame {
            stream_type: STREAM_POLL,
            body: b"hello".to_vec(),
        };
        let encoded = frame.encode().expect("valid frame encodes");
        let decoded = QuicFrame::decode(&encoded).expect("valid frame decodes");
        assert_eq!(decoded.stream_type, STREAM_POLL);
        assert_eq!(decoded.body, b"hello");

        let oversized = QuicFrame {
            stream_type: STREAM_POLL,
            body: vec![0u8; MAX_MESSAGE_SIZE + 1],
        };
        assert!(oversized.encode().is_err());

        let at_cap = QuicFrame {
            stream_type: STREAM_POLL,
            body: vec![0u8; MAX_MESSAGE_SIZE],
        };
        let encoded_at_cap = at_cap.encode().expect("at-cap body encodes");
        assert_eq!(encoded_at_cap.len(), 5 + MAX_MESSAGE_SIZE);
    }

    #[test]
    fn ratchet_tlv_rejects_truncation() {
        let msg = crate::crypto::RatchetEncryptedMessage {
            nonce: vec![1u8; 12],
            ciphertext: vec![2u8; 16],
            rekey_x25519_pk: None,
            rekey_mlkem_pk: None,
            rekey_ciphertext: None,
        };
        let bin = msg.to_binary().unwrap();
        for cut in 0..bin.len() {
            assert!(crate::crypto::RatchetEncryptedMessage::from_binary(&bin[..cut]).is_err());
        }
    }

    #[test]
    fn peer_allowlist_constant_time_check() {
        clear_allowed_peer_ids();
        assert!(!is_peer_id_authorized("peer-a"));
        register_allowed_peer_id("peer-a".into());
        assert!(is_peer_id_authorized("peer-a"));
        assert!(!is_peer_id_authorized("peer-b"));
        clear_allowed_peer_ids();
    }
}
