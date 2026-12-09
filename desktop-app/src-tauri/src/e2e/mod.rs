//! End-to-end integration test: an `iroh` QUIC client (simulating the Android
//! app) performs the FULL pairing round-trip against the real desktop handler
//! pipeline — KEM -> pairing stream -> SAS confirmation -> EndpointId authorization
//! -> poll -> 250-message ratchet-encrypted clipboard sync across rekeys.

use core_crypto::quic_app::Connection;
use std::future::Future;

fn block_on_io_pub<F: Future>(fut: F) -> F::Output {
    core_crypto::block_on_io(fut)
}

fn hex_encode(b: &[u8]) -> String {
    hex::encode(b)
}

fn reset_server_mesh_identity() {
    let dir = directories::ProjectDirs::from("io", "github", "KyberPipe")
        .map(|p| p.data_dir().to_path_buf())
        .unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::remove_file(dir.join("iroh_secret_key.bin"));
    if let Ok(entry) = keyring::Entry::new("kyberpipe", "iroh_secret_key_hex") {
        let _ = entry.delete_credential();
    }
    core_crypto::quic_app::clear_allowed_peer_ids();
    core_crypto::quic_app::force_legacy_key_file_for_tests(true);
}

mod pairing_poll_roundtrip;

fn send_recv(conn: &Connection, stream_type: u8, body: &[u8]) -> Vec<u8> {
    block_on_io_pub(core_crypto::quic_bridge::quic_send_and_recv_impl(
        conn.clone(),
        stream_type,
        String::from_utf8_lossy(body).to_string(),
    ))
    .expect("iroh send/recv")
    .into_bytes()
}

#[allow(dead_code)]
fn send_recv_timeout(
    conn: &Connection,
    stream_type: u8,
    body: &[u8],
    timeout_ms: u64,
) -> Option<Vec<u8>> {
    block_on_io_pub(async {
        tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            core_crypto::quic_bridge::quic_send_and_recv_impl(
                conn.clone(),
                stream_type,
                String::from_utf8_lossy(body).to_string(),
            ),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|r| r.into_bytes())
    })
}
