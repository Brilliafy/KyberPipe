use crate::state::AppState;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;
use tracing::warn;

struct InFlightTransfer {
    file_name: String,
    file_size: u64,
    total_chunks: u32,
    expected_sha256: String,
    chunks: HashMap<u32, Vec<u8>>,
    received_bytes: usize,
    created_at: Instant,
}

static ACTIVE_TRANSFERS: LazyLock<Mutex<HashMap<String, InFlightTransfer>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Sanitizes a filename from the peer to prevent directory traversal.
fn sanitize_filename(name: &str) -> Option<String> {
    let p = Path::new(name);
    let file_name = p.file_name()?.to_str()?;
    if file_name.is_empty() || file_name == "." || file_name == ".." {
        return None;
    }
    if file_name.contains('\0') || file_name.contains('/') || file_name.contains('\\') {
        return None;
    }
    Some(file_name.to_string())
}

/// Resolves user's Downloads directory safely.
fn get_download_dir() -> PathBuf {
    directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(home).join("Downloads")
        })
}

/// Finds a unique destination path in Downloads to avoid clobbering existing files.
fn resolve_unique_path(dir: &Path, file_name: &str) -> PathBuf {
    let base_path = dir.join(file_name);
    if !base_path.exists() {
        return base_path;
    }
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();

    for i in 1..1000 {
        let candidate = dir.join(format!("{stem} ({i}){ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    dir.join(format!(
        "{stem}_{}{ext}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    ))
}

pub(crate) async fn handle_file(body: Vec<u8>, peer_id: String, state: Arc<AppState>) -> Vec<u8> {
    let decrypted = match crate::handlers::decrypt_json_payload(&body, &peer_id) {
        Some(s) => s,
        None => {
            if body.is_empty() {
                return r#"{"status":"synced"}"#.to_string().into_bytes();
            }
            return r#"{"status":"error","reason":"Decryption failed"}"#
                .to_string()
                .into_bytes();
        }
    };

    let val: serde_json::Value = match serde_json::from_str(&decrypted) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({"status": "error", "reason": format!("Invalid JSON: {e}")})
                .to_string()
                .into_bytes();
        }
    };

    let action = val.get("action").and_then(|v| v.as_str()).unwrap_or("chunk");
    if action == "chunk" {
        let transfer_id = match val.get("transfer_id").and_then(|v| v.as_str()) {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => {
                return r#"{"status":"error","reason":"Missing transfer_id"}"#
                    .to_string()
                    .into_bytes()
            }
        };

        let raw_name = match val.get("file_name").and_then(|v| v.as_str()) {
            Some(n) => n,
            None => {
                return r#"{"status":"error","reason":"Missing file_name"}"#
                    .to_string()
                    .into_bytes()
            }
        };

        let safe_name = match sanitize_filename(raw_name) {
            Some(n) => n,
            None => {
                return r#"{"status":"error","reason":"Malicious filename rejected"}"#
                    .to_string()
                    .into_bytes()
            }
        };

        let file_size = val.get("file_size").and_then(|v| v.as_u64()).unwrap_or(0);
        if file_size > 1024 * 1024 * 1024 {
            return r#"{"status":"error","reason":"File size exceeds 1 GiB limit"}"#
                .to_string()
                .into_bytes();
        }

        let chunk_index = val.get("chunk_index").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let total_chunks = val.get("total_chunks").and_then(|v| v.as_u64()).unwrap_or(1) as u32;
        if chunk_index >= total_chunks || total_chunks > 100_000 {
            return r#"{"status":"error","reason":"Invalid chunk bounds"}"#
                .to_string()
                .into_bytes();
        }

        let data_b64 = val.get("data_b64").and_then(|v| v.as_str()).unwrap_or("");
        let chunk_data = match base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            data_b64,
        ) {
            Ok(d) => d,
            Err(_) => {
                return r#"{"status":"error","reason":"Invalid base64 chunk"}"#
                    .to_string()
                    .into_bytes()
            }
        };

        let expected_sha256 = val
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();

        let mut transfers = ACTIVE_TRANSFERS.lock().unwrap();
        let now = Instant::now();
        transfers.retain(|_, v| now.duration_since(v.created_at).as_secs() < 3600);

        let session = transfers
            .entry(transfer_id.clone())
            .or_insert_with(|| InFlightTransfer {
                file_name: safe_name.clone(),
                file_size,
                total_chunks,
                expected_sha256: expected_sha256.clone(),
                chunks: HashMap::new(),
                received_bytes: 0,
                created_at: now,
            });

        session.received_bytes += chunk_data.len();
        session.chunks.insert(chunk_index, chunk_data);

        if session.chunks.len() == session.total_chunks as usize {
            let mut assembled = Vec::with_capacity(session.file_size as usize);
            for i in 0..session.total_chunks {
                if let Some(c) = session.chunks.get(&i) {
                    assembled.extend_from_slice(c);
                } else {
                    return r#"{"status":"error","reason":"Missing chunk during assembly"}"#
                        .to_string()
                        .into_bytes();
                }
            }

            if !session.expected_sha256.is_empty() {
                let actual_sha = hex::encode(Sha256::digest(&assembled)).to_lowercase();
                if actual_sha != session.expected_sha256 {
                    warn!(
                        "[File Transfer] SHA-256 checksum mismatch for {safe_name}: expected {} got {}",
                        session.expected_sha256, actual_sha
                    );
                    transfers.remove(&transfer_id);
                    return r#"{"status":"error","reason":"Checksum verification failed"}"#
                        .to_string()
                        .into_bytes();
                }
            }

            let download_dir = get_download_dir();
            let _ = std::fs::create_dir_all(&download_dir);
            let final_path = resolve_unique_path(&download_dir, &session.file_name);

            if let Err(e) = std::fs::write(&final_path, &assembled) {
                warn!("[File Transfer] Write to {:?} failed: {e}", final_path);
                transfers.remove(&transfer_id);
                return serde_json::json!({"status":"error","reason":format!("File write failed: {e}")})
                    .to_string()
                    .into_bytes();
            }

            let file_name = session.file_name.clone();
            let file_len = assembled.len();
            transfers.remove(&transfer_id);
            drop(transfers);

            state.add_log(format!(
                "[File Transfer] Received \"{file_name}\" ({file_len} bytes) -> {:?}",
                final_path
            ));

            let _ = notify_rust::Notification::new()
                .summary("KyberPipe File Received")
                .body(&format!("Saved \"{file_name}\" to Downloads"))
                .appname("KyberPipe")
                .show();

            crate::handlers::emit_app_event(
                "file_received",
                serde_json::json!({
                    "file_name": file_name,
                    "file_size": file_len,
                    "path": final_path.to_string_lossy().to_string()
                }),
            );

            return serde_json::json!({
                "status": "ok",
                "message": "File received and verified",
                "file_name": file_name,
                "saved_path": final_path.to_string_lossy().to_string()
            })
            .to_string()
            .into_bytes();
        }

        return serde_json::json!({
            "status": "ok",
            "chunk_index": chunk_index,
            "received": session.chunks.len(),
            "total": session.total_chunks
        })
        .to_string()
        .into_bytes();
    }

    serde_json::json!({"status":"error","reason":"Unknown file action"})
        .to_string()
        .into_bytes()
}
