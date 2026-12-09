use crate::state::AppState;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;
use tracing::warn;

const MAX_CONCURRENT_TRANSFERS: usize = 8;
const MAX_TRANSFER_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

struct InFlightTransfer {
    file_name: String,
    file_size: u64,
    total_chunks: u32,
    expected_sha256: String,
    staging_path: PathBuf,
    write_lock: Arc<Mutex<()>>,
    reserved_chunks: HashSet<u32>,
    chunk_spans: HashMap<u32, (u64, usize)>,
    received_bytes: u64,
    created_at: Instant,
}

static ACTIVE_TRANSFERS: LazyLock<Mutex<HashMap<(String, String), InFlightTransfer>>> =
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

/// Resolves user's Downloads directory safely (scoped to `Downloads/KyberPipe` inside Flatpak).
fn get_download_dir() -> PathBuf {
    let base = directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(home).join("Downloads")
        });
    if crate::portal::is_flatpak() {
        base.join("KyberPipe")
    } else {
        base
    }
}

/// Atomically reserve and open a unique destination file in Downloads using
/// `O_CREAT | O_EXCL` (`create_new(true)`) so concurrent writes or symlinks cannot clobber files.
fn create_unique_file(dir: &Path, file_name: &str) -> std::io::Result<(PathBuf, std::fs::File)> {
    let open_new = |candidate: &Path| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(candidate)
    };

    let base_path = dir.join(file_name);
    match open_new(&base_path) {
        Ok(f) => return Ok((base_path, f)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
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
        match open_new(&candidate) {
            Ok(f) => return Ok((candidate, f)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let fallback = dir.join(format!(
        "{stem}_{}{ext}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    ));
    let f = open_new(&fallback)?;
    Ok((fallback, f))
}

fn create_staging_file(download_dir: &Path) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(download_dir)?;
    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let path = download_dir.join(format!(".kyberpipe_part_{pid}_{seq}.tmp"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&path)?;
    Ok(path)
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

    #[derive(serde::Deserialize)]
    struct FileChunkPayload {
        action: Option<String>,
        transfer_id: Option<String>,
        file_name: Option<String>,
        #[serde(default)]
        file_size: u64,
        chunk_index: Option<u32>,
        total_chunks: Option<u32>,
        #[serde(default)]
        sha256: String,
        #[serde(default)]
        data_b64: String,
    }

    let val = match crate::bounded_json::parse_bounded_json::<FileChunkPayload>(
        decrypted.as_bytes(),
        crate::bounded_json::DEFAULT_MAX_JSON_BYTES,
        crate::bounded_json::DEFAULT_MAX_JSON_DEPTH,
    ) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({"status": "error", "reason": e})
                .to_string()
                .into_bytes();
        }
    };

    let action = val.action.as_deref().unwrap_or("chunk");
    if action != "chunk" {
        return serde_json::json!({"status":"error","reason":"Unknown file action"})
            .to_string()
            .into_bytes();
    }

    let transfer_id = match val.transfer_id {
        Some(id) if !id.is_empty() && id.len() <= 128 => id,
        _ => {
            return r#"{"status":"error","reason":"Missing or invalid transfer_id"}"#
                .to_string()
                .into_bytes();
        }
    };

    let raw_name = match val.file_name.as_deref() {
        Some(n) => n,
        None => {
            return r#"{"status":"error","reason":"Missing file_name"}"#
                .to_string()
                .into_bytes();
        }
    };

    let safe_name = match sanitize_filename(raw_name) {
        Some(n) => n,
        None => {
            return r#"{"status":"error","reason":"Malicious filename rejected"}"#
                .to_string()
                .into_bytes();
        }
    };

    let file_size = val.file_size;
    if file_size > MAX_TRANSFER_BYTES {
        return r#"{"status":"error","reason":"File size exceeds 1 GiB limit"}"#
            .to_string()
            .into_bytes();
    }

    let (Some(chunk_index), Some(total_chunks)) = (val.chunk_index, val.total_chunks) else {
        return r#"{"status":"error","reason":"Invalid chunk index or count"}"#
            .to_string()
            .into_bytes();
    };
    if total_chunks == 0 || chunk_index >= total_chunks || total_chunks > 100_000 {
        return r#"{"status":"error","reason":"Invalid chunk bounds"}"#
            .to_string()
            .into_bytes();
    }

    let expected_sha256 = val.sha256.to_lowercase();
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return r#"{"status":"error","reason":"Missing or invalid sha256 checksum"}"#
            .to_string()
            .into_bytes();
    }

    let chunk_data =
        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &val.data_b64) {
            Ok(d) => d,
            Err(_) => {
                return r#"{"status":"error","reason":"Invalid base64 chunk"}"#
                    .to_string()
                    .into_bytes();
            }
        };

    let transfer_key = (peer_id.clone(), transfer_id.clone());

    // Reserve chunk slot and byte budget atomically under ACTIVE_TRANSFERS
    // before performing blocking disk I/O (prevents concurrent chunk TOCTOU).
    let (staging_path, write_lock, chunk_len_u64) = {
        let mut transfers = ACTIVE_TRANSFERS.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let mut stale_paths = Vec::new();
        transfers.retain(|_, v| {
            let keep = now.duration_since(v.created_at).as_secs() < 3600;
            if !keep {
                stale_paths.push(v.staging_path.clone());
            }
            keep
        });
        for p in stale_paths {
            let _ = std::fs::remove_file(p);
        }

        if !transfers.contains_key(&transfer_key) {
            if transfers.len() >= MAX_CONCURRENT_TRANSFERS {
                return r#"{"status":"error","reason":"Too many concurrent file transfers"}"#
                    .to_string()
                    .into_bytes();
            }
            let download_dir = get_download_dir();
            let Ok(staging) = create_staging_file(&download_dir) else {
                return r#"{"status":"error","reason":"Failed to allocate staging file"}"#
                    .to_string()
                    .into_bytes();
            };
            transfers.insert(
                transfer_key.clone(),
                InFlightTransfer {
                    file_name: safe_name.clone(),
                    file_size,
                    total_chunks,
                    expected_sha256: expected_sha256.clone(),
                    staging_path: staging,
                    write_lock: Arc::new(Mutex::new(())),
                    reserved_chunks: HashSet::new(),
                    chunk_spans: HashMap::new(),
                    received_bytes: 0,
                    created_at: now,
                },
            );
        }

        let Some(session) = transfers.get_mut(&transfer_key) else {
            return r#"{"status":"error","reason":"Transfer session missing"}"#
                .to_string()
                .into_bytes();
        };
        if session.file_name != safe_name
            || session.file_size != file_size
            || session.total_chunks != total_chunks
            || session.expected_sha256 != expected_sha256
        {
            return r#"{"status":"error","reason":"Transfer metadata mismatch"}"#
                .to_string()
                .into_bytes();
        }
        if session.reserved_chunks.contains(&chunk_index) {
            return r#"{"status":"error","reason":"Duplicate chunk index"}"#
                .to_string()
                .into_bytes();
        }
        let chunk_len_u64 = chunk_data.len() as u64;
        let Some(new_total) = session.received_bytes.checked_add(chunk_len_u64) else {
            return r#"{"status":"error","reason":"Transfer byte count overflow"}"#
                .to_string()
                .into_bytes();
        };
        if new_total > session.file_size {
            return r#"{"status":"error","reason":"Received bytes exceed declared file_size"}"#
                .to_string()
                .into_bytes();
        }
        session.reserved_chunks.insert(chunk_index);
        session.received_bytes = new_total;
        (
            session.staging_path.clone(),
            session.write_lock.clone(),
            chunk_len_u64,
        )
    };

    // Append chunk to staging file on blocking thread pool, serialized per transfer.
    let staging_clone = staging_path.clone();
    let write_res = tokio::task::spawn_blocking(move || -> std::io::Result<(u64, usize)> {
        let _io_guard = write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&staging_clone)?;
        let offset = f.seek(SeekFrom::End(0))?;
        f.write_all(&chunk_data)?;
        Ok((offset, chunk_data.len()))
    })
    .await;

    let (offset, written_len) = match write_res {
        Ok(Ok(span)) => span,
        _ => {
            let mut transfers = ACTIVE_TRANSFERS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(session) = transfers.get_mut(&transfer_key) {
                session.reserved_chunks.remove(&chunk_index);
                session.received_bytes = session.received_bytes.saturating_sub(chunk_len_u64);
            }
            return r#"{"status":"error","reason":"Failed to write chunk to staging file"}"#
                .to_string()
                .into_bytes();
        }
    };

    let completed = {
        let mut transfers = ACTIVE_TRANSFERS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(session) = transfers.get_mut(&transfer_key) else {
            let _ = std::fs::remove_file(&staging_path);
            return r#"{"status":"error","reason":"Transfer session expired"}"#
                .to_string()
                .into_bytes();
        };
        session
            .chunk_spans
            .insert(chunk_index, (offset, written_len));
        if session.chunk_spans.len() == session.total_chunks as usize {
            transfers.remove(&transfer_key)
        } else {
            let resp = serde_json::json!({
                "status": "ok",
                "chunk_index": chunk_index,
                "received": session.chunk_spans.len(),
                "total": session.total_chunks
            })
            .to_string()
            .into_bytes();
            return resp;
        }
    };

    let Some(completed) = completed else {
        return r#"{"status":"error","reason":"Transfer session missing"}"#
            .to_string()
            .into_bytes();
    };

    if completed.received_bytes != completed.file_size {
        let _ = std::fs::remove_file(&completed.staging_path);
        return r#"{"status":"error","reason":"Assembled size does not match file_size"}"#
            .to_string()
            .into_bytes();
    }

    let safe_name = completed.file_name.clone();
    let expected_sha256 = completed.expected_sha256.clone();
    let total_chunks = completed.total_chunks;
    let spans = completed.chunk_spans;
    let staging_to_clean = completed.staging_path.clone();

    let finalize_res = tokio::task::spawn_blocking(move || -> Result<(PathBuf, u64), String> {
        let mut src = std::fs::File::open(&staging_to_clean)
            .map_err(|e| format!("Failed to open staging file: {e}"))?;
        let download_dir = get_download_dir();
        let (final_path, mut dst) = create_unique_file(&download_dir, &safe_name)
            .map_err(|e| format!("Failed to create destination file: {e}"))?;

        let mut hasher = Sha256::new();
        let mut total_written: u64 = 0;
        let mut buf = vec![0u8; 64 * 1024];

        for i in 0..total_chunks {
            let Some(&(off, len)) = spans.get(&i) else {
                drop(dst);
                let _ = std::fs::remove_file(&final_path);
                return Err("Missing chunk during assembly".into());
            };
            src.seek(SeekFrom::Start(off))
                .map_err(|e| format!("Staging seek failed: {e}"))?;
            let mut remaining = len;
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                src.read_exact(&mut buf[..to_read])
                    .map_err(|e| format!("Staging read failed: {e}"))?;
                hasher.update(&buf[..to_read]);
                dst.write_all(&buf[..to_read])
                    .map_err(|e| format!("Destination write failed: {e}"))?;
                total_written += to_read as u64;
                remaining -= to_read;
            }
        }
        dst.sync_all()
            .map_err(|e| format!("Destination sync failed: {e}"))?;

        let actual_sha = hex::encode(hasher.finalize()).to_lowercase();
        if actual_sha != expected_sha256 {
            drop(dst);
            let _ = std::fs::remove_file(&final_path);
            warn!(
                "[File Transfer] SHA-256 checksum mismatch for {safe_name}: expected {} got {}",
                expected_sha256, actual_sha
            );
            return Err("Checksum verification failed".into());
        }
        Ok((final_path, total_written))
    })
    .await;

    let _ = std::fs::remove_file(&completed.staging_path);

    match finalize_res {
        Ok(Ok((final_path, file_len))) => {
            state.add_log(format!(
                "[File Transfer] Received \"{}\" ({file_len} bytes) -> {:?}",
                completed.file_name, final_path
            ));

            let safe_notif_name = crate::portal::sanitize_notification_text(&completed.file_name);
            let _ = notify_rust::Notification::new()
                .summary("KyberPipe File Received")
                .body(&format!("Saved \"{safe_notif_name}\" to Downloads"))
                .appname("KyberPipe")
                .show();

            crate::handlers::emit_app_event(
                "file_received",
                serde_json::json!({
                    "file_name": completed.file_name,
                    "file_size": file_len,
                    "path": final_path.to_string_lossy().to_string()
                }),
            );

            serde_json::json!({
                "status": "ok",
                "message": "File received and verified",
                "file_name": completed.file_name,
                "saved_path": final_path.to_string_lossy().to_string()
            })
            .to_string()
            .into_bytes()
        }
        Ok(Err(reason)) => serde_json::json!({"status": "error", "reason": reason})
            .to_string()
            .into_bytes(),
        Err(_) => r#"{"status":"error","reason":"File assembly task failed"}"#
            .to_string()
            .into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_filename_rejects_traversal_and_nulls() {
        assert_eq!(
            sanitize_filename("../../etc/passwd").as_deref(),
            Some("passwd")
        );
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("."), None);
        assert_eq!(sanitize_filename("bad\0name.txt"), None);
        assert_eq!(
            sanitize_filename("report.pdf").as_deref(),
            Some("report.pdf")
        );
    }
}
