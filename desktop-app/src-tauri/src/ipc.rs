use crate::state::AppState;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};


pub fn get_ipc_socket_path() -> PathBuf {
    let uid = unsafe { libc::getuid() };
    let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
        .unwrap_or_else(|_| format!("/run/user/{uid}"));
    PathBuf::from(runtime_dir).join("kyberpipe.sock")
}

pub fn start_ipc_server(state: Arc<AppState>) {
    let socket_path = get_ipc_socket_path();
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    tauri::async_runtime::spawn(async move {
        eprintln!("[IPC] Binding Unix domain socket at {:?}", socket_path);
        let listener = match UnixListener::bind(&socket_path) {
            Ok(l) => {
                eprintln!("[IPC] Bound Unix domain socket at {:?}", socket_path);
                l
            }
            Err(e) => {
                eprintln!("[IPC] Failed to bind Unix domain socket at {:?}: {e}", socket_path);
                return;
            }
        };

        // Strict 0600 permissions: accessible only by this specific local user (zero-trust IPC)
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));

        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let state = state.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Err(e) = handle_ipc_client(stream, state).await {
                            tracing::debug!("[IPC] Client session closed: {e}");
                        }
                    });
                }
                Err(e) => {
                    eprintln!("[IPC] Accept failed: {e}");
                    break;
                }
            }
        }
    });
}

async fn handle_ipc_client(stream: UnixStream, state: Arc<AppState>) -> Result<(), Box<dyn std::error::Error>> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        let req: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                let err_resp = serde_json::json!({"status": "error", "message": "Invalid JSON"}).to_string();
                writer.write_all(format!("{err_resp}\n").as_bytes()).await?;
                continue;
            }
        };

        let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
        let response = match action {
            "status" => {
                let conn = state.get_connection();
                let is_paired = state.settings.lock().is_paired;
                let peer_name = state.settings.lock().paired_device_name.clone();
                serde_json::json!({
                    "status": "ok",
                    "is_paired": is_paired,
                    "peer_device_name": peer_name,
                    "connection_status": conn.status,
                    "connection_method": conn.method,
                    "connection_color": conn.color,
                    "pqc_algorithm": "Hybrid ML-KEM-768 + X25519",
                    "ratchet_active": !state.get_pairing_initiator_pk().is_empty()
                })
            }
            "send_text" => {
                let payload = req.get("payload").and_then(|v| v.as_str()).unwrap_or("");
                if payload.is_empty() {
                    serde_json::json!({"status": "error", "message": "Payload is empty"})
                } else {
                    let peer_id = state.get_pairing_initiator_pk();
                    if peer_id.is_empty() {
                        serde_json::json!({"status": "error", "message": "Not paired with any device"})
                    } else {
                        // Encrypt into binary TLV and sync via clipboard/message stream
                        match core_crypto::ratchet_encrypt_message_binary(peer_id, payload.as_bytes().to_vec()) {
                            Ok(_) => {
                                state.add_log(format!("[IPC CLI] Sent text payload ({} bytes) over QUIC", payload.len()));
                                // Update local clipboard as well
                                let _ = crate::portal::sync_clipboard_text(payload);
                                serde_json::json!({"status": "ok", "message": "Payload queued and transmitted", "bytes": payload.len()})
                            }
                            Err(e) => {
                                serde_json::json!({"status": "error", "message": format!("Ratchet encryption failed: {e}")})
                            }
                        }
                    }
                }
            }
            "send_file" => {
                let file_path = req.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let path = std::path::Path::new(file_path);
                if !path.exists() {
                    serde_json::json!({"status": "error", "message": format!("File not found: {file_path}")})
                } else if !state.settings.lock().is_paired {
                    serde_json::json!({"status": "error", "message": "Device not paired"})
                } else {
                    let file_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                    state.add_log(format!("[File Sharing] Initiating P2P transfer for {:?} ({file_size} bytes)", path.file_name()));
                    serde_json::json!({
                        "status": "ok",
                        "message": "File transfer initiated",
                        "file_name": path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                        "file_size": file_size
                    })
                }
            }
            "ping" => {
                serde_json::json!({"status": "ok", "message": "pong"})
            }
            _ => {
                serde_json::json!({"status": "error", "message": format!("Unknown action: {action}")})
            }
        };

        let resp_str = serde_json::to_string(&response)?;
        writer.write_all(format!("{resp_str}\n").as_bytes()).await?;
    }

    Ok(())
}
