use crate::state::AppState;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

const MAX_IPC_LINE_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_IPC_CLIENTS: usize = 16;
const IPC_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub fn get_ipc_socket_path() -> PathBuf {
    let uid = unsafe { libc::getuid() };
    let runtime_dir =
        std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{uid}"));
    PathBuf::from(runtime_dir).join("kyberpipe.sock")
}

pub fn start_ipc_server(state: Arc<AppState>) {
    let socket_path = get_ipc_socket_path();
    let uid = unsafe { libc::getuid() };
    if let Some(parent) = socket_path.parent()
        && let Ok(meta) = std::fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || meta.uid() != uid || (meta.mode() & 0o077) != 0)
    {
        eprintln!(
            "[IPC] Refusing to bind socket in shared/unsafe directory {:?}",
            parent
        );
        return;
    }
    if let Ok(sock_meta) = std::fs::symlink_metadata(&socket_path) {
        if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
            eprintln!(
                "[IPC] Refusing to unlink non-socket or symlink path {:?}",
                socket_path
            );
            return;
        }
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
                eprintln!(
                    "[IPC] Failed to bind Unix domain socket at {:?}: {e}",
                    socket_path
                );
                return;
            }
        };

        // Strict 0600 permissions: accessible only by this specific local user (zero-trust IPC)
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
        let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));

        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    // Verify peer UID via SO_PEERCRED before servicing any IPC command
                    // (closes any bind -> chmod TOCTOU race).
                    let expected_uid = unsafe { libc::getuid() };
                    match stream.peer_cred() {
                        Ok(cred) if cred.uid() == expected_uid => {}
                        _ => {
                            tracing::warn!("[IPC] Rejected unauthorized local socket peer");
                            continue;
                        }
                    }
                    let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                        tracing::warn!(
                            "[IPC] Rejected connection: concurrent client limit reached"
                        );
                        continue;
                    };
                    let state = state.clone();
                    tauri::async_runtime::spawn(async move {
                        let _permit = permit;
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

async fn handle_ipc_client(
    stream: UnixStream,
    state: Arc<AppState>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);

    loop {
        let mut raw_line = String::new();
        let n = match tokio::time::timeout(
            IPC_READ_TIMEOUT,
            (&mut reader)
                .take((MAX_IPC_LINE_BYTES + 1) as u64)
                .read_line(&mut raw_line),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                let err_resp = serde_json::json!({
                    "status": "error",
                    "message": "IPC request timed out"
                })
                .to_string();
                let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
                break;
            }
        };
        if n == 0 {
            break;
        }
        if raw_line.len() > MAX_IPC_LINE_BYTES {
            let err_resp = serde_json::json!({
                "status": "error",
                "message": "IPC request line exceeds maximum allowed size"
            })
            .to_string();
            writer.write_all(format!("{err_resp}\n").as_bytes()).await?;
            break;
        }
        #[derive(serde::Deserialize)]
        struct IpcRequest {
            #[serde(default)]
            action: String,
            #[serde(default)]
            payload: String,
            #[serde(default)]
            path: String,
        }
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let req = match crate::bounded_json::parse_bounded_json::<IpcRequest>(
            line.as_bytes(),
            MAX_IPC_LINE_BYTES,
            crate::bounded_json::DEFAULT_MAX_JSON_DEPTH,
        ) {
            Ok(v) => v,
            Err(_) => {
                let err_resp =
                    serde_json::json!({"status": "error", "message": "Invalid JSON"}).to_string();
                writer.write_all(format!("{err_resp}\n").as_bytes()).await?;
                continue;
            }
        };

        let action = req.action.as_str();
        let response = match action {
            "status" => {
                let conn = state.get_connection();
                let (is_paired, peer_name, direct_p2p, tor_shield, personal_relay) = {
                    let s = state.settings.lock();
                    (
                        s.is_paired,
                        s.paired_device_name.clone(),
                        s.direct_p2p_enabled,
                        s.tor_shield_enabled,
                        s.personal_relay_enabled,
                    )
                };
                let mesh_node = core_crypto::quic_app::get_server_mesh_node();
                let endpoint_id = mesh_node
                    .as_ref()
                    .map(|n| n.endpoint_id_string())
                    .unwrap_or_default();
                let relay_url = mesh_node
                    .as_ref()
                    .and_then(|n| n.relay_url_string())
                    .unwrap_or_default();
                serde_json::json!({
                    "status": "ok",
                    "is_paired": is_paired,
                    "peer_device_name": peer_name,
                    "connection_status": conn.status,
                    "connection_method": conn.method,
                    "connection_color": conn.color,
                    "endpoint_id": endpoint_id,
                    "relay_url": relay_url,
                    "direct_p2p_enabled": direct_p2p,
                    "tor_shield_active": tor_shield && core_crypto::network::active_tor_proxy_url().is_some(),
                    "personal_relay_enabled": personal_relay,
                    "pqc_algorithm": "Hybrid X25519 + ML-KEM-768 (Double Ratchet + RFC 10024 TLS 1.3)",
                    "ratchet_active": !state.get_pairing_initiator_pk().is_empty()
                })
            }
            "send_text" => {
                let payload = req.payload.as_str();
                if payload.is_empty() {
                    serde_json::json!({"status": "error", "message": "Payload is empty"})
                } else {
                    let peer_id = state.get_pairing_initiator_pk();
                    if peer_id.is_empty() || !state.settings.lock().is_paired {
                        serde_json::json!({"status": "error", "message": "Not paired with any device"})
                    } else {
                        // Stage onto the OS clipboard so the next STREAM_POLL encrypts and
                        // delivers it without advancing/discarding ratchet state out-of-band.
                        let payload_owned = payload.to_string();
                        let clip_res = tokio::task::spawn_blocking(move || {
                            crate::portal::sync_clipboard_text(&payload_owned)
                        })
                        .await;
                        match clip_res {
                            Ok(Ok(())) => {
                                state.add_log(format!(
                                    "[IPC CLI] Queued text payload ({} bytes) for encrypted poll sync",
                                    payload.len()
                                ));
                                serde_json::json!({"status": "ok", "message": "Payload queued for encrypted sync", "bytes": payload.len()})
                            }
                            Ok(Err(e)) => {
                                serde_json::json!({"status": "error", "message": format!("Clipboard sync failed: {e}")})
                            }
                            Err(_) => {
                                serde_json::json!({"status": "error", "message": "Clipboard sync worker failed"})
                            }
                        }
                    }
                }
            }
            "send_file" => {
                let file_path = req.path.as_str();
                if !state.settings.lock().is_paired {
                    serde_json::json!({"status": "error", "message": "Device not paired"})
                } else {
                    match std::fs::canonicalize(file_path) {
                        Ok(canonical) if canonical.is_file() => serde_json::json!({
                            "status": "error",
                            "message": "Direct IPC file transfer is not implemented; use the KyberPipe desktop UI"
                        }),
                        Ok(_) => serde_json::json!({
                            "status": "error",
                            "message": "Target path is not a regular file"
                        }),
                        Err(_) => serde_json::json!({
                            "status": "error",
                            "message": format!("File not found: {file_path}")
                        }),
                    }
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
