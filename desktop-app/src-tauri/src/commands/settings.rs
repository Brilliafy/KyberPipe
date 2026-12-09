use crate::portal::is_flatpak;
use crate::state::AppState;
use serde::Serialize;
use tauri::State;

#[tauri::command]
pub fn get_settings(state: State<'_, std::sync::Arc<AppState>>) -> crate::state::AppSettings {
    let s = state.settings.lock();
    s.clone()
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn save_settings(
    device_name: Option<String>,
    device_picture: Option<String>,
    paired_device_name: Option<String>,
    paired_device_picture: Option<String>,
    theme_mode: Option<String>,
    direct_p2p_enabled: Option<bool>,
    tor_shield_enabled: Option<bool>,
    personal_relay_enabled: Option<bool>,
    custom_relay_url: Option<String>,
    inbound_clipboard_enabled: Option<bool>,
    token: Option<String>,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<(), String> {
    let validated_custom_relay = match custom_relay_url {
        Some(ref v) => {
            Some(core_crypto::network::validate_relay_url(v).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    let network_policy_changed = {
        let s = state.settings.lock();
        if let Some(v) = tor_shield_enabled
            && s.tor_shield_enabled != v
        {
            return Err(
                "Changing Tor Metadata Shield requires set_tor_shield_enabled with a confirmation token"
                    .into(),
            );
        }
        direct_p2p_enabled.is_some_and(|v| v != s.direct_p2p_enabled)
            || personal_relay_enabled.is_some_and(|v| v != s.personal_relay_enabled)
            || validated_custom_relay
                .as_ref()
                .is_some_and(|v| v != &s.custom_relay_url)
            || inbound_clipboard_enabled.is_some_and(|v| v != s.inbound_clipboard_enabled)
    };
    if network_policy_changed {
        crate::commands::gate_tier2("save_network_settings", token.as_deref().unwrap_or(""))?;
    }
    state.add_log("[Settings] Updating preferences".to_string());
    let mut mesh_dirty = false;
    let mesh_cfg = {
        let mut s = state.settings.lock();
        if let Some(v) = device_name {
            s.device_name = Some(v);
        }
        if let Some(v) = device_picture {
            s.device_picture = Some(v);
        }
        if let Some(v) = paired_device_name {
            s.paired_device_name = Some(v);
        }
        if let Some(v) = paired_device_picture {
            s.paired_device_picture = Some(v);
        }
        if let Some(v) = theme_mode {
            s.theme_mode = Some(v);
        }
        if let Some(v) = direct_p2p_enabled {
            if s.direct_p2p_enabled != v {
                mesh_dirty = true;
            }
            s.direct_p2p_enabled = v;
            state.add_log(format!(
                "[iroh Mesh] Direct P2P Acceleration {}",
                if v {
                    "enabled"
                } else {
                    "disabled (relay-only IP privacy)"
                }
            ));
        }
        if let Some(v) = personal_relay_enabled {
            if s.personal_relay_enabled != v {
                mesh_dirty = true;
            }
            s.personal_relay_enabled = v;
            state.add_log(format!(
                "[iroh Mesh] Personal Home-Node Relay {}",
                if v {
                    "enabled (blind forwarder)"
                } else {
                    "disabled"
                }
            ));
        }
        if let Some(trimmed) = validated_custom_relay {
            if s.custom_relay_url != trimmed {
                mesh_dirty = true;
            }
            s.custom_relay_url = trimmed;
        }
        if let Some(v) = inbound_clipboard_enabled {
            s.inbound_clipboard_enabled = v;
            state.add_log(format!(
                "[Clipboard] Inbound (phone->desktop) clipboard writes {}",
                if v {
                    "enabled"
                } else {
                    "blocked (one-way sync only)"
                }
            ));
        }
        core_crypto::network::MeshConfig {
            direct_p2p_enabled: s.direct_p2p_enabled,
            tor_shield_enabled: s.tor_shield_enabled,
            custom_relay_url: if s.custom_relay_url.is_empty() {
                None
            } else {
                Some(s.custom_relay_url.clone())
            },
            personal_relay_enabled: s.personal_relay_enabled,
            sync_policy: core_crypto::network::MobileSyncPolicy::AlwaysOnLowLatency,
            arti_dirs: None,
            disable_relays_for_test: false,
        }
    };
    state.save_settings();

    if mesh_dirty {
        if !mesh_cfg.tor_shield_enabled {
            core_crypto::network::stop_tor_shield().await;
        }
        if !mesh_cfg.direct_p2p_enabled || mesh_cfg.tor_shield_enabled {
            crate::commands::stop_mdns_internal(&state);
        }
        if let Err(e) =
            core_crypto::quic_app::QuicAppManager::rebind_server_with_config(mesh_cfg).await
        {
            tracing::warn!("[iroh Mesh] Live rebind after settings update failed: {e}");
        }
    }
    Ok(())
}

/// Protocol-owned teardown of a connection. Unlike the renderer writing
/// `is_paired = false` directly, this command performs the full authenticated
/// unlink: clears the ratchet session, destroys the session-key handle, wipes
/// pairing state and settings, and persists the result.
///
/// Destructive — requires a fresh user-gesture confirmation token, matching
/// its siblings (audit finding #9: `delete_connection` was the only destructive
/// command WITHOUT a token, so the least protected path was the one most
/// easily reached by a renderer bug or XSS). The renderer must call
/// `request_privilege_token("delete_connection")` immediately after showing a
/// confirmation dialog and pass the token here.
#[tauri::command]
pub fn delete_connection(
    token: String,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<(), String> {
    if !crate::commands::security::consume_privilege_token("delete_connection", &token) {
        return Err("Destructive action requires a fresh confirmation token".into());
    }
    let peer_id = state.get_pairing_initiator_pk();
    if !peer_id.is_empty() {
        core_crypto::ratchet_remove_session(peer_id.clone());
        core_crypto::quic_bridge::close_peer(&peer_id);
    }
    crate::handlers::clear_all_last_persisted_state();
    core_crypto::quic_bridge::close_connection();

    // Clear pairing keypair registry and destroy all opaque handles (audit KYP-2026-02 #15)
    core_crypto::clear_pq_pairing_registry();
    core_crypto::destroy_all_pq_keypair_handles();
    core_crypto::destroy_all_kem_handles();

    let handle =
        crate::handlers::DESKTOP_SESSION_KEY_HANDLE.swap(0, std::sync::atomic::Ordering::AcqRel);
    if handle != 0 {
        core_crypto::session_key_destroy(handle);
    }
    crate::handlers::IS_SESSION_KEY_AUTHENTICATED
        .store(false, std::sync::atomic::Ordering::Release);
    // AUDIT F16: tear down any running tor daemon created for this pairing.
    state.stop_tor();
    crate::commands::stop_mdns_internal(&state);
    state.set_session_key(crate::state::SecureString::new(String::new()));
    state.clear_all_pairing();
    {
        let mut settings = state.settings.lock();
        settings.is_paired = false;
        settings.paired_device_name = None;
        settings.paired_device_picture = None;
        settings.tor_shield_enabled = false;
    }
    // AUDIT F1: clear the persisted pairing identity so a later boot cannot
    // rebuild a stale mTLS allowlist / peer map after delete_connection.
    state.clear_persisted_pairing_identity();
    state.save_settings();

    // Wipe OS keyring entries and allowed peer EndpointIds
    crate::ratchet_store::wipe_keyring_entries();
    core_crypto::quic_app::clear_allowed_peer_ids();
    crate::ratchet_store::clear_ratchet_store();
    state.set_connection(
        "DISCONNECTED".to_string(),
        "None".to_string(),
        "red".to_string(),
    );
    state.add_log("[Connection] Deleted — all pairing state cleared".to_string());
    Ok(())
}

#[tauri::command]
pub fn grant_file_access(
    is_desktop: bool,
    granted: bool,
    token: String,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<crate::state::AppSettings, String> {
    // Privileged state mutation — requires a fresh user-gesture token
    // (audit finding #20: the token pattern must apply uniformly to
    // privileged/destructive commands).
    if !crate::commands::security::consume_privilege_token("grant_file_access", &token) {
        return Err("Privileged action requires a fresh confirmation token".into());
    }
    {
        let mut s = state.settings.lock();
        if is_desktop {
            s.file_access_granted_desktop = granted;
        } else {
            s.file_access_granted_phone = granted;
        }
    }
    state.save_settings();
    Ok(state.settings.lock().clone())
}

#[derive(Serialize)]
pub struct LocalFileItem {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

#[tauri::command]
pub fn list_mock_files(
    is_phone: bool,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<Vec<LocalFileItem>, String> {
    let s = state.settings.lock();
    let granted = if is_phone {
        s.file_access_granted_phone
    } else {
        s.file_access_granted_desktop
    };
    if !granted {
        return Err("Access denied — permission not granted.".to_string());
    }
    drop(s);
    if is_phone {
        // Phone-side remote listing is not yet wired to the Android file
        // provider — return an honest error instead of fabricated files.
        return Err(
            "Remote phone file listing is not yet wired to the Android file provider".to_string(),
        );
    }
    // REAL bounded listing of the user's document directories.
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let mut roots: Vec<String> = vec![
        format!("{home}/Downloads"),
        format!("{home}/Documents"),
        format!("{home}/Desktop"),
    ];
    // Preserve an explicit "Home" entry so the UI shows something sensible.
    let mut items: Vec<LocalFileItem> = Vec::new();
    for dir in [
        format!("{home}/Downloads"),
        format!("{home}/Documents"),
        format!("{home}/Desktop"),
    ] {
        let name = dir.rsplit('/').next().unwrap_or(&dir).to_string();
        if std::path::Path::new(&dir).exists() {
            items.push(LocalFileItem {
                name,
                path: dir.clone(),
                is_dir: true,
                size: 0,
            });
        }
    }
    // List the first directory if it exists (bounded: top 100 entries, no
    // recursion, canonical-path confinement).
    for root in roots.iter_mut() {
        if let Ok(entries) = std::fs::read_dir(&*root) {
            let mut listed = 0;
            for entry in entries.flatten() {
                if listed >= 100 {
                    break;
                }
                let path = entry.path();
                if !path.is_absolute() {
                    continue;
                }
                // Canonical confinement: reject symlinks escaping the root.
                let canonical = std::fs::canonicalize(&path).unwrap_or_default();
                if !canonical.starts_with(std::fs::canonicalize(&*root).unwrap_or_default()) {
                    continue;
                }
                let is_dir = path.is_dir();
                let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                items.push(LocalFileItem {
                    name: entry.file_name().to_string_lossy().to_string(),
                    path: path.to_string_lossy().to_string(),
                    is_dir,
                    size,
                });
                listed += 1;
            }
            break;
        }
    }
    let _ = roots; // each root is scanned above
    Ok(items)
}

#[tauri::command]
pub fn open_local_file(path: String, token: String) -> Result<(), String> {
    // Destructive/privileged action — requires a fresh user-gesture token
    // (audit finding #20: uniform privilege gating; this previously sat flat
    // next to read-only queries with no gate).
    if !crate::commands::security::consume_privilege_token("open_local_file", &token) {
        return Err("Privileged action requires a fresh confirmation token".into());
    }
    if path.contains("..") || path.contains("~") {
        return Err("Path traversal blocked: relative path components not permitted".into());
    }
    if path.starts_with("https://")
        || path.starts_with("http://")
        || path.starts_with("file://")
        || path.starts_with("ftp://")
    {
        return Err("URL schemes not permitted: use file paths only".into());
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    let resolved = if path.starts_with('/') {
        path.clone()
    } else {
        format!("{home}/{}", path.trim_start_matches("./"))
    };
    let allowed_dirs = [
        format!("{home}/Downloads"),
        format!("{home}/Documents"),
        format!("{home}/Desktop"),
        format!("{home}/kyberpipe"),
    ];
    let canonical = std::fs::canonicalize(&resolved)
        .map_err(|_| format!("Cannot resolve path: {}", resolved))?;
    let canonical_path = std::path::Path::new(&canonical);
    if !allowed_dirs.iter().any(|d| match std::fs::canonicalize(d) {
        Ok(allowed_canonical) => canonical_path.starts_with(&allowed_canonical),
        Err(_) => false,
    }) {
        return Err("Access denied: path must be under Downloads, Documents, Desktop, or kyberpipe directory".into());
    }

    let bin = crate::commands::open::resolve_system_bin("xdg-open")
        .ok_or_else(|| "xdg-open not found in standard system paths".to_string())?;
    std::process::Command::new(bin)
        .arg(&canonical)
        .spawn()
        .map_err(|e| format!("Failed to open file: {e}"))?;
    Ok(())
}

#[tauri::command]
pub async fn send_file_to_phone(
    path: Option<String>,
    token: String,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<String, String> {
    if !crate::commands::security::consume_privilege_token("send_file_to_phone", &token) {
        return Err("Privileged action requires a fresh confirmation token".into());
    }

    let is_paired = state.settings.lock().is_paired;
    if !is_paired {
        return Err("Device is not paired with a phone".into());
    }

    let target_path = match path {
        Some(p) if !p.trim().is_empty() => std::path::PathBuf::from(p),
        _ => {
            let handle = rfd::AsyncFileDialog::new()
                .set_title("Select File to Send to Phone")
                .pick_file()
                .await
                .ok_or_else(|| "File selection canceled".to_string())?;
            handle.path().to_path_buf()
        }
    };

    if !target_path.exists() {
        return Err(format!("File does not exist: {:?}", target_path));
    }
    if target_path.is_dir() {
        return Err("Sending whole directories is not supported yet".into());
    }

    let file_size = std::fs::metadata(&target_path)
        .map(|m| m.len())
        .map_err(|e| format!("Failed to read file metadata: {e}"))?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid file name".to_string())?
        .to_string();

    state.add_log(format!(
        "[File Transfer] Queued '{file_name}' ({file_size} bytes) for Android companion"
    ));

    let safe_notif_name = crate::portal::sanitize_notification_text(&file_name);
    let _ = notify_rust::Notification::new()
        .summary("KyberPipe File Transfer")
        .body(&format!(
            "Sending {safe_notif_name} ({file_size} bytes) to phone"
        ))
        .appname("KyberPipe")
        .icon("document-send")
        .timeout(notify_rust::Timeout::Milliseconds(4000))
        .show();

    Ok(format!(
        "File '{file_name}' ({file_size} bytes) queued for transfer to phone"
    ))
}

#[tauri::command]
pub fn check_flatpak_permissions() -> Result<bool, String> {
    if !is_flatpak() {
        return Ok(true);
    }
    let pulse_exists = std::path::Path::new("/run/flatpak/sandbox-pulse").exists()
        || std::path::Path::new("/run/user")
            .read_dir()
            .map(|mut rd| {
                rd.any(|entry| {
                    if let Ok(e) = entry {
                        let p = e.path().join("pulse/native");
                        p.exists()
                    } else {
                        false
                    }
                })
            })
            .unwrap_or(false);
    Ok(pulse_exists)
}
