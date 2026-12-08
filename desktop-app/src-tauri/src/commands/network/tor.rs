//! Embedded `arti-client` Tor Metadata Shield control commands.
//!
//! Replaces the legacy `/usr/bin/tor` `.onion` hidden service spawner.
//! When enabled, outbound `iroh-relay` traffic routes through the in-process
//! Arti HTTP `CONNECT` proxy on loopback with `AddrFilter::relay_only()`.

use crate::state::AppState;
use serde::Serialize;
use std::sync::Arc;
use tauri::State;

#[derive(Serialize)]
pub struct TorShieldStatus {
    pub active: bool,
    pub proxy_url: Option<String>,
}

/// Read-only query for current Tor Metadata Shield status.
#[tauri::command]
pub fn get_tor_shield_status() -> TorShieldStatus {
    let url = core_crypto::network::active_tor_proxy_url().map(|u| u.to_string());
    TorShieldStatus {
        active: url.is_some(),
        proxy_url: url,
    }
}

/// Enable or disable the embedded Arti Tor Metadata Shield and rebind the mesh
/// server endpoint live (Tier 2: token-gated network anonymity transition).
#[tauri::command]
pub async fn set_tor_shield_enabled(
    enabled: bool,
    token: String,
    state: State<'_, Arc<AppState>>,
) -> Result<TorShieldStatus, String> {
    if !crate::commands::security::consume_privilege_token("set_tor_shield_enabled", &token) {
        return Err("Toggling Tor Metadata Shield requires a fresh confirmation token".into());
    }
    let cfg = {
        let mut s = state.settings.lock();
        s.tor_shield_enabled = enabled;
        core_crypto::network::MeshConfig {
            direct_p2p_enabled: s.direct_p2p_enabled,
            tor_shield_enabled: s.tor_shield_enabled,
            custom_relay_url: if s.custom_relay_url.trim().is_empty() {
                None
            } else {
                Some(s.custom_relay_url.trim().to_string())
            },
            personal_relay_enabled: s.personal_relay_enabled,
            sync_policy: core_crypto::network::MobileSyncPolicy::AlwaysOnLowLatency,
            arti_dirs: None,
            disable_relays_for_test: false,
        }
    };
    state.save_settings();

    if enabled {
        super::mdns::stop_mdns_internal(&state);
        let _ = core_crypto::network::ensure_tor_shield_started(None)
            .await
            .map_err(|e| format!("Tor Metadata Shield bootstrap failed: {e}"))?;
        state.add_log(
            "[Tor Shield] Embedded Arti bootstrapped; routing relay traffic via Tor".to_string(),
        );
    } else {
        core_crypto::network::stop_tor_shield().await;
        state.add_log("[Tor Shield] Disabled; direct QUIC / relay resumed".to_string());
    }

    core_crypto::quic_app::QuicAppManager::rebind_server_with_config(cfg)
        .await
        .map_err(|e| format!("Failed to rebind iroh mesh after Tor toggle: {e}"))?;

    Ok(get_tor_shield_status())
}
