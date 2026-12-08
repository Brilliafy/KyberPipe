use crate::state::AppState;
use serde::Serialize;
use tauri::State;

#[derive(Serialize)]
pub struct MeshNodeStatus {
    pub endpoint_id: String,
    pub relay_url: String,
    pub direct_addrs: Vec<String>,
    pub direct_p2p_enabled: bool,
    pub tor_shield_enabled: bool,
    pub tor_shield_active: bool,
    pub personal_relay_enabled: bool,
    pub custom_relay_url: String,
}

#[tauri::command]
pub fn get_mesh_node_status(state: State<'_, std::sync::Arc<AppState>>) -> MeshNodeStatus {
    let s = state.settings.lock().clone();
    let node = core_crypto::quic_app::get_server_mesh_node();
    MeshNodeStatus {
        endpoint_id: node
            .as_ref()
            .map(|n| n.endpoint_id_string())
            .unwrap_or_default(),
        relay_url: node
            .as_ref()
            .and_then(|n| n.relay_url_string())
            .unwrap_or_default(),
        direct_addrs: node
            .as_ref()
            .map(|n| {
                n.direct_addrs()
                    .into_iter()
                    .map(|a| a.to_string())
                    .collect()
            })
            .unwrap_or_default(),
        direct_p2p_enabled: s.direct_p2p_enabled,
        tor_shield_enabled: s.tor_shield_enabled,
        tor_shield_active: core_crypto::network::active_tor_proxy_url().is_some(),
        personal_relay_enabled: s.personal_relay_enabled,
        custom_relay_url: s.custom_relay_url,
    }
}

#[tauri::command]
pub fn get_connection_status(state: State<'_, std::sync::Arc<AppState>>) -> String {
    state.get_connection_status()
}

#[tauri::command]
pub fn get_connection_status_full(
    state: State<'_, std::sync::Arc<AppState>>,
) -> crate::state::ConnectionState {
    state.get_connection()
}

#[tauri::command]
pub fn set_connection_status_full(
    status: String,
    method: String,
    color: String,
    state: State<'_, std::sync::Arc<AppState>>,
) -> Result<(), String> {
    let is_paired = state.settings.lock().is_paired;
    if is_paired && status == "DISCONNECTED" {
        return Err(
            "Cannot disconnect an active pairing via set_connection_status_full — use delete_connection"
                .to_string(),
        );
    }
    if (status == "ACTIVE" || color == "green")
        && (!is_paired || !core_crypto::quic_bridge::is_quic_connected())
    {
        return Err(
            "Cannot report ACTIVE connection without an active paired QUIC link".to_string(),
        );
    }
    if !matches!(
        status.as_str(),
        "DISCONNECTED" | "DISCONNECTED (No paired device)" | "WAITING FOR COMPANION" | "ACTIVE"
    ) || !matches!(color.as_str(), "red" | "yellow" | "green")
    {
        return Err("Invalid connection status or color".to_string());
    }
    state.set_connection(status, method, color);
    Ok(())
}
