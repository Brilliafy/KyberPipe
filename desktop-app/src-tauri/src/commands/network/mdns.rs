//! Hardened on-demand mDNS LAN discovery (`_kyberpipe._udp.local.`).
//!
//! Replaces the legacy `busctl` Avahi subprocess and unauthenticated UDP broadcast
//! beacons. When enabled on demand (e.g., while pairing QR modal is open), emits
//! a 5-minute rotating HMAC-SHA256 TXT token with zero PII or raw keys.

use crate::state::AppState;
use core_crypto::network::{DEFAULT_KYBERPIPE_PORT, MdnsDiscoveryHandle};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use tauri::State;

static ACTIVE_MDNS: OnceLock<Mutex<Option<MdnsDiscoveryHandle>>> = OnceLock::new();

#[tauri::command]
pub fn start_ondemand_mdns_discovery(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let (direct_p2p, tor_shield) = {
        let s = state.settings.lock();
        (s.direct_p2p_enabled, s.tor_shield_enabled)
    };
    if !direct_p2p || tor_shield {
        return Err(
            "mDNS LAN advertising is suppressed while Direct P2P is off or Tor Shield is enabled"
                .into(),
        );
    }

    let local_ip_str = core_crypto::system_net::get_system_local_ip();
    let local_ip: IpAddr = local_ip_str
        .parse()
        .map_err(|_| format!("Cannot parse local LAN IP '{local_ip_str}'"))?;

    // Key the rotating token with the current pairing nonce so only the holder
    // of the out-of-band QR payload can verify it (never fall back to a static
    // constant or public key).
    let nonce_hex = state.get_pending_pairing_nonce();
    if nonce_hex.is_empty() {
        return Err(
            "mDNS discovery requires an active pairing nonce — open the pairing QR first".into(),
        );
    }
    let token_key = hex::decode(&nonce_hex).map_err(|_| "Invalid pairing nonce hex".to_string())?;
    let bound_port = core_crypto::quic_app::get_server_mesh_node()
        .and_then(|n| n.direct_addrs().into_iter().next().map(|a| a.port()))
        .filter(|&p| p != 0)
        .unwrap_or(DEFAULT_KYBERPIPE_PORT);

    let handle = MdnsDiscoveryHandle::advertise(&token_key, local_ip, bound_port)
        .map_err(|e| e.to_string())?;

    let cell = ACTIVE_MDNS.get_or_init(|| Mutex::new(None));
    if let Some(prev) = cell
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replace(handle)
    {
        prev.shutdown();
    }
    state.add_log("[mDNS] Started on-demand rotating HMAC discovery beacon".to_string());
    Ok(format!("mDNS discovery active on {local_ip}:{bound_port}"))
}

/// Internal helper to shut down any active mDNS discovery beacon.
pub(crate) fn stop_mdns_internal(state: &AppState) {
    if let Some(cell) = ACTIVE_MDNS.get()
        && let Some(prev) = cell.lock().unwrap_or_else(|e| e.into_inner()).take()
    {
        prev.shutdown();
        state.add_log("[mDNS] Stopped on-demand discovery beacon".to_string());
    }
}

#[tauri::command]
pub fn stop_ondemand_mdns_discovery(state: State<'_, Arc<AppState>>) {
    stop_mdns_internal(&state);
}
