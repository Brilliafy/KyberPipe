//! Network command handlers for the Tauri desktop application.
//!
//! # Subsystems
//! This module combines several network subsystems that share the `AppState`
//! dependency but have independent security profiles:
//!
//! - **Connection & Mesh Status** (`get_connection_status`, `get_mesh_node_status`)
//! - **Firewall** (`check_firewall`, `request_firewall_open`)
//! - **mDNS** (`start_ondemand_mdns_discovery`, `stop_ondemand_mdns_discovery`)
//! - **Tor Metadata Shield** (`get_tor_shield_status`, `set_tor_shield_enabled`)

mod connection;
mod firewall;
mod mdns;
mod tor;

pub use connection::*;
pub use firewall::*;
pub use mdns::*;
pub use tor::*;
