//! Unified `iroh` key-addressed QUIC overlay mesh + Hybrid Noise E2E layer.
//!
//! Architecture (2 decoupled cryptographic layers):
//! 1. **Overlay Mesh & Transport (`iroh` 1.6 + `rustls` `aws-lc-rs`)**:
//!    - Every node owns a 32-byte Ed25519 `SecretKey` -> `EndpointId`.
//!    - Outer TLS 1.3 handshake uses `rustls::crypto::aws_lc_rs::default_provider()`
//!      with RFC 10024 hybrid post-quantum `X25519MLKEM768` + mutual `EndpointId` auth.
//!    - 4-stage path race:
//!      1) Instant encrypted relay connection (default relays or user-supplied relay URL)
//!      2) Encrypted P2P candidate exchange (`STREAM_CANDIDATES` / on-demand `mdns-sd`)
//!      3) QUIC `PATH_CHALLENGE` hole-punch & zero-drop Wi-Fi<->5G migration via Connection IDs
//!      4) Optional multi-hop Personal Home-Node Relay (`STREAM_RELAY_FORWARD`) where the
//!         intermediate node acts purely as a blind packet forwarder (`PC A -> Home PC -> Phone`).
//!    - Privacy modes:
//!      - `direct_p2p_enabled = false`: installs `AddrFilter::relay_only()` (never leaks host IPs).
//!      - `tor_shield_enabled = true`: routes HTTPS/WSS `iroh-relay` through the in-process
//!        `arti-client` HTTP `CONNECT` proxy + `AddrFilter::relay_only()`.
//! 2. **End-to-End (E2E) Session Layer (`NoiseE2eSession` `XXhfs`/`IKhfs` + Double Ratchet)**:
//!    - Inner streams encrypt payloads between origin and destination devices before entering
//!      multi-hop or third-party relay paths, enforcing the "max rule" for confidentiality
//!      and defense-in-depth mutual authentication (Kundu et al. / NoisePQC++).

use crate::error::KyberError;
use crate::network::tor_proxy;
use iroh::address_lookup::AddrFilter;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::dns::{BoxIter, DNS_TIMEOUT, DnsError, DnsResolver, Resolver, TxtRecordData};
use iroh::endpoint::{
    Connection, NetReportConfig, PortmapperConfig, QuicTransportConfig, RecvStream, SendStream,
    presets,
};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tracing::{info, warn};

/// KyberPipe `iroh` QUIC ALPN for v2 PQC hybrid + Noise E2E streams.
pub const KYBERPIPE_ALPN: &[u8] = b"kyberpipe/sync/2";

/// Stream framing types over an authenticated `iroh::endpoint::Connection`.
pub const STREAM_PAIRING: u8 = 0x01;
pub const STREAM_CLIPBOARD: u8 = 0x02;
pub const STREAM_MEDIA: u8 = 0x03;
pub const STREAM_POLL: u8 = 0x04;
pub const STREAM_UNPAIR: u8 = 0x05;
pub const STREAM_REKEY_ACK: u8 = 0x06;
pub const STREAM_SMS: u8 = 0x07;
pub const STREAM_FILE: u8 = 0x08;
/// Blind multi-hop forwarding envelope (`PC A -> Home PC -> Phone`).
pub const STREAM_RELAY_FORWARD: u8 = 0x09;
/// Encrypted LAN / reflexive IP candidate exchange for `PATH_CHALLENGE` upgrade.
pub const STREAM_CANDIDATES: u8 = 0x0A;
/// Authenticated destination-delivery envelope emitted by a Home-Node relay
/// (`Home PC -> Target`) preserving the origin `sender_endpoint_id`.
pub const STREAM_RELAY_DELIVER: u8 = 0x0B;

/// Hard cap per framed message (1 MiB, matching legacy pre-read DoS protection).
pub const MAX_MESH_FRAME_BYTES: usize = 1024 * 1024;

/// Mobile background sync / keepalive power policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MobileSyncPolicy {
    /// Wake via push hook + immediate relay 0-RTT/1-RTT resumption, suspend idle UDP socket.
    #[default]
    PushToWake,
    /// Maintain low-latency background QUIC keepalives (higher battery usage).
    AlwaysOnLowLatency,
}

/// Configuration for binding an [`IrohMeshNode`].
#[derive(Clone, Debug)]
pub struct MeshConfig {
    /// Enable Stage 2/3 direct LAN/UDP hole-punched P2P acceleration.
    /// When `false`, `AddrFilter::relay_only()` hides all local/public IPs.
    pub direct_p2p_enabled: bool,
    /// Route outbound relay connections through the embedded `arti-client` Tor proxy.
    /// Automatically enforces `AddrFilter::relay_only()` to prevent IP leaks.
    pub tor_shield_enabled: bool,
    /// Optional custom/self-hosted `iroh-relay` HTTPS URL (overrides public default relays).
    pub custom_relay_url: Option<String>,
    /// Allow this node (typically a Home PC) to act as a blind `STREAM_RELAY_FORWARD`
    /// multi-hop forwarder for already-paired mesh peers.
    pub personal_relay_enabled: bool,
    /// Keepalive / idle-timeout policy (Push-to-Wake battery saver vs Always-On).
    pub sync_policy: MobileSyncPolicy,
    /// Optional explicit Arti state/cache directories (required on Android).
    pub arti_dirs: Option<(PathBuf, PathBuf)>,
    /// Optional explicit relay mode override (used by offline unit tests).
    pub disable_relays_for_test: bool,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            direct_p2p_enabled: true,
            tor_shield_enabled: false,
            custom_relay_url: None,
            personal_relay_enabled: false,
            sync_policy: MobileSyncPolicy::PushToWake,
            arti_dirs: None,
            disable_relays_for_test: false,
        }
    }
}

/// Live path telemetry reported by `iroh`'s QUIC multipath state machine.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MeshPathInfo {
    pub remote_endpoint_id: String,
    pub is_direct_ip: bool,
    pub is_relay: bool,
    pub path_description: String,
    pub rtt_ms: f64,
    pub remote_addrs: Vec<String>,
}

/// Encrypted multi-hop forwarding envelope (`STREAM_RELAY_FORWARD`).
///
/// Intermediate hops (Home PC) only read `target_endpoint_id` to look up the
/// destination connection; `e2e_payload_b64` holds Noise `XXhfs`/`IKhfs` + Double
/// Ratchet ciphertext whose keys exist strictly on origin and destination devices.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RelayForwardEnvelope {
    pub target_endpoint_id: String,
    pub sender_endpoint_id: String,
    pub inner_stream_type: u8,
    pub e2e_payload_hex: String,
}

/// Encrypted peer address-candidate announcement (`STREAM_CANDIDATES`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CandidateExchangePayload {
    pub endpoint_id: String,
    pub relay_url: Option<String>,
    pub direct_addrs: Vec<String>,
}

/// Validate an optional custom `iroh-relay` HTTPS URL (rejecting plaintext HTTP,
/// embedded credentials, loopback/private/link-local targets, or malformed hosts).
pub fn validate_relay_url(raw: &str) -> Result<String, KyberError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| KyberError::NetworkError(format!("Invalid relay URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(KyberError::NetworkError(
            "Custom relay URL must use HTTPS".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(KyberError::NetworkError(
            "Relay URL cannot contain embedded credentials".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| KyberError::NetworkError("Relay URL missing host".into()))?;
    let host_unbracketed = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let lower = host_unbracketed.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "onion"
        || lower.ends_with(".onion")
        || tor_proxy::is_noncanonical_ipv4(&lower)
    {
        return Err(KyberError::NetworkError(
            "Custom relay host cannot be local or non-canonical".into(),
        ));
    }
    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>()
        && tor_proxy::is_disallowed_ip(ip)
    {
        return Err(KyberError::NetworkError(
            "Custom relay IP cannot be private, loopback, or link-local".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Verify that a validated HTTPS relay URL does not resolve via DNS to a
/// private, loopback, link-local, or otherwise disallowed IP address.
/// Only invoke when Tor Metadata Shield is OFF (when Tor Shield is ON, DNS
/// must remain inside Arti to avoid ISP DNS metadata leaks).
pub async fn verify_relay_dns_public(raw: &str) -> Result<(), KyberError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| KyberError::NetworkError(format!("Invalid relay URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| KyberError::NetworkError("Relay URL missing host".into()))?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| KyberError::NetworkError(format!("Relay DNS lookup failed: {e}")))?;
    let mut saw_addr = false;
    for addr in addrs {
        saw_addr = true;
        if tor_proxy::is_disallowed_ip(addr.ip()) {
            return Err(KyberError::NetworkError(format!(
                "Refusing relay URL resolving to disallowed IP {}",
                addr.ip()
            )));
        }
    }
    if !saw_addr {
        return Err(KyberError::NetworkError(
            "Relay hostname resolved to no addresses".into(),
        ));
    }
    Ok(())
}

pub(crate) fn is_allowed_direct_candidate(
    sock: &SocketAddr,
    allow_loopback_for_test: bool,
) -> bool {
    if sock.port() == 0 {
        return false;
    }
    match sock.ip() {
        std::net::IpAddr::V4(v4) => {
            if v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
            {
                return false;
            }
            if v4.is_loopback() && !allow_loopback_for_test {
                return false;
            }
            true
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return allow_loopback_for_test;
            }
            // Reject link-local fe80::/10, NAT64 64:ff9b::/96, 6to4 2002::/16,
            // Teredo 2001:0000::/32, Documentation 2001:0db8::/32,
            // Benchmarking 2001:0002::/48, Discard 0100::/64, unspecified, multicast
            if v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] == 0x0064 && v6.segments()[1] == 0xff9b)
                || v6.segments()[0] == 0x2002
                || (v6.segments()[0] == 0x2001
                    && (v6.segments()[1] == 0x0000
                        || v6.segments()[1] == 0x0DB8
                        || v6.segments()[1] == 0x0002))
                || (v6.segments()[0] == 0x0100 && v6.segments()[1] == 0)
            {
                return false;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_allowed_direct_candidate(
                    &SocketAddr::new(std::net::IpAddr::V4(v4), sock.port()),
                    allow_loopback_for_test,
                );
            }
            if v6.segments()[..6] == [0, 0, 0, 0, 0, 0] {
                let v4 = std::net::Ipv4Addr::new(
                    (v6.segments()[6] >> 8) as u8,
                    (v6.segments()[6] & 0xFF) as u8,
                    (v6.segments()[7] >> 8) as u8,
                    (v6.segments()[7] & 0xFF) as u8,
                );
                return is_allowed_direct_candidate(
                    &SocketAddr::new(std::net::IpAddr::V4(v4), sock.port()),
                    allow_loopback_for_test,
                );
            }
            true
        }
    }
}

/// Owned handle to a bound `iroh` mesh node.
pub struct IrohMeshNode {
    endpoint: Endpoint,
    lookup: MemoryLookup,
    config: MeshConfig,
}

/// Fail-closed DNS resolver used when Tor Metadata Shield is active.
/// Blocks any clearnet DNS queries; Arti HTTP CONNECT resolves peer/relay hosts over Tor.
#[derive(Debug, Clone, Default)]
struct FailClosedTorDnsResolver;

impl Resolver for FailClosedTorDnsResolver {
    fn lookup_ipv4(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<Ipv4Addr>, DnsError>> + Send>> {
        Box::pin(async move {
            warn!("[iroh] Blocked clearnet IPv4 DNS lookup for '{host}' under Tor Shield");
            Ok(Box::new(std::iter::empty()) as BoxIter<Ipv4Addr>)
        })
    }

    fn lookup_ipv6(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<Ipv6Addr>, DnsError>> + Send>> {
        Box::pin(async move {
            warn!("[iroh] Blocked clearnet IPv6 DNS lookup for '{host}' under Tor Shield");
            Ok(Box::new(std::iter::empty()) as BoxIter<Ipv6Addr>)
        })
    }

    fn lookup_txt(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<TxtRecordData>, DnsError>> + Send>> {
        Box::pin(async move {
            warn!("[iroh] Blocked clearnet TXT DNS lookup for '{host}' under Tor Shield");
            Ok(Box::new(std::iter::empty()) as BoxIter<TxtRecordData>)
        })
    }

    fn clear_cache(&self) {}

    fn reset(&self) -> Box<dyn Resolver> {
        Box::new(Self)
    }
}

/// DNS resolver wrapper that filters out loopback, private, link-local, CGNAT,
/// and transition addresses at dial time to prevent DNS rebinding TOCTOU.
#[derive(Debug, Clone)]
struct PublicOnlyDnsResolver {
    inner: Arc<DnsResolver>,
}

impl PublicOnlyDnsResolver {
    fn new() -> Self {
        Self {
            inner: Arc::new(DnsResolver::new()),
        }
    }

    fn filter_v4_iter(addrs: impl Iterator<Item = IpAddr>) -> Vec<Ipv4Addr> {
        addrs
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) if !tor_proxy::is_disallowed_ip(IpAddr::V4(v4)) => Some(v4),
                IpAddr::V4(v4) => {
                    warn!("[iroh] Filtered disallowed IPv4 DNS answer: {v4}");
                    None
                }
                IpAddr::V6(_) => None,
            })
            .collect()
    }

    fn filter_v6_iter(addrs: impl Iterator<Item = IpAddr>) -> Vec<Ipv6Addr> {
        addrs
            .filter_map(|ip| match ip {
                IpAddr::V6(v6) if !tor_proxy::is_disallowed_ip(IpAddr::V6(v6)) => Some(v6),
                IpAddr::V6(v6) => {
                    warn!("[iroh] Filtered disallowed IPv6 DNS answer: {v6}");
                    None
                }
                IpAddr::V4(_) => None,
            })
            .collect()
    }
}

impl Resolver for PublicOnlyDnsResolver {
    fn lookup_ipv4(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<Ipv4Addr>, DnsError>> + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let addrs = inner.lookup_ipv4(host, DNS_TIMEOUT).await?;
            let public_v4 = Self::filter_v4_iter(addrs);
            Ok(Box::new(public_v4.into_iter()) as BoxIter<Ipv4Addr>)
        })
    }

    fn lookup_ipv6(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<Ipv6Addr>, DnsError>> + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let addrs = inner.lookup_ipv6(host, DNS_TIMEOUT).await?;
            let public_v6 = Self::filter_v6_iter(addrs);
            Ok(Box::new(public_v6.into_iter()) as BoxIter<Ipv6Addr>)
        })
    }

    fn lookup_txt(
        &self,
        host: String,
    ) -> Pin<Box<dyn Future<Output = Result<BoxIter<TxtRecordData>, DnsError>> + Send>> {
        let inner = self.inner.clone();
        Box::pin(async move {
            let txt = inner.lookup_txt(host, DNS_TIMEOUT).await?;
            let collected: Vec<TxtRecordData> = txt.collect();
            Ok(Box::new(collected.into_iter()) as BoxIter<TxtRecordData>)
        })
    }

    fn clear_cache(&self) {
        self.inner.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        self.inner.reset();
        Box::new(self.clone())
    }
}

impl IrohMeshNode {
    /// Bind a new `iroh::Endpoint` using `rustls::crypto::aws_lc_rs::default_provider()`.
    pub async fn bind(
        config: MeshConfig,
        secret_key_bytes: Option<[u8; 32]>,
    ) -> Result<Self, KyberError> {
        let secret_key = match secret_key_bytes {
            Some(bytes) => SecretKey::from(bytes),
            None => SecretKey::generate(),
        };
        let lookup = MemoryLookup::new();

        let relay_mode = if config.disable_relays_for_test {
            RelayMode::Disabled
        } else if let Some(custom) = config
            .custom_relay_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let validated = validate_relay_url(custom)?;
            if !config.tor_shield_enabled {
                verify_relay_dns_public(&validated).await?;
            }
            let url = RelayUrl::from_str(&validated).map_err(|e| {
                KyberError::NetworkError(format!("Invalid custom iroh relay URL '{custom}': {e}"))
            })?;
            RelayMode::Custom(RelayMap::from(url))
        } else {
            RelayMode::Default
        };

        let mut transport_builder = QuicTransportConfig::builder();
        match config.sync_policy {
            MobileSyncPolicy::PushToWake => {
                transport_builder = transport_builder
                    .keep_alive_interval(Duration::from_secs(25))
                    .default_path_keep_alive_interval(Duration::from_secs(25))
                    .default_path_max_idle_timeout(Duration::from_secs(45));
            }
            MobileSyncPolicy::AlwaysOnLowLatency => {
                transport_builder = transport_builder
                    .keep_alive_interval(Duration::from_secs(4))
                    .default_path_keep_alive_interval(Duration::from_secs(4))
                    .default_path_max_idle_timeout(Duration::from_secs(20));
            }
        }
        let transport_cfg = transport_builder.build();

        let mut builder = Endpoint::builder(presets::Minimal)
            .crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .secret_key(secret_key)
            .alpns(vec![KYBERPIPE_ALPN.to_vec()])
            .relay_mode(relay_mode)
            .transport_config(transport_cfg)
            .address_lookup(lookup.clone());

        if config.tor_shield_enabled {
            let proxy_url = tor_proxy::ensure_tor_shield_started(config.arti_dirs.clone()).await?;
            builder = builder
                .clear_ip_transports()
                .portmapper_config(PortmapperConfig::Disabled)
                .net_report_config(NetReportConfig::minimal())
                .dns_resolver(DnsResolver::custom(FailClosedTorDnsResolver))
                .proxy_url(proxy_url)
                .addr_filter(AddrFilter::relay_only());
            info!(
                "[iroh] Tor Metadata Shield enabled (Arti HTTP CONNECT + relay-only + zero IP sockets + fail-closed DNS)"
            );
        } else if !config.direct_p2p_enabled {
            builder = builder
                .clear_ip_transports()
                .portmapper_config(PortmapperConfig::Disabled)
                .net_report_config(NetReportConfig::minimal())
                .dns_resolver(DnsResolver::custom(PublicOnlyDnsResolver::new()))
                .addr_filter(AddrFilter::relay_only());
            info!(
                "[iroh] Direct P2P Acceleration disabled (relay-only + zero IP sockets + public-only DNS)"
            );
        } else {
            builder = builder.dns_resolver(DnsResolver::custom(PublicOnlyDnsResolver::new()));
        }

        let endpoint = builder
            .bind()
            .await
            .map_err(|e| KyberError::NetworkError(format!("iroh Endpoint bind failed: {e}")))?;

        Ok(Self {
            endpoint,
            lookup,
            config,
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    #[must_use]
    pub fn config(&self) -> &MeshConfig {
        &self.config
    }

    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.id()
    }

    #[must_use]
    pub fn endpoint_id_string(&self) -> String {
        self.endpoint.id().to_string()
    }

    #[must_use]
    pub fn endpoint_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    #[must_use]
    pub fn relay_url_string(&self) -> Option<String> {
        self.endpoint
            .addr()
            .relay_urls()
            .next()
            .map(ToString::to_string)
    }

    #[must_use]
    pub fn direct_addrs(&self) -> Vec<SocketAddr> {
        if self.config.tor_shield_enabled || !self.config.direct_p2p_enabled {
            return Vec::new();
        }
        let mut addrs: Vec<SocketAddr> = self.endpoint.addr().ip_addrs().copied().collect();
        if addrs.is_empty() {
            // Fall back to locally bound sockets (mapping unspecified 0.0.0.0/:: to loopback)
            // when relay/netwatch discovery is disabled or still initializing.
            for sock in self.endpoint.bound_sockets() {
                let mapped = match sock {
                    SocketAddr::V4(v4) if v4.ip().is_unspecified() => SocketAddr::new(
                        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                        v4.port(),
                    ),
                    SocketAddr::V6(v6) if v6.ip().is_unspecified() => SocketAddr::new(
                        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                        v6.port(),
                    ),
                    other => other,
                };
                if !addrs.contains(&mapped) {
                    addrs.push(mapped);
                }
            }
        }
        addrs
    }

    /// Wait briefly until our home relay URL is learned (up to `timeout`).
    pub async fn wait_online(&self, timeout: Duration) {
        if self.config.disable_relays_for_test {
            return;
        }
        let _ = tokio::time::timeout(timeout, self.endpoint.online()).await;
    }

    /// Register or update a peer's `EndpointAddr` hints in [`MemoryLookup`].
    ///
    /// If Tor Metadata Shield or Relay-Only mode is active, direct IP candidates
    /// are stripped before insertion so we never attempt direct UDP hole-punching
    /// that would expose our IP address.
    pub fn register_peer_hints(
        &self,
        endpoint_id_str: &str,
        relay_url: Option<&str>,
        direct_addrs: &[SocketAddr],
    ) -> Result<EndpointId, KyberError> {
        let id = EndpointId::from_str(endpoint_id_str.trim()).map_err(|e| {
            KyberError::NetworkError(format!("Invalid iroh EndpointId '{endpoint_id_str}': {e}"))
        })?;
        let mut addrs = BTreeSet::new();
        if let Some(r_str) = relay_url.map(str::trim).filter(|s| !s.is_empty()) {
            let validated = validate_relay_url(r_str)?;
            let url = RelayUrl::from_str(&validated).map_err(|e| {
                KyberError::NetworkError(format!("Invalid peer relay URL '{r_str}': {e}"))
            })?;
            addrs.insert(TransportAddr::Relay(url));
        }
        if self.config.direct_p2p_enabled && !self.config.tor_shield_enabled {
            for sock in direct_addrs {
                if is_allowed_direct_candidate(sock, self.config.disable_relays_for_test) {
                    addrs.insert(TransportAddr::Ip(*sock));
                }
            }
        }
        self.lookup.add_endpoint_info(EndpointAddr { id, addrs });
        Ok(id)
    }

    /// Connect to a peer by [`EndpointId`], racing relay + direct UDP hole-punch
    /// candidates automatically inside `iroh`.
    pub async fn connect_peer(&self, endpoint_id_str: &str) -> Result<Connection, KyberError> {
        let id = EndpointId::from_str(endpoint_id_str.trim()).map_err(|e| {
            KyberError::NetworkError(format!("Invalid peer EndpointId '{endpoint_id_str}': {e}"))
        })?;
        self.endpoint
            .connect(id, KYBERPIPE_ALPN)
            .await
            .map_err(|e| KyberError::NetworkError(format!("iroh connect to {id} failed: {e}")))
    }

    /// Inspect live path telemetry (selected path: Direct IP vs Relay + RTT).
    #[must_use]
    pub fn inspect_connection_path(conn: &Connection) -> MeshPathInfo {
        let paths = conn.paths();
        let mut is_direct_ip = false;
        let mut is_relay = false;
        let mut rtt_ms = 0.0;
        let mut remote_addrs = Vec::new();
        let mut selected_desc = "Connecting...".to_string();

        for p in paths.iter() {
            let addr_str = format!("{:?}", p.remote_addr());
            remote_addrs.push(addr_str);
            if p.is_selected() {
                rtt_ms = p.rtt().as_secs_f64() * 1000.0;
                if p.is_ip() {
                    is_direct_ip = true;
                    selected_desc = "Direct QUIC (P2P Hole-Punched / LAN)".to_string();
                } else if p.is_relay() {
                    is_relay = true;
                    selected_desc = "Encrypted iroh-relay (NAT/Firewall Traversal)".to_string();
                }
            }
        }

        MeshPathInfo {
            remote_endpoint_id: conn.remote_id().to_string(),
            is_direct_ip,
            is_relay,
            path_description: selected_desc,
            rtt_ms,
            remote_addrs,
        }
    }

    /// Gracefully close the endpoint.
    pub async fn close(self) {
        self.endpoint.close().await;
    }
}

/// Write a single framed payload (`[stream_type: u8, len: u32_be] || body`) onto an `iroh` stream.
pub async fn send_mesh_frame(
    send: &mut SendStream,
    stream_type: u8,
    body: &[u8],
) -> Result<(), KyberError> {
    let len_u32 = u32::try_from(body.len()).map_err(|_| {
        KyberError::NetworkError(format!(
            "Mesh frame too large ({} bytes > {MAX_MESH_FRAME_BYTES} max)",
            body.len()
        ))
    })?;
    if body.len() > MAX_MESH_FRAME_BYTES {
        return Err(KyberError::NetworkError(format!(
            "Mesh frame too large ({} bytes > {MAX_MESH_FRAME_BYTES} max)",
            body.len()
        )));
    }
    let mut header = [0u8; 5];
    header[0] = stream_type;
    header[1..5].copy_from_slice(&len_u32.to_be_bytes());
    send.write_all(&header)
        .await
        .map_err(|e| KyberError::NetworkError(format!("Mesh header write failed: {e}")))?;
    if !body.is_empty() {
        send.write_all(body)
            .await
            .map_err(|e| KyberError::NetworkError(format!("Mesh body write failed: {e}")))?;
    }
    Ok(())
}

/// Read ONLY the 5-byte frame header before allocating body buffer (DoS guard).
pub async fn recv_mesh_header(recv: &mut RecvStream) -> Result<(u8, usize), KyberError> {
    let mut header = [0u8; 5];
    recv.read_exact(&mut header)
        .await
        .map_err(|e| KyberError::NetworkError(format!("Mesh header read failed: {e}")))?;
    let stream_type = header[0];
    let body_len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if body_len > MAX_MESH_FRAME_BYTES {
        return Err(KyberError::NetworkError(format!(
            "Mesh frame length {body_len} exceeds cap {MAX_MESH_FRAME_BYTES}"
        )));
    }
    Ok((stream_type, body_len))
}

/// Read the bounded frame body incrementally after header authorization.
pub async fn recv_mesh_body(recv: &mut RecvStream, body_len: usize) -> Result<Vec<u8>, KyberError> {
    if body_len > MAX_MESH_FRAME_BYTES {
        return Err(KyberError::NetworkError(format!(
            "Mesh frame length {body_len} exceeds cap {MAX_MESH_FRAME_BYTES}"
        )));
    }
    if body_len == 0 {
        return Ok(Vec::new());
    }
    let mut body = Vec::with_capacity(body_len.min(8192));
    let mut limited = recv.take(body_len as u64);
    limited
        .read_to_end(&mut body)
        .await
        .map_err(|e| KyberError::NetworkError(format!("Mesh body read failed: {e}")))?;
    if body.len() != body_len {
        return Err(KyberError::NetworkError(format!(
            "Mesh body truncated: expected {body_len} bytes, got {}",
            body.len()
        )));
    }
    Ok(body)
}

/// Only E2E-encrypted data streams may be forwarded via `STREAM_RELAY_FORWARD`.
/// Control streams (`STREAM_PAIRING`, `STREAM_UNPAIR`, `STREAM_CANDIDATES`,
/// `STREAM_RELAY_FORWARD`) are strictly disallowed so a relay peer cannot
/// spoof control actions under the intermediate Home PC's `EndpointId`.
#[must_use]
pub fn is_allowed_relay_inner_stream(stream_type: u8) -> bool {
    matches!(
        stream_type,
        STREAM_CLIPBOARD | STREAM_MEDIA | STREAM_POLL | STREAM_SMS | STREAM_FILE
    )
}

/// Blind multi-hop forwarding helper (`PC A -> Home PC Relay -> Phone`).
///
/// Validates that the connection targets the destination peer and forwards the
/// opaque `e2e_payload_hex` envelope on `inner_stream_type` without inspecting or
/// holding E2E keys.
pub async fn forward_blind_envelope(
    mesh: &IrohMeshNode,
    envelope: &RelayForwardEnvelope,
) -> Result<Vec<u8>, KyberError> {
    if !mesh.config().personal_relay_enabled {
        warn!(
            "[Relay Forward] Refused blind forward to {} — personal relay disabled",
            envelope.target_endpoint_id
        );
        return Err(KyberError::NetworkError(
            "Personal home-node relay forwarding is disabled on this node".into(),
        ));
    }
    if !is_allowed_relay_inner_stream(envelope.inner_stream_type) {
        warn!(
            "[Relay Forward] Refused non-E2E control inner_stream_type=0x{:02x}",
            envelope.inner_stream_type
        );
        return Err(KyberError::NetworkError(
            "Stream type is not permitted for blind relay forwarding".into(),
        ));
    }
    if envelope.target_endpoint_id.trim() == mesh.endpoint_id_string() {
        return Err(KyberError::NetworkError(
            "Refusing self-targeted relay forward loop".into(),
        ));
    }
    let payload_bytes = hex::decode(&envelope.e2e_payload_hex)
        .map_err(|_| KyberError::NetworkError("Invalid hex in RelayForwardEnvelope".into()))?;
    if payload_bytes.len() > MAX_MESH_FRAME_BYTES {
        return Err(KyberError::NetworkError(
            "Forwarded E2E payload exceeds size cap".into(),
        ));
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        let conn = mesh.connect_peer(&envelope.target_endpoint_id).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| KyberError::NetworkError(format!("Forward stream open failed: {e}")))?;
        send_mesh_frame(&mut send, envelope.inner_stream_type, &payload_bytes).await?;
        send.finish()
            .map_err(|e| KyberError::NetworkError(format!("Forward stream finish failed: {e}")))?;

        let (_resp_type, resp_len) = recv_mesh_header(&mut recv).await?;
        recv_mesh_body(&mut recv, resp_len).await
    })
    .await
    .map_err(|_| KyberError::NetworkError("Relay forward timed out after 10s".into()))?
}

/// Forward a `RelayForwardEnvelope` to `target_endpoint_id` while preserving the
/// origin `sender_endpoint_id` inside `STREAM_RELAY_FORWARD` so the destination
/// attributes the E2E payload to the true origin peer rather than the relay hop.
pub async fn forward_attributed_envelope(
    mesh: &IrohMeshNode,
    envelope: &RelayForwardEnvelope,
) -> Result<Vec<u8>, KyberError> {
    if !mesh.config().personal_relay_enabled {
        warn!(
            "[Relay Forward] Refused attributed forward to {} — personal relay disabled",
            envelope.target_endpoint_id
        );
        return Err(KyberError::NetworkError(
            "Personal home-node relay forwarding is disabled on this node".into(),
        ));
    }
    if !is_allowed_relay_inner_stream(envelope.inner_stream_type) {
        return Err(KyberError::NetworkError(
            "Stream type is not permitted for blind relay forwarding".into(),
        ));
    }
    if envelope.target_endpoint_id.trim() == mesh.endpoint_id_string() {
        return Err(KyberError::NetworkError(
            "Refusing self-targeted relay forward loop".into(),
        ));
    }
    if EndpointId::from_str(envelope.sender_endpoint_id.trim()).is_err() {
        return Err(KyberError::NetworkError(
            "Invalid sender_endpoint_id in RelayForwardEnvelope".into(),
        ));
    }
    let payload_bytes = hex::decode(&envelope.e2e_payload_hex)
        .map_err(|_| KyberError::NetworkError("Invalid hex in RelayForwardEnvelope".into()))?;
    if payload_bytes.len() > MAX_MESH_FRAME_BYTES {
        return Err(KyberError::NetworkError(
            "Forwarded E2E payload exceeds size cap".into(),
        ));
    }
    let encoded =
        serde_json::to_vec(envelope).map_err(|e| KyberError::SerializationError(e.to_string()))?;
    if encoded.len() > MAX_MESH_FRAME_BYTES {
        return Err(KyberError::NetworkError(
            "RelayForwardEnvelope exceeds frame size cap".into(),
        ));
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        let conn = mesh.connect_peer(&envelope.target_endpoint_id).await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| KyberError::NetworkError(format!("Forward stream open failed: {e}")))?;
        send_mesh_frame(&mut send, STREAM_RELAY_DELIVER, &encoded).await?;
        send.finish()
            .map_err(|e| KyberError::NetworkError(format!("Forward stream finish failed: {e}")))?;

        let (_resp_type, resp_len) = recv_mesh_header(&mut recv).await?;
        recv_mesh_body(&mut recv, resp_len).await
    })
    .await
    .map_err(|_| KyberError::NetworkError("Relay forward timed out after 10s".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_hybrid_keypair, noise::NoiseE2eSession};

    #[tokio::test]
    async fn two_node_iroh_mesh_with_hybrid_noise_and_blind_multihop_relay() {
        let cfg_pc_a = MeshConfig {
            disable_relays_for_test: true,
            ..Default::default()
        };
        let cfg_home_pc = MeshConfig {
            disable_relays_for_test: true,
            personal_relay_enabled: true,
            ..Default::default()
        };
        let cfg_phone = MeshConfig {
            disable_relays_for_test: true,
            ..Default::default()
        };

        let node_a = Arc::new(
            IrohMeshNode::bind(cfg_pc_a, None)
                .await
                .expect("bind node A"),
        );
        let node_home = Arc::new(
            IrohMeshNode::bind(cfg_home_pc, None)
                .await
                .expect("bind home relay"),
        );
        let node_phone = Arc::new(
            IrohMeshNode::bind(cfg_phone, None)
                .await
                .expect("bind phone"),
        );

        // Register addresses in MemoryLookup (simulates QR pairing + Stage 2 candidate exchange).
        let phone_addrs = node_phone.direct_addrs();
        let home_addrs = node_home.direct_addrs();
        node_a
            .register_peer_hints(&node_home.endpoint_id_string(), None, &home_addrs)
            .unwrap();
        node_home
            .register_peer_hints(&node_phone.endpoint_id_string(), None, &phone_addrs)
            .unwrap();

        let kp_a = generate_hybrid_keypair();
        let kp_phone = generate_hybrid_keypair();
        let prologue = b"kyberpipe-multihop-test";

        // Spawn phone responder waiting on iroh endpoint + Hybrid Noise XXhfs E2E handshake.
        let phone_clone = node_phone.clone();
        let phone_sk = kp_phone.x25519_sk;
        let phone_task = tokio::spawn(async move {
            let noise_phone = Arc::new(tokio::sync::Mutex::new(
                NoiseE2eSession::new_xxhfs(false, &phone_sk, prologue, None).unwrap(),
            ));
            let mut processed = 0usize;
            while processed < 3 {
                let incoming = phone_clone
                    .endpoint()
                    .accept()
                    .await
                    .expect("phone incoming");
                let conn = incoming.await.expect("phone tls accept");
                while processed < 3 {
                    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                        break;
                    };
                    let (stype, len) = recv_mesh_header(&mut recv).await.unwrap();
                    assert_eq!(stype, STREAM_CLIPBOARD);
                    let frame_body = recv_mesh_body(&mut recv, len).await.unwrap();
                    let ct_reply = {
                        let mut guard = noise_phone.lock().await;
                        let pt = guard.read_message(&frame_body).unwrap();
                        let reply = if pt.is_empty() {
                            b"".to_vec()
                        } else {
                            format!("ack:{}", String::from_utf8_lossy(&pt)).into_bytes()
                        };
                        guard.write_message(&reply).unwrap()
                    };
                    send_mesh_frame(&mut send, STREAM_CLIPBOARD, &ct_reply)
                        .await
                        .unwrap();
                    send.finish().unwrap();
                    // Allow peer to finish reading before connection drop.
                    let _ = send.stopped().await;
                    processed += 1;
                }
            }
        });

        // Spawn Home PC blind relay forwarder (`PC A -> Home PC -> Phone`).
        let home_clone = node_home.clone();
        let home_task = tokio::spawn(async move {
            let incoming = home_clone.endpoint().accept().await.expect("home incoming");
            let conn = incoming.await.expect("home tls accept");
            for _ in 0..3 {
                let (mut send, mut recv) = conn.accept_bi().await.expect("home accept bi");
                let (stype, len) = recv_mesh_header(&mut recv).await.unwrap();
                assert_eq!(stype, STREAM_RELAY_FORWARD);
                let body = recv_mesh_body(&mut recv, len).await.unwrap();
                let env: RelayForwardEnvelope = serde_json::from_slice(&body).unwrap();
                // Home PC forwards blindly without any Noise or Ratchet keys!
                let resp = forward_blind_envelope(&home_clone, &env).await.unwrap();
                send_mesh_frame(&mut send, STREAM_RELAY_FORWARD, &resp)
                    .await
                    .unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            }
        });

        let mut noise_a =
            NoiseE2eSession::new_xxhfs(true, &kp_a.x25519_sk, prologue, None).unwrap();
        let conn_a_to_home = node_a
            .connect_peer(&node_home.endpoint_id_string())
            .await
            .expect("connect A -> Home");

        let send_via_home = |msg: &[u8]| {
            let conn = conn_a_to_home.clone();
            let target = node_phone.endpoint_id_string();
            let sender = node_a.endpoint_id_string();
            let payload = msg.to_vec();
            async move {
                let env = RelayForwardEnvelope {
                    target_endpoint_id: target,
                    sender_endpoint_id: sender,
                    inner_stream_type: STREAM_CLIPBOARD,
                    e2e_payload_hex: hex::encode(&payload),
                };
                let (mut s, mut r) = conn.open_bi().await.unwrap();
                send_mesh_frame(
                    &mut s,
                    STREAM_RELAY_FORWARD,
                    &serde_json::to_vec(&env).unwrap(),
                )
                .await
                .unwrap();
                s.finish().unwrap();
                let (_, len) = recv_mesh_header(&mut r).await.unwrap();
                recv_mesh_body(&mut r, len).await.unwrap()
            }
        };

        // Round 1 (XXhfs msg 1 -> msg 2)
        let m1 = noise_a.write_message(b"").unwrap();
        let m2 = send_via_home(&m1).await;
        assert!(noise_a.read_message(&m2).unwrap().is_empty());

        // Round 2 (XXhfs msg 3 carries E2E encrypted clipboard; Phone replies E2E transport)
        let m3 = noise_a.write_message(b"secret-clip-over-multihop").unwrap();
        let transport_reply = send_via_home(&m3).await;
        assert!(noise_a.is_transport());
        let plain_reply = noise_a.read_message(&transport_reply).unwrap();
        assert_eq!(plain_reply, b"ack:secret-clip-over-multihop");

        // Round 3 (E2E transport message -> transport reply)
        let ct = noise_a.write_message(b"ping-2").unwrap();
        let rt = send_via_home(&ct).await;
        assert_eq!(noise_a.read_message(&rt).unwrap(), b"ack:ping-2");

        let info = IrohMeshNode::inspect_connection_path(&conn_a_to_home);
        assert!(info.is_direct_ip);

        home_task.await.unwrap();
        phone_task.await.unwrap();
        Arc::try_unwrap(node_a).ok().unwrap().close().await;
        Arc::try_unwrap(node_home).ok().unwrap().close().await;
        Arc::try_unwrap(node_phone).ok().unwrap().close().await;
    }

    #[tokio::test]
    async fn relay_only_and_tor_shield_strip_direct_ips() {
        // Fail-closed: with IP transports cleared and relays disabled, bind must fail
        // rather than silently opening host UDP/IP sockets.
        let no_relay_cfg = MeshConfig {
            direct_p2p_enabled: false,
            disable_relays_for_test: true,
            ..Default::default()
        };
        assert!(
            IrohMeshNode::bind(no_relay_cfg, None).await.is_err(),
            "relay-only mode must refuse to bind when no relay transport exists"
        );

        // With a relay transport configured and IP transports cleared (exact same
        // builder hardening used by relay-only & Tor Shield modes), zero local
        // UDP/IP sockets are bound.
        let dummy_relay = RelayUrl::from_str("https://127.0.0.1:1").unwrap();
        let ep = Endpoint::builder(presets::Minimal)
            .crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .clear_ip_transports()
            .portmapper_config(PortmapperConfig::Disabled)
            .net_report_config(NetReportConfig::minimal())
            .relay_mode(RelayMode::Custom(RelayMap::from(dummy_relay)))
            .addr_filter(AddrFilter::relay_only())
            .bind()
            .await
            .expect("relay-only endpoint with relay transport must bind with zero IP transports");
        assert!(
            ep.bound_sockets().is_empty(),
            "relay-only endpoint must not bind local UDP/IP sockets"
        );
        assert!(
            ep.addr().ip_addrs().next().is_none(),
            "relay-only endpoint must not advertise direct IP candidates"
        );
        ep.close().await;
    }

    #[tokio::test]
    async fn fail_closed_tor_dns_resolver_blocks_all_lookups() {
        let resolver = FailClosedTorDnsResolver;
        assert_eq!(
            resolver
                .lookup_ipv4("relay.example.org".into())
                .await
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            resolver
                .lookup_ipv6("relay.example.org".into())
                .await
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            resolver
                .lookup_txt("_iroh.example.org".into())
                .await
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn public_only_dns_resolver_filters_rebinding_addresses() {
        let v4_filtered = PublicOnlyDnsResolver::filter_v4_iter(
            [
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            ]
            .into_iter(),
        );
        assert_eq!(v4_filtered, vec![Ipv4Addr::new(93, 184, 216, 34)]);

        let v6_filtered = PublicOnlyDnsResolver::filter_v6_iter(
            [
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V6("fe80::1".parse().unwrap()),
                IpAddr::V6("fc00::1".parse().unwrap()),
                IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
                IpAddr::V6("64:ff9b::10.0.0.1".parse().unwrap()),
                IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            ]
            .into_iter(),
        );
        assert_eq!(
            v6_filtered,
            vec!["2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()]
        );
    }

    #[test]
    fn relay_url_and_direct_candidate_validation() {
        assert!(validate_relay_url("https://relay.example.org").is_ok());
        assert!(validate_relay_url("http://relay.example.org").is_err());
        assert!(validate_relay_url("https://user:pass@relay.example.org").is_err());
        assert!(validate_relay_url("https://localhost:443").is_err());
        assert!(validate_relay_url("https://localhost.:443").is_err());
        assert!(validate_relay_url("https://metadata.internal:443").is_err());
        assert!(validate_relay_url("https://metadata.internal.:443").is_err());
        assert!(validate_relay_url("https://127.1:443").is_err());
        assert!(validate_relay_url("https://0177.0.0.1:443").is_err());
        assert!(validate_relay_url("https://[::ffff:127.0.0.1]:443").is_err());
        assert!(validate_relay_url("https://[64:ff9b::127.0.0.1]:443").is_err());
        assert!(validate_relay_url("https://169.254.169.254:443").is_err());

        let loopback: SocketAddr = "127.0.0.1:9876".parse().unwrap();
        let link_local: SocketAddr = "169.254.169.254:80".parse().unwrap();
        let v6_link_local: SocketAddr = "[fe80::1]:9876".parse().unwrap();
        let v6_nat64: SocketAddr = "[64:ff9b::127.0.0.1]:9876".parse().unwrap();
        let lan: SocketAddr = "192.168.1.50:9876".parse().unwrap();
        assert!(!is_allowed_direct_candidate(&loopback, false));
        assert!(is_allowed_direct_candidate(&loopback, true));
        assert!(!is_allowed_direct_candidate(&link_local, false));
        assert!(!is_allowed_direct_candidate(&v6_link_local, false));
        assert!(!is_allowed_direct_candidate(&v6_nat64, false));
        assert!(is_allowed_direct_candidate(&lan, false));

        assert!(is_allowed_relay_inner_stream(STREAM_CLIPBOARD));
        assert!(is_allowed_relay_inner_stream(STREAM_POLL));
        assert!(is_allowed_relay_inner_stream(STREAM_FILE));
        assert!(!is_allowed_relay_inner_stream(STREAM_PAIRING));
        assert!(!is_allowed_relay_inner_stream(STREAM_UNPAIR));
        assert!(!is_allowed_relay_inner_stream(STREAM_CANDIDATES));
        assert!(!is_allowed_relay_inner_stream(STREAM_RELAY_FORWARD));
        assert!(!is_allowed_relay_inner_stream(STREAM_REKEY_ACK));
    }

    #[tokio::test]
    async fn verify_relay_dns_public_rejects_local_and_private_targets() {
        assert!(verify_relay_dns_public("").await.is_ok());
        assert!(
            verify_relay_dns_public("https://127.0.0.1:443")
                .await
                .is_err()
        );
        assert!(
            verify_relay_dns_public("https://192.168.1.1:443")
                .await
                .is_err()
        );
        assert!(verify_relay_dns_public("https://[::1]:443").await.is_err());
    }
}
