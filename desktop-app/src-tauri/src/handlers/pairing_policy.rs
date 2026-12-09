//! PAIRING RATE POLICY (audit #20 — structural decomposition). Extracted from
//! the former `handlers/pairing.rs` monolith so the wire codec
//! (`pairing_wire.rs`), the rate policy (this module) and the phase machine
//! (`state/services/pairing.rs`) each change in isolation — a rate-policy
//! tweak no longer touches the KEM/phase logic or the frame decoder.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

/// Per-peer attempt budget per sliding window — defeats spraying of pairing
/// requests (audit finding #20).
const PAIRING_PER_PEER_MAX: u32 = 10;
const PAIRING_WINDOW_SECS: u64 = 60;
const MAX_TRACKED_PEERS: usize = 2048;
/// Global attempt budget across ALL nonce-authenticated sources per window.
const PAIRING_GLOBAL_MAX: u32 = 200;

struct RateEntry {
    last_attempt: Instant,
    attempts: u32,
    window_start: Instant,
}

static PRE_AUTH_PEER_LIMITER: LazyLock<Mutex<HashMap<String, RateEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// (global-floor instant, global budget, window start).
type GlobalBudgetState = (Instant, u32, Instant);

static POST_NONCE_GLOBAL_LIMITER: LazyLock<Mutex<GlobalBudgetState>> = LazyLock::new(|| {
    Mutex::new((
        Instant::now() - std::time::Duration::from_secs(5),
        0,
        Instant::now(),
    ))
});

/// Pre-authentication per-peer throttle keyed ONLY by `peer_id` / `peer_ip`.
/// Must NOT charge any global budget so unauthenticated / rotating-EID floods
/// cannot exhaust `PAIRING_GLOBAL_MAX` or block a legitimate QR holder.
pub(crate) fn check_pre_auth_peer_rate_limit(
    peer_ip: Option<IpAddr>,
    peer_id: Option<&str>,
) -> bool {
    let key = match (peer_id.map(str::trim).filter(|s| !s.is_empty()), peer_ip) {
        (Some(id), _) => Some(format!("eid:{id}")),
        (None, Some(ip)) => Some(format!("ip:{ip}")),
        (None, None) => None,
    };
    let Some(peer_key) = key else {
        return true;
    };

    let now = Instant::now();
    let mut guard = PRE_AUTH_PEER_LIMITER
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if guard.len() > 1000 {
        guard.retain(|_, e| now.duration_since(e.last_attempt).as_secs() < PAIRING_WINDOW_SECS);
    }
    let is_new = !guard.contains_key(&peer_key);
    if is_new && guard.len() >= MAX_TRACKED_PEERS {
        return false;
    }
    let entry = guard.entry(peer_key).or_insert(RateEntry {
        last_attempt: now,
        attempts: 0,
        window_start: now,
    });
    if now.duration_since(entry.window_start).as_secs() >= PAIRING_WINDOW_SECS {
        entry.attempts = 0;
        entry.window_start = now;
    }
    if !is_new && now.duration_since(entry.last_attempt).as_secs() < 2 {
        return false;
    }
    if entry.attempts >= PAIRING_PER_PEER_MAX {
        return false;
    }
    entry.last_attempt = now;
    entry.attempts += 1;
    true
}

/// Global rate limit charged ONLY after QR pairing nonce verification succeeds.
pub(crate) fn check_post_nonce_global_rate_limit() -> bool {
    let now = Instant::now();
    let mut guard = POST_NONCE_GLOBAL_LIMITER
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    // Global floor: at most one nonce-authenticated pairing attempt per 200ms.
    if now.duration_since(guard.0).as_millis() < 200 {
        return false;
    }
    guard.0 = now;

    if now.duration_since(guard.2).as_secs() >= PAIRING_WINDOW_SECS {
        guard.1 = 0;
        guard.2 = now;
    }
    if guard.1 >= PAIRING_GLOBAL_MAX {
        return false;
    }
    guard.1 += 1;
    true
}
