<p align="center">
  <img src="kyberpipe_logo%20edit.png" alt="KyberPipe Logo" width="160" />
</p>

<h1 align="center">KyberPipe</h1>

<p align="center">
  <strong>Zero-Trust, Post-Quantum Peer-to-Peer Companion Sync Engine for Linux & Android</strong>
</p>

<p align="center">
  <a href="LICENSE.txt"><img src="https://img.shields.io/badge/License-AGPL--3.0-blue.svg" alt="License: AGPL-3.0" /></a>
  <img src="https://img.shields.io/badge/Rust-2024%20Edition-orange.svg" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/PQC-ML--KEM--768%20%2B%20ML--DSA--65-6f42c1.svg" alt="PQC" />
  <img src="https://img.shields.io/badge/Android-SDK%2030--37%20%7C%20Compose-3ddc84.svg" alt="Android SDK 30-37" />
  <img src="https://img.shields.io/badge/Desktop-Tauri%202%20%2B%20Vue%203-24c8db.svg" alt="Tauri 2 + Vue 3" />
</p>

---

**KyberPipe** is a peer-to-peer (P2P), end-to-end encrypted synchronization bridge connecting your **Linux desktop** and **Android device** without central accounts, cloud message brokers, or external telemetry.

Built around a shared Rust cryptographic and networking core (**`core-crypto`**) exported to Android via **UniFFI** and embedded into a **Tauri 2 + Vue 3** desktop node, a standalone **headless daemon (`kyberpiped`)**, and a **CLI companion (`kyberpipe-cli`)**, KyberPipe provides encrypted clipboard sync, notification & SMS mirroring, chunked P2P file transfer, MPRIS media state sync, and sandboxed automation.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Android["Android Companion (Kotlin / Jetpack Compose)"]
        AUI["MainActivity (FLAG_SECURE)"]
        ASvc["PipeService / NotificationHook / SmsReceiver / Tile"]
        AQR["QrDecoderService (isolatedProcess + SharedMemory)"]
        ABridge["UniFFI + JNA Bindings"]
    end

    subgraph Core["Shared Core (core-crypto, Rust)"]
        PQC["ML-KEM-768 + X25519 · Noise XXhfs/IKhfs · Double Ratchet"]
        KeyMem["LockedKey (mlock) + ZeroizeOnDrop + Epoch Watermarks"]
        Mesh["iroh P2P QUIC Mesh · Rotating-Token mDNS · arti Tor Shield"]
    end

    subgraph Desktop["Linux Desktop Node (desktop-app / kyberpiped / kyberpipe-cli)"]
        Tauri["Tauri 2 Orchestrator + Vue 3 UI"]
        Daemon["kyberpiped (--daemon, Landlock Home Perimeter)"]
        CLI["kyberpipe-cli (status / send / send-file / stream)"]
        Jails["Landlock + seccomp-bpf Workers (Boa JS / --parser-worker)"]
    end

    AUI --> ABridge
    ASvc --> ABridge
    AUI -. "Camera Y-Plane (RO SharedMemory)" .-> AQR
    ABridge --> Core
    PQC <--> KeyMem
    PQC <--> Mesh
    Mesh <== "mTLS / Noise QUIC (or Tor)" ==> Desktop
    Daemon <--> Core
    Tauri <--> Core
    CLI -- "Unix Socket (kyberpipe.sock)" --> Daemon
    Tauri --> Jails
    Daemon --> Jails
```

---

## Cryptographic & Protocol Stack

Every session key, ratchet transition, and wire frame is handled inside Rust (`core-crypto`) rather than high-level UI code:

| Layer | Implementation | Details |
| :--- | :--- | :--- |
| **Hybrid Key Exchange** | `aws-lc-rs` (FIPS 140-3 backend) | **ML-KEM-768** (NIST FIPS 203) combined with **X25519** ECDH, enforcing 32-byte / 1184-byte key validation and low-order point checks |
| **Session Handshake** | `snow` (`XXhfs` / `IKhfs`) | Hybrid forward-secure Noise handshakes including 1-RTT session resumption |
| **Forward-Secret Messaging** | Custom Double Ratchet (`crypto/ratchet`) | Per-generation send/receive counters, bounded skip-key caches, previous receiving chain retention for out-of-order frames, deterministic two-sided rekey tie-breaking, and `RekeyCarrier` ACK re-transmission |
| **Signatures & Attestation** | **ML-DSA-65** + **Ed25519** + SAS | Hybrid post-quantum device signatures, short authentication string (SAS) verification during QR pairing, and QR-bound pairing nonces + client TLS certificate hash pinning |
| **Rollbacks & Watermarks** | Keyring + `0600` monotonic store | Epoch-aware `(pairing_epoch, generation, send_count, recv_count)` watermarks persisted across both OS Keyring / Android KeyStore and atomic `0600` storage |
| **Recovery & State Convergence** | GF(256) **Shamir** + **LWW-CRDT** | Threshold secret splitting with public share integrity verification (`shamir.rs`) and clock-drift-bounded Last-Write-Wins CRDT synchronization (`crdt.rs`) |
| **Traffic Shaping & Key Hygiene** | Standardized block padding + `mlock` | `256 B / 1024 B / 64 KB` payload padding (`padding.rs`), `zeroize` on drop, `LockedKey<N>` best-effort Unix `mlock`/`munlock`, and process-wide panic/destruct wiping |

---

## Networking & Discovery

* **P2P QUIC Mesh (`iroh`):** Typed multiplexed streams (`KYBERPIPE_ALPN`) separating `STREAM_PAIRING`, `STREAM_POLL`, `STREAM_CLIPBOARD`, `STREAM_FILE`, `STREAM_MEDIA`, `STREAM_SMS`, `STREAM_REKEY_ACK`, `STREAM_CANDIDATES`, `STREAM_RELAY_FORWARD`, `STREAM_RELAY_DELIVER`, and `STREAM_UNPAIR`.
* **Hardened mDNS Discovery:** Ephemeral LAN discovery using time-bucketed rotating HMAC discovery tokens (`mdns.rs`).
* **Relays & SSRF/DNS-Rebinding Defense:** Strict HTTPS relay validation rejecting plaintext, localhost, private/CGNAT ranges, `.onion` in direct mode, and non-canonical IPs (`validate_relay_url`, `PublicOnlyDnsResolver`), paired with authenticated end-to-end encrypted relay envelopes (`relay_e2e`).
* **Tor Metadata Shield (`arti-client`):** Pure-Rust embedded Tor proxy mode (`tor_proxy.rs`) for metadata-shielded transport without an external `tor` binary dependency.

---

## Defense-in-Depth & Privilege Separation

KyberPipe layers OS kernel confinement, IPC validation, and process isolation around untrusted inputs and UI surfaces:

* **Kernel-Jailed JS & Parser Workers (`desktop-app`):**
  * Custom automation scripts run in a **Boa** JS engine inside an isolated subprocess (`worker.rs`) stripped of X11/Wayland env vars, locked with `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS=1`, `RLIMIT_*` caps (`RLIMIT_CORE=0`, `RLIMIT_NPROC=0`, `RLIMIT_FSIZE=0`, bounded `RLIMIT_NOFILE`), zero-filesystem/zero-network **Linux Landlock**, and a strict **`seccomp-bpf` (`KillProcess`)** syscall allowlist.
  * Untrusted external data parsing (deflate-compressed `kyberpipe://pair` deep links and HTTPS automation feeds) executes in an ephemeral key-less **`--parser-worker`** child under the same Landlock + `seccomp-bpf` sandbox (`parser_worker.rs`).
* **Headless Daemon Scoped Perimeter (`kyberpiped`):**
  * Runs headless background sync (`--daemon`, systemd unit in [`contrib/kyberpiped.service`](contrib/kyberpiped.service)) without WebKitGTK and enforces a scoped **Landlock** filesystem policy isolating KyberPipe from `~/.ssh`, `~/.gnupg`, and unrelated home files (`daemon.rs`).
* **Bounded Serialization & Native Confirmation:**
  * Pre-parse $O(n)$ byte-length (`2 MiB`) and nesting-depth (`16`) scanner (`bounded_json.rs`) before `serde_json` deserialization.
  * Privileged Tier-2 operations (panic self-destruct, Shamir reconstruction, YubiKey/PKCS#11 binding, keyring writes) require OS-native confirmation dialogs (`rfd`), with critical destructive tokens capped at `1` unconsumed grant at a time.
  * Hardened fallback script execution (`executor/fallback.rs`: symlink/size caps, env scrubbing, 15s wall timeout, bounded stdout parsing).
  * Linux binaries link with Full RELRO & immediate binding (`-Wl,-z,relro,-z,now`), and `[profile.release]` enables integer `overflow-checks = true`.
* **Android Isolation & Hardening (`android-app`):**
  * Native Rust/C++ QR decoding (`QrNative.decodeQrCode`) runs inside **`QrDecoderService` (`android:isolatedProcess="true"`)** over read-only **`SharedMemory`**, keeping untrusted camera frames separated from main-process keys.
  * `MainActivity` sets `WindowManager.LayoutParams.FLAG_SECURE`; sensitive forwarding toggles enforce `androidx.biometric` step-up; release builds enable R8 shrinking/obfuscation (`isMinifyEnabled = true`, `isShrinkResources = true`) and strip `Log.v`/`d`/`i` logs.

---

## Components & Capabilities

* **Desktop App (`desktop-app`):** Tauri 2 + Vue 3 + TypeScript node with live connectivity monitor, clipboard history, chunked file transfer manager, notification center, MPRIS media bar, automation manager, crash/log viewer, and Flatpak portal integration (`ashpd`, [`flatpak/`](flatpak/)).
* **Daemon & CLI (`kyberpiped`, `kyberpipe-cli`):** Background Linux daemon plus `kyberpipe` CLI (`status`, `send`, `send-file`, `stream` with non-TTY stdin redirection and Dolphin/Nautilus integration) over a permission-checked Unix socket.
* **Android Companion (`android-app`):** Jetpack Compose Material 3 client (SDK 30–37) featuring `PipeService`, `NotificationHook`, `SmsReceiver` (rate-limited single-thread forwarder), `KyberTileService` Quick Settings tile, CameraX + ML Kit / ZXing / isolated-`rqrr` scanner, and UniFFI single-source-of-truth bindings (`core-crypto/generated_kotlin`).
* **Zero-Trust Local Diagnostics:** All diagnostics stay on the host device—in-memory ring buffer logs and scrubbed crash logs (`CrashLogger` / local file persistence) with no external telemetry.

---

## Project Structure

```text
kyberpipe/
├── core-crypto/          # Shared Rust PQC, Double Ratchet, Noise, Shamir, Tor & iroh QUIC engine + UniFFI bindings
├── desktop-app/          # Vue 3 + Vite TypeScript UI and Tauri 2 Rust host + Landlock/seccomp workers
│   ├── src/              # Vue 3 components and composables
│   └── src-tauri/        # Tauri commands, QUIC sync handlers, ratchet store, kyberpiped binary
├── kyberpipe-cli/        # Rust CLI client (`status`, `send`, `send-file`, `stream`) over Unix domain socket
├── android-app/          # Kotlin + Jetpack Compose Android companion (`minSdk 30`, `compileSdk 37`)
├── fuzz/                 # Standalone `libfuzzer-sys` harnesses (`ratchet_tlv`, `relay_url`, `qr_luma_and_padding`)
├── flatpak/              # Scoped Flatpak manifest (`io.github.brilliafy.kyberpipe.yaml`)
├── contrib/              # Hardened systemd user service (`kyberpiped.service`)
├── scripts/              # Unified local verification script (`ci-local.sh`)
├── docs/                 # Project documentation & specs
├── .cargo/               # Linux RELRO/BIND_NOW linker config, Android 16KiB flags & audit ignore policy
├── deny.toml             # Supply-chain ban, wildcard, advisory & source policy (`cargo-deny`)
└── LICENSE.txt           # GNU Affero General Public License v3
```

---

## Building & Verifying Locally

### Prerequisites

* **Rust** (stable toolchain with `rustfmt` and `clippy`)
* **Node.js (v20/24)** & **pnpm**
* **Tauri Linux system deps:** `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev`, `patchelf`
* **JDK 21** & **Android SDK** (for building/testing `android-app`)

### Build & Run Components

```bash
# Build workspace Rust crates (core-crypto, desktop-app, kyberpiped, kyberpipe-cli)
cargo build --workspace --release

# Run the desktop app in development mode
cd desktop-app && pnpm install && pnpm tauri dev

# Run the headless Linux daemon
cargo run -p desktop-app --bin kyberpiped

# Query the running daemon via CLI
cargo run -p kyberpipe-cli -- status

# Build the Android companion app
cd android-app && ./gradlew assembleDebug
```

### Full Local CI Verification

Run the unified pre-commit verification pipeline (`cargo fmt`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `vue-tsc` + `vite build`, Android `lintDebug` + `testDebugUnitTest`):

```bash
bash scripts/ci-local.sh
```

Additional security checks:

```bash
# Dependency & license/source audit
cargo audit
cargo deny check advisories bans sources

# Check standalone libFuzzer targets
cargo check --manifest-path fuzz/Cargo.toml

# Verify Android R8 release shrinking & ProGuard rules
cd android-app && ./gradlew minifyReleaseWithR8
```

---

## License

Licensed under the **GNU Affero General Public License v3 (AGPL-3.0)**. See [LICENSE.txt](LICENSE.txt) for full terms.
