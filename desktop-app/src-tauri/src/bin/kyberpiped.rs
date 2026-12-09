//! Headless `kyberpiped` daemon entrypoint (no GTK / WebKitGTK).
//! Manages `core-crypto`, QUIC overlay sync, local `kyberpipe.sock` IPC, and MPRIS
//! inside a Landlock-confined + systemd-sandboxed process.

fn main() {
    desktop_app_lib::run_headless_daemon();
}
