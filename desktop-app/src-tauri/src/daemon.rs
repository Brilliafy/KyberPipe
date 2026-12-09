//! Headless `kyberpiped` service & Linux Landlock filesystem confinement.
//!
//! Runs KyberPipe's cryptographic engine, QUIC overlay server, local UDS IPC,
//! and optional MPRIS service WITHOUT launching WebKitGTK / GTK, and restricts
//! filesystem access via Linux Landlock so even a remote dependency vulnerability
//! cannot read `~/.ssh`, `~/.gnupg`, browser profiles, or arbitrary user files.

use std::path::PathBuf;

/// Apply a scoped Linux Landlock filesystem policy restricting the calling
/// thread/process strictly to `rw_paths` (read-write) and `ro_paths` (read-only).
#[cfg(target_os = "linux")]
pub fn apply_landlock_scope_to_dirs(
    rw_paths: &[PathBuf],
    ro_paths: &[PathBuf],
) -> Result<(), String> {
    use landlock::{
        ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, Scope, make_bitflags,
    };

    let abi = ABI::V6;
    let dir_ro = AccessFs::from_read(abi);
    let file_ro = make_bitflags!(AccessFs::{ReadFile | Execute});
    let dir_rw = AccessFs::from_all(abi);
    let file_rw = make_bitflags!(AccessFs::{ReadFile | WriteFile | Truncate | IoctlDev});

    let mut created = Ruleset::default()
        .handle_access(dir_rw)
        .and_then(|r| r.scope(Scope::AbstractUnixSocket))
        .and_then(|r| r.scope(Scope::Signal))
        .and_then(|r| r.create())
        .map_err(|e| format!("Failed to create daemon Landlock ruleset: {e}"))?;

    for (path, is_rw) in ro_paths
        .iter()
        .map(|p| (p, false))
        .chain(rw_paths.iter().map(|p| (p, true)))
    {
        if !path.exists() {
            continue;
        }
        let target = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        let is_dir = target.is_dir();
        let access = match (is_rw, is_dir) {
            (true, true) => dir_rw,
            (true, false) => file_rw,
            (false, true) => dir_ro,
            (false, false) => file_ro,
        };
        if let Ok(fd) = PathFd::new(&target) {
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| format!("Landlock add_rule({}) failed: {e}", target.display()))?;
        }
    }

    let status = created
        .restrict_self()
        .map_err(|e| format!("Landlock restrict_self failed: {e}"))?;
    match status.ruleset {
        RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced => Ok(()),
        RulesetStatus::NotEnforced => {
            tracing::warn!("[Daemon] Kernel lacks Landlock support; FS confinement inactive");
            Ok(())
        }
    }
}

/// Apply KyberPipe's standard headless daemon Landlock perimeter on Linux.
#[cfg(target_os = "linux")]
pub fn apply_daemon_landlock_scope() {
    let mut rw_paths = Vec::new();
    let mut ro_paths = Vec::new();

    if let Some(proj) = directories::ProjectDirs::from("io", "github", "KyberPipe") {
        let _ = std::fs::create_dir_all(proj.data_local_dir());
        let _ = std::fs::create_dir_all(proj.config_dir());
        let _ = std::fs::create_dir_all(proj.cache_dir());
        rw_paths.push(proj.data_local_dir().to_path_buf());
        rw_paths.push(proj.config_dir().to_path_buf());
        rw_paths.push(proj.cache_dir().to_path_buf());
    }
    let arti_dirs = core_crypto::network::default_arti_dirs();
    let _ = std::fs::create_dir_all(&arti_dirs.0);
    let _ = std::fs::create_dir_all(&arti_dirs.1);
    rw_paths.push(arti_dirs.0);
    rw_paths.push(arti_dirs.1);

    if let Some(user_dirs) = directories::UserDirs::new()
        && let Some(dl) = user_dirs.download_dir()
    {
        let dl_target = if crate::portal::is_flatpak() {
            dl.join("KyberPipe")
        } else {
            dl.to_path_buf()
        };
        let _ = std::fs::create_dir_all(&dl_target);
        rw_paths.push(dl_target);
    }

    let uid = unsafe { libc::getuid() };
    let runtime_dir =
        std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{uid}"));
    rw_paths.push(PathBuf::from(runtime_dir));
    rw_paths.push(PathBuf::from("/tmp"));

    for sys_ro in [
        "/usr",
        "/lib",
        "/lib64",
        "/etc/ssl",
        "/etc/pki",
        "/etc/ca-certificates",
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/localtime",
        "/run/systemd/resolve",
        "/dev/null",
        "/dev/urandom",
        "/proc/self",
    ] {
        ro_paths.push(PathBuf::from(sys_ro));
    }

    if let Err(e) = apply_landlock_scope_to_dirs(&rw_paths, &ro_paths) {
        tracing::warn!("[Daemon] Landlock scoping skipped: {e}");
    } else {
        tracing::info!("[Daemon] Applied scoped Linux Landlock filesystem confinement");
    }
}

/// Run KyberPipe in headless daemon mode (`kyberpiped` or `desktop-app --daemon`).
/// Holds crypto keys, serves QUIC mesh + UDS `kyberpipe.sock`, and does NOT start WebKitGTK.
pub fn run_headless_daemon() {
    crate::harden_process_security();
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    }

    let state = crate::init_backend_state();

    #[cfg(target_os = "linux")]
    apply_daemon_landlock_scope();

    crate::sync_server::start_local_sync_server(state.clone());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create headless daemon Tokio runtime");

    rt.block_on(async move {
        let ipc_state = state.clone();
        tokio::spawn(async move {
            crate::ipc::run_ipc_server(ipc_state).await;
        });

        let mpris_state = state.clone();
        tokio::spawn(async move {
            crate::mpris::run_mpris_service(mpris_state).await;
        });

        eprintln!(
            "[kyberpiped] Headless service ready (no WebKitGTK). Waiting for shutdown signal..."
        );
        #[cfg(unix)]
        {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        eprintln!("[kyberpiped] Shutdown signal received — cleaning up socket and exiting.");
        let _ = std::fs::remove_file(crate::ipc::get_ipc_socket_path());
    });
}

#[cfg(all(test, target_os = "linux"))]
mod daemon_sandbox_tests {
    use super::*;

    #[test]
    fn daemon_landlock_blocks_sensitive_home_while_allowing_kyberpipe_dirs() {
        if std::env::var_os("KYBERPIPE_TEST_DAEMON_LANDLOCK").is_some() {
            let root = PathBuf::from(std::env::var("KYBERPIPE_TEST_TMP").unwrap());
            let allowed = root.join("kyberpipe_data");
            let secret_ssh = root.join(".ssh").join("id_ed25519");
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            }
            apply_landlock_scope_to_dirs(std::slice::from_ref(&allowed), &[]).unwrap();

            // Writing and reading inside KyberPipe's allowlisted directory succeeds.
            let ok_file = allowed.join("probe.txt");
            std::fs::write(&ok_file, b"ok").expect("write in allowed dir must succeed");
            assert_eq!(std::fs::read(&ok_file).unwrap(), b"ok");

            // Attempting to read outside (e.g. ~/.ssh/id_ed25519) fails with EACCES.
            let err = std::fs::read(&secret_ssh).unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "Landlock must block access outside KyberPipe allowlist"
            );
            return;
        }

        let tmp = std::env::temp_dir().join(format!("kyberpipe-daemon-ll-{}", std::process::id()));
        let allowed = tmp.join("kyberpipe_data");
        let ssh_dir = tmp.join(".ssh");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&ssh_dir).unwrap();
        std::fs::write(ssh_dir.join("id_ed25519"), b"PRIVATE-KEY").unwrap();

        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .args([
                "--exact",
                "daemon::daemon_sandbox_tests::daemon_landlock_blocks_sensitive_home_while_allowing_kyberpipe_dirs",
            ])
            .env("KYBERPIPE_TEST_DAEMON_LANDLOCK", "1")
            .env("KYBERPIPE_TEST_TMP", &tmp)
            .status()
            .unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            status.success(),
            "daemon Landlock isolation probe failed: {status:?}"
        );
    }
}
