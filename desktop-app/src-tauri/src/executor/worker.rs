use super::ScriptExecutionResult;
use super::boa_sandbox::run_boa_inner;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tracing::info;

/// Maximum number of idle worker processes cached in the pool. Bounding the
/// pool prevents unbounded resource growth under concurrent script executions
/// (audit finding #16).
const MAX_POOL_SIZE: usize = 4;

/// Wall-clock budget for a single script execution. CPU-bound scripts that do
/// not hit Boa's loop-iteration limit must still be killed so the automation
/// subsystem can never wedge on a hung worker.
const EXECUTION_TIMEOUT: Duration = Duration::from_secs(15);

#[cfg(target_os = "linux")]
fn apply_landlock_sandbox() {
    use landlock::{ABI, Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetStatus, Scope};

    let abi = ABI::V6;
    let res = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.handle_access(AccessNet::from_all(abi)))
        .and_then(|r| r.scope(Scope::AbstractUnixSocket))
        .and_then(|r| r.scope(Scope::Signal))
        .and_then(|r| r.create())
        .and_then(|c| c.restrict_self());

    match res {
        Ok(status) => match status.ruleset {
            RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced => {}
            RulesetStatus::NotEnforced => {
                tracing::warn!(
                    "[Boa Sandbox] Kernel does not support Landlock — continuing with rlimits/seccomp"
                );
            }
        },
        Err(e) => {
            tracing::warn!("[Boa Sandbox] Landlock restriction skipped/unsupported: {e}");
        }
    }
}

#[cfg(target_os = "linux")]
fn apply_seccomp_sandbox() -> Result<(), String> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
    use std::collections::BTreeMap;

    let mut rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    let allowed_syscalls: &[i64] = &[
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_readv,
        libc::SYS_writev,
        libc::SYS_close,
        libc::SYS_lseek,
        libc::SYS_fstat,
        libc::SYS_newfstatat,
        libc::SYS_statx,
        libc::SYS_brk,
        libc::SYS_mmap,
        libc::SYS_mprotect,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_futex,
        libc::SYS_clock_gettime,
        libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep,
        libc::SYS_getrandom,
        libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_sigaltstack,
        libc::SYS_restart_syscall,
        libc::SYS_sched_yield,
        libc::SYS_sched_getaffinity,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_getrlimit,
        libc::SYS_prlimit64,
        libc::SYS_sysinfo,
        libc::SYS_rseq,
        libc::SYS_set_robust_list,
        libc::SYS_fcntl,
        libc::SYS_ioctl,
        libc::SYS_getcwd,
        libc::SYS_prctl,
        libc::SYS_tgkill,
        libc::SYS_exit,
        libc::SYS_exit_group,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_arch_prctl,
    ];
    for &sys in allowed_syscalls {
        rules.insert(sys, vec![]);
    }

    let arch = std::env::consts::ARCH
        .try_into()
        .map_err(|e| format!("Unsupported seccomp arch: {e:?}"))?;
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        arch,
    )
    .map_err(|e| format!("SeccompFilter build failed: {e}"))?
    .try_into()
    .map_err(|e| format!("Seccomp BPF compile failed: {e}"))?;

    seccompiler::apply_filter(&filter).map_err(|e| format!("seccompiler::apply_filter failed: {e}"))
}

/// Apply hard OS isolation + resource limits to a WORKER child process.
/// Called at the top of `run_boa_worker_loop` and the one-shot
/// `--boa-sandbox` mode — never in the main app process, because `RLIMIT_AS`
/// and deny-all Landlock/seccomp would lock down the full application.
pub fn apply_worker_rlimits() {
    #[cfg(unix)]
    unsafe {
        // 1 GiB address-space cap: a memory-bomb script cannot exhaust RAM.
        let as_limit = libc::rlimit {
            rlim_cur: 1 << 30,
            rlim_max: 1 << 30,
        };
        libc::setrlimit(libc::RLIMIT_AS, &as_limit);
        // 15s CPU cap — a busy loop that evades Boa's iteration limit dies.
        let cpu_limit = libc::rlimit {
            rlim_cur: 15,
            rlim_max: 15,
        };
        libc::setrlimit(libc::RLIMIT_CPU, &cpu_limit);
        // Never write core dumps or arbitrary files, and bound descriptors.
        let zero_limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &zero_limit);
        libc::setrlimit(libc::RLIMIT_FSIZE, &zero_limit);
        let nofile_limit = libc::rlimit {
            rlim_cur: 16,
            rlim_max: 16,
        };
        libc::setrlimit(libc::RLIMIT_NOFILE, &nofile_limit);
    }

    #[cfg(target_os = "linux")]
    {
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            let nproc_limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            libc::setrlimit(libc::RLIMIT_NPROC, &nproc_limit);
        }
        apply_landlock_sandbox();
        if let Err(e) = apply_seccomp_sandbox() {
            tracing::error!("[Boa Sandbox] Fatal: seccomp enforcement failed: {e}");
            std::process::abort();
        }
    }
}

/// Persistent Boa worker process. Each worker owns a reader thread that
/// forwards response lines from the child's stdout into a channel, so a caller
/// can wait with `recv_timeout` instead of blocking on `read_line` forever.
struct BoaWorker {
    child: Child,
    response_rx: mpsc::Receiver<String>,
    _reader_thread: std::thread::JoinHandle<()>,
}

impl BoaWorker {
    fn spawn() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| format!("Cannot find executable: {e}"))?;
        let mut child = Command::new(&exe)
            .arg("--boa-worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .spawn()
            .map_err(|e| format!("Failed to spawn Boa worker: {e}"))?;

        let stdout = child.stdout.take().ok_or("Worker stdout closed")?;
        let (tx, rx) = mpsc::channel::<String>();
        let reader_thread = std::thread::Builder::new()
            .name("boa-stdout-reader".into())
            .spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if tx.send(line.clone()).is_err() {
                                break;
                            }
                        }
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn stdout reader: {e}"))?;

        let mut worker = Self {
            child,
            response_rx: rx,
            _reader_thread: reader_thread,
        };
        // Verify worker is alive with a ping (write an empty line, expect "{}").
        worker.write_request("", 0.0, "")?;
        worker
            .response_rx
            .recv_timeout(EXECUTION_TIMEOUT)
            .map_err(|_| "Worker did not respond to startup ping".to_string())?;
        Ok(worker)
    }

    fn write_request(&mut self, script: &str, lux: f64, feed: &str) -> Result<(), String> {
        let request = serde_json::json!({"script": script, "lux": lux, "feed": feed});
        let stdin = self.child.stdin.as_mut().ok_or("Worker stdin closed")?;
        stdin
            .write_all(request.to_string().as_bytes())
            .map_err(|e| format!("Write: {e}"))?;
        stdin.write_all(b"\n").map_err(|e| format!("Write: {e}"))?;
        stdin.flush().map_err(|e| format!("Flush: {e}"))
    }

    /// Execute a script with a hard wall-clock timeout. On timeout the worker
    /// is considered wedged; the caller must kill and respawn it.
    fn execute(
        &mut self,
        script: &str,
        lux: f64,
        feed: &str,
    ) -> Result<ScriptExecutionResult, String> {
        self.write_request(script, lux, feed)?;
        let response = self
            .response_rx
            .recv_timeout(EXECUTION_TIMEOUT)
            .map_err(|_| format!("Boa worker timed out after {EXECUTION_TIMEOUT:?}"))?;
        if response.is_empty() {
            return Err("Worker closed connection".into());
        }
        serde_json::from_str(response.trim()).map_err(|e| format!("Parse: {e}"))
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

impl Drop for BoaWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Worker pool. The pool lock is ONLY held during checkout/check-in — never
/// across script execution, so a wedged worker cannot deadlock the pool.
static BOA_WORKER_POOL: LazyLock<Mutex<std::collections::VecDeque<BoaWorker>>> =
    LazyLock::new(|| Mutex::new(std::collections::VecDeque::new()));

fn checkout_worker() -> Option<BoaWorker> {
    BOA_WORKER_POOL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop_front()
}

fn checkin_worker(worker: BoaWorker) {
    let mut pool = BOA_WORKER_POOL.lock().unwrap_or_else(|e| e.into_inner());
    // Bound the pool: never cache more than MAX_POOL_SIZE idle workers.
    if pool.len() >= MAX_POOL_SIZE {
        drop(pool);
        drop(worker); // kills the child
        return;
    }
    pool.push_back(worker);
}

/// Execute a script using the persistent Boa worker pool.
pub fn run_boa_sandboxed_script(
    script_code: &str,
    lux: f64,
    feed_data: &str,
) -> ScriptExecutionResult {
    // Attempt 1: pooled worker (or a fresh one).
    let mut worker = match checkout_worker() {
        Some(mut w) => {
            if w.is_alive() {
                w
            } else {
                drop(w);
                match BoaWorker::spawn() {
                    Ok(w) => {
                        info!("[Boa Pool] Worker respawned");
                        w
                    }
                    Err(e) => {
                        tracing::error!("[Boa Pool] Failed to spawn worker: {e}");
                        return fallback_in_process(script_code, lux, feed_data);
                    }
                }
            }
        }
        None => match BoaWorker::spawn() {
            Ok(w) => {
                info!("[Boa Pool] Worker spawned");
                w
            }
            Err(e) => {
                tracing::error!("[Boa Pool] Failed to spawn worker: {e}");
                return fallback_in_process(script_code, lux, feed_data);
            }
        },
    };

    match worker.execute(script_code, lux, feed_data) {
        Ok(result) => {
            checkin_worker(worker);
            return result;
        }
        Err(e) => {
            tracing::warn!("[Boa Pool] Worker failed (killing): {e}");
            // Worker is wedged or dead — drop it (kills the child) and retry fresh.
            drop(worker);
        }
    }

    // Attempt 2: fresh worker.
    let mut worker = match BoaWorker::spawn() {
        Ok(w) => w,
        Err(e) => {
            tracing::error!("[Boa Pool] Second spawn failed: {e}");
            return fallback_in_process(script_code, lux, feed_data);
        }
    };
    match worker.execute(script_code, lux, feed_data) {
        Ok(result) => {
            checkin_worker(worker);
            result
        }
        Err(e) => {
            tracing::warn!("[Boa Pool] Fresh worker also failed: {e}");
            fallback_in_process(script_code, lux, feed_data)
        }
    }
}

/// Last-resort execution when the persistent worker pool cannot spawn.
///
/// Audit finding #17: the old fallback ran Boa IN-PROCESS with only an 8 MiB
/// stack — no RLIMIT_AS / RLIMIT_CPU — so a hostile script (reachable if any
/// renderer compromise can invoke execute_boa_script) executed with the full
/// app's privileges. We REFUSE to run unsandboxed: this path spawns the one-shot
/// `--boa-sandbox` child, which applies the same hard rlimits as the workers
/// (`apply_worker_rlimits`) before running the script. If the child cannot be
/// spawned, the script is not executed at all and an error is returned.
fn fallback_in_process(script_code: &str, lux: f64, feed_data: &str) -> ScriptExecutionResult {
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            return ScriptExecutionResult {
                success: false,
                output: format!("Boa fallback disabled: cannot locate executable: {e}"),
                logs: vec![],
            };
        }
    };
    let request = serde_json::json!({ "script": script_code, "lux": lux, "feed": feed_data });
    let mut child = match Command::new(&exe)
        .arg("--boa-sandbox")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            // Refuse to run the script unsandboxed — returning an error is safer
            // than executing with full privileges (audit finding #17).
            return ScriptExecutionResult {
                success: false,
                output: format!(
                    "Boa sandbox fallback unavailable (spawn error: {e}) — script NOT executed"
                ),
                logs: vec![],
            };
        }
    };
    {
        use std::io::Write;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(request.to_string().as_bytes());
            let _ = stdin.write_all(b"\n");
        }
    }
    let output = child.wait_with_output();
    match output {
        Ok(out) => {
            if !out.status.success() {
                return ScriptExecutionResult {
                    success: false,
                    output: format!(
                        "Boa sandbox exited with {}: {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr)
                    ),
                    logs: vec![],
                };
            }
            serde_json::from_slice::<ScriptExecutionResult>(&out.stdout).unwrap_or_else(|e| {
                ScriptExecutionResult {
                    success: false,
                    output: format!("Boa sandbox returned malformed result: {e}"),
                    logs: vec![],
                }
            })
        }
        Err(e) => ScriptExecutionResult {
            success: false,
            output: format!("Boa sandbox I/O error: {e}"),
            logs: vec![],
        },
    }
}

/// Worker mode: reads JSON commands from stdin, executes scripts, writes results to stdout.
pub fn run_boa_worker_loop() {
    apply_worker_rlimits();
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let line = line.trim();
        if line.is_empty() {
            let _ = writer.write_all(b"{}\n");
            writer.flush().ok();
            continue;
        }
        #[derive(serde::Deserialize)]
        struct BoaWorkerReq {
            #[serde(default)]
            script: String,
            #[serde(default)]
            lux: f64,
            #[serde(default)]
            feed: String,
        }
        let result = match crate::bounded_json::parse_bounded_json::<BoaWorkerReq>(
            line.as_bytes(),
            crate::bounded_json::DEFAULT_MAX_JSON_BYTES,
            crate::bounded_json::DEFAULT_MAX_JSON_DEPTH,
        ) {
            Ok(req) => run_boa_inner(&req.script, req.lux, &req.feed),
            Err(e) => ScriptExecutionResult {
                success: false,
                output: format!("Invalid request: {e}"),
                logs: vec![],
            },
        };
        let response = serde_json::to_string(&result).unwrap_or_default();
        let _ = writer.write_all(response.as_bytes());
        let _ = writer.write_all(b"\n");
        writer.flush().ok();
    }
}

#[cfg(all(test, target_os = "linux"))]
mod sandbox_tests {
    use super::*;

    #[test]
    fn worker_executes_boa_js_inside_landlock_and_seccomp_jail() {
        if std::env::var_os("KYBERPIPE_TEST_JAILED_BOA").is_some() {
            apply_worker_rlimits();
            let res = run_boa_inner("log('jailed'); getAmbientLight() + 2", 40.0, "ok");
            assert!(res.success, "Boa eval failed inside jail: {}", res.output);
            assert_eq!(res.output, "42");
            assert_eq!(res.logs, vec!["\"jailed\""]);
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let status = Command::new(exe)
            .args([
                "--exact",
                "executor::worker::sandbox_tests::worker_executes_boa_js_inside_landlock_and_seccomp_jail",
                "--nocapture",
            ])
            .env("KYBERPIPE_TEST_JAILED_BOA", "1")
            .status()
            .unwrap();
        assert!(status.success(), "jailed Boa probe failed: {status:?}");
    }

    #[test]
    fn landlock_blocks_filesystem_and_network_in_worker() {
        if std::env::var_os("KYBERPIPE_TEST_LANDLOCK").is_some() {
            unsafe {
                libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            }
            apply_landlock_sandbox();
            let err = std::fs::read("/etc/passwd").unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "Landlock must block /etc/passwd reads with EACCES"
            );
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let status = Command::new(exe)
            .args([
                "--exact",
                "executor::worker::sandbox_tests::landlock_blocks_filesystem_and_network_in_worker",
                "--nocapture",
            ])
            .env("KYBERPIPE_TEST_LANDLOCK", "1")
            .status()
            .unwrap();
        assert!(status.success(), "Landlock child probe failed: {status:?}");
    }

    #[test]
    fn seccomp_kills_worker_attempting_forbidden_syscall() {
        if std::env::var_os("KYBERPIPE_TEST_SECCOMP_KILL").is_some() {
            apply_worker_rlimits();
            // Directly invoke a disallowed network syscall (socket) to verify
            // seccomp terminates the process via SIGSYS rather than relying on
            // RLIMIT_NPROC rejecting clone in userspace.
            unsafe {
                libc::syscall(libc::SYS_socket, libc::AF_INET, libc::SOCK_STREAM, 0);
            }
            panic!("forbidden syscall must be terminated by seccomp");
        }
        use std::os::unix::process::ExitStatusExt;
        let exe = std::env::current_exe().unwrap();
        let status = Command::new(exe)
            .args([
                "--exact",
                "executor::worker::sandbox_tests::seccomp_kills_worker_attempting_forbidden_syscall",
            ])
            .env("KYBERPIPE_TEST_SECCOMP_KILL", "1")
            .status()
            .unwrap();
        assert_eq!(
            status.signal(),
            Some(libc::SIGSYS),
            "seccomp must kill worker with SIGSYS on forbidden syscall (status: {status:?})"
        );
    }
}
