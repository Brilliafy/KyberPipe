use super::ScriptExecutionResult;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_FALLBACK_SCRIPT_BYTES: u64 = 256 * 1024;
const FALLBACK_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_FALLBACK_STDOUT_BYTES: usize = 512 * 1024;

/// THE single allowlist for fallback automation scripts (audit finding #19).
/// `execute_fallback_script` (the Tauri command) and `run_fallback_subprocess`
/// (the executor) BOTH resolve against this list, so a path that passes the
/// command layer can never be rejected by the executor (the old mismatch —
/// the command allowed `/usr/lib/kyberpipe/scripts/*.sh` while the executor
/// only matched `sensors/*.js` — made the feature permanently dead).
pub const FALLBACK_SCRIPT_ALLOWLIST: [&str; 4] = [
    "sensors/ambient_light.js",
    "sensors/temperature.js",
    "sensors/humidity.js",
    "sensors/motion.js",
];

/// Resolve a caller-supplied path to an allowed script (by basename) and
/// return the relative allowlist key. Returns Err for anything outside the
/// allowlist — the ONLY entry point for the Tauri command layer.
pub fn resolve_allowed_fallback_script(script_path: &str) -> Result<String, String> {
    let basename = std::path::Path::new(script_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    FALLBACK_SCRIPT_ALLOWLIST
        .iter()
        .find(|allowed| {
            std::path::Path::new(allowed)
                .file_name()
                .and_then(|n| n.to_str())
                == Some(basename)
        })
        .map(|s| s.to_string())
        .ok_or_else(|| format!("Script '{}' not in allowed execution list", script_path))
}

/// Bounded read of an allowlisted fallback script file (rejects symlinks & > 256 KiB).
fn read_bounded_script_file(path: &std::path::Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to stat script {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Refusing non-regular or symlinked fallback script".to_string());
    }
    if meta.len() > MAX_FALLBACK_SCRIPT_BYTES {
        return Err(format!(
            "Fallback script exceeds maximum allowed size ({MAX_FALLBACK_SCRIPT_BYTES} bytes)"
        ));
    }
    let f =
        std::fs::File::open(path).map_err(|e| format!("Failed to open fallback script: {e}"))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take(MAX_FALLBACK_SCRIPT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read fallback script: {e}"))?;
    if buf.len() as u64 > MAX_FALLBACK_SCRIPT_BYTES {
        return Err("Fallback script exceeded size cap while reading".to_string());
    }
    String::from_utf8(buf).map_err(|e| format!("Fallback script is not valid UTF-8: {e}"))
}

pub fn run_fallback_subprocess(script_path: &str, lux: f64) -> ScriptExecutionResult {
    // Normalize the caller's path against the shared allowlist by basename so
    // the executor and the command layer can never disagree.
    let allowed_path = match resolve_allowed_fallback_script(script_path) {
        Ok(p) => p,
        Err(e) => {
            return ScriptExecutionResult {
                success: false,
                output: e,
                logs: vec![],
            };
        }
    };
    let scripts_dir = directories::ProjectDirs::from("io", "github", "KyberPipe")
        .map(|p| p.data_dir().to_path_buf().join("scripts"))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default().join("scripts"));
    let full_path = scripts_dir.join(&allowed_path);
    if !full_path.exists() {
        return ScriptExecutionResult {
            success: false,
            output: format!("Not found: {allowed_path}"),
            logs: vec![],
        };
    }
    let script_source = match read_bounded_script_file(&full_path) {
        Ok(s) => s,
        Err(e) => {
            return ScriptExecutionResult {
                success: false,
                output: e,
                logs: vec![],
            };
        }
    };
    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            return ScriptExecutionResult {
                success: false,
                output: format!("No exe: {e}"),
                logs: vec![],
            };
        }
    };
    let input = serde_json::json!({"script": script_source, "lux": lux, "feed": ""});
    match Command::new(&exe_path)
        .arg("--boa-sandbox")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .spawn()
    {
        Ok(mut child) => {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(input.to_string().as_bytes());
                drop(stdin);
            }
            let deadline = Instant::now() + FALLBACK_TIMEOUT;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let mut out_bytes = Vec::new();
                        if let Some(stdout) = child.stdout.take() {
                            let _ = stdout
                                .take((MAX_FALLBACK_STDOUT_BYTES + 1) as u64)
                                .read_to_end(&mut out_bytes);
                        }
                        if !status.success() {
                            let mut err_bytes = Vec::new();
                            if let Some(stderr) = child.stderr.take() {
                                let _ = stderr.take(16 * 1024).read_to_end(&mut err_bytes);
                            }
                            return ScriptExecutionResult {
                                success: false,
                                output: format!("Error: {}", String::from_utf8_lossy(&err_bytes)),
                                logs: vec![],
                            };
                        }
                        let trimmed = String::from_utf8_lossy(&out_bytes);
                        return crate::bounded_json::parse_bounded_json::<ScriptExecutionResult>(
                            trimmed.trim().as_bytes(),
                            MAX_FALLBACK_STDOUT_BYTES,
                            crate::bounded_json::DEFAULT_MAX_JSON_DEPTH,
                        )
                        .unwrap_or_else(|e| ScriptExecutionResult {
                            success: false,
                            output: format!("Parse error: {e}"),
                            logs: vec![],
                        });
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return ScriptExecutionResult {
                                success: false,
                                output: "Fallback sandbox timed out".to_string(),
                                logs: vec![],
                            };
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return ScriptExecutionResult {
                            success: false,
                            output: format!("I/O error: {e}"),
                            logs: vec![],
                        };
                    }
                }
            }
        }
        Err(e) => ScriptExecutionResult {
            success: false,
            output: format!("Spawn error: {e}"),
            logs: vec![],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_rejects_oversized_and_symlinked_scripts() {
        let dir = std::env::temp_dir().join(format!("kyberpipe-fb-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let big = dir.join("big.js");
        std::fs::write(&big, vec![b'a'; (MAX_FALLBACK_SCRIPT_BYTES as usize) + 16]).unwrap();
        assert!(read_bounded_script_file(&big).is_err());

        let small = dir.join("small.js");
        std::fs::write(&small, b"1 + 1").unwrap();
        assert_eq!(read_bounded_script_file(&small).unwrap(), "1 + 1");

        #[cfg(unix)]
        {
            let link = dir.join("link.js");
            std::os::unix::fs::symlink(&small, &link).unwrap();
            assert!(read_bounded_script_file(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
