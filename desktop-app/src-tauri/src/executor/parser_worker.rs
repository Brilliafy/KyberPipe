//! Isolated `--parser-worker` subprocess for untrusted byte parsing.
//!
//! Runs decompression (`flate2` zlib inflate for `kyberpipe://pair` deep links),
//! untrusted HTTP response framing/chunked decoding, and bounded JSON
//! inspection inside a fresh, zero-key child process confined by Linux
//! Landlock + `seccomp-bpf` + `PR_SET_DUMPABLE=0` + `PR_SET_NO_NEW_PRIVS=1`
//! + `RLIMIT_AS=256MiB` + `RLIMIT_CPU=5s`.
//!
//! Never falls back to unsandboxed in-process parsing if the worker cannot be
//! spawned.

use super::worker::apply_strict_compute_sandbox;
use crate::bounded_json::{DEFAULT_MAX_JSON_BYTES, DEFAULT_MAX_JSON_DEPTH, parse_bounded_json};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const PARSER_MAX_AS_BYTES: u64 = 256 << 20;
const PARSER_CPU_SECS: u64 = 5;
const PARSER_WALL_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_WORKER_STDIN_BYTES: usize = 2 * 1024 * 1024;
const MAX_WORKER_STDOUT_BYTES: usize = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ParserRequest {
    ValidatePairingPayload { data: String },
    ExtractHttpBody { raw_response_b64: String },
}

#[derive(Serialize, Deserialize)]
struct ParserResponse {
    ok: bool,
    value: Option<String>,
    error: Option<String>,
}

fn dispatch_parser_request(raw_input: &[u8]) -> ParserResponse {
    let req = match parse_bounded_json::<ParserRequest>(
        raw_input,
        MAX_WORKER_STDIN_BYTES,
        DEFAULT_MAX_JSON_DEPTH,
    ) {
        Ok(r) => r,
        Err(e) => {
            return ParserResponse {
                ok: false,
                value: None,
                error: Some(format!("Malformed parser worker request: {e}")),
            };
        }
    };

    match req {
        ParserRequest::ValidatePairingPayload { data } => {
            let valid = crate::commands::open::validate_pairing_payload_inner(&data);
            ParserResponse {
                ok: valid,
                value: None,
                error: None,
            }
        }
        ParserRequest::ExtractHttpBody { raw_response_b64 } => {
            match base64::engine::general_purpose::STANDARD.decode(&raw_response_b64) {
                Ok(raw_bytes) => {
                    match crate::commands::automation::extract_http_body_inner(&raw_bytes) {
                        Ok(body) => ParserResponse {
                            ok: true,
                            value: Some(body),
                            error: None,
                        },
                        Err(err) => ParserResponse {
                            ok: false,
                            value: None,
                            error: Some(err),
                        },
                    }
                }
                Err(e) => ParserResponse {
                    ok: false,
                    value: None,
                    error: Some(format!("Invalid base64 HTTP payload: {e}")),
                },
            }
        }
    }
}

/// Entrypoint when the binary is launched with `--parser-worker`.
pub fn run_parser_worker_main() {
    apply_strict_compute_sandbox(PARSER_MAX_AS_BYTES, PARSER_CPU_SECS);
    let mut input = Vec::new();
    let _ = std::io::stdin()
        .take((MAX_WORKER_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut input);
    let resp = dispatch_parser_request(&input);
    let encoded = serde_json::to_vec(&resp).unwrap_or_else(|_| {
        br#"{"ok":false,"value":null,"error":"Serialization failure"}"#.to_vec()
    });
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(&encoded);
    let _ = stdout.flush();
}

fn wait_with_wall_timeout(mut child: Child, timeout: Duration) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(format!("Parser worker exited abnormally: {status}"));
                }
                let mut out = Vec::new();
                if let Some(stdout) = child.stdout.take() {
                    stdout
                        .take((MAX_WORKER_STDOUT_BYTES + 1) as u64)
                        .read_to_end(&mut out)
                        .map_err(|e| format!("Parser worker stdout read failed: {e}"))?;
                }
                if out.len() > MAX_WORKER_STDOUT_BYTES {
                    return Err("Parser worker output exceeded maximum size".into());
                }
                return Ok(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Parser worker timed out".into());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Parser worker wait failed: {e}"));
            }
        }
    }
}

#[allow(dead_code)]
fn invoke_parser_worker(req: &ParserRequest) -> Result<ParserResponse, String> {
    let exe = std::env::current_exe().map_err(|e| format!("Cannot locate executable: {e}"))?;
    let payload =
        serde_json::to_vec(req).map_err(|e| format!("Failed to encode parser request: {e}"))?;
    if payload.len() > MAX_WORKER_STDIN_BYTES {
        return Err("Parser request exceeds maximum size".into());
    }

    let mut child = Command::new(&exe)
        .arg("--parser-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear()
        .spawn()
        .map_err(|e| format!("Parser worker unavailable (fail-closed): {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&payload)
            .map_err(|e| format!("Parser worker stdin write failed: {e}"))?;
    }

    let raw_out = wait_with_wall_timeout(child, PARSER_WALL_TIMEOUT)?;
    parse_bounded_json::<ParserResponse>(&raw_out, DEFAULT_MAX_JSON_BYTES, DEFAULT_MAX_JSON_DEPTH)
}

/// Validate a compressed/encoded `kyberpipe://pair?data=...` payload inside the
/// isolated zero-key parser worker (production builds) or directly in unit tests.
pub fn run_parser_validate_pairing(data: &str) -> bool {
    #[cfg(test)]
    {
        crate::commands::open::validate_pairing_payload_inner(data)
    }
    #[cfg(not(test))]
    {
        match invoke_parser_worker(&ParserRequest::ValidatePairingPayload {
            data: data.to_string(),
        }) {
            Ok(resp) => resp.ok,
            Err(e) => {
                tracing::warn!(
                    "[ParserSandbox] Pairing deep-link check rejected (fail-closed): {e}"
                );
                false
            }
        }
    }
}

/// Parse HTTP response status/headers/chunked body inside the isolated zero-key
/// parser worker (production builds) or directly in unit tests.
pub fn run_parser_extract_http_body(raw_response: &[u8]) -> Result<String, String> {
    #[cfg(test)]
    {
        crate::commands::automation::extract_http_body_inner(raw_response)
    }
    #[cfg(not(test))]
    {
        let raw_response_b64 = base64::engine::general_purpose::STANDARD.encode(raw_response);
        let resp = invoke_parser_worker(&ParserRequest::ExtractHttpBody { raw_response_b64 })?;
        if resp.ok {
            resp.value
                .ok_or_else(|| "Parser worker returned empty body".to_string())
        } else {
            Err(resp
                .error
                .unwrap_or_else(|| "Parser worker rejected HTTP response".to_string()))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod sandbox_tests {
    use super::*;

    #[test]
    fn parser_worker_validates_deep_link_and_chunked_http_inside_jail() {
        if std::env::var_os("KYBERPIPE_TEST_PARSER_WORKER").is_some() {
            run_parser_worker_main();
            return;
        }

        let exe = std::env::current_exe().unwrap();

        // 1. Test zlib deep-link payload parsing inside Landlock + seccomp jail.
        let json = format!(
            r#"{{"pairing_nonce_hex":"0123456789abcdef0123456789abcdef","server_cert_hash":"{}"}}"#,
            "0".repeat(64)
        );
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(json.as_bytes()).unwrap();
        let data = base64::engine::general_purpose::STANDARD.encode(enc.finish().unwrap());
        let req1 = serde_json::to_vec(&ParserRequest::ValidatePairingPayload { data }).unwrap();

        let mut child1 = Command::new(&exe)
            .args([
                "--exact",
                "executor::parser_worker::sandbox_tests::parser_worker_validates_deep_link_and_chunked_http_inside_jail",
            ])
            .env("KYBERPIPE_TEST_PARSER_WORKER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child1.stdin.take().unwrap().write_all(&req1).unwrap();
        let out1 = wait_with_wall_timeout(child1, Duration::from_secs(5)).unwrap();
        // Child test harness prints "running 1 test..." around stdout if run through test harness;
        // extract the JSON object emitted on stdout.
        let s1 = String::from_utf8_lossy(&out1);
        let json_slice1 = s1
            .find("{\"ok\"")
            .map(|idx| &s1.as_bytes()[idx..])
            .expect("parser response JSON on stdout");
        let resp1: ParserResponse = parse_bounded_json(
            json_slice1
                .split(|&b| b == b'}')
                .next()
                .map(|_| json_slice1)
                .unwrap(),
            DEFAULT_MAX_JSON_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
        )
        .unwrap_or_else(|_| {
            // Strip any trailing test harness lines if present
            let end = s1[s1.find("{\"ok\"").unwrap()..]
                .find('}')
                .map(|e| s1.find("{\"ok\"").unwrap() + e + 1)
                .unwrap();
            serde_json::from_str(&s1[s1.find("{\"ok\"").unwrap()..end]).unwrap()
        });
        assert!(resp1.ok, "deep-link parse must succeed inside jail");

        // 2. Test chunked HTTP response parsing inside Landlock + seccomp jail.
        let raw_http =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let req2 = serde_json::to_vec(&ParserRequest::ExtractHttpBody {
            raw_response_b64: base64::engine::general_purpose::STANDARD.encode(raw_http),
        })
        .unwrap();

        let mut child2 = Command::new(&exe)
            .args([
                "--exact",
                "executor::parser_worker::sandbox_tests::parser_worker_validates_deep_link_and_chunked_http_inside_jail",
            ])
            .env("KYBERPIPE_TEST_PARSER_WORKER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child2.stdin.take().unwrap().write_all(&req2).unwrap();
        let out2 = wait_with_wall_timeout(child2, Duration::from_secs(5)).unwrap();
        let s2 = String::from_utf8_lossy(&out2);
        let start2 = s2.find("{\"ok\"").expect("parser response JSON on stdout");
        let end2 = start2 + s2[start2..].find('}').unwrap() + 1;
        let resp2: ParserResponse = serde_json::from_str(&s2[start2..end2]).unwrap();
        assert!(resp2.ok);
        assert_eq!(resp2.value.as_deref(), Some("hello"));
    }
}
