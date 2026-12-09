//! Pre-parse depth and byte-size bounds for untrusted JSON payloads.
//!
//! Enforces a linear O(n) single-pass structural scan before calling
//! `serde_json`, neutralizing stack-overflow and resource-exhaustion
//! vulnerabilities (e.g. deeply nested arrays/objects) even when `serde_json`
//! parses untrusted QUIC frames, UDS IPC messages, or deep-link blobs.

use serde::de::DeserializeOwned;

/// Default maximum JSON nesting depth accepted on untrusted inputs.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 16;

/// Default maximum JSON payload size accepted on untrusted wire inputs (2 MiB).
pub const DEFAULT_MAX_JSON_BYTES: usize = 2 * 1024 * 1024;

/// Verify byte length and structural nesting depth before invoking `serde_json`.
pub fn check_json_bounds(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<(), String> {
    if bytes.len() > max_bytes {
        return Err(format!(
            "JSON payload size ({} bytes) exceeds maximum ({max_bytes} bytes)",
            bytes.len()
        ));
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(format!(
                        "JSON nesting depth exceeds maximum allowed ({max_depth})"
                    ));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Deserialize a typed struct `T` from untrusted bytes after verifying size and depth bounds.
pub fn parse_bounded_json<T: DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<T, String> {
    check_json_bounds(bytes, max_bytes, max_depth)?;
    serde_json::from_slice(bytes).map_err(|e| format!("Invalid JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Sample {
        action: String,
    }

    #[test]
    fn rejects_deeply_nested_json_before_serde_recursion() {
        let mut deep = "[".repeat(64);
        deep.push_str(&"]".repeat(64));
        let err = parse_bounded_json::<serde_json::Value>(
            deep.as_bytes(),
            DEFAULT_MAX_JSON_BYTES,
            DEFAULT_MAX_JSON_DEPTH,
        )
        .unwrap_err();
        assert!(err.contains("nesting depth"));
    }

    #[test]
    fn rejects_oversized_payload() {
        let huge = br#"{"action":"ping"}"#;
        let err = parse_bounded_json::<Sample>(huge, 4, DEFAULT_MAX_JSON_DEPTH).unwrap_err();
        assert!(err.contains("exceeds maximum"));
    }

    #[test]
    fn ignores_brackets_inside_escaped_strings() {
        let payload = br#"{"action":"[[[[[[[[[[[[[[[[[[[\\\"ok\\\""}"#;
        let parsed: Sample =
            parse_bounded_json(payload, DEFAULT_MAX_JSON_BYTES, DEFAULT_MAX_JSON_DEPTH).unwrap();
        assert_eq!(parsed.action, "[[[[[[[[[[[[[[[[[[[\\\"ok\\\"");
    }
}
