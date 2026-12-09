use clap::{Parser, Subcommand};
use std::io::{self, Read};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

#[derive(Parser)]
#[command(name = "kyberpipe")]
#[command(about = "Sovereign P2P Post-Quantum CLI Companion for Kyberpipe Ring", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print live transport path, latency, and paired device status
    Status,

    /// Send instant text payload directly to paired devices
    Send {
        /// Text payload to send
        payload: String,
    },

    /// Send file(s) to paired phone companion (Nautilus & Dolphin file manager integration)
    SendFile {
        /// Path(s) of files to transmit
        #[arg(required = true)]
        paths: Vec<String>,
    },

    /// Stream input directly over QUIC tunnel (supports non-TTY stdin redirection)
    Stream,
}

async fn query_daemon(req: serde_json::Value) -> Result<serde_json::Value, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let uid = unsafe { libc::getuid() };
    let runtime_dir =
        std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| format!("/run/user/{uid}"));
    let socket_path = std::path::PathBuf::from(runtime_dir).join("kyberpipe.sock");

    if let Some(parent) = socket_path.parent() {
        let parent_meta = std::fs::symlink_metadata(parent).map_err(|_| {
            "KyberPipe runtime directory is unavailable or inaccessible.".to_string()
        })?;
        if parent_meta.file_type().is_symlink()
            || parent_meta.uid() != uid
            || (parent_meta.mode() & 0o077) != 0
        {
            return Err(
                "Refusing to connect: runtime directory has unsafe ownership or permissions."
                    .to_string(),
            );
        }
    }

    let sock_meta = std::fs::symlink_metadata(&socket_path).map_err(|_| {
        "KyberPipe background daemon is not running.\nStart KyberPipe desktop app or run: systemctl --user start kyberpiped".to_string()
    })?;
    if !sock_meta.file_type().is_socket()
        || sock_meta.uid() != uid
        || (sock_meta.mode() & 0o077) != 0
    {
        return Err(
            "Refusing to connect: kyberpipe.sock has unsafe ownership or permissions.".to_string(),
        );
    }

    let stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .map_err(|e| format!("Failed to connect to KyberPipe daemon: {e}"))?;

    let (reader, mut writer) = stream.into_split();
    let req_str = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    writer
        .write_all(format!("{req_str}\n").as_bytes())
        .await
        .map_err(|e| format!("Failed to send command to daemon: {e}"))?;

    let mut lines = tokio::io::BufReader::new(reader).lines();
    if let Some(line) = lines.next_line().await.map_err(|e| e.to_string())? {
        let resp: serde_json::Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        Ok(resp)
    } else {
        Err("Daemon closed connection without response".to_string())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Status => match query_daemon(serde_json::json!({"action": "status"})).await {
            Ok(resp) => {
                let is_paired = resp
                    .get("is_paired")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let peer_name = resp
                    .get("peer_device_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None");
                let status = resp
                    .get("connection_status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("DISCONNECTED");
                let method = resp
                    .get("connection_method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None");
                let pqc = resp
                    .get("pqc_algorithm")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Hybrid X25519 + ML-KEM-768");
                let endpoint_id = resp
                    .get("endpoint_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let relay_url = resp
                    .get("relay_url")
                    .and_then(|v| v.as_str())
                    .unwrap_or("None");
                let tor_active = resp
                    .get("tor_shield_active")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let direct_p2p = resp
                    .get("direct_p2p_enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let personal_relay = resp
                    .get("personal_relay_enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                println!("⚡ KyberPipe Status Indicator");
                println!("===========================");
                println!(
                    "Paired:              {}",
                    if is_paired {
                        format!("Yes ({peer_name})")
                    } else {
                        "No".to_string()
                    }
                );
                println!("Connection Status:   {}", status);
                println!("Transport Pathway:   {}", method);
                if !endpoint_id.is_empty() {
                    println!("iroh EndpointId:     {}", endpoint_id);
                }
                println!(
                    "Home Relay URL:      {}",
                    if relay_url.is_empty() {
                        "Direct / Pending"
                    } else {
                        relay_url
                    }
                );
                println!(
                    "Direct P2P Accel:    {}",
                    if direct_p2p {
                        "Enabled"
                    } else {
                        "Disabled (Relay-Only)"
                    }
                );
                println!(
                    "Tor Metadata Shield: {}",
                    if tor_active { "Active (Arti)" } else { "Off" }
                );
                println!(
                    "Personal Home Relay: {}",
                    if personal_relay { "Enabled" } else { "Off" }
                );
                println!("Post-Quantum Crypto: {}", pqc);
                println!("Daemon IPC:          Active (/run/user/$UID/kyberpipe.sock)");
            }
            Err(e) => {
                eprintln!("⚡ KyberPipe Status Indicator");
                eprintln!("===========================");
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Send { payload } => {
            match query_daemon(serde_json::json!({"action": "send_text", "payload": payload})).await
            {
                Ok(resp) => {
                    let status = resp
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("error");
                    if status == "ok" {
                        println!(
                            "✓ Sent text payload ({} bytes) over post-quantum encrypted QUIC",
                            payload.len()
                        );
                    } else {
                        let msg = resp
                            .get("message")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Unknown error");
                        eprintln!("✗ Failed to send text: {msg}");
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("✗ Error communicating with daemon: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::SendFile { paths } => {
            for p in paths {
                let clean_path = decode_file_arg(p);
                match query_daemon(serde_json::json!({"action": "send_file", "path": clean_path}))
                    .await
                {
                    Ok(resp) => {
                        let status = resp
                            .get("status")
                            .and_then(|v| v.as_str())
                            .unwrap_or("error");
                        if status == "ok" {
                            let name = resp
                                .get("file_name")
                                .and_then(|v| v.as_str())
                                .unwrap_or(&clean_path);
                            let size = resp.get("file_size").and_then(|v| v.as_u64()).unwrap_or(0);
                            println!("✓ Initiated P2P transfer for '{name}' ({size} bytes)");
                        } else {
                            let msg = resp
                                .get("message")
                                .and_then(|v| v.as_str())
                                .unwrap_or("Unknown error");
                            eprintln!("✗ Failed to send '{clean_path}': {msg}");
                        }
                    }
                    Err(e) => {
                        eprintln!("✗ Error communicating with daemon for '{clean_path}': {e}");
                        std::process::exit(1);
                    }
                }
            }
        }
        Commands::Stream => {
            let mut stdin = io::stdin();
            let mut buffer = String::new();

            if !is_terminal::is_terminal(&stdin) {
                stdin.read_to_string(&mut buffer)?;
                if buffer.is_empty() {
                    println!("Stdin pipe input was empty.");
                    return Ok(());
                }
                match query_daemon(serde_json::json!({"action": "send_text", "payload": buffer}))
                    .await
                {
                    Ok(_) => println!(
                        "✓ Streamed {} bytes from stdin to paired device",
                        buffer.len()
                    ),
                    Err(e) => {
                        eprintln!("✗ Stream failed: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                println!(
                    "Error: Non-TTY stdin pipe input required. Example: cat file.txt | kyberpipe stream"
                );
            }
        }
    }

    Ok(())
}

// Inline implementation of is_terminal trait check
mod is_terminal {
    use std::io;
    pub fn is_terminal(_stream: &io::Stdin) -> bool {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            rustix::termios::tcgetattr(io::stdin().as_fd()).is_ok()
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
}

/// Normalize a path argument passed from desktop file managers (`%U` may supply
/// `file:///path/with%20spaces` or `file://localhost/path`).
fn decode_file_arg(raw: &str) -> String {
    let rest = if let Some(after) = raw.strip_prefix("file://localhost") {
        after
    } else if let Some(after) = raw.strip_prefix("file://") {
        after
    } else {
        return raw.to_string();
    };
    let bytes = rest.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            let b = ((hi << 4) | lo) as u8;
            if b != 0 {
                decoded.push(b);
            }
            i += 3;
            continue;
        }
        if bytes[i] != 0 {
            decoded.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8(decoded).unwrap_or_else(|_| rest.to_string())
}

#[cfg(test)]
mod tests {
    use super::decode_file_arg;

    #[test]
    fn decode_file_arg_handles_file_uris_and_plain_paths() {
        assert_eq!(decode_file_arg("/tmp/a.txt"), "/tmp/a.txt");
        assert_eq!(
            decode_file_arg("file:///home/user/My%20File%20%231.pdf"),
            "/home/user/My File #1.pdf"
        );
        assert_eq!(
            decode_file_arg("file://localhost/tmp/test%00evil.txt"),
            "/tmp/testevil.txt"
        );
    }
}
