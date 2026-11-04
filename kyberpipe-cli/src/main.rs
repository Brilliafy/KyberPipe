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
    let uid = unsafe { libc::getuid() };
    let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
        .unwrap_or_else(|_| format!("/run/user/{uid}"));
    let socket_path = std::path::PathBuf::from(runtime_dir).join("kyberpipe.sock");

    if !socket_path.exists() {
        return Err("KyberPipe background daemon is not running.\nStart KyberPipe desktop app or run: systemctl --user start kyberpiped".to_string());
    }

    let stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .map_err(|e| format!("Failed to connect to KyberPipe daemon: {e}"))?;

    let (reader, mut writer) = stream.into_split();
    let req_str = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    writer.write_all(format!("{req_str}\n").as_bytes())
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
        Commands::Status => {
            match query_daemon(serde_json::json!({"action": "status"})).await {
                Ok(resp) => {
                    let is_paired = resp.get("is_paired").and_then(|v| v.as_bool()).unwrap_or(false);
                    let peer_name = resp.get("peer_device_name").and_then(|v| v.as_str()).unwrap_or("None");
                    let status = resp.get("connection_status").and_then(|v| v.as_str()).unwrap_or("DISCONNECTED");
                    let method = resp.get("connection_method").and_then(|v| v.as_str()).unwrap_or("None");
                    let pqc = resp.get("pqc_algorithm").and_then(|v| v.as_str()).unwrap_or("NIST ML-KEM-768 + X25519");

                    println!("⚡ KyberPipe Status Indicator");
                    println!("===========================");
                    println!("Paired:              {}", if is_paired { format!("Yes ({peer_name})") } else { "No".to_string() });
                    println!("Connection Status:   {}", status);
                    println!("Transport Pathway:   {}", method);
                    println!("Post-Quantum KEM:    {}", pqc);
                    println!("Daemon IPC:          Active (/run/user/$UID/kyberpipe.sock)");
                }
                Err(e) => {
                    eprintln!("⚡ KyberPipe Status Indicator");
                    eprintln!("===========================");
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Send { payload } => {
            match query_daemon(serde_json::json!({"action": "send_text", "payload": payload})).await {
                Ok(resp) => {
                    let status = resp.get("status").and_then(|v| v.as_str()).unwrap_or("error");
                    if status == "ok" {
                        println!("✓ Sent text payload ({} bytes) over post-quantum encrypted QUIC", payload.len());
                    } else {
                        let msg = resp.get("message").and_then(|v| v.as_str()).unwrap_or("Unknown error");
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
                // Strip file:// prefix if passed from file managers
                let clean_path = p.strip_prefix("file://").unwrap_or(p);
                match query_daemon(serde_json::json!({"action": "send_file", "path": clean_path})).await {
                    Ok(resp) => {
                        let status = resp.get("status").and_then(|v| v.as_str()).unwrap_or("error");
                        if status == "ok" {
                            let name = resp.get("file_name").and_then(|v| v.as_str()).unwrap_or(clean_path);
                            let size = resp.get("file_size").and_then(|v| v.as_u64()).unwrap_or(0);
                            println!("✓ Initiated P2P transfer for '{name}' ({size} bytes)");
                        } else {
                            let msg = resp.get("message").and_then(|v| v.as_str()).unwrap_or("Unknown error");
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
                match query_daemon(serde_json::json!({"action": "send_text", "payload": buffer})).await {
                    Ok(_) => println!("✓ Streamed {} bytes from stdin to paired device", buffer.len()),
                    Err(e) => {
                        eprintln!("✗ Stream failed: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                println!("Error: Non-TTY stdin pipe input required. Example: cat file.txt | kyberpipe stream");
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
