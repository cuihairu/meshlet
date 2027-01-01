//! Local IPC between `meshlet-agent` and same-machine clients (the Tauri tray,
//! the CLI, future tooling). The request/response protocol is transport-neutral;
//! UDS is used on Unix and a named-pipe-backed UDS shim is used on Windows.
//!
//! Security boundary: local-only, read-only methods. No tokens are accepted or
//! emitted, and the socket file is created with owner-only permissions on Unix.
//! The handoff file is published atomically (`.tmp` + rename) so a stale socket
//! path can never be mistaken for a live endpoint.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Handoff file published by the agent (`{state_dir}/local-agent.json`).
pub const HANDOFF_FILE: &str = "local-agent.json";
/// Socket file name inside `state_dir` (mapped to a named pipe on Windows).
pub const SOCKET_FILE: &str = "local-agent.sock";
/// Maximum encoded request/response body (4 MiB).
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
/// Protocol version; a client mismatch is an explicit error, never a silent fallback.
pub const PROTOCOL_VERSION: u32 = 1;

/// Read-only operations exposed by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Request {
    /// Liveness/version probe.
    Ping,
    /// `{state_dir}/tray/status.json` plus tier information.
    Status,
    /// WireGuard peer readings (shape compatible with the old tray `get_peers`).
    Peers,
    /// `{state_dir}/direct-peers.json`.
    DirectPeers,
    /// `{state_dir}/versions.json`: the hub's and every node's build version.
    Versions,
    /// Structured network diagnostics snapshot.
    Diagnostics,
    /// Top-level `agent.toml` keys, with secret fields removed.
    Config,
    /// Coexistence health check report (`meshlet-network::doctor::DoctorReport`).
    Doctor,
    /// Built-in host doctor report (`meshlet-agent::doctor::DoctorReport`).
    DoctorCheck,
    /// Ask the agent to perform a bounded, idempotent repair for a diagnostic code.
    DoctorRepair { code: String },
    /// Full netcheck pipeline executed by the agent: snapshot + gateway/public/
    /// DNS probes + classification, returning a `NetCheckVerdict`. Probing runs
    /// in the agent so the CLI never spawns `ping`/`wg`/`sc` itself.
    Netcheck,
    /// Local OS identity and published services snapshot (in-memory cache).
    HostInfo,
    /// Re-read `[[services.publish]]` from agent.toml and refresh the in-memory
    /// host/services snapshot (used after the tray edits the config).
    RefreshHostInfo,
    /// Read-only proxy listener states and eligible peers. Never carries targets.
    ProxyStatus,
}

impl Request {
    pub fn as_str(&self) -> &'static str {
        match self {
            Request::Ping => "ping",
            Request::Status => "status",
            Request::Peers => "peers",
            Request::DirectPeers => "direct_peers",
            Request::Versions => "versions",
            Request::Diagnostics => "diagnostics",
            Request::Config => "config",
            Request::Doctor => "doctor",
            Request::DoctorCheck => "doctor_check",
            Request::DoctorRepair { .. } => "doctor_repair",
            Request::Netcheck => "netcheck",
            Request::HostInfo => "host_info",
            Request::RefreshHostInfo => "refresh_host_info",
            Request::ProxyStatus => "proxy_status",
        }
    }
}

/// A single response frame. `ok=false` always carries a human-readable error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub error: Option<String>,
    pub version: u32,
}

impl Response {
    pub fn success(data: Value) -> Self {
        Self {
            ok: true,
            data,
            error: None,
            version: PROTOCOL_VERSION,
        }
    }

    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: Value::Null,
            error: Some(error.into()),
            version: PROTOCOL_VERSION,
        }
    }
}

/// Contents of the atomically published handoff file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Handoff {
    pub socket_path: String,
    pub pid: u32,
    pub version: u32,
}

pub fn handoff_path(state_dir: &Path) -> PathBuf {
    state_dir.join(HANDOFF_FILE)
}

pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SOCKET_FILE)
}

/// Fallback socket name when the canonical path is occupied by a stale,
/// undeletable file: `local-agent-<pid>.sock`. Deterministic and unique per
/// agent process so two live agents never collide.
pub fn socket_path_with_suffix(state_dir: &Path, pid: u32) -> PathBuf {
    state_dir.join(format!("local-agent-{pid}.sock"))
}

pub fn write_handoff(state_dir: &Path, handoff: &Handoff) -> std::io::Result<()> {
    let body = serde_json::to_vec(handoff).map_err(std::io::Error::other)?;
    let target = handoff_path(state_dir);
    // PID-scoped temp file: two concurrent agents must not clobber each
    // other's partially written handoff before rename.
    let tmp = state_dir.join(format!("{HANDOFF_FILE}.{}.tmp", handoff.pid));
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, target)
}

fn read_handoff(state_dir: &Path) -> Result<Handoff, String> {
    let text = std::fs::read_to_string(handoff_path(state_dir))
        .map_err(|e| format!("cannot read local agent handoff: {e}"))?;
    let handoff: Handoff =
        serde_json::from_str(&text).map_err(|e| format!("invalid local agent handoff: {e}"))?;
    if handoff.version != PROTOCOL_VERSION {
        return Err(format!(
            "local agent protocol {} (client expects {})",
            handoff.version, PROTOCOL_VERSION
        ));
    }
    Ok(handoff)
}

// ── framing ────────────────────────────────────────────────────────────────────

fn write_frame<S: Write>(stream: &mut S, body: &[u8]) -> std::io::Result<()> {
    if body.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC frame too large",
        ));
    }
    let len = (body.len() as u32).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(body)?;
    stream.flush()
}

fn read_frame<S: Read>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC frame too large",
        ));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body)?;
    Ok(body)
}

// ── transport ──────────────────────────────────────────────────────────────────

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

#[cfg(unix)]
fn configure_stream(stream: &UnixStream) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))
}

#[cfg(windows)]
fn configure_stream(stream: &UnixStream) -> std::io::Result<()> {
    // uds_windows maps these onto pipe timeouts. Without them a wedged agent
    // can block a tray poll forever (the Unix path has always had this bound).
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))
}

/// Running IPC listener. Dropping it stops the accept loop and clears both the
/// handoff file and the socket file, so a stale endpoint is never advertised.
pub struct Server {
    path: PathBuf,
    state_dir: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    pub fn socket_path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
        // Only clear a handoff that still points at this process/socket. A
        // newer agent may have legitimately taken over; deleting its handoff
        // would silently disconnect every client.
        if let Ok(handoff) = read_handoff(&self.state_dir) {
            if handoff.pid == std::process::id()
                && Path::new(&handoff.socket_path) == self.path.as_path()
            {
                let _ = std::fs::remove_file(handoff_path(&self.state_dir));
            }
        }
    }
}

/// Start the local IPC server. `handler` must be read-only and must never
/// expose secrets; the agent supplies that boundary.
pub fn start_server<F>(state_dir: &Path, handler: F) -> Result<Server, String>
where
    F: Fn(Request) -> Response + Send + Sync + 'static,
{
    std::fs::create_dir_all(state_dir).map_err(|e| format!("create state dir: {e}"))?;
    let mut path = socket_path(state_dir);

    // A leftover file from a crash is safe to remove only if nothing is
    // listening on it. A successful connect means another live agent owns it:
    // never fall back and overwrite its handoff. The old behaviour let a
    // duplicate agent briefly steal clients and then delete the handoff file
    // when the instance lock rejected it, disconnecting the running agent.
    if path.exists() {
        match UnixStream::connect(&path) {
            Ok(_) => {
                return Err(format!(
                    "local IPC socket {} is already owned by a live agent",
                    path.display()
                ));
            }
            Err(_) => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    // On Windows the socket is an AF_UNIX reparse point. Under a restricted
    // token it may not be deletable (ACL denies DELETE) even though nothing is
    // listening — `bind` then fails with AddrInUse forever. Fall back to a
    // unique path and publish it through the handoff file, which clients
    // already treat as the source of truth. This keeps a stale, undeletable
    // socket from permanently disabling local IPC.
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            // Race: another agent may have bound between the connect check and
            // this bind. If that socket is live, fail instead of publishing a
            // competing handoff. If it is an undeletable stale Windows reparse
            // point (ACL denies DELETE), the pid-scoped fallback still applies.
            if UnixStream::connect(&path).is_ok() {
                return Err(format!(
                    "local IPC socket {} is already owned by a live agent",
                    path.display()
                ));
            }
            let fallback = socket_path_with_suffix(state_dir, std::process::id());
            if fallback == path {
                return Err(format!("bind local socket: {error}"));
            }
            path = fallback;
            UnixListener::bind(&path).map_err(|e| format!("bind local socket: {e}"))?
        }
        Err(error) => return Err(format!("bind local socket: {error}")),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set nonblocking: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let handler = Arc::new(handler);
    let loop_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("meshlet-local-ipc".into())
        .spawn(move || {
            while !loop_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let handler = Arc::clone(&handler);
                        let _ = std::thread::Builder::new()
                            .name("meshlet-local-ipc-peer".into())
                            .spawn(move || {
                                if configure_stream(&stream).is_ok() {
                                    let _ = serve_peer(&mut stream, handler.as_ref());
                                }
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("spawn IPC thread: {e}"))?;

    let handoff = Handoff {
        socket_path: path.to_string_lossy().into_owned(),
        pid: std::process::id(),
        version: PROTOCOL_VERSION,
    };
    if let Err(error) = write_handoff(state_dir, &handoff) {
        // The accept thread owns the listener; without a handoff nobody can
        // reach it. Stop and join it, then remove the socket before returning
        // so a retry does not leak a thread or an undeletable endpoint.
        stop.store(true, Ordering::SeqCst);
        let _ = thread.join();
        let _ = std::fs::remove_file(&path);
        return Err(format!("publish IPC handoff: {error}"));
    }

    Ok(Server {
        path,
        state_dir: state_dir.to_path_buf(),
        stop,
        thread: Some(thread),
    })
}

fn serve_peer<S: Read + Write, F: Fn(Request) -> Response>(
    stream: &mut S,
    handler: &F,
) -> std::io::Result<()> {
    let body = read_frame(stream)?;
    let request: Request = serde_json::from_slice(&body).map_err(std::io::Error::other)?;
    let response = handler(request);
    let encoded = serde_json::to_vec(&response).map_err(std::io::Error::other)?;
    write_frame(stream, &encoded)
}

/// Call the agent over local IPC. Any failure is returned as an error so the
/// caller can report it or degrade honestly — never silently invent data.
pub fn call(state_dir: &Path, request: Request) -> Result<Value, String> {
    let handoff = read_handoff(state_dir)?;
    let path = PathBuf::from(&handoff.socket_path);
    let mut stream = UnixStream::connect(&path).map_err(|e| format!("connect local agent: {e}"))?;
    configure_stream(&stream).map_err(|e| format!("configure IPC stream: {e}"))?;
    let body = serde_json::to_vec(&request).map_err(|e| format!("encode request: {e}"))?;
    write_frame(&mut stream, &body).map_err(|e| format!("send request: {e}"))?;
    let response_body = read_frame(&mut stream).map_err(|e| format!("read response: {e}"))?;
    let response: Response =
        serde_json::from_slice(&response_body).map_err(|e| format!("decode response: {e}"))?;
    if response.version != PROTOCOL_VERSION {
        return Err(format!(
            "agent protocol {} (client expects {})",
            response.version, PROTOCOL_VERSION
        ));
    }
    if response.ok {
        Ok(response.data)
    } else {
        Err(response
            .error
            .unwrap_or_else(|| "agent returned an error".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_method_names_are_stable() {
        assert_eq!(Request::Ping.as_str(), "ping");
        assert_eq!(Request::DirectPeers.as_str(), "direct_peers");
        assert_eq!(Request::Versions.as_str(), "versions");
        assert_eq!(Request::Doctor.as_str(), "doctor");
        assert_eq!(Request::Netcheck.as_str(), "netcheck");
    }

    #[test]
    fn a_request_round_trips_as_its_method_name() {
        let json = serde_json::to_string(&Request::Versions).unwrap();
        assert_eq!(json, r#"{"method":"versions"}"#);
        assert_eq!(
            serde_json::from_str::<Request>(&json).unwrap(),
            Request::Versions
        );
    }

    #[test]
    fn response_success_and_failure_are_well_formed() {
        let ok = Response::success(serde_json::json!({"state": "online"}));
        assert!(ok.ok);
        assert_eq!(ok.data["state"], "online");
        assert_eq!(ok.version, PROTOCOL_VERSION);
        let err = Response::failure("nope");
        assert!(!err.ok);
        assert_eq!(err.error.as_deref(), Some("nope"));
    }

    #[test]
    fn fallback_socket_name_is_pid_scoped() {
        assert_eq!(
            socket_path_with_suffix(Path::new("state"), 4242),
            Path::new("state").join("local-agent-4242.sock")
        );
        assert_ne!(
            socket_path_with_suffix(Path::new("state"), 4242),
            socket_path_with_suffix(Path::new("state"), 4243)
        );
    }

    #[test]
    fn frames_round_trip() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, br#"{"method":"ping"}"#).unwrap();
        assert_eq!(
            read_frame(&mut buffer.as_slice()).unwrap(),
            br#"{"method":"ping"}"#
        );
    }

    #[test]
    fn oversized_frames_are_rejected() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, b"x").unwrap();
        buffer[0..4].copy_from_slice(&((MAX_FRAME as u32) + 1).to_be_bytes());
        assert!(read_frame(&mut buffer.as_slice()).is_err());
    }

    #[test]
    fn a_second_server_cannot_hijack_a_live_socket() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("meshlet-ipc-live-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let first = start_server(&dir, |_| Response::success(Value::Null)).unwrap();
        let second = start_server(&dir, |_| Response::success(Value::Null));
        assert!(
            second.is_err(),
            "a duplicate agent must not overwrite the live handoff"
        );
        // The running agent's handoff is untouched.
        let handoff = read_handoff(&dir).unwrap();
        assert_eq!(handoff.pid, std::process::id());

        drop(first);
        let third = start_server(&dir, |_| Response::success(Value::Null));
        assert!(
            third.is_ok(),
            "socket must be reusable after clean shutdown"
        );
        drop(third.unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drop_does_not_delete_a_newer_handoff() {
        let dir = std::env::temp_dir().join(format!(
            "meshlet-ipc-handoff-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let server = start_server(&dir, |_| Response::success(Value::Null)).unwrap();

        // Simulate a newer agent taking over the handoff.
        write_handoff(
            &dir,
            &Handoff {
                socket_path: "/tmp/new-agent.sock".into(),
                pid: std::process::id() + 1,
                version: PROTOCOL_VERSION,
            },
        )
        .unwrap();
        drop(server);
        assert!(
            handoff_path(&dir).exists(),
            "foreign handoff must survive drop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn handoff_write_failure_cleans_up_the_socket() {
        let dir = std::env::temp_dir().join(format!(
            "meshlet-ipc-badhandoff-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A directory at the handoff path makes rename fail.
        std::fs::create_dir(handoff_path(&dir)).unwrap();
        let result = start_server(&dir, |_| Response::success(Value::Null));
        assert!(result.is_err());
        assert!(
            !socket_path(&dir).exists(),
            "failed publish must not leave a socket behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
