//! Pure IPC client for the local agent (directive 2026-12-11: "cli 只连接获取
//! 数据 不回退").
//!
//! Every network/diagnostic reading the CLI displays comes from this machine's
//! agent over `meshlet-local-ipc`. There is **no fallback**: no local
//! `SystemBackend`, no `sc` / `wg` / `ping` probes, no status/config file
//! reads for display purposes. When the agent is unreachable the command
//! prints the error and exits non-zero — an absent agent must never be
//! papered over with locally invented data (the old fallback could not see
//! WireGuardNT peers at all and printed an empty table as if it were truth).
//!
//! Deliberate exceptions (writers and hub credentials, not readings):
//! - `task *` reads `server_url` / `api_token` from `agent.toml` — secrets
//!   never cross the IPC boundary (`Request::Config` strips them);
//! - `peer dial` *writes* `direct-request.json` and polls `direct-result.json`
//!   (the agent's dial write channel);
//! - `join` / `update` / `__apply-update` operate on `agent.toml` and the
//!   updater state directly — they are writers, not readers.

use meshlet_local_ipc::Request;
use serde::de::DeserializeOwned;

/// Raw IPC value. On any failure (no handoff file, socket refused, protocol
/// mismatch, agent-side error) print to stderr and exit with `code`.
pub(crate) fn value_or_exit(request: Request, code: i32) -> serde_json::Value {
    match try_value(request) {
        Ok(value) => value,
        Err(error) => exit_unreachable(&error, code),
    }
}

/// Decode the IPC value into the caller's type. A malformed reply is treated
/// the same as an unreachable agent: it means this CLI and the running agent
/// disagree, and printing half-parsed data would be worse than stopping.
pub(crate) fn typed_or_exit<T: DeserializeOwned>(request: Request, code: i32) -> T {
    let name = request.as_str();
    match try_typed(request) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("meshlet: {name}: {error}");
            std::process::exit(code);
        }
    }
}

/// Non-exiting variant for secondary readings: the primary command already
/// succeeded, so a failed side-table (e.g. RTT enrichment) is reported by the
/// caller instead of killing the whole output.
pub(crate) fn try_typed<T: DeserializeOwned>(request: Request) -> Result<T, String> {
    let value = try_value(request)?;
    serde_json::from_value(value).map_err(|error| format!("malformed agent reply: {error}"))
}

fn try_value(request: Request) -> Result<serde_json::Value, String> {
    meshlet_local_ipc::call(&crate::cli::local_state::state_dir(), request)
}

/// The uniform "agent unreachable" failure: the raw error (handoff missing,
/// connect refused, timeout, protocol mismatch) plus the one action the user
/// can take.
pub(crate) fn exit_unreachable(error: &str, code: i32) -> ! {
    eprintln!("meshlet: cannot reach the local agent over IPC: {error}");
    eprintln!("  hint: is meshlet-agent running? (it owns every reading this command shows)");
    std::process::exit(code);
}
