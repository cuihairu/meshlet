//! Bootstrap registration (ZeroTier-style): without a `device_token`, register this machine with the control center using a
//! bootstrap token, filing a **Pending** request to await approval or rejection.
//!
//! Lifecycle: first boot -> generate a local WireGuard keypair (private key written to a 0600 file, ADR-010:
//! the private key never leaves the device) -> `POST /api/v1/device-registrations` with the public key -> obtain the
//! agent credential (issued **this one time only**, written as 0600 `{state_dir}/device_token`) -> keep alive with
//! heartbeats during the pending-approval period (so the control center can see the device is alive) -> after
//! approval, enter the normal plan-fetch loop.
//!
//! Credential resolution order (first that resolves wins, no double registration):
//! 1. `device_token` from config (the invitation path, §11.2);
//! 2. the `{state_dir}/device_token` file (issued by an earlier bootstrap registration, reused across restarts);
//! 3. the bootstrap token `bootstrap_token` (the ZeroTier-style registration path, this module).

use std::path::{Path, PathBuf};

use meshlet_config::AgentConfig;
use meshlet_network::keys;

/// Agent credential file (issued by bootstrap registration, 0600; reused after a restart, never re-registered).
pub fn device_token_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join("device_token")
}

/// Platform identifier (a registration-request field; shared with the server-side `Platform` enum).
fn platform_str() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Resolve the device credential: config `device_token` -> credential file -> bootstrap registration.
/// Returns the config with the credential filled in (`device_token` in place).
pub fn resolve_device_token(config: AgentConfig) -> Result<AgentConfig, String> {
    if config
        .device_token
        .as_deref()
        .unwrap_or_default()
        .trim()
        .is_empty()
    {
        let token_path = device_token_path(&config.state_dir);
        if let Ok(saved) = std::fs::read_to_string(&token_path) {
            let saved = saved.trim();
            if !saved.is_empty() {
                tracing::info!(
                    path = %token_path.display(),
                    "using the saved agent token"
                );
                return Ok(with_token(config, saved.to_string()));
            }
        }
        let bootstrap = config
            .bootstrap_token
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_string();
        if bootstrap.is_empty() {
            return Err(
                "[dataplane] enabled but no device_token or bootstrap_token is configured \
                 (set agent.device_token, or agent.bootstrap_token for self-registration; \
                 agent.device_name defaults to the machine hostname)"
                    .into(),
            );
        }
        return register(config, &bootstrap);
    }
    Ok(config)
}

#[cfg(windows)]
fn machine_id() -> Result<String, String> {
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
    };
    let path: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0"
        .encode_utf16()
        .collect();
    let name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();
    let mut buffer = [0u16; 128];
    let mut bytes = std::mem::size_of_val(&buffer) as u32;
    // SAFETY: both strings are terminated and the output buffer is sized in bytes.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if result != 0 {
        return Err(format!("read MachineGuid: Windows error {result}"));
    }
    Ok(String::from_utf16_lossy(&buffer)
        .trim_end_matches('\0')
        .to_owned())
}

#[cfg(not(windows))]
fn machine_id() -> Result<String, String> {
    std::fs::read_to_string("/etc/machine-id").map_err(|e| format!("read machine-id: {e}"))
}

fn fingerprint(server: &str, machine: &str) -> Result<String, String> {
    let id = machine.trim().to_ascii_lowercase();
    if id.is_empty() {
        return Err("machine identity unavailable".into());
    }
    Ok(meshlet_domain::token_hash(&format!(
        "meshlet-machine-v1\0{}\0{}\0{id}",
        platform_str(),
        server.trim_end_matches('/')
    )))
}

// Persist before sending: a lost HTTP response must never spend a second use.
fn registration_secret(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(text),
        Ok(_) => Err("invalid registration secret".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let secret = meshlet_domain::generate_token();
            write_secret_file(path, &secret)?;
            Ok(secret)
        }
        Err(e) => Err(format!("read registration secret: {e}")),
    }
}

fn register(config: AgentConfig, bootstrap_token: &str) -> Result<AgentConfig, String> {
    let (resp, secret_file, _) = request_registration(&config, bootstrap_token)?;
    save_credential(&config, &resp, &secret_file)?;
    Ok(with_token(config, resp.agent_token))
}

pub(crate) enum Enrollment {
    Pending {
        request_id: String,
        public_key: String,
    },
    Denied,
    Active,
}

/// Poll with the original installation secret, including after a reboot.
/// A pending or denied response can never enter the normal agent loop.
pub(crate) fn automatic_registration(config: &AgentConfig) -> Result<Enrollment, String> {
    let (resp, secret_file, public_key) = request_registration(config, "")?;
    match resp.status.as_str() {
        "active" => {
            save_credential(config, &resp, &secret_file)?;
            Ok(Enrollment::Active)
        }
        "pending" => Ok(Enrollment::Pending {
            request_id: resp.device_id,
            public_key,
        }),
        "denied" => Ok(Enrollment::Denied),
        _ => Err("unexpected registration status".into()),
    }
}

/// device_name defaults to the machine hostname: a fresh install should not
/// need a hand-written config line just to appear in the approval queue.
fn registration_device_name(config: &AgentConfig) -> Result<String, String> {
    config
        .device_name
        .clone()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(crate::ssh_sync::local_hostname)
        .ok_or_else(|| {
            "agent.device_name must be configured for self-registration when the machine \
             hostname is unavailable (it identifies the device in the control center's \
             approval queue)"
                .into()
        })
}

fn request_registration(
    config: &AgentConfig,
    bootstrap_token: &str,
) -> Result<(crate::server::RegisterDeviceResponse, PathBuf, String), String> {
    let device_name = registration_device_name(config)?;
    let key_file = config.dataplane.private_key_file.clone().ok_or(
        "agent.dataplane.private_key_file must be configured for self-registration (the \
             local private key is generated there, never sent to the server)",
    )?;

    // The local keypair: if the file already exists, derive the public key only (leave the private key alone - a
    // reinstall does not change the key); otherwise generate one and write it to disk.
    let (_private_key, public_key) = match std::fs::read_to_string(&key_file) {
        Ok(existing) => {
            let existing = existing.trim().to_string();
            let public = keys::public_from_private(&existing)?;
            (existing, public)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (private, public) = keys::generate_keypair()?;
            write_secret_file(Path::new(&key_file), &private)?;
            tracing::info!(path = %key_file, "generated the local wireguard keypair");
            (private, public)
        }
        Err(e) => return Err(format!("read private key: {e}")),
    };

    let machine = fingerprint(&config.server_url, &machine_id()?)?;
    // A retry secret disclosed to one server must not authorize a request
    // against a different server, even if the user changes the URL on retry.
    let secret_file = Path::new(&key_file).with_extension(format!("{machine}.enrollment"));
    let secret = registration_secret(&secret_file)?;
    let resp = crate::server::register_device(
        &config.server_url,
        bootstrap_token,
        &device_name,
        &public_key,
        platform_str(),
        &machine,
        &secret,
    )?;
    Ok((resp, secret_file, public_key))
}

fn save_credential(
    config: &AgentConfig,
    resp: &crate::server::RegisterDeviceResponse,
    secret_file: &Path,
) -> Result<(), String> {
    if resp.agent_token.trim().is_empty() {
        return Err("empty device credential".into());
    }
    tracing::info!(
        device_id = %resp.device_id,
        network_id = %resp.network_id,
        status = %resp.status,
        "device credential received"
    );

    // A durable credential takes precedence over bootstrap on subsequent boots.
    let token_path = device_token_path(&config.state_dir);
    if let Some(dir) = token_path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("create state dir {}: {e}", dir.display()))?;
    }
    write_secret_file(&token_path, &resp.agent_token)?;
    // After acknowledgement a subsequent loss is a new recovery request.
    let _ = std::fs::remove_file(secret_file);
    Ok(())
}

fn with_token(mut config: AgentConfig, token: String) -> AgentConfig {
    config.device_token = Some(token);
    config
}

/// Write a 0600 secret file (credential / private key): tighten permissions, with a fallback to a default write on non-Unix platforms.
fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::io::Write;
        use std::os::windows::process::CommandExt;
        // Restrict the empty file before writing credentials, even when the
        // parent is readable by a non-elevated tray. Never truncate an old key.
        let tmp = path.with_extension(meshlet_domain::generate_token());
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .map_err(|e| format!("create secret: {e}"))?;
        let result = (|| -> Result<(), String> {
            let mut cmd = std::process::Command::new(
                PathBuf::from(std::env::var_os("SystemRoot").ok_or("missing SystemRoot")?)
                    .join("System32\\icacls.exe"),
            );
            cmd.creation_flags(0x08000000).arg(&tmp).args([
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
            ]);
            // Also retain the creating user's access for standalone CLI use.
            let acl = cmd.arg("*S-1-3-4:F").output().map_err(|e| e.to_string())?;
            if !acl.status.success() {
                return Err("restrict credential ACL failed".into());
            }
            f.write_all(content.as_bytes())
                .and_then(|_| f.sync_all())
                .map_err(|e| e.to_string())?;
            drop(f);
            std::fs::rename(&tmp, path).map_err(|e| format!("save credential: {e}"))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(tmp);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_stable_and_server_scoped() {
        let a = fingerprint("https://one/", "ABC\n").unwrap();
        assert_eq!(a, fingerprint("https://one", "abc").unwrap());
        assert_ne!(a, fingerprint("https://two", "abc").unwrap());
        assert!(fingerprint("https://one", "").is_err());
        #[cfg(windows)]
        assert!(!machine_id().unwrap().trim().is_empty());
        let path = std::env::temp_dir().join(meshlet_domain::generate_token());
        assert_eq!(
            registration_secret(&path).unwrap(),
            registration_secret(&path).unwrap()
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn token_path_lives_in_state_dir() {
        assert_eq!(
            device_token_path("/var/lib/meshlet-agent"),
            PathBuf::from("/var/lib/meshlet-agent/device_token")
        );
    }

    #[test]
    fn platform_matches_server_enum() {
        // The server only accepts "linux" / "windows" (service::register_device).
        assert!(matches!(platform_str(), "linux" | "windows"));
    }

    #[test]
    fn missing_credentials_fail_with_guidance() {
        let config = AgentConfig {
            state_dir: "/tmp/meshlet-bootstrap-test/none".into(),
            ..AgentConfig::default()
        };
        let err = resolve_device_token(config).unwrap_err();
        assert!(err.contains("device_token or bootstrap_token"), "{err}");
    }

    #[test]
    fn existing_device_token_short_circuits() {
        let config = AgentConfig {
            device_token: Some("tok".into()),
            ..AgentConfig::default()
        };
        assert_eq!(
            resolve_device_token(config).unwrap().device_token,
            Some("tok".into())
        );
    }

    #[test]
    fn saved_device_token_short_circuits_registration() {
        let state_dir = std::env::temp_dir().join(format!(
            "meshlet-agent-token-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&state_dir).unwrap();
        let token_path = device_token_path(state_dir.to_str().unwrap());
        write_secret_file(&token_path, " saved-token \n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let config = AgentConfig {
            state_dir: state_dir.to_str().unwrap().into(),
            ..AgentConfig::default()
        };
        let resolved = resolve_device_token(config).unwrap();
        assert_eq!(resolved.device_token.as_deref(), Some("saved-token"));
        let _ = std::fs::remove_file(&token_path);
        let _ = std::fs::remove_dir(&state_dir);
    }

    #[test]
    fn self_registration_requires_key_before_network_call() {
        let state_dir = std::env::temp_dir().join(format!(
            "meshlet-agent-bootstrap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&state_dir).unwrap();
        let config = AgentConfig {
            state_dir: state_dir.to_str().unwrap().into(),
            bootstrap_token: Some("bootstrap".into()),
            ..AgentConfig::default()
        };
        // device_name falls back to the machine hostname, so the first
        // hard failure is the missing private key file.
        let error = resolve_device_token(config).unwrap_err();
        assert!(error.contains("private_key_file"), "{error}");
        let _ = std::fs::remove_dir(&state_dir);
    }

    #[test]
    fn device_name_falls_back_to_machine_hostname() {
        // Explicit config always wins.
        let named = AgentConfig {
            device_name: Some("  explicit-name  ".into()),
            ..AgentConfig::default()
        };
        assert_eq!(
            registration_device_name(&named).as_deref(),
            Ok("explicit-name")
        );
        // Unset or blank resolves to the machine hostname (CI and dev
        // machines always have one).
        for blank in [None, Some("   ".into())] {
            let config = AgentConfig {
                device_name: blank,
                ..AgentConfig::default()
            };
            let resolved = registration_device_name(&config).expect("hostname fallback");
            assert_eq!(
                resolved,
                crate::ssh_sync::local_hostname().expect("test host has a hostname")
            );
        }
    }
}
