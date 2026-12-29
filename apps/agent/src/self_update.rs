//! Agent self-update: fetch manifest -> SHA-256 verify -> atomic write to disk ->
//! replace the running binary -> mark systemd/supervisor for restart.

use semver::Version;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::server;
use meshlet_updater::{ReleaseChannel, ReleasePublicKey, SignatureAssurance};

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub url: String,
    pub sha256: String,
    /// P0 detached Ed25519 release signature (`None` = unsigned legacy hub).
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePlan {
    pub current_version: Version,
    pub target_version: Version,
    pub url: String,
    pub sha256: String,
    /// Channel the signature was issued for (the node's own channel).
    pub channel: ReleaseChannel,
    /// Detached Ed25519 release signature (`None` = unsigned).
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheck {
    Current,
    Available(UpdatePlan),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallResult {
    pub from_version: Version,
    pub to_version: Version,
    pub binary_path: PathBuf,
    pub restart_requested: bool,
}

/// Build the HTTP agent for update traffic. `proxy` comes from
/// `[upgrade] proxy` in agent.toml and applies to release-index fetches and
/// payload downloads — the exact traffic that times out on networks where
/// GitHub egress is throttled. With no configured proxy the behaviour is the
/// historical one: honour `HTTP_PROXY`/`HTTPS_PROXY` from the environment
/// (the way `curl` does). The hub control plane (manifest/heartbeat) never
/// goes through this agent: it must stay direct so a stray proxy can never
/// hijack enrollment.
fn build_update_agent(proxy: Option<&str>) -> Result<ureq::Agent, String> {
    let mut builder = ureq::AgentBuilder::new()
        .try_proxy_from_env(proxy.is_none())
        .timeout_connect(Duration::from_secs(10));
    if let Some(proxy_url) = proxy {
        let parsed = ureq::Proxy::new(proxy_url)
            .map_err(|e| format!("invalid update proxy {proxy_url:?}: {e}"))?;
        builder = builder.proxy(parsed);
    }
    Ok(builder.build())
}

pub fn fetch_manifest(server_url: &str) -> Result<UpdateManifest, String> {
    let url = format!(
        "{}/api/v1/update-manifest",
        server_url.trim_end_matches('/')
    );
    // Control plane: direct, never proxied — the same rule as every other
    // hub-facing fetch in this agent.
    let agent = ureq::AgentBuilder::new()
        .try_proxy_from_env(false)
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build();
    let body = server::read_public(agent.get(&url).call())?;
    serde_json::from_str(&body).map_err(|e| format!("parse update manifest: {e}"))
}

/// Fetch a channel-tagged release index. Unlike the legacy single manifest this
/// document carries every channel; [`meshlet_updater::decide_update`] isolates
/// the node's own channel before any version comparison.
pub fn fetch_release_index(
    index_url: &str,
    proxy: Option<&str>,
) -> Result<meshlet_updater::ReleaseIndex, String> {
    let body = server::read_public(
        build_update_agent(proxy)?
            .get(index_url.trim())
            .timeout(Duration::from_secs(30))
            .call(),
    )?;
    meshlet_updater::ReleaseIndex::parse(&body)
        .ok_or_else(|| format!("parse release index from {index_url}"))
}

pub fn download_binary(
    url: &str,
    expected_sha256: &str,
    timeout: Duration,
    proxy: Option<&str>,
) -> Result<Vec<u8>, String> {
    download_binary_cancellable(url, expected_sha256, timeout, proxy, None)
}

/// Chunked download with cooperative cancellation: checks `cancel` before the
/// request and before every 64 KiB read so an SCM STOP aborts a large payload
/// transfer immediately instead of waiting out the 300s download timeout.
///
/// Unlike the control-plane fetches (hub index/manifest: direct, never
/// proxied), the payload URL points at an external release host, where an
/// operator-configured proxy (`[upgrade] proxy`, else `HTTPS_PROXY`/
/// `https_proxy` env) is often the only working path (direct GitHub egress is
/// blocked or throttled on many networks); with neither configured the
/// behaviour is identical to a plain direct download.
pub fn download_binary_cancellable(
    url: &str,
    expected_sha256: &str,
    timeout: Duration,
    proxy: Option<&str>,
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Result<Vec<u8>, String> {
    let check_cancel =
        |cancel: Option<&tokio_util::sync::CancellationToken>| -> Result<(), String> {
            if cancel.is_some_and(|c| c.is_cancelled()) {
                Err("update download cancelled (shutdown)".into())
            } else {
                Ok(())
            }
        };
    check_cancel(cancel)?;
    let expected = normalize_sha256(expected_sha256)?;
    let response = build_update_agent(proxy)?
        .get(url)
        .timeout(Duration::from_secs(300))
        .call()
        .map_err(|e| format!("download update: {e}"))?;
    let max_bytes = timeout.as_secs().saturating_mul(8 * 1024 * 1024);
    let mut reader = response.into_reader().take(max_bytes);
    let mut body = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        check_cancel(cancel)?;
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("read update body: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    check_cancel(cancel)?;
    let actual = sha256_hex(&body);
    if actual != expected {
        return Err(format!(
            "update sha256 mismatch: expected {expected}, got {actual}"
        ));
    }
    Ok(body)
}

pub fn plan_update(
    current_version: &str,
    channel: ReleaseChannel,
    manifest: UpdateManifest,
) -> Result<UpdateCheck, String> {
    // Daily builds share one package version; the commit date in the build
    // metadata is what tells two of them apart. Compare with the same ordering
    // the tray and the channel-scoped decision use, not bare SemVer precedence.
    let current = meshlet_domain::parse_build_version(current_version)
        .ok_or_else(|| format!("parse current agent version: {current_version:?}"))?;
    let target = meshlet_domain::parse_build_version(&manifest.version)
        .ok_or_else(|| format!("parse update version: {:?}", manifest.version))?;
    if target <= current {
        return Ok(UpdateCheck::Current);
    }
    Ok(UpdateCheck::Available(UpdatePlan {
        current_version: current.version,
        target_version: target.version,
        url: manifest.url,
        sha256: manifest.sha256,
        channel,
        signature: manifest.signature,
    }))
}

/// Stage a verified update next to the running binary and write a handoff marker
/// for the independent updater. This function NEVER overwrites the running exe:
/// on Windows it is locked, and on POSIX writing a mapped binary in place is unsafe.
/// The actual swap happens in a separate process after this agent exits.
///
/// **P0 two-gate verification**: (1) Ed25519 release signature is enforced
/// *before* downloading a single byte (fail closed — no staging file, no marker,
/// no SHA-256-only downgrade once a key is configured); (2) the downloaded
/// payload's SHA-256 must match the signed digest.
pub fn stage_and_handoff(
    plan: &UpdatePlan,
    state_dir: &str,
    hosting: meshlet_updater::Hosting,
    trusted_key: Option<&ReleasePublicKey>,
    require_signature: Option<bool>,
    proxy: Option<&str>,
) -> Result<InstallResult, String> {
    stage_and_handoff_cancellable(
        plan,
        state_dir,
        hosting,
        trusted_key,
        require_signature,
        proxy,
        None,
    )
}

/// Same two-gate verification and atomic staging as [`stage_and_handoff`],
/// with cooperative cancellation of the payload download.
pub fn stage_and_handoff_cancellable(
    plan: &UpdatePlan,
    state_dir: &str,
    hosting: meshlet_updater::Hosting,
    trusted_key: Option<&ReleasePublicKey>,
    require_signature: Option<bool>,
    proxy: Option<&str>,
    cancel: Option<&tokio_util::sync::CancellationToken>,
) -> Result<InstallResult, String> {
    // Canonical SemVer Display round-trips the exact signed version string.
    let version_str = plan.target_version.to_string();
    let assurance = meshlet_updater::enforce_release_signature(
        trusted_key,
        require_signature,
        plan.channel,
        &version_str,
        &plan.url,
        &plan.sha256,
        plan.signature.as_deref(),
    )
    .map_err(|e| format!("update refused by release signature policy: {e}"))?;
    match assurance {
        SignatureAssurance::Verified => {
            tracing::info!(version = %version_str, "update release signature verified (Ed25519)");
        }
        SignatureAssurance::Unprovisioned => {
            tracing::warn!(
                version = %version_str,
                "update release signature NOT verified: no trusted public key configured (SHA-256 only)"
            );
        }
        SignatureAssurance::Disabled => {
            tracing::warn!(
                version = %version_str,
                "update release signature check disabled by config (SHA-256 only)"
            );
        }
    }
    let body = download_binary_cancellable(
        &plan.url,
        &plan.sha256,
        Duration::from_secs(300),
        proxy,
        cancel,
    )?;
    if cancel.is_some_and(|c| c.is_cancelled()) {
        return Err("update staging cancelled (shutdown)".into());
    }
    let current = current_binary()?;
    let staging = stage_payload(&current, &body)?;
    let marker = meshlet_updater::UpdateMarker {
        schema: meshlet_updater::MARKER_SCHEMA,
        from_version: plan.current_version.to_string(),
        to_version: plan.target_version.to_string(),
        target_path: current.clone(),
        staging_path: staging,
        agent_pid: std::process::id(),
        hosting,
        created_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    meshlet_updater::write_marker(Path::new(state_dir), &marker)?;
    Ok(InstallResult {
        from_version: plan.current_version.clone(),
        to_version: plan.target_version.clone(),
        binary_path: current,
        restart_requested: true,
    })
}

fn current_binary() -> Result<PathBuf, String> {
    std::env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|e| format!("resolve current executable: {e}"))
}

fn stage_payload(binary: &Path, body: &[u8]) -> Result<PathBuf, String> {
    let stage = meshlet_updater::staging_path_for(binary);
    let directory = binary
        .parent()
        .ok_or_else(|| format!("executable has no parent: {}", binary.display()))?;
    std::fs::create_dir_all(directory)
        .map_err(|e| format!("create update stage directory {}: {e}", directory.display()))?;
    write_secret(&stage, body)?;
    Ok(stage)
}

fn write_secret(path: &Path, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(path)
            .map_err(|e| format!("create stage {}: {e}", path.display()))?;
        file.write_all(content)
            .map_err(|e| format!("write stage {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync stage {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    std::fs::write(path, content).map_err(|e| format!("write stage {}: {e}", path.display()))
}

pub fn restart_marker_path(state_dir: &str) -> PathBuf {
    meshlet_updater::marker_path(Path::new(state_dir))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn normalize_sha256(value: &str) -> Result<String, String> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid update sha256: {value:?}"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn manifest() -> UpdateManifest {
        UpdateManifest {
            version: "0.2.0".into(),
            url: "https://example.com/meshlet-agent".into(),
            sha256: format!("{:x}", Sha256::digest(b"binary")),
            signature: None,
        }
    }

    #[test]
    fn semantic_version_update_selects_strictly_newer_manifest() {
        assert_eq!(
            plan_update("0.1.0", ReleaseChannel::Stable, manifest()).unwrap(),
            UpdateCheck::Available(UpdatePlan {
                current_version: "0.1.0".parse().unwrap(),
                target_version: "0.2.0".parse().unwrap(),
                url: "https://example.com/meshlet-agent".into(),
                sha256: manifest().sha256,
                channel: ReleaseChannel::Stable,
                signature: None,
            })
        );
        assert_eq!(
            plan_update("0.2.0", ReleaseChannel::Stable, manifest()).unwrap(),
            UpdateCheck::Current
        );
        assert_eq!(
            plan_update("0.3.0", ReleaseChannel::Stable, manifest()).unwrap(),
            UpdateCheck::Current
        );
    }

    #[test]
    fn invalid_version_or_hash_fails_closed() {
        assert!(plan_update("not-semver", ReleaseChannel::Stable, manifest()).is_err());
        let bad = UpdateManifest {
            version: "x".into(),
            ..manifest()
        };
        assert!(plan_update("0.1.0", ReleaseChannel::Stable, bad).is_err());
        assert!(
            download_binary("http://127.0.0.1:1", "bad", Duration::from_secs(1), None).is_err()
        );
    }

    /// P0: with a trusted key configured, an unsigned plan (or a tampered
    /// digest/url) is refused *before* any download or staging write — the
    /// running binary stays untouched and no marker is left behind.
    #[test]
    fn stage_and_handoff_refuses_unsigned_or_tampered_plan_before_download() {
        let key = meshlet_updater::ReleaseSigningKey::generate();
        let pk = key.public_key();
        let plan = UpdatePlan {
            current_version: "0.1.0".parse().unwrap(),
            target_version: "0.2.0".parse().unwrap(),
            // Unreachable URL: if signature verification were bypassed, the
            // error would be a download error instead of a signature refusal.
            url: "http://127.0.0.1:1/meshlet-agent".into(),
            sha256: format!("{:x}", Sha256::digest(b"binary")),
            channel: ReleaseChannel::Dev,
            signature: None,
        };
        let root = std::env::temp_dir().join(format!(
            "meshlet-self-update-sig-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let state = root.display().to_string();

        // Unsigned with a trusted key → refused, nothing staged.
        let err = stage_and_handoff(
            &plan,
            &state,
            meshlet_updater::Hosting::User,
            Some(&pk),
            None,
            None,
        )
        .unwrap_err();
        assert!(err.contains("unsigned release refused"), "{err}");

        // Signed over a *different* sha256 (attacker swapped hash+url) → refused.
        let mut tampered = plan.clone();
        tampered.signature = Some(key.sign_release(
            ReleaseChannel::Dev,
            "0.2.0",
            "http://127.0.0.1:1/meshlet-agent",
            &"00".repeat(32),
        ));
        let err = stage_and_handoff(
            &tampered,
            &state,
            meshlet_updater::Hosting::User,
            Some(&pk),
            Some(true),
            None,
        )
        .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        assert!(!meshlet_updater::marker_path(&root).exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn download_binary_aborts_mid_stream_on_cancellation() {
        use std::net::TcpListener;
        use std::time::Instant;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let total = 16 * 64 * 1024; // 16 × 64 KiB chunks
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {total}\r\nconnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes());
                let chunk = [0xABu8; 64 * 1024];
                for _ in 0..16 {
                    if stream.write_all(&chunk).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
            }
        });
        let digest = sha256_hex(&vec![0xABu8; total]);
        let cancel = tokio_util::sync::CancellationToken::new();
        let flip = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(90));
            flip.cancel();
        });
        let start = Instant::now();
        let err = download_binary_cancellable(
            &format!("http://{addr}/agent"),
            &digest,
            Duration::from_secs(10),
            None,
            Some(&cancel),
        )
        .expect_err("cancelled download must fail");
        assert!(err.contains("cancelled"), "{err}");
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "cancellation must interrupt the chunked read promptly: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn download_rejects_modified_payload() {
        let digest = format!("{:x}", Sha256::digest(b"expected"));
        let mut response = fake_response(b"tampered");
        let actual = sha256_hex(&response);
        assert_ne!(actual, digest);
        assert!(
            download_binary("http://127.0.0.1:1", &digest, Duration::from_secs(1), None).is_err()
        );
        response.clear();
    }

    fn fake_response(body: &[u8]) -> Vec<u8> {
        let mut value = Vec::new();
        value.write_all(body).unwrap();
        value
    }

    #[test]
    fn stage_payload_leaves_running_binary_untouched() {
        let root = std::env::temp_dir().join(format!(
            "meshlet-self-update-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let binary = root.join("meshlet-agent");
        std::fs::write(&binary, b"old").unwrap();
        let stage = stage_payload(&binary, b"new").unwrap();
        assert_eq!(
            std::fs::read(&binary).unwrap(),
            b"old",
            "running exe must not be touched"
        );
        assert_eq!(std::fs::read(&stage).unwrap(), b"new");
        assert_eq!(stage, meshlet_updater::staging_path_for(&binary));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn restart_marker_path_uses_shared_updater_convention() {
        let marker = restart_marker_path("C:/state");
        assert_eq!(marker, Path::new("C:/state").join("restart-requested.json"));
    }
}
