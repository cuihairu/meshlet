//! `meshlet release-sign` — offline Ed25519 release signing & verification (P0).
//!
//! Subcommands:
//! - `keygen` — generate an offline Ed25519 keypair; prints the public key
//!   (hex + base64, for `agent.toml` / `EMBEDDED_RELEASE_PUBLIC_KEY_HEX`) and
//!   the secret seed hex (store ONLY in the CI secret store / offline vault).
//! - `checksums --sums <SHA256SUMS> [--out <SHA256SUMS.sig>] [--key <key>]`
//!   — sign the exact `SHA256SUMS` bytes → base64 detached signature.
//! - `entry --channel <stable|dev> --version <v> --url <url> --sha256 <hex> [--key <key>]`
//!   — print the base64 signature for a `[[release_index]]` / index row.
//! - `verify-checksums --pubkey <key> --sums <SHA256SUMS> --sig <SHA256SUMS.sig>`
//!   — verify a detached signature; exits non-zero on any mismatch.
//!
//! Key arguments accept `@<file>`, `env:<VAR>`, or a literal 64-hex / base64
//! string. Signing keys default to `env:MESHLET_RELEASE_SIGNING_KEY` so CI never
//! puts the secret on a command line (process lists).

use std::path::Path;

use meshlet_updater::{ReleaseChannel, ReleasePublicKey, ReleaseSigningKey, SignError};

use super::task_client::parse_flags;

const DEFAULT_KEY_ENV: &str = "MESHLET_RELEASE_SIGNING_KEY";

pub(crate) fn cmd_release_sign(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let (flags, _positional) = parse_flags(&args[1..]);
    let result = match sub {
        "keygen" => cmd_keygen(),
        "checksums" => cmd_checksums(&flags),
        "entry" => cmd_entry(&flags),
        "verify-checksums" => cmd_verify_checksums(&flags),
        other => {
            print_usage();
            Err(format!("unknown release-sign subcommand {other:?}"))
        }
    };
    if let Err(error) = result {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         meshlet release-sign keygen\n  \
         meshlet release-sign checksums --sums <SHA256SUMS> [--out <SHA256SUMS.sig>] [--key <@file|env:VAR|hex>]\n  \
         meshlet release-sign entry --channel <stable|dev> --version <v> --url <url> --sha256 <hex> [--key <key>]\n  \
         meshlet release-sign verify-checksums --pubkey <@file|env:VAR|hex> --sums <SHA256SUMS> --sig <SHA256SUMS.sig>"
    );
}

fn cmd_keygen() -> Result<(), String> {
    let key = ReleaseSigningKey::generate();
    let pk = key.public_key();
    println!("public_key_hex:    {}", pk.to_hex());
    println!("public_key_base64: {}", pk.to_base64());
    println!("secret_key_hex:    {}", key.to_secret_hex());
    eprintln!(
        "Store secret_key_hex ONLY in the offline vault / CI secret {DEFAULT_KEY_ENV}; never commit it."
    );
    Ok(())
}

fn cmd_checksums(flags: &std::collections::HashMap<String, String>) -> Result<(), String> {
    let sums_path = required(flags, "sums")?;
    let key = load_signing_key(flags.get("key").map(String::as_str))?;
    let bytes =
        std::fs::read(&sums_path).map_err(|e| format!("read checksums {sums_path}: {e}"))?;
    let sig = key.sign_detached(&bytes);
    let out = flags
        .get("out")
        .cloned()
        .unwrap_or_else(|| format!("{sums_path}.sig"));
    write_signature_file(Path::new(&out), &sig)?;
    println!("{out}");
    Ok(())
}

fn cmd_entry(flags: &std::collections::HashMap<String, String>) -> Result<(), String> {
    let channel_str = required(flags, "channel")?;
    let channel = ReleaseChannel::parse(&channel_str)
        .ok_or_else(|| format!("--channel must be \"stable\" or \"dev\", got {channel_str:?}"))?;
    let version = required(flags, "version")?;
    let url = required(flags, "url")?;
    let sha256 = required(flags, "sha256")?;
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--sha256 must be 64 hex chars".into());
    }
    let key = load_signing_key(flags.get("key").map(String::as_str))?;
    println!("{}", key.sign_release(channel, &version, &url, &sha256));
    Ok(())
}

fn cmd_verify_checksums(flags: &std::collections::HashMap<String, String>) -> Result<(), String> {
    let pubkey_arg = required(flags, "pubkey")?;
    let sums_path = required(flags, "sums")?;
    let sig_path = required(flags, "sig")?;
    let pubkey = load_public_key(&pubkey_arg).map_err(|e| e.to_string())?;
    let sums = std::fs::read(&sums_path).map_err(|e| format!("read checksums {sums_path}: {e}"))?;
    let sig = std::fs::read_to_string(&sig_path)
        .map_err(|e| format!("read signature {sig_path}: {e}"))?;
    meshlet_updater::verify_detached(&pubkey, &sums, sig.trim())
        .map_err(|e| format!("checksum signature verification failed: {e}"))?;
    println!("OK: {sums_path} signature verified (Ed25519)");
    Ok(())
}

/// Write a `.sig` file atomically (temp + rename) with restrictive permissions
/// on POSIX (0644 is fine for public signatures; 0644 keeps installers simple).
fn write_signature_file(path: &Path, sig: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
    }
    let tmp = path.with_extension("sig.tmp");
    std::fs::write(&tmp, format!("{sig}\n"))
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("install {}: {e}", path.display()))
}

fn required(
    flags: &std::collections::HashMap<String, String>,
    name: &str,
) -> Result<String, String> {
    flags
        .get(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required --{name}"))
}

/// Resolve a key argument: `@file`, `env:VAR`, or a literal string.
fn resolve_key_arg(arg: &str) -> Result<String, String> {
    let trimmed = arg.trim();
    if let Some(path) = trimmed.strip_prefix('@') {
        std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .map_err(|e| format!("read key file {path}: {e}"))
    } else if let Some(var) = trimmed.strip_prefix("env:") {
        std::env::var(var)
            .map(|s| s.trim().to_string())
            .map_err(|_| format!("environment variable {var} is not set"))
    } else {
        Ok(trimmed.to_string())
    }
}

fn load_signing_key(flag: Option<&str>) -> Result<ReleaseSigningKey, String> {
    let resolved = match flag {
        Some(value) => resolve_key_arg(value)?,
        None => resolve_key_arg(&format!("env:{DEFAULT_KEY_ENV}"))?,
    };
    ReleaseSigningKey::from_secret_str(&resolved).map_err(|e: SignError| e.to_string())
}

fn load_public_key(arg: &str) -> Result<ReleasePublicKey, SignError> {
    let resolved = resolve_key_arg(arg).map_err(SignError::InvalidPublicKey)?;
    ReleasePublicKey::parse(&resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "meshlet-release-sign-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn checksum_sign_and_verify_cli_flow() {
        let root = temp_root("flow");
        let key = ReleaseSigningKey::generate();
        let key_file = root.join("release.key");
        std::fs::write(&key_file, key.to_secret_hex()).unwrap();
        let sums = root.join("SHA256SUMS");
        std::fs::write(&sums, b"ab  meshlet-linux-x86_64.tar.gz\n").unwrap();

        let mut flags = std::collections::HashMap::new();
        flags.insert("sums".into(), sums.display().to_string());
        flags.insert("key".into(), format!("@{}", key_file.display()));
        cmd_checksums(&flags).unwrap();
        let sig_path = root.join("SHA256SUMS.sig");
        assert!(sig_path.is_file());

        let mut verify = std::collections::HashMap::new();
        verify.insert("pubkey".into(), key.public_key().to_hex());
        verify.insert("sums".into(), sums.display().to_string());
        verify.insert("sig".into(), sig_path.display().to_string());
        cmd_verify_checksums(&verify).unwrap();

        // Tamper with the sums → verification fails.
        std::fs::write(&sums, b"ac  meshlet-linux-x86_64.tar.gz\n").unwrap();
        assert!(cmd_verify_checksums(&verify).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn entry_signing_requires_hex_sha_and_known_channel() {
        let key = ReleaseSigningKey::generate();
        let mut flags = std::collections::HashMap::new();
        flags.insert("channel".into(), "stable".into());
        flags.insert("version".into(), "0.2.0".into());
        flags.insert("url".into(), "https://example.invalid/a.zip".into());
        flags.insert("sha256".into(), "short".into());
        flags.insert("key".into(), key.to_secret_hex());
        assert!(cmd_entry(&flags).is_err());

        flags.insert("sha256".into(), "ab".repeat(32));
        flags.insert("channel".into(), "beta".into());
        assert!(cmd_entry(&flags).is_err());
    }
}
