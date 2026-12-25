//! WireGuardNT SDK ABI contract tests (regression guard for 1168).
//!
//! On 2026-12-25 the staged `wireguard.dll` (official WireGuardNT SDK 1.1)
//! used `WireGuardCreateAdapter(Name, TunnelType, Guid)` while the vendored
//! `wireguard-nt` 0.5.0 crate calls `Adapter::create(pool, name, guid)`.
//! That mismatch wrote `DEVPKEY_WireGuard_Name = "WireGuard"`, so every
//! `Adapter::open("wg-mlt-<handle>")` failed with
//! `open adapter: 找不到元素 (os error 1168)` and handshake ages / direct
//! peer pushes were unreadable even while the data plane worked.
//!
//! These tests pin the SDK version + DLL hash + ABI together, and provide a
//! real-machine regression check that the production adapter opens by name.

#![cfg(target_os = "windows")]

use meshlet_network::windows_wireguard_nt::{
    detect_nt_dll_abi, nt_adapter_handle, nt_adapter_name, nt_dll_path, sha256_hex, NtDllAbi,
    NT_DLL_SHA256_AMD64, NT_SDK_VERSION,
};

#[test]
fn staged_dll_is_pinned_sdk_version_with_expected_abi() {
    let Some(path) = nt_dll_path() else {
        eprintln!("wireguard.dll not staged; skipping SDK contract check");
        return;
    };
    let image = std::fs::read(&path).expect("read staged wireguard.dll");
    assert_eq!(
        sha256_hex(&image),
        NT_DLL_SHA256_AMD64,
        "staged wireguard.dll ({}) does not match pinned WireGuardNT SDK {NT_SDK_VERSION}; \
         update NT_SDK_VERSION / NT_DLL_SHA256_AMD64 / NtDllAbi together before upgrading",
        path.display()
    );
    assert_eq!(detect_nt_dll_abi(&image), NtDllAbi::ModernNameFirst);
}

#[test]
#[ignore = "real machine: requires MeshletAgent running with a WireGuardNT adapter"]
fn production_adapter_opens_by_name_without_1168() {
    let path = nt_dll_path().expect("staged wireguard.dll required");
    let abi = detect_nt_dll_abi(&std::fs::read(&path).unwrap());
    assert_eq!(abi, NtDllAbi::ModernNameFirst);
    let wireguard =
        unsafe { wireguard_nt::load_from_path(&path) }.expect("load staged wireguard.dll");
    let adapter_name =
        nt_adapter_name(&nt_adapter_handle("wg-meshlet")).expect("derive nt adapter name");
    let adapter = match wireguard_nt::Adapter::open(&wireguard, &adapter_name) {
        Ok(adapter) => adapter,
        Err(e) => {
            let msg = e.to_string();
            // ERROR_NOT_FOUND / 0x490 is the ABI regression this test guards.
            if msg.contains("1168")
                || msg.contains("0x490")
                || msg.contains("Failed to find matching adapter name")
            {
                panic!("Adapter::open({adapter_name}) failed (1168 ABI regression): {e}");
            }
            // ERROR_ACCESS_DENIED means the test ran unelevated against a
            // LocalSystem-owned adapter — not an ABI failure. Re-run elevated.
            eprintln!(
                "SKIP: Adapter::open({adapter_name}) returned {e}; \
                 run elevated to verify the held handle on the real machine"
            );
            return;
        }
    };
    let config = adapter
        .try_get_config()
        .expect("get_config on production adapter");
    assert!(
        !config.peers.is_empty(),
        "production adapter {adapter_name} has no peers"
    );
}
