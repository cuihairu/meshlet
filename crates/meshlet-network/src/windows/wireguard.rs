use super::backend::WindowsNetworkBackend;
use crate::windows_tunnel::exec::run_wireguard_command;
use crate::windows_wireguard_nt::{nt_adapter_handle, nt_adapter_name};
use crate::{NetworkError, PeerObserved};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use meshlet_domain::Ipv4Cidr;

impl WindowsNetworkBackend {
    /// Tunnel service install (reconfiguration correctness, BUG fix): existing →
    /// stop/uninstall/install new conf; absent → install directly. After install, poll
    /// the SCM state until the service is RUNNING (error out when no running evidence
    /// can be read, never pretend it took effect — apply_device_plan_sync does a kernel
    /// read-back afterwards; this only guarantees "the service is really up").
    pub(super) fn install_tunnel_reconfigured(
        &self,
        exe: &std::path::Path,
        conf_path: &std::path::Path,
    ) -> Result<(), NetworkError> {
        let existing = self.tunnel_service_exists(&self.interface);
        for command in crate::windows_tunnel::install_plan(existing, &self.interface, conf_path) {
            if matches!(
                command,
                crate::windows_tunnel::WireGuardCommand::UninstallService { .. }
            ) {
                run_wireguard_command(&command, Some(exe))?;
                // Uninstall only sends a stop signal: the old service process takes
                // time to exit and still holds the conf file until it does. If the
                // new service starts right away and reads the same conf, it fails to
                // come up with "The process cannot access the file because it is
                // being used by another process" (real-machine imac 2026-11-07 event
                // log: 7045 install → 7023 stop failing in a chain, the tunnel never
                // comes up). Wait for the old service to fully exit before installing.
                self.wait_tunnel_service_gone(&self.interface);
                continue;
            }
            run_wireguard_command(&command, Some(exe))?;
        }
        self.wait_tunnel_service_running(&self.interface)
    }

    /// Poll until the old tunnel service has fully exited (no longer RUNNING in the
    /// SCM / deleted), at most about 4s; on timeout still proceed with the install
    /// (give it one chance — never let apply deadlock waiting for exit).
    fn wait_tunnel_service_gone(&self, tunnel_name: &str) {
        let service = crate::windows_tunnel::tunnel_service_query_name(tunnel_name);
        for _ in 0..16 {
            if crate::windows_service::exec::service_state_code(&service) != Some(4) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }

    /// Poll the tunnel service until RUNNING (after installing the service the
    /// driver needs a moment to bring the tunnel up); timeout (about 5s) →
    /// fail explicitly.
    fn wait_tunnel_service_running(&self, tunnel_name: &str) -> Result<(), NetworkError> {
        let service = crate::windows_tunnel::tunnel_service_query_name(tunnel_name);
        for _ in 0..20 {
            if crate::windows_service::exec::service_state_code(&service) == Some(4) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        Err(NetworkError::ApplyRejected(format!(
            "tunnel service `{service}` did not reach RUNNING within 5s after install"
        )))
    }

    /// A session for reading/writing the managed tunnel through wireguard-nt
    /// (no `wg.exe`, no child process): the dll is loaded through the shared
    /// candidate order ([crate::windows_wireguard_nt::nt_dll_path]) and the
    /// existing adapter is opened by name — **open only**, never create
    /// (a missing adapter is an error, never a silently fabricated tunnel).
    ///
    /// Adapter name resolution, both models:
    /// - the **service model** adapter carries `DEVPKEY_WireGuard_Name =
    ///   wg-meshlet` (the tunnel name, real-machine evidence 2026-12-12), so
    ///   `Adapter::open(name = self.interface)` matches directly;
    /// - the **nt model** adapter is named `wg-mlt-<handle>`
    ///   ([nt_adapter_name]).
    ///
    /// Opening requires an administrator token (the driver's device
    /// installation mutex is private to LocalSystem/Administrators) — the
    /// agent service qualifies; a non-elevated caller gets
    /// `InsufficientPrivileges` through [crate::windows_wireguard_nt::nt_map_err].
    pub(super) fn nt_session(&self) -> Result<wireguard_nt::Adapter, NetworkError> {
        if self.nt.is_some() {
            let adapter_name = nt_adapter_name(&nt_adapter_handle(&self.interface))?;
            return self.open_nt_adapter(&adapter_name);
        }
        self.open_nt_adapter(&self.interface)
    }

    /// `load_from_path` + `Adapter::open` for one adapter name (the dll
    /// resolution failure carries the full candidate list; see
    /// [crate::windows_wireguard_nt::nt_dll_path]).
    fn open_nt_adapter(&self, adapter_name: &str) -> Result<wireguard_nt::Adapter, NetworkError> {
        let dll_path = crate::windows_wireguard_nt::nt_dll_path().ok_or_else(|| {
            let env_value = std::env::var(crate::windows_wireguard_nt::NT_DLL_ENV).ok();
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
            let searched = crate::windows_wireguard_nt::nt_dll_candidates(
                env_value.as_deref(),
                exe_dir.as_deref(),
            )
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("; ");
            NetworkError::Io(format!(
                "wireguard.dll not found (ship it beside the agent exe or set \
                 {}); searched: {searched}",
                crate::windows_wireguard_nt::NT_DLL_ENV
            ))
        })?;
        // SAFETY: the path comes from the fixed candidate order or a
        // controlled environment variable (the dll shipping discipline in
        // [crate::windows_wireguard_nt]), loaded the same way as NtRuntime.
        let wireguard = unsafe { wireguard_nt::load_from_path(&dll_path) }
            .map_err(|error| NetworkError::Io(format!("load wireguard.dll: {error}")))?;
        wireguard_nt::Adapter::open(&wireguard, adapter_name)
            .map_err(|error| crate::windows_wireguard_nt::nt_map_err("open adapter", error))
    }

    /// `get_config` read-back for one freshly opened session. A failed read
    /// is an error (fail closed) — the caller never judges on a partial
    /// snapshot.
    fn nt_config(
        adapter: &wireguard_nt::Adapter,
    ) -> Result<wireguard_nt::WireguardInterface, NetworkError> {
        adapter
            .try_get_config()
            .map_err(|error| NetworkError::Io(format!("read tunnel config: {error}")))
    }

    /// Run `f` on the driver adapter for this backend, preferring the
    /// persistent handle held by `NtRuntime` over reopening by name.
    ///
    /// Why: with a modern `wireguard.dll` and an adapter created by an old
    /// `wireguard-nt 0.5.0` binary, `DEVPKEY_WireGuard_Name` is `"WireGuard"`
    /// while its description is `"wg-mlt-<handle> Tunnel"`, so
    /// `Adapter::open("wg-mlt-<handle>")` fails with
    /// `open adapter: 找不到元素 (1168)` even though the held handle works
    /// fine (and `wg_peer_diagnostics_sync` already uses it). Routing every
    /// read/write through the held handle makes handshake ages, peer
    /// endpoint reads and direct-peer pushes immune to that mismatch.
    fn with_nt_adapter<R>(
        &self,
        f: impl Fn(&wireguard_nt::Adapter) -> Result<R, NetworkError>,
    ) -> Result<R, NetworkError> {
        if let Some(nt) = &self.nt {
            let adapter_name = nt_adapter_name(&nt_adapter_handle(&self.interface))?;
            if let Some(result) = nt.with_held_adapter(&adapter_name, &f) {
                return result;
            }
        }
        let adapter = self.nt_session()?;
        f(&adapter)
    }

    /// Drift probe: read back the peers actually in effect from the
    /// wireguard-nt driver (`get_config`, no `wg.exe`). Always return empty
    /// when it cannot be read (dll missing / adapter absent / not elevated /
    /// malformed config) — the caller treats absence as "does not match
    /// expectations" and prefers reinstalling to converge; never pretend to
    /// be consistent just because a reading is missing.
    pub(super) fn read_tunnel_peers(&self, _tunnel_name: &str) -> Vec<PeerObserved> {
        let Ok(config) = self.with_nt_adapter(Self::nt_config) else {
            return Vec::new();
        };
        config
            .peers
            .iter()
            .map(|peer| PeerObserved {
                public_key: BASE64.encode(peer.public_key),
                allowed_ips: peer.allowed_ips.iter().filter_map(ipnet_v4_cidr).collect(),
            })
            .collect()
    }

    /// Actual IPv4 address of the managed interface adapter (the
    /// adapter-address reading used for drift detection, BUG②). Unreadable →
    /// None (batch 4: was `netsh interface ipv4 show addresses` text parsing).
    pub(super) fn interface_address(&self) -> Option<std::net::Ipv4Addr> {
        crate::windows_routes::exec::interface_ipv4(&self.interface)
    }

    /// The tunnel's identity read-back in one driver round trip: local
    /// public key (base64) and listen port from the `get_config` interface
    /// line (the former `wg.exe show dump` columns 2/3). Unreadable → `None`
    /// (missing evidence is never judged).
    pub(super) fn read_tunnel_identity(&self) -> Option<(String, u16)> {
        let config = self.with_nt_adapter(Self::nt_config).ok()?;
        Some((BASE64.encode(config.public_key), config.listen_port))
    }

    /// Private key → public key (pure Curve25519, x25519-dalek RFC 7748
    /// clamping, isomorphic to `wg pubkey` — the semantic anchor in keys.rs).
    /// The server uses this to fill in the hub peer public key it sends down to
    /// devices, ADR-010.
    ///
    /// No longer depends on `wg.exe`: the nt model (wireguard-nt embedded
    /// bindings) needs no WireGuard for Windows installation, so `wg.exe` may be
    /// absent — ledger public key fingerprint derivation must hold under both
    /// models.
    pub fn public_key_from_private(&self, private_key: &str) -> Result<String, NetworkError> {
        crate::keys::public_from_private(private_key).map_err(NetworkError::Io)
    }

    /// P2P direct connect evidence: public key → seconds since the last
    /// handshake, read from the driver (`get_config` `LastHandshake`, same
    /// semantics as `wg show <if> latest-handshakes` — rows that never
    /// handshook are dropped, missing evidence is not invented).
    ///
    /// Replaces the `wg.exe` spawn for both models: the nt model and the
    /// service model are both WireGuardNT adapters, so one driver read
    /// covers them ([Self::nt_session] resolves the name per model).
    pub fn handshake_ages_sync(
        &self,
    ) -> Result<std::collections::BTreeMap<String, u64>, NetworkError> {
        let config = self.with_nt_adapter(Self::nt_config)?;
        let now = std::time::SystemTime::now();
        Ok(config
            .peers
            .iter()
            .filter_map(|peer| {
                let last = peer.last_handshake?;
                let age = now.duration_since(last).ok()?.as_secs();
                Some((BASE64.encode(peer.public_key), age))
            })
            .collect())
    }

    /// P1 打洞引擎弱 ① (2026-12-15 architecture review): read this tunnel's
    /// **real** peer endpoint table back from the wireguard-nt driver
    /// (`get_config`, one round trip, same discipline as
    /// [`Self::handshake_ages_sync`]): peer public key -> the address
    /// WireGuard last received packets from — the true NAT mapping incl.
    /// port, strictly more truthful than the heartbeat "HTTP source IP +
    /// self-reported listen port" guess. Never handshaked / unspecified
    /// endpoints are skipped (absence, never an invented address); a read
    /// failure is an error (fail closed), the caller degrades to "no extra
    /// evidence" without failing candidate distribution.
    pub fn peer_endpoints_sync(
        &self,
    ) -> Result<std::collections::BTreeMap<String, std::net::SocketAddrV4>, NetworkError> {
        let config = self.with_nt_adapter(Self::nt_config)?;
        Ok(config
            .peers
            .iter()
            .filter_map(|peer| match peer.endpoint {
                std::net::SocketAddr::V4(addr)
                    if !addr.ip().is_unspecified() && addr.port() != 0 =>
                {
                    Some((BASE64.encode(peer.public_key), addr))
                }
                _ => None,
            })
            .collect())
    }

    /// P2P direct connect peer push (§12): driver-side single-peer patch —
    /// same parameter shape as Linux
    /// [`crate::linux::LinuxNetworkBackend::set_direct_peer_sync`]
    /// (allowed-ips peer overlay /32 + endpoint + persistent-keepalive).
    ///
    /// Goes through the vendored wireguard-nt incremental API
    /// (`Adapter::set_peer`, interface `Flags = 0` — **no** `REPLACE_PEERS`,
    /// so handshake/byte counters of every other peer survive the write;
    /// see `vendor/wireguard-nt/MESHLET-README.md`). No tunnel reinstall is
    /// needed; writing requires elevation (the agent runs as admin).
    /// Idempotent: repeated calls yield the same result.
    ///
    /// Note: reinstalling the tunnel (apply) resets runtime peers — the caller
    /// (agent) re-pushes every tick, matching Linux's reconcile semantics.
    pub fn set_direct_peer_sync(
        &self,
        public_key: &str,
        allowed_ips: &[Ipv4Cidr],
        endpoint: std::net::SocketAddrV4,
        persistent_keepalive_secs: u32,
    ) -> Result<(), NetworkError> {
        let key = nt_public_key(public_key)?;
        let allowed = allowed_ips
            .iter()
            .map(|cidr| {
                ipnet::Ipv4Net::new(cidr.network(), cidr.prefix_len())
                    .map(ipnet::IpNet::V4)
                    .map_err(|error| {
                        NetworkError::ApplyRejected(format!(
                            "direct peer allowed-ips {cidr}: {error}"
                        ))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let keepalive: u16 = persistent_keepalive_secs.try_into().map_err(|_| {
            NetworkError::ApplyRejected(format!(
                "persistent keepalive {persistent_keepalive_secs} exceeds u16 range"
            ))
        })?;
        self.with_nt_adapter(|adapter| {
            adapter
                .set_peer(&key, endpoint.into(), &allowed, Some(keepalive))
                .map_err(|error| crate::windows_wireguard_nt::nt_map_err("set peer", error))
        })
    }

    /// P2P direct connect peer removal (fall back to hub, §12):
    /// driver-side `Adapter::remove_peer`. Idempotent: succeeds even when
    /// absent (the driver returns success for `REMOVE` on a missing peer —
    /// same semantics as `wg set peer <key> remove`).
    pub fn remove_peer_sync(&self, public_key: &str) -> Result<(), NetworkError> {
        let key = nt_public_key(public_key)?;
        self.with_nt_adapter(|adapter| {
            adapter
                .remove_peer(&key)
                .map_err(|error| crate::windows_wireguard_nt::nt_map_err("remove peer", error))
        })
    }

    /// SEL-002 direct connect endpoint roaming:
    /// driver-side `Adapter::set_peer_endpoint`. WireGuard changes a
    /// peer's endpoint seamlessly (existing handshakes are not dropped).
    /// Idempotent.
    pub fn set_direct_endpoint_sync(
        &self,
        public_key: &str,
        endpoint: std::net::SocketAddrV4,
    ) -> Result<(), NetworkError> {
        let key = nt_public_key(public_key)?;
        self.with_nt_adapter(|adapter| {
            adapter
                .set_peer_endpoint(&key, endpoint.into())
                .map_err(|error| {
                    crate::windows_wireguard_nt::nt_map_err("set peer endpoint", error)
                })
        })
    }
}

/// base64 peer public key → 32 bytes. A decode failure or wrong length is
/// rejected outright (never silently truncated or zero-padded) — the same
/// guard as the plan layer's key decoding.
fn nt_public_key(public_key: &str) -> Result<[u8; 32], NetworkError> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(public_key.trim())
        .map_err(|error| {
            NetworkError::ApplyRejected(format!("peer public key base64 decode failed: {error}"))
        })?;
    decoded.try_into().map_err(|value: Vec<u8>| {
        NetworkError::ApplyRejected(format!(
            "peer public key decoded to {} bytes, expected 32",
            value.len()
        ))
    })
}

/// `ipnet::IpNet` → canonical [Ipv4Cidr] (meshlet is IPv4-only for now: V6
/// allowed-ips do not appear on the Windows path, so filter them directly).
fn ipnet_v4_cidr(net: &ipnet::IpNet) -> Option<Ipv4Cidr> {
    match net {
        ipnet::IpNet::V4(v4) => Ipv4Cidr::from_host_address(v4.network(), v4.prefix_len()).ok(),
        ipnet::IpNet::V6(_) => None,
    }
}
