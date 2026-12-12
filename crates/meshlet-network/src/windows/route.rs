use super::backend::WindowsNetworkBackend;
use crate::{ApplyResult, NetworkError, RouteConfig};

impl WindowsNetworkBackend {
    pub fn remove_stale_meshlet_routes_sync(
        &self,
        _routes: &[RouteConfig],
    ) -> Result<ApplyResult, NetworkError> {
        Ok(ApplyResult::ok())
    }

    /// Path-MTU probe (`ping -f -l <payload> <target>`, batch 4 in process):
    /// one Don't-Fragment echo of `payload` bytes — a reply means the payload
    /// fits the path, anything else means it does not (the DF bit is what
    /// `IcmpSendEcho` carries through `IP_OPTION_INFORMATION.Flags`).
    pub fn mtu_probe_sync(&self, target: std::net::Ipv4Addr, payload: u32) -> bool {
        let Ok(payload) = usize::try_from(payload) else {
            return false;
        };
        crate::windows_icmp::echo_sized(target, payload, true, 1000)
            .is_some_and(|echo| echo.is_reply())
    }

    /// Windows has no underlay-MTU reading implementation yet: `None` means
    /// "reading unavailable" and the probe falls back to the default 1392
    /// (lane/dataplane-speed telemetry is Linux-only; on Windows verify by
    /// hand with the documented `New-NetIPInterface`/`netsh`, see
    /// docs/guide/performance.md).
    pub fn underlay_path_mtu_sync(&self) -> Option<u32> {
        None
    }
}
