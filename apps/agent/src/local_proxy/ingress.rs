//! A listener must be bound to the tunnel as well as its overlay address.
//! Neither a route lookup nor the IP reported by an HTTP client proves ingress.
use super::Plan;
use meshlet_domain::{Ipv4Cidr, ServicePeer};
use meshlet_network::{SystemBackend, WgPeerDiagnostic};
use socket2::{Domain, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

pub(crate) struct Ingress {
    backend: SystemBackend,
    #[cfg(not(windows))]
    interface: String,
    server_url: String,
    token: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Tunnel {
    pub address: Ipv4Addr,
    pub name: String,
    pub index: u32,
}

impl Ingress {
    pub(crate) fn new(
        backend: SystemBackend,
        _interface: String,
        server_url: String,
        token: String,
    ) -> Self {
        Self {
            backend,
            #[cfg(not(windows))]
            interface: _interface,
            server_url,
            token,
        }
    }
}

impl super::IngressPolicy for Ingress {
    fn bind(
        &self,
        tunnel: &Tunnel,
        port: u16,
        sources: &[Ipv4Addr],
    ) -> io::Result<(std::net::TcpListener, Option<Allowance>)> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        restrict(&socket, tunnel)?;
        socket.set_nonblocking(true)?;
        socket.bind(&SocketAddrV4::new(tunnel.address, port).into())?;
        socket.listen(128)?;
        let firewall = Allowance::install(tunnel, port, sources)?;
        Ok((socket.into(), Some(firewall)))
    }

    fn tunnel(&self, address: Ipv4Addr) -> Option<Tunnel> {
        #[cfg(windows)]
        let name = self.backend.effective_interface_alias().ok()?;
        #[cfg(not(windows))]
        let name = self.interface.clone();
        let index = meshlet_network::iface::tunnel_index(&name, address)?;
        #[cfg(windows)]
        if !strong_host(index) {
            return None;
        }
        Some(Tunnel {
            address,
            name,
            index,
        })
    }

    fn trusted_control(&self) -> bool {
        url::Url::parse(&self.server_url).is_ok_and(|url| {
            url.scheme() == "https"
                || (url.scheme() == "http"
                    && match url.host() {
                        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                        Some(url::Host::Domain(host)) => host == "localhost",
                        _ => false,
                    })
        })
    }

    /// Recheck membership on each new connection, not just at heartbeat time.
    /// A stale /32 assigned to another key overrides the hub prefix and must
    /// fail closed even when this peer would otherwise be allowed via relay.
    fn verify(&self, tunnel: &Tunnel, plan: &Plan, peer: &ServicePeer) -> bool {
        let Some(current) =
            crate::server::service_peer(&self.server_url, &self.token, peer.virtual_ipv4)
        else {
            return false;
        };
        current.device_id == peer.device_id
            && current.public_key == peer.public_key
            && current.virtual_ipv4 == peer.virtual_ipv4
            && self.tunnel(plan.address).as_ref() == Some(tunnel)
            && self
                .backend
                .wg_peer_diagnostics_sync()
                .is_ok_and(|rows| correct_owner(&rows, plan, peer))
    }
}

pub(super) fn correct_owner(rows: &[WgPeerDiagnostic], plan: &Plan, peer: &ServicePeer) -> bool {
    let mut best: Option<(u8, &str)> = None;
    for row in rows {
        for prefix in row.allowed_ips.split(',') {
            let prefix = prefix.trim();
            if prefix.is_empty() || prefix == "(none)" || prefix.contains(':') {
                continue;
            }
            let Ok(net) = prefix.parse::<Ipv4Cidr>() else {
                return false;
            };
            if !net.contains(peer.virtual_ipv4) {
                continue;
            }
            if best.is_some_and(|(len, key)| len == net.prefix_len() && key != row.public_key) {
                return false;
            }
            if best.is_none_or(|(len, _)| net.prefix_len() > len) {
                best = Some((net.prefix_len(), &row.public_key));
            }
        }
    }
    best.is_some_and(|(prefix, key)| {
        !key.is_empty()
            && ((prefix == 32 && key == peer.public_key)
                || (prefix >= plan.scope.prefix_len() && plan.relays.contains(key)))
    })
}

#[cfg(windows)]
fn strong_host(index: u32) -> bool {
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{FreeMibTable, GetIpInterfaceTable},
        Networking::WinSock::AF_INET,
    };
    let mut table = std::ptr::null_mut();
    // SAFETY: successful IP Helper query owns NumEntries initialized rows until FreeMibTable.
    unsafe {
        if GetIpInterfaceTable(AF_INET, &mut table) != 0 || table.is_null() {
            return false;
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let valid = rows
            .iter()
            .any(|r| r.InterfaceIndex == index && r.Connected != 0)
            && rows.iter().all(|r| r.WeakHostReceive == 0);
        FreeMibTable(table.cast());
        valid
    }
}

#[cfg(windows)]
fn restrict(socket: &Socket, tunnel: &Tunnel) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IP_ADD_IFLIST, IP_IFLIST, IP_UNICAST_IF, SOCKET,
        SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    };
    let option = |level, name, value: u32| {
        // SAFETY: live socket; each option takes one DWORD. IP_ADD_IFLIST
        // takes a host-order index, unlike IP_UNICAST_IF (network order).
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                name,
                (&value as *const u32).cast(),
                4,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    };
    option(SOL_SOCKET, SO_EXCLUSIVEADDRUSE, 1)?;
    option(IPPROTO_IP, IP_IFLIST, 1)?;
    option(IPPROTO_IP, IP_ADD_IFLIST, tunnel.index)?;
    option(IPPROTO_IP, IP_UNICAST_IF, tunnel.index.to_be())
}

#[cfg(target_os = "linux")]
fn restrict(socket: &Socket, tunnel: &Tunnel) -> io::Result<()> {
    socket.bind_device(Some(tunnel.name.as_bytes()))?;
    if socket.device()?.as_deref() != Some(tunnel.name.as_bytes()) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn restrict(_: &Socket, _: &Tunnel) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Stale firewall entries cannot authorize a different executable or port.
/// Removal runs with the listener, including on cancellation and runtime drop.
pub(super) struct Allowance {
    #[cfg(windows)]
    name: String,
}

impl Allowance {
    fn install(_tunnel: &Tunnel, _port: u16, _sources: &[Ipv4Addr]) -> io::Result<Self> {
        #[cfg(windows)]
        {
            use meshlet_network::windows_firewall_com::{
                add_proxy_firewall_rule, remove_firewall_rule,
            };
            let name = format!("Meshlet Proxy {}:{}", _tunnel.address, _port);
            remove_firewall_rule(&name).map_err(io::Error::from_raw_os_error)?;
            add_proxy_firewall_rule(&name, _tunnel.address, _port, _sources)
                .map_err(io::Error::from_raw_os_error)?;
            Ok(Self { name })
        }
        #[cfg(not(windows))]
        Ok(Self {})
    }
}

#[cfg(windows)]
impl Drop for Allowance {
    fn drop(&mut self) {
        if let Err(code) = meshlet_network::windows_firewall_com::remove_firewall_rule(&self.name) {
            tracing::warn!(code, "could not remove proxy firewall rule");
        }
    }
}
