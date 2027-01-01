//! Local-only proxy configuration shared by the tray and Agent. Never embed
//! the registry in a plan, heartbeat or local read-only IPC response.
use super::{Access, Proxy};
use meshlet_domain::{Ipv4Cidr, PublishedService, ServiceDirectory, ServicePeer};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    net::Ipv4Addr,
    path::Path,
};

#[cfg(test)]
mod tests;

pub const PROXY_FILE: &str = "proxy-services.toml";
const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// The additional whitelist is off. Mesh membership is never optional.
    #[default]
    AllMesh,
    Allowlist,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub listen_port: u16,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub advertise: bool,
    // Always persist the switch explicitly. Dropping it from a saved ACL
    // must never silently convert it to all_mesh.
    pub access_mode: AccessMode,
    #[serde(default)]
    pub allow_ips: Vec<String>,
    #[serde(default)]
    pub bindings: BTreeMap<Ipv4Addr, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyOwner {
    pub network_id: String,
    pub device_id: String,
}
impl From<&ServiceDirectory> for ProxyOwner {
    fn from(dir: &ServiceDirectory) -> Self {
        Self {
            network_id: dir.network_id.clone(),
            device_id: dir.device_id.to_string(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRegistry {
    pub owner: ProxyOwner,
    #[serde(default)]
    pub proxy_services: Vec<ProxyConfig>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ProxyPeer {
    pub device_id: String,
    pub name: String,
    pub virtual_ipv4: Ipv4Addr,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub owner: Option<ProxyOwner>,
    pub address: Option<Ipv4Addr>,
    pub scope: Option<Ipv4Cidr>,
    pub peers: Vec<ProxyPeer>,
    pub states: BTreeMap<String, String>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct ProxyView {
    pub services: Vec<ProxyConfig>,
    pub status: ProxyStatus,
}

impl ProxyConfig {
    pub fn build(&self, address: Option<Ipv4Addr>, scope: Option<Ipv4Cidr>) -> io::Result<Proxy> {
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(io::Error::other("invalid proxy ID"));
        }
        if self.name.trim().is_empty()
            || self.name.chars().count() > 64
            || self.name.chars().any(char::is_control)
        {
            return Err(io::Error::other("invalid proxy name (1–64 characters)"));
        }
        if self.target.len() > 512 || self.listen_port == 0 {
            return Err(io::Error::other("invalid target length or listen port"));
        }
        if self.allow_ips.len() > 256 || self.bindings.len() > 256 {
            return Err(io::Error::other("proxy whitelist too long"));
        }
        let allowlist = Access::allowlist(&self.allow_ips)?;
        let Access::Allowlist(nets) = &allowlist else {
            unreachable!()
        };
        let mut pins = BTreeSet::new();
        for net in nets {
            if self.access_mode == AccessMode::Allowlist
                && self.enabled
                && scope.is_some_and(|s| !s.contains_cidr(net))
            {
                return Err(io::Error::other(
                    "whitelist entry outside this mesh segment",
                ));
            }
            if net.prefix_len() == 32 {
                pins.insert(net.network());
            }
        }
        if pins.len() != self.bindings.len()
            || self
                .bindings
                .iter()
                .any(|(ip, id)| !pins.contains(ip) || id.is_empty() || id.len() > 128)
        {
            return Err(io::Error::other(
                "each exact IP requires its selected device identity",
            ));
        }
        let access = match self.access_mode {
            AccessMode::AllMesh => Access::AllMesh,
            AccessMode::Allowlist => allowlist,
        };
        let proxy = Proxy::new(access, &self.kind, &self.target)?;
        if address.is_some_and(|ip| proxy.points_to(ip, self.listen_port)) {
            return Err(io::Error::other("proxy cannot target its own listener"));
        }
        Ok(proxy)
    }

    pub fn permits(&self, peer: &ServicePeer) -> bool {
        if self.access_mode == AccessMode::AllMesh {
            return true;
        }
        let ip = peer.virtual_ipv4;
        if let Some(id) = self.bindings.get(&ip) {
            return id == &peer.device_id.0;
        }
        // Never treat an exact IP without a binding as a dynamic network grant.
        self.allow_ips.iter().any(|s| {
            s.trim()
                .parse::<Ipv4Cidr>()
                .is_ok_and(|net| net.prefix_len() < 32 && net.contains(ip))
        })
    }

    pub fn advertisement(&self) -> Option<PublishedService> {
        let restricted = self.access_mode == AccessMode::Allowlist;
        if !self.enabled || !self.advertise || (restricted && self.allow_ips.is_empty()) {
            return None;
        }
        let mut service = PublishedService {
            name: self.name.clone(),
            port: self.listen_port,
            launch: if self.kind == "http" { "http" } else { "copy" }.into(),
            ..Default::default()
        };
        if restricted {
            service.allow_ips = self.allow_ips.clone();
            service.bindings = self
                .bindings
                .iter()
                .map(|(ip, id)| (ip.to_string(), id.clone()))
                .collect();
        }
        Some(service)
    }
}

impl ProxyRegistry {
    pub fn validate(&self) -> io::Result<()> {
        if self.owner.device_id.is_empty()
            || self.owner.network_id.is_empty()
            || self.proxy_services.len() > 64
        {
            return Err(io::Error::other("invalid owner or more than 64 proxies"));
        }
        let mut ports = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for s in &self.proxy_services {
            if !ids.insert(&s.id) || !ports.insert(s.listen_port) {
                return Err(io::Error::other("duplicate proxy ID or listen port"));
            }
            s.build(None, None)?;
        }
        Ok(())
    }

    pub fn read(path: &Path) -> io::Result<Option<Self>> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        use io::Read;
        let mut data = String::new();
        file.take(MAX_BYTES as u64 + 1).read_to_string(&mut data)?;
        if data.len() > MAX_BYTES {
            return Err(io::Error::other("proxy registry too large"));
        }
        // Do not return a TOML excerpt: it could hold a pasted credential.
        let registry: Self =
            toml::from_str(&data).map_err(|_| io::Error::other("invalid proxy-services.toml"))?;
        registry.validate()?;
        Ok(Some(registry))
    }

    /// Write in the protected config directory, never in the IPC/state directory.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        self.validate()?;
        let data =
            toml::to_string_pretty(self).map_err(|_| io::Error::other("encode proxy registry"))?;
        if data.len() > MAX_BYTES {
            return Err(io::Error::other("proxy registry too large"));
        }
        let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        let result = (|| {
            file.write_all(data.as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}
