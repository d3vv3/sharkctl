pub mod nm;
use std::fmt;

#[derive(Clone, PartialEq, Eq)]
pub struct WgProfile {
    pub name: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub address: String,
    pub dns: Vec<String>,
    pub mtu: u32,
}

impl fmt::Debug for WgProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgProfile")
            .field("name", &self.name)
            .field("private_key", &"<redacted>")
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("address", &self.address)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .finish()
    }
}

/// Placeholder until the OpenVPN task fills it in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvpnProfile {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Profile {
    WireGuard(WgProfile),
    OpenVpn(OvpnProfile),
}

impl Profile {
    pub fn name(&self) -> &str {
        match self {
            Profile::WireGuard(p) => &p.name,
            Profile::OpenVpn(p) => &p.name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveInfo {
    pub name: String,
    pub activated: bool,
}

pub trait Backend {
    fn connect(&self, p: &Profile) -> anyhow::Result<()>;
    /// `false` when nothing was active.
    fn disconnect(&self) -> anyhow::Result<bool>;
    fn active(&self) -> anyhow::Result<Option<ActiveInfo>>;
}
