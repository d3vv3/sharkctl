pub mod nm;
use std::{fmt, path::PathBuf};

use crate::store::REDACTED;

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
            .field("private_key", &REDACTED)
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("address", &self.address)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OvpnProfile {
    pub name: String,
    /// `host:port`
    pub remote: String,
    pub tcp: bool,
    pub username: String,
    pub password: String,
    pub ca_path: PathBuf,
    pub ta_path: PathBuf,
    /// Only set for CleanWeb; otherwise the server pushes DNS.
    pub dns: Option<Vec<String>>,
}

impl fmt::Debug for OvpnProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OvpnProfile")
            .field("name", &self.name)
            .field("remote", &self.remote)
            .field("tcp", &self.tcp)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("ca_path", &self.ca_path)
            .field("ta_path", &self.ta_path)
            .field("dns", &self.dns)
            .finish()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_debug_output_redacts_secrets() {
        let wg = WgProfile {
            name: "sharkctl-de-fra-wg".into(),
            private_key: "wg-secret".into(),
            peer_public_key: "pub".into(),
            endpoint: "e".into(),
            address: "a".into(),
            dns: vec![],
            mtu: 1350,
        };
        let ovpn = OvpnProfile {
            name: "sharkctl-de-fra-udp".into(),
            remote: "de-fra.prod.surfshark.com:1194".into(),
            tcp: false,
            username: "svc-user".into(),
            password: "svc-secret".into(),
            ca_path: "/ca.crt".into(),
            ta_path: "/ta.key".into(),
            dns: None,
        };
        let text = format!("{:?} {:?}", Profile::WireGuard(wg), Profile::OpenVpn(ovpn));
        assert!(
            !text.contains("wg-secret") && !text.contains("svc-secret"),
            "{text}"
        );
        assert!(text.contains("svc-user"), "{text}");
    }
}
