use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    #[serde(rename = "wireguard")]
    WireGuard,
    #[serde(rename = "openvpn-udp")]
    OpenVpnUdp,
    #[serde(rename = "openvpn-tcp")]
    OpenVpnTcp,
}

impl Protocol {
    pub const NAMES: &'static str = "wireguard, openvpn-udp, openvpn-tcp";

    pub fn short(&self) -> &'static str {
        match self {
            Protocol::WireGuard => "wg",
            Protocol::OpenVpnUdp => "udp",
            Protocol::OpenVpnTcp => "tcp",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Protocol::WireGuard => "wireguard",
            Protocol::OpenVpnUdp => "openvpn-udp",
            Protocol::OpenVpnTcp => "openvpn-tcp",
        })
    }
}

impl FromStr for Protocol {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "wireguard" => Ok(Protocol::WireGuard),
            "openvpn-udp" => Ok(Protocol::OpenVpnUdp),
            "openvpn-tcp" => Ok(Protocol::OpenVpnTcp),
            _ => anyhow::bail!("unknown protocol '{s}' - valid: {}", Protocol::NAMES),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_fromstr_short_and_serde_agree() {
        for (p, name, short) in [
            (Protocol::WireGuard, "wireguard", "wg"),
            (Protocol::OpenVpnUdp, "openvpn-udp", "udp"),
            (Protocol::OpenVpnTcp, "openvpn-tcp", "tcp"),
        ] {
            assert_eq!(p.to_string(), name);
            assert_eq!(name.parse::<Protocol>().unwrap(), p);
            assert_eq!(p.short(), short);
            assert_eq!(serde_json::to_string(&p).unwrap(), format!("\"{name}\""));
        }
        assert!("ikev2".parse::<Protocol>().is_err());
    }
}
