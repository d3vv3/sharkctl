use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    api::{Api, ApiError, account::KeyStatus, servers::Cluster, update_session},
    backend::WgProfile,
    servers::short_name,
    store::{Config, Session, WgKey},
    time::parse_rfc3339,
};

const ADDRESS: &str = "10.14.0.2/16";
const DNS: [&str; 2] = ["162.252.172.57", "149.154.159.92"];
pub(crate) const CLEANWEB_DNS: [&str; 2] = ["151.236.14.64", "203.21.66.129"];
const RENEW_MARGIN_SECS: i64 = 24 * 3600;

pub fn generate_key() -> WgKey {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("system random number generator unavailable");
    let secret = StaticSecret::from(bytes);
    WgKey {
        private_key: STANDARD.encode(secret.to_bytes()),
        public_key: STANDARD.encode(PublicKey::from(&secret).as_bytes()),
        expires_at: None,
    }
}

pub fn public_from_private(private_b64: &str) -> anyhow::Result<String> {
    let bytes = STANDARD
        .decode(private_b64.trim())
        .context("wireguard private key is not valid base64")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("wireguard private key must be 32 bytes"))?;
    Ok(STANDARD.encode(PublicKey::from(&StaticSecret::from(bytes)).as_bytes()))
}

/// Returns a key Surfshark accepts, registering or rotating it as needed.
/// Does not save the session.
pub fn ensure_key(api: &mut Api, s: &mut Session, now: SystemTime) -> anyhow::Result<WgKey> {
    let result = ensure_key_inner(api, s, now);
    update_session(api, s);
    result
}

fn ensure_key_inner(api: &mut Api, s: &mut Session, now: SystemTime) -> anyhow::Result<WgKey> {
    let Some(mut key) = s.wg_key.clone() else {
        return register_new_key(api, s);
    };
    if let KeyStatus::Valid { expires_at } = api.validate_key(&key.public_key)?
        && !expiring(expires_at.as_deref(), now)
    {
        key.expires_at = expires_at;
        return Ok(store(s, key));
    }
    match api.register_key(&key.public_key) {
        Ok(()) => {}
        // a stale or revoked key: rotate instead of failing on it every time
        Err(ApiError::Http { status, .. }) if (400..500).contains(&status) && status != 401 => {
            return register_new_key(api, s);
        }
        Err(e) => return Err(e.into()),
    }
    match api.validate_key(&key.public_key)? {
        KeyStatus::Valid { expires_at } => {
            key.expires_at = expires_at;
            Ok(store(s, key))
        }
        KeyStatus::Invalid => register_new_key(api, s),
    }
}

/// Generates, registers and validates a key; stores it in `s` only when both succeed.
pub fn register_new_key(api: &mut Api, s: &mut Session) -> anyhow::Result<WgKey> {
    let mut key = generate_key();
    api.register_key(&key.public_key)?;
    match api.validate_key(&key.public_key)? {
        KeyStatus::Valid { expires_at } => {
            key.expires_at = expires_at;
            Ok(store(s, key))
        }
        KeyStatus::Invalid => bail!("surfshark rejected the wireguard key"),
    }
}

fn store(s: &mut Session, key: WgKey) -> WgKey {
    s.wg_key = Some(key.clone());
    key
}

/// An unknown or unparseable expiry is not treated as expiring.
fn expiring(expires_at: Option<&str>, now: SystemTime) -> bool {
    let Some(expiry) = expires_at.and_then(parse_rfc3339) else {
        return false;
    };
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    expiry <= now + RENEW_MARGIN_SECS
}

pub fn profile(c: &Cluster, key: &WgKey, cfg: &Config, cleanweb: bool) -> WgProfile {
    let dns = if cleanweb || cfg.cleanweb {
        CLEANWEB_DNS
    } else {
        DNS
    };
    WgProfile {
        name: format!("mako-{}-wg", short_name(c)),
        private_key: key.private_key.clone(),
        peer_public_key: c.pub_key.clone().unwrap_or_default(),
        endpoint: format!("{}:51820", c.connection_name),
        address: ADDRESS.into(),
        dns: dns.map(String::from).to_vec(),
        mtu: cfg.mtu,
    }
}

pub fn render_conf(p: &WgProfile) -> String {
    format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = {}\n\
         DNS = {}\n\
         MTU = {}\n\
         \n\
         [Peer]\n\
         PublicKey = {}\n\
         AllowedIPs = 0.0.0.0/0\n\
         Endpoint = {}\n\
         PersistentKeepalive = 25\n",
        p.private_key,
        p.address,
        p.dns.join(", "),
        p.mtu,
        p.peer_public_key,
        p.endpoint,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};

    const RFC_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    const RFC_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

    fn cluster() -> Cluster {
        Cluster {
            connection_name: "de-fra.prod.surfshark.com".into(),
            pub_key: Some("serverpub=".into()),
            ..Cluster::default()
        }
    }

    fn key() -> WgKey {
        WgKey {
            private_key: "privkey=".into(),
            public_key: "pubkey=".into(),
            expires_at: None,
        }
    }

    #[test]
    fn public_key_matches_rfc7748_vector() {
        assert_eq!(public_from_private(RFC_PRIVATE).unwrap(), RFC_PUBLIC);
    }

    #[test]
    fn public_from_private_rejects_bad_input() {
        assert!(public_from_private("not base64!").is_err());
        assert!(public_from_private("AAAA").is_err());
    }

    #[test]
    fn generated_key_is_consistent() {
        let k = generate_key();
        assert_eq!(STANDARD.decode(&k.private_key).unwrap().len(), 32);
        assert_eq!(public_from_private(&k.private_key).unwrap(), k.public_key);
        assert_eq!(k.expires_at, None);
        assert_ne!(generate_key().private_key, k.private_key);
    }

    #[test]
    fn profile_uses_spec_values() {
        let p = profile(&cluster(), &key(), &Config::default(), false);
        assert_eq!(p.name, "mako-de-fra-wg");
        assert_eq!(p.private_key, "privkey=");
        assert_eq!(p.peer_public_key, "serverpub=");
        assert_eq!(p.endpoint, "de-fra.prod.surfshark.com:51820");
        assert_eq!(p.address, "10.14.0.2/16");
        assert_eq!(p.dns, ["162.252.172.57", "149.154.159.92"]);
        assert_eq!(p.mtu, 1350);
    }

    #[test]
    fn cleanweb_switches_dns() {
        let cleanweb = ["151.236.14.64", "203.21.66.129"];
        let p = profile(&cluster(), &key(), &Config::default(), true);
        assert_eq!(p.dns, cleanweb);
        let cfg = Config {
            cleanweb: true,
            mtu: 1280,
            ..Config::default()
        };
        let p = profile(&cluster(), &key(), &cfg, false);
        assert_eq!(p.dns, cleanweb);
        assert_eq!(p.mtu, 1280);
    }

    #[test]
    fn render_conf_golden() {
        let p = profile(&cluster(), &key(), &Config::default(), false);
        assert_eq!(
            render_conf(&p),
            "[Interface]\n\
             PrivateKey = privkey=\n\
             Address = 10.14.0.2/16\n\
             DNS = 162.252.172.57, 149.154.159.92\n\
             MTU = 1350\n\
             \n\
             [Peer]\n\
             PublicKey = serverpub=\n\
             AllowedIPs = 0.0.0.0/0\n\
             Endpoint = de-fra.prod.surfshark.com:51820\n\
             PersistentKeepalive = 25\n"
        );
    }

    #[test]
    fn debug_redacts_private_key() {
        let p = profile(&cluster(), &key(), &Config::default(), false);
        let text = format!("{p:?}");
        assert!(!text.contains("privkey="), "{text}");
        assert!(text.contains("redacted"), "{text}");
    }
}
