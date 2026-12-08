use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub use crate::api::servers::{Cluster, IpInfo};
use crate::{
    api::Api,
    protocol::Protocol,
    store::{Paths, write_atomic},
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResolveError {
    #[error("no server matches \"{0}\" - see mako locations")]
    NotFound(String),
    #[error("\"{0}\" has no servers supporting {1} - try another protocol")]
    NoneForProtocol(String, Protocol),
}

#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub country: Option<String>,
    pub city: Option<String>,
    pub kind: Option<String>,
    pub p2p: bool,
    pub protocol: Option<Protocol>,
}

/// Part of the hostname before the first `.`, e.g. `de-fra`.
pub fn short_name(c: &Cluster) -> &str {
    c.connection_name.split('.').next().unwrap_or_default()
}

/// Whether `name` can be used as a file name: non-empty and only `[A-Za-z0-9_-]`.
pub fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn supports(c: &Cluster, p: Protocol) -> bool {
    match p {
        Protocol::WireGuard => {
            c.pub_key.as_deref().is_some_and(|k| !k.is_empty()) && c.kind != "obfuscated"
        }
        Protocol::OpenVpnUdp | Protocol::OpenVpnTcp => !c.connection_name.is_empty(),
    }
}

pub fn filter<'a>(cs: &'a [Cluster], f: &Filter) -> Vec<&'a Cluster> {
    let is = |a: &str, b: &Option<String>| b.as_deref().is_none_or(|b| a.eq_ignore_ascii_case(b));
    cs.iter()
        .filter(|c| {
            f.country.as_deref().is_none_or(|w| {
                c.country_code.eq_ignore_ascii_case(w) || c.country.eq_ignore_ascii_case(w)
            }) && is(&c.location, &f.city)
                && is(&c.kind, &f.kind)
                && (!f.p2p || c.tags.iter().any(|t| t == "p2p"))
                && f.protocol.is_none_or(|p| supports(c, p))
        })
        .collect()
}

/// Match tiers, most specific first; `t` is lowercase.
const TIERS: [fn(&Cluster, &str) -> bool; 6] = [
    |c, t| short_name(c).eq_ignore_ascii_case(t),
    |c, t| c.connection_name.eq_ignore_ascii_case(t),
    |c, t| c.country_code.eq_ignore_ascii_case(t),
    |c, t| {
        short_name(c)
            .split('-')
            .next()
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(t))
    },
    |c, t| c.location.eq_ignore_ascii_case(t),
    |c, t| c.country.eq_ignore_ascii_case(t),
];

pub fn resolve<'a>(
    cs: &'a [Cluster],
    target: &str,
    p: Protocol,
) -> Result<&'a Cluster, ResolveError> {
    let t = target.trim();
    for (i, tier) in TIERS.into_iter().enumerate() {
        // Outside an exact name (tiers 0-1): generic servers first, then static, with
        // obfuscated (which report load 0) last, and the lowest load within each.
        let best = cs
            .iter()
            .filter(|c| supports(c, p) && tier(c, t))
            .min_by_key(|c| {
                let rank = match (i, c.kind.as_str()) {
                    (0 | 1, _) | (_, "generic") => 0,
                    (_, "obfuscated") => 2,
                    _ => 1,
                };
                (rank, c.load, c.kind != "generic")
            });
        if let Some(c) = best {
            return Ok(c);
        }
    }
    if TIERS.iter().any(|tier| cs.iter().any(|c| tier(c, t))) {
        return Err(ResolveError::NoneForProtocol(target.into(), p));
    }
    Err(ResolveError::NotFound(target.into()))
}

const CACHE_TTL_SECS: u64 = 3600;

#[derive(Serialize, Deserialize)]
struct CacheFile {
    fetched_at: u64,
    clusters: Vec<Cluster>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A missing or unreadable cache is treated as absent.
fn read_cache(paths: &Paths) -> Option<CacheFile> {
    let text = fs::read_to_string(paths.servers_cache()).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_cache(paths: &Paths, cache: &CacheFile) -> Result<()> {
    fs::create_dir_all(&paths.cache)
        .with_context(|| format!("cannot create {}", paths.cache.display()))?;
    write_atomic(&paths.servers_cache(), &serde_json::to_vec(cache)?, 0o644)
}

pub fn load_clusters(api: &mut Api, paths: &Paths, force: bool) -> Result<Vec<Cluster>> {
    let cached = read_cache(paths);
    let now = now_secs();
    let fresh = |c: &CacheFile| {
        now.checked_sub(c.fetched_at)
            .is_some_and(|age| age < CACHE_TTL_SECS)
    };
    if !force && cached.as_ref().is_some_and(fresh) {
        return Ok(cached.map(|c| c.clusters).unwrap_or_default());
    }
    match api.clusters() {
        Ok(clusters) => {
            let cache = CacheFile {
                fetched_at: now,
                clusters,
            };
            if let Err(e) = write_cache(paths, &cache) {
                eprintln!("warning: cannot cache server list: {e:#}");
            }
            Ok(cache.clusters)
        }
        Err(e) => match cached {
            Some(c) => {
                eprintln!("warning: cannot refresh server list ({e}) - using cached copy");
                Ok(c.clusters)
            }
            None => Err(e.into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_safe_name_allows_only_plain_names() {
        for ok in ["de-fra-st003", "de_fra", "A1"] {
            assert!(is_safe_name(ok), "{ok}");
        }
        for bad in [
            "",
            "/tmp/x/evil",
            "a/b",
            "/",
            "..",
            ".",
            "a\0b",
            "a b",
            "a\\b",
            "dé",
        ] {
            assert!(!is_safe_name(bad), "{bad:?}");
        }
    }

    const FIXTURE: &str = include_str!("../tests/fixtures/clusters.json");
    const WG: Protocol = Protocol::WireGuard;

    fn fixture() -> Vec<Cluster> {
        serde_json::from_str(FIXTURE).unwrap()
    }

    fn cluster(conn: &str, cc: &str, country: &str, city: &str, kind: &str, load: u8) -> Cluster {
        Cluster {
            connection_name: format!("{conn}.prod.surfshark.com"),
            country_code: cc.into(),
            country: country.into(),
            location: city.into(),
            kind: kind.into(),
            load,
            pub_key: Some("key=".into()),
            ..Cluster::default()
        }
    }

    #[test]
    fn parses_real_cluster_list() {
        let cs = fixture();
        assert!(cs.len() > 100, "{}", cs.len());
        assert!(cs.iter().all(|c| !c.connection_name.is_empty()));
    }

    #[test]
    fn tolerates_unknown_type_and_missing_fields() {
        let cs: Vec<Cluster> = serde_json::from_str(
            r#"[{"connectionName":"xx-yyy.prod.surfshark.com","type":"quantum","tags":["new"]}]"#,
        )
        .unwrap();
        assert_eq!(cs[0].kind, "quantum");
        assert_eq!(cs[0].tags, ["new"]);
        assert_eq!(cs[0].pub_key, None);
        assert_eq!(cs[0].load, 0);
        assert_eq!(short_name(&cs[0]), "xx-yyy");
    }

    #[test]
    fn obfuscated_and_null_pubkey_not_wireguard() {
        let mut obf = cluster(
            "de-fra-mp001",
            "DE",
            "Germany",
            "Frankfurt",
            "obfuscated",
            0,
        );
        assert!(!supports(&obf, WG));
        assert!(supports(&obf, Protocol::OpenVpnUdp));
        obf.kind = "generic".into();
        assert!(supports(&obf, WG));
        obf.pub_key = None;
        assert!(!supports(&obf, WG));
        obf.pub_key = Some(String::new());
        assert!(!supports(&obf, WG));
        assert!(supports(&obf, Protocol::OpenVpnTcp));
        obf.connection_name.clear();
        assert!(!supports(&obf, Protocol::OpenVpnTcp));
        let cs = fixture();
        assert!(cs.iter().any(|c| !supports(c, WG)));
        assert!(
            cs.iter()
                .filter(|c| c.kind == "obfuscated")
                .all(|c| !supports(c, WG))
        );
    }

    #[test]
    fn resolve_short_name() {
        let cs = fixture();
        let c = resolve(&cs, "de-fra", WG).unwrap();
        assert_eq!(c.connection_name, "de-fra.prod.surfshark.com");
    }

    #[test]
    fn resolve_full_hostname() {
        let cs = fixture();
        let c = resolve(&cs, "de-fra-st002.prod.surfshark.com", WG).unwrap();
        assert_eq!(short_name(c), "de-fra-st002");
    }

    #[test]
    fn resolve_country_code_picks_lowest_load() {
        let cs = [
            cluster("de-fra", "DE", "Germany", "Frankfurt", "generic", 40),
            cluster("de-ber", "DE", "Germany", "Berlin", "generic", 10),
        ];
        assert_eq!(short_name(resolve(&cs, "de", WG).unwrap()), "de-ber");
        assert_eq!(short_name(resolve(&cs, "DE", WG).unwrap()), "de-ber");
    }

    #[test]
    fn resolve_prefers_generic_on_load_tie() {
        let cs = [
            cluster("de-fra-st001", "DE", "Germany", "Frankfurt", "static", 10),
            cluster("de-fra", "DE", "Germany", "Frankfurt", "generic", 10),
        ];
        assert_eq!(short_name(resolve(&cs, "de", WG).unwrap()), "de-fra");
    }

    #[test]
    fn resolve_prefers_generic_over_less_loaded_static() {
        let cs = [
            cluster("de-fra-st003", "DE", "Germany", "Frankfurt", "static", 0),
            cluster("de-fra", "DE", "Germany", "Frankfurt", "generic", 40),
        ];
        for target in ["de", "Frankfurt", "Germany"] {
            assert_eq!(short_name(resolve(&cs, target, WG).unwrap()), "de-fra");
        }
        // prefix tier: the country code differs from the hostname prefix
        let cs = [
            cluster(
                "uk-lon-st001",
                "GB",
                "United Kingdom",
                "London",
                "static",
                0,
            ),
            cluster("uk-lon", "GB", "United Kingdom", "London", "generic", 50),
        ];
        assert_eq!(short_name(resolve(&cs, "uk", WG).unwrap()), "uk-lon");
    }

    #[test]
    fn resolve_uses_lowest_load_static_when_tier_has_no_generic() {
        let cs = [
            cluster("de-fra-st001", "DE", "Germany", "Frankfurt", "static", 30),
            cluster("de-fra-st003", "DE", "Germany", "Frankfurt", "static", 5),
            cluster(
                "de-fra-mp001",
                "DE",
                "Germany",
                "Frankfurt",
                "obfuscated",
                0,
            ),
        ];
        let c = resolve(&cs, "de", Protocol::OpenVpnUdp).unwrap();
        assert_eq!(short_name(c), "de-fra-st003");
    }

    #[test]
    fn resolve_exact_static_name_still_picks_static() {
        let cs = [
            cluster("de-fra-st003", "DE", "Germany", "Frankfurt", "static", 90),
            cluster("de-fra", "DE", "Germany", "Frankfurt", "generic", 1),
        ];
        assert_eq!(
            short_name(resolve(&cs, "de-fra-st003", WG).unwrap()),
            "de-fra-st003"
        );
        let c = resolve(&cs, "de-fra-st003.prod.surfshark.com", WG).unwrap();
        assert_eq!(short_name(c), "de-fra-st003");
    }

    #[test]
    fn resolve_uk_via_prefix() {
        let cs = [cluster(
            "uk-lon",
            "GB",
            "United Kingdom",
            "London",
            "generic",
            5,
        )];
        assert_eq!(short_name(resolve(&cs, "uk", WG).unwrap()), "uk-lon");
    }

    #[test]
    fn resolve_city_case_insensitive() {
        let cs = fixture();
        let c = resolve(&cs, "new york", WG).unwrap();
        assert_eq!(c.location, "New York");
    }

    #[test]
    fn resolve_country_name() {
        let cs = fixture();
        let c = resolve(&cs, "Germany", WG).unwrap();
        assert_eq!(c.country, "Germany");
    }

    #[test]
    fn resolve_none_for_protocol() {
        let cs = [cluster(
            "de-fra-mp001",
            "DE",
            "Germany",
            "Frankfurt",
            "obfuscated",
            0,
        )];
        assert_eq!(
            resolve(&cs, "de-fra-mp001", WG),
            Err(ResolveError::NoneForProtocol("de-fra-mp001".into(), WG))
        );
        assert!(resolve(&cs, "de", Protocol::OpenVpnUdp).is_ok());
    }

    #[test]
    fn resolve_not_found() {
        let cs = fixture();
        let err = resolve(&cs, "atlantis", WG).unwrap_err();
        assert_eq!(err, ResolveError::NotFound("atlantis".into()));
        assert_eq!(
            err.to_string(),
            "no server matches \"atlantis\" - see mako locations"
        );
    }

    #[test]
    fn resolve_new_york_openvpn_prefers_non_obfuscated() {
        let cs = fixture();
        let c = resolve(&cs, "new york", Protocol::OpenVpnUdp).unwrap();
        assert_eq!(short_name(c), "us-nyc");
        let c = resolve(&cs, "us", Protocol::OpenVpnTcp).unwrap();
        assert_ne!(c.kind, "obfuscated");
    }

    #[test]
    fn resolve_obfuscated_only_when_tier_has_nothing_else() {
        let cs = [cluster(
            "de-fra-mp001",
            "DE",
            "Germany",
            "Frankfurt",
            "obfuscated",
            0,
        )];
        let c = resolve(&cs, "Frankfurt", Protocol::OpenVpnUdp).unwrap();
        assert_eq!(short_name(c), "de-fra-mp001");
    }

    #[test]
    fn resolve_exact_obfuscated_name_still_resolves() {
        let cs = fixture();
        let c = resolve(&cs, "de-fra-mp001", Protocol::OpenVpnUdp).unwrap();
        assert_eq!(c.kind, "obfuscated");
        let c = resolve(&cs, "de-fra-mp001.prod.surfshark.com", Protocol::OpenVpnTcp).unwrap();
        assert_eq!(short_name(c), "de-fra-mp001");
    }

    #[test]
    fn tolerates_null_fields() {
        let cs: Vec<Cluster> = serde_json::from_str(
            r#"[{"connectionName":"xx-yyy.prod.surfshark.com","country":null,"tags":null,"load":null,
                 "id":null,"countryCode":null,"region":null,"location":null,"type":null,"pubKey":null}]"#,
        )
        .unwrap();
        assert_eq!(cs[0].country, "");
        assert!(cs[0].tags.is_empty());
        assert_eq!(cs[0].load, 0);
        assert_eq!(cs[0].connection_name, "xx-yyy.prod.surfshark.com");
    }

    #[test]
    fn resolve_earlier_tier_wins_over_lower_load() {
        let cs = [
            cluster("de-fra", "DE", "Germany", "Frankfurt", "generic", 90),
            cluster("de-ber", "DE", "Germany", "Berlin", "generic", 1),
        ];
        assert_eq!(short_name(resolve(&cs, "de-fra", WG).unwrap()), "de-fra");
    }

    #[test]
    fn filter_by_p2p_and_type() {
        let mut p2p = cluster("de-fra", "DE", "Germany", "Frankfurt", "generic", 1);
        p2p.tags = vec!["p2p".into()];
        let st = cluster("de-fra-st001", "DE", "Germany", "Frankfurt", "static", 1);
        let us = cluster("us-nyc", "US", "United States", "New York", "generic", 1);
        let cs = [p2p, st, us];
        let names = |f: &Filter| -> Vec<String> {
            filter(&cs, f)
                .iter()
                .map(|c| short_name(c).to_string())
                .collect()
        };
        assert_eq!(
            names(&Filter {
                p2p: true,
                ..Filter::default()
            }),
            ["de-fra"]
        );
        assert_eq!(
            names(&Filter {
                kind: Some("STATIC".into()),
                ..Filter::default()
            }),
            ["de-fra-st001"]
        );
        assert_eq!(
            names(&Filter {
                country: Some("de".into()),
                ..Filter::default()
            })
            .len(),
            2
        );
        assert_eq!(
            names(&Filter {
                country: Some("united states".into()),
                ..Filter::default()
            }),
            ["us-nyc"]
        );
        assert_eq!(
            names(&Filter {
                city: Some("new YORK".into()),
                ..Filter::default()
            }),
            ["us-nyc"]
        );
        assert_eq!(names(&Filter::default()).len(), 3);
    }

    #[test]
    fn filter_by_protocol_drops_unsupported() {
        let obf = cluster(
            "de-fra-mp001",
            "DE",
            "Germany",
            "Frankfurt",
            "obfuscated",
            0,
        );
        let cs = [obf];
        let f = Filter {
            protocol: Some(WG),
            ..Filter::default()
        };
        assert!(filter(&cs, &f).is_empty());
        let f = Filter {
            protocol: Some(Protocol::OpenVpnUdp),
            ..Filter::default()
        };
        assert_eq!(filter(&cs, &f).len(), 1);
    }
}
