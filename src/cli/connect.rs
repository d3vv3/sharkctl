use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};

use super::{ConnectProtocol, Ctx};
use crate::{
    backend::{Backend, Profile, nm::NmBackend},
    protocol::Protocol,
    servers::{ResolveError, load_clusters, resolve, short_name},
    store::{Config, Session},
    wireguard::{ensure_key, profile},
};

pub fn run(
    ctx: &mut Ctx,
    target: Option<String>,
    protocol: Option<ConnectProtocol>,
    cleanweb: bool,
) -> Result<()> {
    let protocol = match protocol {
        Some(ConnectProtocol::Wireguard) => Protocol::WireGuard,
        Some(ConnectProtocol::OpenvpnUdp) => Protocol::OpenVpnUdp,
        Some(ConnectProtocol::OpenvpnTcp) => Protocol::OpenVpnTcp,
        None => ctx.config.default_protocol,
    };
    // before touching D-Bus, so this error shows even without NetworkManager
    ensure_supported(protocol)?;
    connect_with(
        ctx,
        &NmBackend::new()?,
        target.as_deref(),
        Some(protocol),
        cleanweb,
    )?;
    println!("connected");
    Ok(())
}

fn ensure_supported(protocol: Protocol) -> Result<()> {
    if protocol != Protocol::WireGuard {
        bail!("openvpn is not supported yet");
    }
    Ok(())
}

/// The explicit target, else the last one used, else the home country.
pub fn pick_target(arg: Option<&str>, s: &Session, cfg: &Config) -> Result<String> {
    arg.or(s.last_target.as_deref())
        .or(cfg.home_country.as_deref())
        .map(str::to_string)
        .ok_or_else(|| {
            anyhow::anyhow!("no target - run mako connect <location> (see mako locations)")
        })
}

/// Connects through `backend` and records `last_target` and the connection time only on success.
pub fn connect_with(
    ctx: &mut Ctx,
    backend: &dyn Backend,
    arg: Option<&str>,
    protocol: Option<Protocol>,
    cleanweb: bool,
) -> Result<()> {
    let protocol = protocol.unwrap_or(ctx.config.default_protocol);
    ensure_supported(protocol)?;
    let target = pick_target(arg, &ctx.session, &ctx.config)?;

    let mut clusters = load_clusters(&mut ctx.api, &ctx.paths, false)?;
    let cluster = match resolve(&clusters, &target, protocol) {
        Err(ResolveError::NotFound(_)) => {
            // the cached list may predate the server
            clusters = load_clusters(&mut ctx.api, &ctx.paths, true)?;
            resolve(&clusters, &target, protocol)?
        }
        found => found?,
    };
    println!(
        "connecting to {} ({}, {}, load {}%) via {protocol}...",
        short_name(cluster),
        cluster.location,
        cluster.country,
        cluster.load
    );

    let key = ensure_key(&mut ctx.api, &mut ctx.session, SystemTime::now())?;
    let wg = profile(cluster, &key, &ctx.config, cleanweb);
    let name = wg.name.clone();
    backend.connect(&Profile::WireGuard(wg))?;

    ctx.session.last_target = Some(target);
    ctx.session.connected_name = Some(name);
    ctx.session.connected_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use anyhow::bail;
    use mockito::{Mock, Server, ServerGuard};

    use super::*;
    use crate::{
        api::Api,
        backend::{ActiveInfo, Profile},
        store::{Paths, Tokens, WgKey},
    };

    const DE: &str = r#"[{"connectionName":"de-fra.prod.surfshark.com","country":"Germany","countryCode":"DE","location":"Frankfurt","pubKey":"serverpub=","load":10,"type":"generic","tags":[]}]"#;
    const US: &str = r#"[{"connectionName":"us-nyc.prod.surfshark.com","country":"United States","countryCode":"US","location":"New York","pubKey":"uspub=","load":20,"type":"generic","tags":[]}]"#;
    const OVPN_ONLY: &str = r#"[{"connectionName":"xx-old.prod.surfshark.com","country":"Nowhere","countryCode":"XX","location":"Oldtown","load":1,"type":"generic","tags":[]}]"#;

    struct Fake {
        fail: bool,
        connected: RefCell<Vec<Profile>>,
    }

    impl Fake {
        fn new(fail: bool) -> Fake {
            Fake {
                fail,
                connected: RefCell::default(),
            }
        }
    }

    impl Backend for Fake {
        fn connect(&self, p: &Profile) -> Result<()> {
            self.connected.borrow_mut().push(p.clone());
            if self.fail {
                bail!("connection failed: ip-config-invalid");
            }
            Ok(())
        }
        fn disconnect(&self) -> Result<bool> {
            Ok(false)
        }
        fn active(&self) -> Result<Option<ActiveInfo>> {
            Ok(None)
        }
    }

    fn clusters_mock(server: &mut ServerGuard, body: &str) -> Mock {
        server
            .mock("GET", "/v5/server/clusters/all")
            .with_status(200)
            .with_header("content-type", "application/json")
            .with_body(body)
            .create()
    }

    /// A logged-in context whose WireGuard key is already valid.
    fn ctx(server: &mut ServerGuard, session: Session) -> (tempfile::TempDir, Ctx) {
        server
            .mock("POST", "/v1/account/users/public-keys/validate")
            .with_status(200)
            .with_body(r#"{"expiresAt":"2099-01-01T00:00:00Z"}"#)
            .create();
        let dir = tempfile::tempdir().unwrap();
        let tokens = Tokens {
            token: "t".into(),
            renew_token: "r".into(),
        };
        let session = Session {
            tokens: Some(tokens.clone()),
            wg_key: Some(WgKey {
                private_key: "priv=".into(),
                public_key: "pub=".into(),
                expires_at: None,
            }),
            ..session
        };
        let ctx = Ctx {
            paths: Paths::under(dir.path()),
            config: Config::default(),
            session,
            api: Api::new(&server.url(), Some(tokens)).unwrap(),
        };
        (dir, ctx)
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn wg(ctx: &mut Ctx, backend: &Fake, arg: Option<&str>) -> Result<()> {
        connect_with(ctx, backend, arg, Some(Protocol::WireGuard), false)
    }

    #[test]
    fn pick_target_prefers_arg_then_last_then_home() {
        let cfg = Config {
            home_country: Some("us".into()),
            ..Config::default()
        };
        let s = Session {
            last_target: Some("de".into()),
            ..Session::default()
        };
        assert_eq!(pick_target(Some("fr"), &s, &cfg).unwrap(), "fr");
        assert_eq!(pick_target(None, &s, &cfg).unwrap(), "de");
        assert_eq!(pick_target(None, &Session::default(), &cfg).unwrap(), "us");
    }

    #[test]
    fn pick_target_errors_with_hint() {
        let err = pick_target(None, &Session::default(), &Config::default()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "no target - run mako connect <location> (see mako locations)"
        );
    }

    #[test]
    fn connect_saves_last_target_only_on_success() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let (_dir, mut ctx) = ctx(&mut server, Session::default());
        let backend = Fake::new(false);

        wg(&mut ctx, &backend, Some("de")).unwrap();

        // the user's argument, not the resolved host
        assert_eq!(ctx.session.last_target.as_deref(), Some("de"));
        assert_eq!(
            ctx.session.connected_name.as_deref(),
            Some("mako-de-fra-wg")
        );
        assert!(now_secs().abs_diff(ctx.session.connected_at.unwrap()) < 5);
        let sent = backend.connected.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].name(), "mako-de-fra-wg");
        // the registered key is kept in the session for saving
        assert_eq!(ctx.session.wg_key.as_ref().unwrap().public_key, "pub=");
    }

    #[test]
    fn connect_failure_keeps_previous_last_target() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let before = Session {
            last_target: Some("us".into()),
            connected_at: Some(5),
            connected_name: Some("mako-us-nyc-wg".into()),
            ..Session::default()
        };
        let (_dir, mut ctx) = ctx(&mut server, before);
        let backend = Fake::new(true);

        let err = wg(&mut ctx, &backend, Some("de")).unwrap_err();

        assert!(err.to_string().contains("ip-config-invalid"), "{err:#}");
        assert_eq!(backend.connected.borrow().len(), 1);
        assert_eq!(ctx.session.last_target.as_deref(), Some("us"));
        assert_eq!(ctx.session.connected_at, Some(5));
        assert_eq!(
            ctx.session.connected_name.as_deref(),
            Some("mako-us-nyc-wg")
        );
    }

    #[test]
    fn connect_without_arg_reuses_last_target() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let before = Session {
            last_target: Some("de".into()),
            ..Session::default()
        };
        let (_dir, mut ctx) = ctx(&mut server, before);
        let backend = Fake::new(false);

        wg(&mut ctx, &backend, None).unwrap();

        assert_eq!(backend.connected.borrow()[0].name(), "mako-de-fra-wg");
        assert_eq!(ctx.session.last_target.as_deref(), Some("de"));
    }

    #[test]
    fn connect_refetches_once_when_target_not_found() {
        let mut server = Server::new();
        let stale = clusters_mock(&mut server, DE);
        let (_dir, mut ctx) = ctx(&mut server, Session::default());
        // warm the cache with a list that lacks the target
        crate::servers::load_clusters(&mut ctx.api, &ctx.paths, false).unwrap();
        stale.remove();
        let fresh = clusters_mock(&mut server, US).expect(1);
        let backend = Fake::new(false);

        wg(&mut ctx, &backend, Some("us")).unwrap();

        fresh.assert();
        assert_eq!(backend.connected.borrow()[0].name(), "mako-us-nyc-wg");
    }

    #[test]
    fn connect_gives_up_after_one_refetch() {
        let mut server = Server::new();
        // the initial load plus exactly one forced refetch
        let list = clusters_mock(&mut server, DE).expect(2);
        let (_dir, mut ctx) = ctx(&mut server, Session::default());
        let backend = Fake::new(false);

        let err = wg(&mut ctx, &backend, Some("mars")).unwrap_err();

        list.assert();
        assert!(err.to_string().contains("no server matches"), "{err:#}");
        assert!(backend.connected.borrow().is_empty());
    }

    #[test]
    fn connect_does_not_refetch_when_none_for_protocol() {
        let mut server = Server::new();
        let list = clusters_mock(&mut server, OVPN_ONLY).expect(1);
        let (_dir, mut ctx) = ctx(&mut server, Session::default());
        let backend = Fake::new(false);

        let err = wg(&mut ctx, &backend, Some("xx")).unwrap_err();

        list.assert();
        assert!(err.to_string().contains("no servers supporting"), "{err:#}");
    }

    #[test]
    fn connect_rejects_openvpn_for_now() {
        let mut server = Server::new();
        let (_dir, mut ctx) = ctx(&mut server, Session::default());
        let backend = Fake::new(false);

        let err = connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap_err();

        assert_eq!(err.to_string(), "openvpn is not supported yet");
        assert!(backend.connected.borrow().is_empty());
    }
}
