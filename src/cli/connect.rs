use std::time::SystemTime;

use anyhow::{Result, bail};

use super::{ConnectProtocol, Ctx};
use crate::{
    backend::{
        Backend, Profile,
        nm::{ConnectError, NmBackend},
    },
    cancel, openvpn,
    protocol::Protocol,
    servers::{ResolveError, load_clusters, resolve, short_name},
    store::{Config, Session},
    time::now_secs,
    wireguard::{ensure_key, profile},
};

pub fn run(
    ctx: &mut Ctx,
    target: Option<String>,
    protocol: Option<ConnectProtocol>,
    cleanweb: bool,
) -> Result<()> {
    cancel::install()?;
    let protocol = match protocol {
        Some(ConnectProtocol::Wireguard) => Protocol::WireGuard,
        Some(ConnectProtocol::OpenvpnUdp) => Protocol::OpenVpnUdp,
        Some(ConnectProtocol::OpenvpnTcp) => Protocol::OpenVpnTcp,
        None => ctx.config.default_protocol,
    };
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

/// The explicit target, else the last one used, else the home country.
pub fn pick_target(arg: Option<&str>, s: &Session, cfg: &Config) -> Result<String> {
    arg.or(s.last_target.as_deref())
        .or(cfg.home_country.as_deref())
        .map(str::to_string)
        .ok_or_else(|| {
            anyhow::anyhow!("no target - run sharkctl connect <location> (see sharkctl locations)")
        })
}

/// NetworkManager reasons that mean the OpenVPN username or password was refused.
fn credentials_rejected(e: &ConnectError) -> bool {
    matches!(e, ConnectError::Failed { reason } if reason == "login-failed" || reason == "no-secrets")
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

    let profile = match protocol {
        Protocol::WireGuard => {
            let key = ensure_key(&mut ctx.api, &mut ctx.session, SystemTime::now())?;
            Profile::WireGuard(profile(cluster, &key, &ctx.config, cleanweb))
        }
        Protocol::OpenVpnUdp | Protocol::OpenVpnTcp => {
            let creds = openvpn::ensure_credentials(&mut ctx.api, &mut ctx.session)?;
            let (ca, ta) = openvpn::ensure_files(&ctx.paths, openvpn::ZIP_URL)?;
            Profile::OpenVpn(openvpn::profile(
                cluster,
                protocol == Protocol::OpenVpnTcp,
                &creds,
                &ca,
                &ta,
                cleanweb || ctx.config.cleanweb,
            ))
        }
    };
    let name = profile.name().to_string();
    if let Err(e) = backend.connect(&profile) {
        if matches!(profile, Profile::OpenVpn(_))
            && e.downcast_ref().is_some_and(credentials_rejected)
        {
            ctx.session.service_credentials = None;
            bail!(
                "OpenVPN login failed - cached credentials cleared, run sharkctl connect again (if it still fails, press \"Generate credentials\" on my.surfshark.com)"
            );
        }
        return Err(e);
    }

    ctx.session.last_target = Some(target);
    ctx.session.connected_name = Some(name);
    ctx.session.connected_at = Some(now_secs());
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use mockito::{Mock, Server, ServerGuard};

    use super::*;
    use crate::{
        api::Api,
        backend::OvpnProfile,
        backend::{ActiveInfo, Profile, nm::ConnectError},
        secrets::FileStore,
        store::{Paths, ServiceCredentials, Tokens, WgKey},
    };

    const DE: &str = r#"[{"connectionName":"de-fra.prod.surfshark.com","country":"Germany","countryCode":"DE","location":"Frankfurt","pubKey":"serverpub=","load":10,"type":"generic","tags":[]}]"#;
    const US: &str = r#"[{"connectionName":"us-nyc.prod.surfshark.com","country":"United States","countryCode":"US","location":"New York","pubKey":"uspub=","load":20,"type":"generic","tags":[]}]"#;
    const OVPN_ONLY: &str = r#"[{"connectionName":"xx-old.prod.surfshark.com","country":"Nowhere","countryCode":"XX","location":"Oldtown","load":1,"type":"generic","tags":[]}]"#;

    struct Fake {
        fail: Option<ConnectError>,
        connected: RefCell<Vec<Profile>>,
    }

    impl Fake {
        fn new(fail: bool) -> Fake {
            Fake::failing(fail.then(|| failed("ip-config-invalid")))
        }

        fn failing(fail: Option<ConnectError>) -> Fake {
            Fake {
                fail,
                connected: RefCell::default(),
            }
        }
    }

    fn failed(reason: &str) -> ConnectError {
        ConnectError::Failed {
            reason: reason.into(),
        }
    }

    impl Backend for Fake {
        fn connect(&self, p: &Profile) -> Result<()> {
            self.connected.borrow_mut().push(p.clone());
            match &self.fail {
                Some(e) => Err(e.clone().into()),
                None => Ok(()),
            }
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
            loaded: session.clone(),
            session,
            store: Box::new(FileStore::new(dir.path().join("secrets"))),
            secrets_loaded: true,
            api: Api::new(&server.url(), Some(tokens)).unwrap(),
        };
        (dir, ctx)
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
            "no target - run sharkctl connect <location> (see sharkctl locations)"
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
            Some("sharkctl-de-fra-wg")
        );
        assert!(now_secs().abs_diff(ctx.session.connected_at.unwrap()) < 5);
        let sent = backend.connected.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].name(), "sharkctl-de-fra-wg");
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
            connected_name: Some("sharkctl-us-nyc-wg".into()),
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
            Some("sharkctl-us-nyc-wg")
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

        assert_eq!(backend.connected.borrow()[0].name(), "sharkctl-de-fra-wg");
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
        assert_eq!(backend.connected.borrow()[0].name(), "sharkctl-us-nyc-wg");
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

    fn seed_cert_files(ctx: &Ctx) {
        std::fs::create_dir_all(&ctx.paths.cert).unwrap();
        std::fs::write(ctx.paths.cert.join("ca.crt"), "ca\n").unwrap();
        std::fs::write(ctx.paths.cert.join("ta.key"), "ta\n").unwrap();
    }

    fn with_credentials() -> Session {
        Session {
            service_credentials: Some(ServiceCredentials {
                username: "svc-user".into(),
                password: "svc-pass".into(),
            }),
            ..Session::default()
        }
    }

    fn ovpn_profile(backend: &Fake) -> OvpnProfile {
        match backend.connected.borrow().last() {
            Some(Profile::OpenVpn(p)) => p.clone(),
            other => panic!("expected an openvpn profile, got {other:?}"),
        }
    }

    #[test]
    fn connect_openvpn_builds_profile_and_records_state() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let (_dir, mut ctx) = ctx(&mut server, with_credentials());
        seed_cert_files(&ctx);
        let backend = Fake::new(false);

        connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnTcp),
            false,
        )
        .unwrap();

        let p = ovpn_profile(&backend);
        assert_eq!(p.name, "sharkctl-de-fra-tcp");
        assert_eq!(p.remote, "de-fra.prod.surfshark.com:1443");
        assert!(p.tcp);
        assert_eq!(p.dns, None);
        assert_eq!(p.ca_path, ctx.paths.cert.join("ca.crt"));
        assert_eq!(ctx.session.last_target.as_deref(), Some("de"));
        assert_eq!(
            ctx.session.connected_name.as_deref(),
            Some("sharkctl-de-fra-tcp")
        );
        assert!(now_secs().abs_diff(ctx.session.connected_at.unwrap()) < 5);
    }

    #[test]
    fn connect_openvpn_uses_cleanweb_dns_from_flag_or_config() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let (_dir, mut ctx) = ctx(&mut server, with_credentials());
        seed_cert_files(&ctx);
        let backend = Fake::new(false);

        connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            true,
        )
        .unwrap();
        assert_eq!(
            ovpn_profile(&backend).dns,
            Some(vec!["151.236.14.64".into(), "203.21.66.129".into()])
        );

        ctx.config.cleanweb = true;
        connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap();
        assert!(ovpn_profile(&backend).dns.is_some());
    }

    #[test]
    fn connect_openvpn_fetches_and_keeps_missing_credentials() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        server
            .mock("GET", "/v1/account/users/me")
            .with_status(200)
            .with_body(r#"{"serviceCredentials":{"username":"svc-user","password":"svc-pass"}}"#)
            .create();
        let (_dir, mut ctx) = ctx(&mut server, Session::default());
        seed_cert_files(&ctx);
        let backend = Fake::new(false);

        connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap();

        assert_eq!(ovpn_profile(&backend).username, "svc-user");
        assert_eq!(
            ctx.session.service_credentials.as_ref().unwrap().username,
            "svc-user"
        );
    }

    #[test]
    fn connect_openvpn_without_credentials_never_reaches_the_backend() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        server
            .mock("GET", "/v1/account/users/me")
            .with_status(200)
            .with_body(r#"{"email":"a@b.c"}"#)
            .create();
        let before = Session {
            last_target: Some("us".into()),
            ..Session::default()
        };
        let (_dir, mut ctx) = ctx(&mut server, before);
        seed_cert_files(&ctx);
        let backend = Fake::new(false);

        let err = connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap_err();

        assert!(err.to_string().contains("Generate credentials"), "{err:#}");
        assert!(backend.connected.borrow().is_empty());
        assert_eq!(ctx.session.last_target.as_deref(), Some("us"));
    }

    #[test]
    fn connect_openvpn_failure_keeps_previous_state() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let before = Session {
            last_target: Some("us".into()),
            ..with_credentials()
        };
        let (_dir, mut ctx) = ctx(&mut server, before);
        seed_cert_files(&ctx);
        let backend = Fake::new(true);

        let err = connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap_err();

        assert!(err.to_string().contains("ip-config-invalid"), "{err:#}");
        assert_eq!(ctx.session.last_target.as_deref(), Some("us"));
        assert_eq!(ctx.session.connected_name, None);
    }

    #[test]
    fn credentials_rejected_only_for_login_failures() {
        assert!(credentials_rejected(&failed("login-failed")));
        assert!(credentials_rejected(&failed("no-secrets")));
        assert!(!credentials_rejected(&failed("ip-config-invalid")));
        assert!(!credentials_rejected(&ConnectError::Timeout));
        assert!(!credentials_rejected(&ConnectError::Cancelled {
            left_active: true
        }));
    }

    #[test]
    fn openvpn_login_failure_clears_cached_credentials() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let (_dir, mut ctx) = ctx(&mut server, with_credentials());
        seed_cert_files(&ctx);
        let backend = Fake::failing(Some(failed("login-failed")));

        let err = connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap_err();

        let text = err.to_string();
        assert!(text.contains("cached credentials cleared"), "{text}");
        assert!(text.contains("Generate credentials"), "{text}");
        assert_eq!(ctx.session.service_credentials, None);
    }

    #[test]
    fn openvpn_other_failure_keeps_credentials() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let (_dir, mut ctx) = ctx(&mut server, with_credentials());
        seed_cert_files(&ctx);

        connect_with(
            &mut ctx,
            &Fake::new(true),
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap_err();

        assert!(ctx.session.service_credentials.is_some());
    }

    #[test]
    fn cancelled_connect_records_nothing_keeps_credentials() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let before = Session {
            last_target: Some("us".into()),
            ..with_credentials()
        };
        let (_dir, mut ctx) = ctx(&mut server, before);
        seed_cert_files(&ctx);
        let backend = Fake::failing(Some(ConnectError::Cancelled { left_active: false }));

        let err = connect_with(
            &mut ctx,
            &backend,
            Some("de"),
            Some(Protocol::OpenVpnUdp),
            false,
        )
        .unwrap_err();

        assert_eq!(
            err.downcast_ref::<ConnectError>(),
            Some(&ConnectError::Cancelled { left_active: false })
        );
        assert!(ctx.session.service_credentials.is_some());
        assert_eq!(ctx.session.last_target.as_deref(), Some("us"));
        assert_eq!(ctx.session.connected_name, None);
        assert_eq!(ctx.session.connected_at, None);
    }

    #[test]
    fn wireguard_login_failure_keeps_session_untouched() {
        let mut server = Server::new();
        clusters_mock(&mut server, DE);
        let (_dir, mut ctx) = ctx(&mut server, with_credentials());
        let backend = Fake::failing(Some(failed("login-failed")));

        let err = wg(&mut ctx, &backend, Some("de")).unwrap_err();

        assert!(err.to_string().contains("login-failed"), "{err:#}");
        assert!(ctx.session.service_credentials.is_some());
    }
}
