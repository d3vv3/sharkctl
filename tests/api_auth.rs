#![cfg(debug_assertions)]

use std::time::{Duration, Instant};

use mockito::{Matcher, Server};
use serde_json::json;
use sharkctl::{
    api::{
        Api, ApiError,
        auth::{LoginCode, LoginOutcome, expiry_deadline, poll_until},
    },
    cli::{Ctx, SecretNeed, code_login_flow, login_flow, render_whoami, wipe_login},
    secrets::FileStore,
    store::{Config, Paths, ServiceCredentials, Session, Tokens, WgKey},
    time::parse_rfc3339,
};

const LOGIN_423: &str = include_str!("fixtures/login_423.json");
const USERS_ME: &str = include_str!("fixtures/users_me.json");
const LOGIN_CODE: &str = include_str!("fixtures/login_code.json");

fn tokens(token: &str, renew: &str) -> Tokens {
    Tokens {
        token: token.into(),
        renew_token: renew.into(),
    }
}

fn fixture_tokens() -> Tokens {
    serde_json::from_str(LOGIN_423).unwrap()
}

fn ctx(server: &Server) -> (tempfile::TempDir, Ctx) {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        api_base_url: server.url(),
        ..Config::default()
    };
    let ctx = Ctx {
        paths: Paths::under(dir.path()),
        api: Api::new(&config.api_base_url, None).unwrap(),
        config,
        session: Session::default(),
        loaded: Session::default(),
        store: Box::new(FileStore::new(dir.path().join("secrets.json"))),
        secrets_loaded: true,
    };
    (dir, ctx)
}

/// The session as the next command would load it, secrets from the store.
fn reload(ctx: &Ctx) -> Session {
    let (session, loaded) =
        Session::load(&ctx.paths, &*ctx.store, SecretNeed::Required, false).unwrap();
    assert!(loaded);
    session
}

#[test]
fn login_200_is_logged_in() {
    let mut server = Server::new();
    let m = server
        .mock("POST", "/v1/auth/login")
        .match_body(Matcher::Json(
            json!({"username": "a@b.c", "password": "pw"}),
        ))
        .with_status(200)
        .with_body(json!({"token": "t", "renewToken": "r"}).to_string())
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let out = api.login("a@b.c", "pw").unwrap();
    assert_eq!(out, LoginOutcome::LoggedIn(tokens("t", "r")));
    assert_eq!(api.tokens(), Some(&tokens("t", "r")));
    m.assert();
}

#[test]
fn login_423_needs_otp_with_tokens() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/login")
        .with_status(423)
        .with_body(LOGIN_423)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let out = api.login("a@b.c", "pw").unwrap();
    assert_eq!(out, LoginOutcome::NeedsOtp(fixture_tokens()));
    assert_eq!(api.tokens(), Some(&fixture_tokens()));
}

#[test]
fn login_401_is_wrong_password() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/login")
        .with_status(401)
        .with_body(r#"{"message":"Unauthorized"}"#)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let err = api.login("a@b.c", "bad").unwrap_err();
    assert!(matches!(err, ApiError::Http { status: 401, .. }));
    assert!(err.to_string().contains("wrong email or password"), "{err}");
    assert!(api.tokens().is_none());
}

#[test]
fn activate_sends_otp_with_bearer() {
    let mut server = Server::new();
    let m = server
        .mock("POST", "/v1/auth/activate")
        .match_header("authorization", "Bearer pending")
        .match_body(Matcher::Json(json!({"otp": "123456"})))
        .with_status(204)
        .create();
    let mut api = Api::new(&server.url(), Some(tokens("pending", "pending-renew"))).unwrap();
    api.activate("123456").unwrap();
    m.assert();
}

#[test]
fn activate_rejects_bad_code() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/activate")
        .with_status(400)
        .with_body("bad otp")
        .create();
    let mut api = Api::new(&server.url(), Some(tokens("pending", "r"))).unwrap();
    let err = api.activate("000000").unwrap_err();
    assert!(matches!(err, ApiError::Http { status: 400, .. }));
}

#[test]
fn me_parses_service_credentials() {
    let mut server = Server::new();
    server
        .mock("GET", "/v1/account/users/me")
        .match_header("authorization", "Bearer t")
        .with_status(200)
        .with_body(USERS_ME)
        .create();
    let mut api = Api::new(&server.url(), Some(tokens("t", "r"))).unwrap();
    let me = api.me().unwrap();
    assert_eq!(me.email.as_deref(), Some("user@example.com"));
    assert_eq!(
        me.service_credentials,
        Some(ServiceCredentials {
            username: "svc-user-example".into(),
            password: "svc-pass-example".into()
        })
    );
}

#[test]
fn me_tolerates_unknown_fields() {
    let mut server = Server::new();
    server
        .mock("GET", "/v1/account/users/me")
        .with_status(200)
        .with_body(
            json!({
                "email": 5,
                "serviceCredentials": "oops",
                "expiresIn": 12,
                "newThing": {"a": [1, 2]}
            })
            .to_string(),
        )
        .create();
    let mut api = Api::new(&server.url(), Some(tokens("t", "r"))).unwrap();
    let me = api.me().unwrap();
    assert!(me.email.is_none() && me.service_credentials.is_none());
}

#[test]
fn logout_posts_with_bearer() {
    let mut server = Server::new();
    let m = server
        .mock("POST", "/v1/auth/logout")
        .match_header("authorization", "Bearer t")
        .with_status(204)
        .create();
    let mut api = Api::new(&server.url(), Some(tokens("t", "r"))).unwrap();
    api.logout().unwrap();
    m.assert();
}

#[test]
fn login_flow_with_2fa_stores_tokens_and_credentials() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/login")
        .with_status(423)
        .with_body(LOGIN_423)
        .create();
    let pending = fixture_tokens().token;
    server
        .mock("POST", "/v1/auth/activate")
        .match_header("authorization", format!("Bearer {pending}").as_str())
        .match_body(Matcher::Json(json!({"otp": "654321"})))
        .with_status(200)
        .with_body("{}")
        .create();
    let me = server
        .mock("GET", "/v1/account/users/me")
        .with_status(200)
        .with_body(USERS_ME)
        .create();
    let (_d, mut ctx) = ctx(&server);
    login_flow(&mut ctx, "a@b.c", "pw", || Ok("654321".into())).unwrap();
    ctx.save().unwrap();
    me.assert();
    let saved = reload(&ctx);
    assert_eq!(saved.tokens, Some(fixture_tokens()));
    assert_eq!(
        saved.service_credentials.unwrap().username,
        "svc-user-example"
    );
}

#[test]
fn login_flow_without_2fa_never_asks_for_a_code() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/login")
        .with_status(200)
        .with_body(json!({"token": "t", "renewToken": "r"}).to_string())
        .create();
    server
        .mock("GET", "/v1/account/users/me")
        .with_status(200)
        .with_body(USERS_ME)
        .create();
    let (_d, mut ctx) = ctx(&server);
    login_flow(&mut ctx, "a@b.c", "pw", || panic!("asked for a code")).unwrap();
    assert_eq!(ctx.api.tokens(), Some(&tokens("t", "r")));
    assert!(ctx.session.service_credentials.is_some());
}

fn mock_423(server: &mut Server) {
    server
        .mock("POST", "/v1/auth/login")
        .with_status(423)
        .with_body(LOGIN_423)
        .create();
}

fn mock_bad_activate(server: &mut Server) {
    server
        .mock("POST", "/v1/auth/activate")
        .with_status(400)
        .create();
}

#[test]
fn login_flow_bad_code_drops_pending_tokens() {
    let mut server = Server::new();
    mock_423(&mut server);
    mock_bad_activate(&mut server);
    let (_d, mut ctx) = ctx(&server);
    login_flow(&mut ctx, "a@b.c", "pw", || Ok("000000".into())).unwrap_err();
    ctx.save().unwrap();
    assert!(reload(&ctx).tokens.is_none());
}

#[test]
fn login_flow_otp_read_error_restores_previous_tokens() {
    let mut server = Server::new();
    mock_423(&mut server);
    let (_d, mut ctx) = ctx(&server);
    login_flow(&mut ctx, "a@b.c", "pw", || {
        Err(anyhow::anyhow!("stdin closed"))
    })
    .unwrap_err();
    ctx.save().unwrap();
    assert!(reload(&ctx).tokens.is_none());

    ctx.api.set_tokens(Some(tokens("old", "old-r")));
    login_flow(&mut ctx, "a@b.c", "pw", || {
        Err(anyhow::anyhow!("stdin closed"))
    })
    .unwrap_err();
    ctx.save().unwrap();
    assert_eq!(reload(&ctx).tokens, Some(tokens("old", "old-r")));
}

#[test]
fn login_flow_wrong_code_while_logged_in_keeps_old_session() {
    let mut server = Server::new();
    mock_423(&mut server);
    mock_bad_activate(&mut server);
    let (_d, mut ctx) = ctx(&server);
    ctx.api.set_tokens(Some(tokens("old", "old-r")));
    login_flow(&mut ctx, "a@b.c", "pw", || Ok("000000".into())).unwrap_err();
    ctx.save().unwrap();
    assert_eq!(reload(&ctx).tokens, Some(tokens("old", "old-r")));
}

#[test]
fn login_flow_wrong_password_while_logged_in_keeps_old_session() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/login")
        .with_status(401)
        .create();
    let (_d, mut ctx) = ctx(&server);
    ctx.api.set_tokens(Some(tokens("old", "old-r")));
    login_flow(&mut ctx, "a@b.c", "bad", || panic!("asked for a code")).unwrap_err();
    assert_eq!(ctx.api.tokens(), Some(&tokens("old", "old-r")));
}

#[test]
fn wipe_login_keeps_wg_key() {
    let mut s = Session {
        tokens: Some(tokens("t", "r")),
        service_credentials: Some(ServiceCredentials {
            username: "u".into(),
            password: "p".into(),
        }),
        wg_key: Some(WgKey {
            private_key: "priv".into(),
            public_key: "pub".into(),
            expires_at: None,
        }),
        ..Session::default()
    };
    wipe_login(&mut s);
    assert!(s.tokens.is_none() && s.service_credentials.is_none());
    assert!(s.wg_key.is_some());
}

#[test]
fn whoami_output() {
    let me: sharkctl::api::account::Me = serde_json::from_str(USERS_ME).unwrap();
    let mut s = Session {
        service_credentials: me.service_credentials.clone(),
        wg_key: Some(WgKey {
            private_key: "priv".into(),
            public_key: "pub".into(),
            expires_at: Some("2026-12-20T00:00:00Z".into()),
        }),
        ..Session::default()
    };
    assert_eq!(
        render_whoami(&me, &s),
        "email: user@example.com\n\
         service credentials: yes\n\
         wireguard key expires: 2026-12-20T00:00:00Z\n"
    );
    s.service_credentials = None;
    s.wg_key = None;
    let bare = sharkctl::api::account::Me::default();
    assert_eq!(
        render_whoami(&bare, &s),
        "email: unknown\nservice credentials: no\nwireguard key: none\n"
    );
}

fn login_code() -> LoginCode {
    serde_json::from_str(LOGIN_CODE).unwrap()
}

fn mock_poll(server: &mut Server, status: usize, body: &str) -> mockito::Mock {
    server
        .mock("POST", "/v1/auth/remote")
        .match_body(Matcher::Json(json!({"hash": login_code().hash})))
        .with_status(status)
        .with_body(body)
        .create()
}

#[test]
fn create_login_code_parses_fixture() {
    let mut server = Server::new();
    let m = server
        .mock("POST", "/v1/account/authorization/create")
        .with_status(200)
        .with_body(LOGIN_CODE)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let code = api.create_login_code().unwrap();
    assert_eq!(code.code, "123456");
    assert_eq!(code.hash, "0".repeat(64));
    assert_eq!(code.expires_after, Some(300));
    assert_eq!(code.expires_at, None);
    m.assert();
}

#[test]
fn poll_login_code_404_is_pending_200_is_tokens() {
    let mut server = Server::new();
    let pending = mock_poll(&mut server, 404, "");
    let mut api = Api::new(&server.url(), None).unwrap();
    assert_eq!(api.poll_login_code(&login_code().hash).unwrap(), None);
    assert!(api.tokens().is_none());
    pending.remove();

    mock_poll(&mut server, 200, r#"{"token":"t","renewToken":"r"}"#);
    let got = api.poll_login_code(&login_code().hash).unwrap();
    assert_eq!(got, Some(tokens("t", "r")));
    assert_eq!(api.tokens(), Some(&tokens("t", "r")));
}

#[test]
fn poll_login_code_other_status_is_an_error() {
    let mut server = Server::new();
    mock_poll(&mut server, 500, "boom");
    let mut api = Api::new(&server.url(), None).unwrap();
    let err = api.poll_login_code(&login_code().hash).unwrap_err();
    assert!(matches!(err, ApiError::Http { status: 500, .. }));
}

#[test]
fn code_login_polls_until_200() {
    let mut server = Server::new();
    let pending = server
        .mock("POST", "/v1/auth/remote")
        .with_status(404)
        .expect(2)
        .create();
    let done = server
        .mock("POST", "/v1/auth/remote")
        .with_status(200)
        .with_body(r#"{"token":"t","renewToken":"r"}"#)
        .expect(1)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let got = poll_until(&mut api, &login_code(), Duration::from_millis(1), deadline).unwrap();
    assert_eq!(got, tokens("t", "r"));
    pending.assert();
    done.assert();
}

#[test]
fn code_login_times_out() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/remote")
        .with_status(404)
        .expect_at_least(1)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let deadline = Instant::now() + Duration::from_millis(20);
    let err = poll_until(&mut api, &login_code(), Duration::from_millis(1), deadline).unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
    assert!(err.to_string().contains("sharkctl login --code"), "{err}");
}

#[test]
fn rfc3339_parses_to_unix_time() {
    assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_rfc3339("2026-12-08T12:00:00Z"), Some(1796731200));
    assert_eq!(parse_rfc3339("2026-12-08T12:00:00.000Z"), Some(1796731200));
    assert_eq!(
        parse_rfc3339("2026-12-08T12:00:00.5+01:30"),
        Some(1796725800)
    );
    assert_eq!(parse_rfc3339("2026-12-08T10:30:00-01:30"), Some(1796731200));
    assert_eq!(parse_rfc3339("2024-02-29T23:59:59Z"), Some(1709251199));
}

#[test]
fn rfc3339_rejects_garbage() {
    for bad in [
        "",
        "soon",
        "2026-12-08",
        "2026-12-08T12:00:00",
        "2026-13-08T12:00:00Z",
        "2026-12-32T12:00:00Z",
        "2026-12-08T24:00:00Z",
        "2026-12-08 12:00:00Z",
        "2026-12-08T12:00:00+0100",
        "2026-12-08T12:00:00.Z",
    ] {
        assert_eq!(parse_rfc3339(bad), None, "{bad}");
    }
}

#[test]
fn code_login_flow_stores_tokens_and_credentials() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/account/authorization/create")
        .with_status(200)
        .with_body(LOGIN_CODE)
        .create();
    server
        .mock("POST", "/v1/auth/remote")
        .with_status(200)
        .with_body(r#"{"token":"t","renewToken":"r"}"#)
        .create();
    let me = server
        .mock("GET", "/v1/account/users/me")
        .match_header("authorization", "Bearer t")
        .with_status(200)
        .with_body(USERS_ME)
        .create();
    let (_d, mut ctx) = ctx(&server);
    let mut shown = None;
    code_login_flow(&mut ctx, Duration::from_millis(1), |c| {
        shown = Some(c.code.clone())
    })
    .unwrap();
    ctx.save().unwrap();
    me.assert();
    assert_eq!(shown.as_deref(), Some("123456"));
    let saved = reload(&ctx);
    assert_eq!(saved.tokens, Some(tokens("t", "r")));
    assert_eq!(
        saved.service_credentials.unwrap().username,
        "svc-user-example"
    );
}

#[test]
fn code_login_flow_failure_keeps_old_session() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/account/authorization/create")
        .with_status(200)
        .with_body(LOGIN_CODE)
        .create();
    server
        .mock("POST", "/v1/auth/remote")
        .with_status(200)
        .with_body(r#"{"token":"new","renewToken":"new-r"}"#)
        .create();
    server
        .mock("GET", "/v1/account/users/me")
        .with_status(500)
        .create();
    let (_d, mut ctx) = ctx(&server);
    ctx.api.set_tokens(Some(tokens("old", "old-r")));
    code_login_flow(&mut ctx, Duration::from_millis(1), |_| {}).unwrap_err();
    assert_eq!(ctx.api.tokens(), Some(&tokens("old", "old-r")));
}

fn secs_left(code: &LoginCode) -> Duration {
    expiry_deadline(code) - Instant::now()
}

#[test]
fn expiry_deadline_uses_expires_after_from_fixture() {
    let left = secs_left(&login_code());
    assert!(left > Duration::from_secs(295) && left <= Duration::from_secs(300));
}

#[test]
fn expiry_deadline_prefers_expires_after_over_expires_at() {
    let mut code = login_code();
    code.expires_after = Some(60);
    code.expires_at = Some("2099-01-01T00:00:00Z".into());
    let left = secs_left(&code);
    assert!(left > Duration::from_secs(55) && left <= Duration::from_secs(60));
}

#[test]
fn expiry_deadline_falls_back_to_expires_at_then_five_minutes() {
    let mut code = login_code();
    code.expires_after = None;
    code.expires_at = Some("2001-01-01T00:00:00Z".into());
    assert!(expiry_deadline(&code) <= Instant::now());
    for unparsable in [None, Some(String::new()), Some("tomorrow".to_string())] {
        code.expires_at = unparsable;
        let left = secs_left(&code);
        assert!(left > Duration::from_secs(295) && left <= Duration::from_secs(300));
    }
}

#[test]
fn expires_after_parses_leniently() {
    for (raw, want) in [
        ("300", Some(300)),
        ("300.0", Some(300)),
        ("300.9", Some(300)),
        (r#""300""#, Some(300)),
        (r#"" 300.5 ""#, Some(300)),
        ("0", Some(0)),
        ("-5", None),
        ("-0.5", None),
        (r#""-5""#, None),
        (r#""soon""#, None),
        (r#""NaN""#, None),
        (r#""inf""#, None),
        (r#""""#, None),
        ("null", None),
        ("true", None),
        ("[]", None),
        (r#"{"a":1}"#, None),
    ] {
        let json = format!(r#"{{"code":"1","hash":"h","expiresAfter":{raw}}}"#);
        let code: LoginCode = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{raw}: {e}"));
        assert_eq!(code.expires_after, want, "{raw}");
    }
}

#[test]
fn expiry_deadline_survives_huge_expires_after() {
    let mut code = login_code();
    code.expires_after = Some(u64::MAX);
    let left = secs_left(&code);
    assert!(left > Duration::from_secs(295) && left <= Duration::from_secs(300));
}
