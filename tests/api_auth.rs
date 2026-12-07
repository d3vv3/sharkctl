use mako::{
    api::{Api, ApiError, auth::LoginOutcome},
    cli::{Ctx, login_flow, render_whoami, wipe_login},
    store::{Config, Paths, ServiceCredentials, Session, Tokens, WgKey},
};
use mockito::{Matcher, Server};
use serde_json::json;

const LOGIN_423: &str = include_str!("fixtures/login_423.json");
const USERS_ME: &str = include_str!("fixtures/users_me.json");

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
    };
    (dir, ctx)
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
            username: "svc-user".into(),
            password: "svc-pass".into()
        })
    );
    assert_eq!(me.subscription_expiry(), Some("2027-06-30T12:00:00.000Z"));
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
    assert_eq!(me.subscription_expiry(), None);
    assert!(me.extra.contains_key("newThing"));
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
    let saved = Session::load(&ctx.paths).unwrap();
    assert_eq!(saved.tokens, Some(fixture_tokens()));
    assert_eq!(saved.service_credentials.unwrap().username, "svc-user");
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
    assert!(Session::load(&ctx.paths).unwrap().tokens.is_none());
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
    assert!(Session::load(&ctx.paths).unwrap().tokens.is_none());

    ctx.api.set_tokens(Some(tokens("old", "old-r")));
    login_flow(&mut ctx, "a@b.c", "pw", || {
        Err(anyhow::anyhow!("stdin closed"))
    })
    .unwrap_err();
    ctx.save().unwrap();
    assert_eq!(
        Session::load(&ctx.paths).unwrap().tokens,
        Some(tokens("old", "old-r"))
    );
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
    assert_eq!(
        Session::load(&ctx.paths).unwrap().tokens,
        Some(tokens("old", "old-r"))
    );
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
    let me: mako::api::account::Me = serde_json::from_str(USERS_ME).unwrap();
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
         subscription expires: 2027-06-30T12:00:00.000Z\n\
         service credentials: yes\n\
         wireguard key expires: 2026-12-20T00:00:00Z\n"
    );
    s.service_credentials = None;
    s.wg_key = None;
    let bare = mako::api::account::Me::default();
    assert_eq!(
        render_whoami(&bare, &s),
        "email: unknown\nservice credentials: no\nwireguard key: none\n"
    );
}
