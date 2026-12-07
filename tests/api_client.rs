use mako::{
    api::{Api, ApiError, update_session},
    store::{ServiceCredentials, Session, Tokens, WgKey},
};
use mockito::{Matcher, Server};
use serde_json::{Value, json};

fn tokens(token: &str, renew: &str) -> Tokens {
    Tokens {
        token: token.into(),
        renew_token: renew.into(),
    }
}

const ME: &str = "/v1/account/users/me";

#[test]
fn sends_device_headers() {
    let mut server = Server::new();
    let m = server
        .mock("GET", ME)
        .match_header("user-agent", "SurfsharkLinux/3.14.0 device/desktop")
        .match_header("x-device-type", "desktop")
        .match_header("x-device-platform", "linux")
        .match_header("x-device-version", "3.14.0")
        .with_status(200)
        .with_body(r#"{"email":"a@b.c"}"#)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let v: Value = api.get(ME, false).unwrap();
    assert_eq!(v["email"], "a@b.c");
    m.assert();
}

#[test]
fn renews_on_401_and_retries() {
    let mut server = Server::new();
    let old = server
        .mock("GET", ME)
        .match_header("authorization", "Bearer old")
        .with_status(401)
        .expect(1)
        .create();
    let renew = server
        .mock("POST", "/v1/auth/renew")
        .match_header("authorization", "Bearer old-renew")
        .with_status(200)
        .with_body(json!({"token": "new", "renewToken": "new-renew"}).to_string())
        .expect(1)
        .create();
    let new = server
        .mock("GET", ME)
        .match_header("authorization", "Bearer new")
        .with_status(200)
        .with_body(r#"{"ok":true}"#)
        .expect(1)
        .create();
    let mut api = Api::new(&server.url(), Some(tokens("old", "old-renew"))).unwrap();
    let v: Value = api.get(ME, true).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(api.tokens(), Some(&tokens("new", "new-renew")));
    old.assert();
    renew.assert();
    new.assert();
}

#[test]
fn renew_rejected_clears_tokens_keeps_rest() {
    let mut server = Server::new();
    server.mock("GET", ME).with_status(401).create();
    server
        .mock("POST", "/v1/auth/renew")
        .with_status(401)
        .create();
    let mut api = Api::new(&server.url(), Some(tokens("old", "old-renew"))).unwrap();
    let err = api.get::<Value>(ME, true).unwrap_err();
    assert!(matches!(err, ApiError::SessionExpired), "{err:?}");
    assert_eq!(err.to_string(), "session expired - run mako login");

    let wg_key = WgKey {
        private_key: "priv".into(),
        public_key: "pub".into(),
        expires_at: None,
    };
    let creds = ServiceCredentials {
        username: "u".into(),
        password: "p".into(),
    };
    let mut session = Session {
        tokens: Some(tokens("old", "old-renew")),
        wg_key: Some(wg_key.clone()),
        service_credentials: Some(creds.clone()),
        last_target: Some("de-fra".into()),
        ..Session::default()
    };
    update_session(&api, &mut session);
    assert_eq!(session.tokens, None);
    assert_eq!(session.wg_key, Some(wg_key));
    assert_eq!(session.service_credentials, Some(creds));
    assert_eq!(session.last_target.as_deref(), Some("de-fra"));
}

#[test]
fn auth_request_without_tokens_is_not_logged_in() {
    let mut server = Server::new();
    let m = server
        .mock("GET", Matcher::Any)
        .with_status(200)
        .expect(0)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let err = api.get::<Value>(ME, true).unwrap_err();
    assert!(matches!(err, ApiError::NotLoggedIn), "{err:?}");
    assert_eq!(err.to_string(), "not logged in - run mako login");
    m.assert();
}

#[test]
fn http_errors_and_empty_bodies() {
    let mut server = Server::new();
    server
        .mock("GET", "/boom")
        .with_status(500)
        .with_body("oops")
        .create();
    server.mock("POST", "/empty").with_status(204).create();
    server
        .mock("GET", "/junk")
        .with_status(200)
        .with_body("<html>")
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    match api.get::<Value>("/boom", false).unwrap_err() {
        ApiError::Http { status, body } => assert_eq!((status, body.as_str()), (500, "oops")),
        e => panic!("{e:?}"),
    }
    api.post::<_, ()>("/empty", &json!({}), false).unwrap();
    assert!(matches!(
        api.get::<Value>("/junk", false).unwrap_err(),
        ApiError::Decode(_)
    ));
}

#[test]
fn post_raw_skips_renew_and_status_check() {
    let mut server = Server::new();
    server
        .mock("POST", "/v1/auth/login")
        .match_header("authorization", "Bearer b")
        .match_body(Matcher::Json(json!({"a": 1})))
        .with_status(401)
        .with_body("nope")
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    let (status, body) = api
        .post_raw("/v1/auth/login", &json!({"a": 1}), Some("b"))
        .unwrap();
    assert_eq!((status, body.as_str()), (401, "nope"));
}

#[test]
fn dump_dir_records_bodies_as_0600() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: other tests in this binary never read MAKO_DUMP_DIR for their assertions
    unsafe { std::env::set_var("MAKO_DUMP_DIR", dir.path()) };
    let mut server = Server::new();
    server
        .mock("GET", ME)
        .with_status(200)
        .with_body(r#"{"x":1}"#)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    api.get::<Value>(ME, false).unwrap();
    unsafe { std::env::remove_var("MAKO_DUMP_DIR") };
    let file = dir.path().join("GET__v1_account_users_me_200.json");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"x":1}"#);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
