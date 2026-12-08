use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use mockito::{Matcher, Mock, Server, ServerGuard};
use serde_json::json;
use sharkctl::{
    api::{Api, ApiError, account::KeyStatus},
    store::{Session, Tokens, WgKey},
    wireguard::{ensure_key, generate_key},
};

const REGISTER: &str = "/v1/account/users/public-keys";
const VALIDATE: &str = "/v1/account/users/public-keys/validate";

/// 2026-12-08T12:00:00Z
fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1796731200)
}

fn api(server: &Server) -> Api {
    let tokens = Tokens {
        token: "t".into(),
        renew_token: "r".into(),
    };
    Api::new(&server.url(), Some(tokens)).unwrap()
}

fn session_with(key: Option<WgKey>) -> Session {
    Session {
        wg_key: key,
        ..Session::default()
    }
}

fn valid(expires_at: &str) -> String {
    json!({"expiresAt": expires_at}).to_string()
}

/// A register mock that records the `pubKey` of every request it sees.
fn register_mock(server: &mut ServerGuard, status: usize) -> (Mock, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let m = server
        .mock("POST", REGISTER)
        .match_request(move |req| {
            let body: serde_json::Value = serde_json::from_slice(req.body().unwrap()).unwrap();
            log.lock()
                .unwrap()
                .push(body["pubKey"].as_str().unwrap().into());
            true
        })
        .with_status(status)
        .with_body("{}")
        .expect_at_least(0)
        .create();
    (m, seen)
}

#[test]
fn ensure_key_creates_and_registers_when_missing() {
    let mut server = Server::new();
    let (reg, seen) = register_mock(&mut server, 200);
    let val = server
        .mock("POST", VALIDATE)
        .with_status(200)
        .with_body(valid("2027-01-01T00:00:00Z"))
        .expect(1)
        .create();
    let mut s = session_with(None);
    let key = ensure_key(&mut api(&server), &mut s, now()).unwrap();
    assert_eq!(*seen.lock().unwrap(), std::slice::from_ref(&key.public_key));
    assert_eq!(key.expires_at.as_deref(), Some("2027-01-01T00:00:00Z"));
    assert_eq!(s.wg_key, Some(key));
    reg.expect(1).assert();
    val.assert();
}

#[test]
fn register_409_is_ok() {
    let mut server = Server::new();
    let m = server
        .mock("POST", REGISTER)
        .match_body(Matcher::Json(json!({"pubKey": "abc="})))
        .with_status(409)
        .with_body("{}")
        .create();
    api(&server).register_key("abc=").unwrap();
    m.assert();
}

#[test]
fn register_500_is_an_error() {
    let mut server = Server::new();
    server.mock("POST", REGISTER).with_status(500).create();
    let err = api(&server).register_key("abc=").unwrap_err();
    assert!(matches!(err, ApiError::Http { status: 500, .. }), "{err}");
}

#[test]
fn validate_maps_statuses() {
    let mut server = Server::new();
    let ok = server
        .mock("POST", VALIDATE)
        .match_body(Matcher::Json(json!({"pubKey": "ok="})))
        .with_status(200)
        .with_body(valid("2027-01-01T00:00:00Z"))
        .create();
    let no_expiry = server
        .mock("POST", VALIDATE)
        .match_body(Matcher::Json(json!({"pubKey": "bare="})))
        .with_status(200)
        .with_body("{}")
        .create();
    let mut api = api(&server);
    assert_eq!(
        api.validate_key("ok=").unwrap(),
        KeyStatus::Valid {
            expires_at: Some("2027-01-01T00:00:00Z".into())
        }
    );
    assert_eq!(
        api.validate_key("bare=").unwrap(),
        KeyStatus::Valid { expires_at: None }
    );
    ok.assert();
    no_expiry.assert();
    for status in [400, 404, 409] {
        let mut server = Server::new();
        server.mock("POST", VALIDATE).with_status(status).create();
        assert_eq!(
            self::api(&server).validate_key("x=").unwrap(),
            KeyStatus::Invalid,
            "{status}"
        );
    }
    let mut server = Server::new();
    server.mock("POST", VALIDATE).with_status(500).create();
    let err = self::api(&server).validate_key("x=").unwrap_err();
    assert!(matches!(err, ApiError::Http { status: 500, .. }), "{err}");
}

#[test]
fn validate_renews_on_401() {
    let mut server = Server::new();
    let first = server
        .mock("POST", VALIDATE)
        .match_header("authorization", "Bearer t")
        .with_status(401)
        .create();
    let renew = server
        .mock("POST", "/v1/auth/renew")
        .match_header("authorization", "Bearer r")
        .with_status(200)
        .with_body(json!({"token": "t2", "renewToken": "r2"}).to_string())
        .create();
    let retry = server
        .mock("POST", VALIDATE)
        .match_header("authorization", "Bearer t2")
        .with_status(200)
        .with_body("{}")
        .create();
    let status = api(&server).validate_key("x=").unwrap();
    assert_eq!(status, KeyStatus::Valid { expires_at: None });
    first.assert();
    renew.assert();
    retry.assert();
}

#[test]
fn ensure_key_keeps_valid_key() {
    let mut server = Server::new();
    let reg = server.mock("POST", REGISTER).expect(0).create();
    let val = server
        .mock("POST", VALIDATE)
        .with_status(200)
        .with_body(valid("2026-12-15T12:00:00Z"))
        .expect(1)
        .create();
    let old = generate_key();
    let mut s = session_with(Some(old.clone()));
    let key = ensure_key(&mut api(&server), &mut s, now()).unwrap();
    assert_eq!(key.private_key, old.private_key);
    assert_eq!(key.expires_at.as_deref(), Some("2026-12-15T12:00:00Z"));
    assert_eq!(s.wg_key, Some(key));
    reg.assert();
    val.assert();
}

#[test]
fn ensure_key_keeps_valid_key_with_unknown_expiry() {
    let mut server = Server::new();
    let reg = server.mock("POST", REGISTER).expect(0).create();
    server
        .mock("POST", VALIDATE)
        .with_status(200)
        .with_body(valid("soon-ish"))
        .create();
    let old = generate_key();
    let mut s = session_with(Some(old.clone()));
    let key = ensure_key(&mut api(&server), &mut s, now()).unwrap();
    assert_eq!(key.private_key, old.private_key);
    reg.assert();
}

#[test]
fn ensure_key_reregisters_when_expiring() {
    let mut server = Server::new();
    let (reg, seen) = register_mock(&mut server, 200);
    // first answer: expires in 12 hours; second (after re-register): a month out
    let soon = server
        .mock("POST", VALIDATE)
        .with_status(200)
        .with_body(valid("2026-12-09T00:00:00Z"))
        .expect(1)
        .create();
    let later = server
        .mock("POST", VALIDATE)
        .with_status(200)
        .with_body(valid("2027-01-08T12:00:00Z"))
        .expect(1)
        .create();
    let old = generate_key();
    let mut s = session_with(Some(old.clone()));
    let key = ensure_key(&mut api(&server), &mut s, now()).unwrap();
    assert_eq!(key.private_key, old.private_key);
    assert_eq!(key.expires_at.as_deref(), Some("2027-01-08T12:00:00Z"));
    assert_eq!(*seen.lock().unwrap(), [old.public_key]);
    reg.expect(1).assert();
    soon.assert();
    later.assert();
}

#[test]
fn ensure_key_rotates_when_still_invalid() {
    let mut server = Server::new();
    let (reg, seen) = register_mock(&mut server, 200);
    let invalid = server
        .mock("POST", VALIDATE)
        .with_status(400)
        .expect(2)
        .create();
    let fresh = server
        .mock("POST", VALIDATE)
        .with_status(200)
        .with_body(valid("2027-01-08T12:00:00Z"))
        .expect(1)
        .create();
    let old = generate_key();
    let mut s = session_with(Some(old.clone()));
    let key = ensure_key(&mut api(&server), &mut s, now()).unwrap();
    assert_ne!(key.public_key, old.public_key);
    assert_eq!(s.wg_key, Some(key.clone()));
    assert_eq!(*seen.lock().unwrap(), [old.public_key, key.public_key]);
    reg.expect(2).assert();
    invalid.assert();
    fresh.assert();
}

#[test]
fn ensure_key_rotates_when_reregister_is_rejected() {
    let mut server = Server::new();
    let old = generate_key();
    let old_reg = server
        .mock("POST", REGISTER)
        .match_body(Matcher::Json(json!({"pubKey": old.public_key})))
        .with_status(400)
        .expect(1)
        .create();
    let (reg, seen) = register_mock(&mut server, 200);
    let invalid = server
        .mock("POST", VALIDATE)
        .with_status(400)
        .expect(1)
        .create();
    let fresh = server
        .mock("POST", VALIDATE)
        .with_status(200)
        .with_body(valid("2027-01-08T12:00:00Z"))
        .expect(1)
        .create();
    let mut s = session_with(Some(old.clone()));
    let key = ensure_key(&mut api(&server), &mut s, now()).unwrap();
    assert_ne!(key.public_key, old.public_key);
    assert_eq!(s.wg_key, Some(key.clone()));
    assert_eq!(*seen.lock().unwrap(), [old.public_key, key.public_key]);
    old_reg.assert();
    invalid.assert();
    fresh.assert();
    reg.expect(1).assert();
}

#[test]
fn ensure_key_propagates_reregister_server_error() {
    let mut server = Server::new();
    server.mock("POST", VALIDATE).with_status(400).create();
    server.mock("POST", REGISTER).with_status(500).create();
    let old = generate_key();
    let mut s = session_with(Some(old.clone()));
    let err = ensure_key(&mut api(&server), &mut s, now()).unwrap_err();
    assert!(err.to_string().contains("500"), "{err}");
    assert_eq!(s.wg_key, Some(old));
}

#[test]
fn ensure_key_fails_when_new_key_is_rejected() {
    let mut server = Server::new();
    let (_reg, seen) = register_mock(&mut server, 200);
    server.mock("POST", VALIDATE).with_status(400).create();
    let old = generate_key();
    let mut s = session_with(Some(old.clone()));
    let err = ensure_key(&mut api(&server), &mut s, now()).unwrap_err();
    assert_eq!(err.to_string(), "surfshark rejected the wireguard key");
    assert_eq!(s.wg_key, Some(old.clone()));
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0], old.public_key);
    assert_ne!(seen[1], old.public_key);
}
