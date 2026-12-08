//! Debug builds only: the dump hook is compiled out of release builds.
//!
//! Own test binary with a single test: it sets a process-wide env var, which
//! must not overlap with other threads reading the environment.
#![cfg(debug_assertions)]

use std::os::unix::fs::PermissionsExt;

use mockito::Server;
use serde_json::Value;
use sharkctl::api::Api;

#[test]
fn dump_dir_records_bodies_as_0600() {
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: first statement of the only test in this binary; no other threads exist yet
    unsafe { std::env::set_var("SHARKCTL_DUMP_DIR", dir.path()) };
    let mut server = Server::new();
    server
        .mock("GET", "/v1/account/users/me")
        .with_status(200)
        .with_body(r#"{"x":1}"#)
        .create();
    let mut api = Api::new(&server.url(), None).unwrap();
    api.get::<Value>("/v1/account/users/me", false).unwrap();
    let file = dir.path().join("GET__v1_account_users_me_200.json");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), r#"{"x":1}"#);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}
