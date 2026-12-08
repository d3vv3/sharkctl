use std::time::{SystemTime, UNIX_EPOCH};

use mockito::{Mock, Server, ServerGuard};
use sharkctl::{
    api::{Api, ApiError},
    servers::load_clusters,
    store::{Paths, Tokens},
};

const CLUSTERS: &str = include_str!("fixtures/clusters.json");

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn setup() -> (tempfile::TempDir, Paths, ServerGuard, Api) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path());
    let server = Server::new();
    let api = Api::new(&server.url(), None).unwrap();
    (dir, paths, server, api)
}

fn clusters_mock(server: &mut ServerGuard, status: usize) -> Mock {
    server
        .mock("GET", "/v5/server/clusters/all")
        .with_status(status)
        .with_body(if status == 200 { CLUSTERS } else { "boom" })
}

fn write_cache(paths: &Paths, fetched_at: u64) {
    std::fs::create_dir_all(&paths.cache).unwrap();
    let clusters: serde_json::Value = serde_json::from_str(CLUSTERS).unwrap();
    let body = serde_json::json!({"fetched_at": fetched_at, "clusters": clusters});
    std::fs::write(paths.servers_cache(), body.to_string()).unwrap();
}

#[test]
fn api_clusters_needs_no_auth() {
    let (_d, _p, mut server, mut api) = setup();
    let m = clusters_mock(&mut server, 200)
        .match_header("authorization", mockito::Matcher::Missing)
        .create();
    let cs = api.clusters().unwrap();
    assert!(cs.len() > 100);
    m.assert();
}

#[test]
fn api_ip_info_sends_bearer_and_parses() {
    let (_d, _p, mut server, _) = setup();
    let m = server
        .mock("GET", "/v1/server/user")
        .match_header("authorization", "Bearer tok")
        .with_body(r#"{"ip":"1.2.3.4","isp":"X","country":"Germany","city":"Berlin","secured":true,"extra":1}"#)
        .create();
    let tokens = Tokens {
        token: "tok".into(),
        renew_token: "r".into(),
    };
    let mut api = Api::new(&server.url(), Some(tokens)).unwrap();
    let info = api.ip_info().unwrap();
    assert_eq!(info.ip, "1.2.3.4");
    assert_eq!(info.secured, Some(true));
    assert_eq!(info.city.as_deref(), Some("Berlin"));
    m.assert();
}

#[test]
fn ip_info_parses_recorded_response() {
    let info: sharkctl::servers::IpInfo =
        serde_json::from_str(include_str!("fixtures/server_user.json")).unwrap();
    assert_eq!(info.country_code.as_deref(), Some("de"));
    assert_eq!(info.country.as_deref(), Some("Germany"));
    assert_eq!(info.city.as_deref(), Some("Examplestadt"));
    assert_eq!(info.secured, Some(false));
}

#[test]
fn ip_info_country_code_of_wrong_type_is_none() {
    for bad in ["5", "null", "true", "[]", r#"{"a":1}"#] {
        let json = format!(r#"{{"ip":"1.2.3.4","countryCode":{bad},"country":"Germany"}}"#);
        let info: sharkctl::servers::IpInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(info.country_code, None, "{bad}");
        assert_eq!(info.country.as_deref(), Some("Germany"));
    }
}

#[test]
fn api_ip_info_requires_login() {
    let (_d, _p, _s, mut api) = setup();
    assert!(matches!(api.ip_info(), Err(ApiError::NotLoggedIn)));
}

#[test]
fn cache_ttl_and_corrupt_cache_refetches() {
    let (_d, paths, mut server, mut api) = setup();
    std::fs::create_dir_all(&paths.cache).unwrap();
    std::fs::write(paths.servers_cache(), "{garbage").unwrap();
    let m = clusters_mock(&mut server, 200).expect(1).create();
    let first = load_clusters(&mut api, &paths, false).unwrap();
    assert!(first.len() > 100);
    let second = load_clusters(&mut api, &paths, false).unwrap();
    assert_eq!(first, second);
    m.assert();
}

#[test]
fn fresh_cache_is_used_without_http() {
    let (_d, paths, mut server, mut api) = setup();
    write_cache(&paths, now() - 60);
    let m = clusters_mock(&mut server, 200).expect(0).create();
    assert!(load_clusters(&mut api, &paths, false).unwrap().len() > 100);
    m.assert();
}

#[test]
fn stale_cache_and_force_refetch() {
    let (_d, paths, mut server, mut api) = setup();
    let m = clusters_mock(&mut server, 200).expect(2).create();
    write_cache(&paths, now() - 3601);
    load_clusters(&mut api, &paths, false).unwrap();
    load_clusters(&mut api, &paths, true).unwrap();
    m.assert();
}

#[test]
fn fetch_failure_falls_back_to_stale_cache() {
    let (_d, paths, mut server, mut api) = setup();
    write_cache(&paths, now() - 7200);
    let m = clusters_mock(&mut server, 500).expect(1).create();
    assert!(load_clusters(&mut api, &paths, false).unwrap().len() > 100);
    m.assert();
}

#[test]
fn fetch_failure_without_cache_is_an_error() {
    let (_d, paths, mut server, mut api) = setup();
    let m = clusters_mock(&mut server, 500).expect(1).create();
    let err = load_clusters(&mut api, &paths, false)
        .unwrap_err()
        .to_string();
    assert!(err.contains("500"), "{err}");
    m.assert();
}
