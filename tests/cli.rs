use std::process::Command;

#[test]
fn help_lists_all_commands() {
    let out = Command::new(env!("CARGO_BIN_EXE_mako"))
        .arg("--help")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    for cmd in [
        "login",
        "logout",
        "whoami",
        "locations",
        "fetch",
        "connect",
        "disconnect",
        "status",
        "key",
        "config",
        "completions",
    ] {
        assert!(stdout.contains(cmd), "help is missing `{cmd}`:\n{stdout}");
    }
}

const CLUSTERS: &str = include_str!("fixtures/clusters.json");

/// Runs `mako locations <args>` against a mock API serving the fixture; no login exists.
fn locations(args: &[&str]) -> std::process::Output {
    let home = tempfile::tempdir().unwrap();
    let mut server = mockito::Server::new();
    server
        .mock("GET", "/v5/server/clusters/all")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(CLUSTERS)
        .create();
    let config = home.path().join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.toml"),
        format!("api-base-url = \"{}\"\n", server.url()),
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_mako"))
        .arg("locations")
        .args(args)
        .env("MAKO_HOME", home.path())
        .output()
        .unwrap()
}

#[test]
fn locations_json_from_mock() {
    let out = locations(&["--country", "de", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!list.is_empty());
    assert!(list.iter().all(|c| c["countryCode"] == "DE"));
}

#[test]
fn locations_table_and_sort() {
    let out = locations(&["--country", "de", "--sort", "load"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    let header = text.lines().find(|l| l.contains("Name")).unwrap();
    for col in ["Country", "City", "Type", "Load", "Protocols"] {
        assert!(header.contains(col), "{text}");
    }
    let loads: Vec<u32> = text
        .lines()
        .filter_map(|l| {
            let cell = l.split('|').nth(5)?.trim();
            cell.strip_suffix('%')?.parse().ok()
        })
        .collect();
    assert!(loads.len() > 1, "{text}");
    assert!(loads.is_sorted(), "{loads:?}");
}

#[test]
fn locations_protocol_openvpn_keeps_obfuscated() {
    let all: Vec<serde_json::Value> =
        serde_json::from_slice(&locations(&["--json"]).stdout).unwrap();
    let wg: Vec<serde_json::Value> =
        serde_json::from_slice(&locations(&["--json", "--protocol", "wireguard"]).stdout).unwrap();
    let ovpn: Vec<serde_json::Value> =
        serde_json::from_slice(&locations(&["--json", "--protocol", "openvpn"]).stdout).unwrap();
    assert!(wg.len() < ovpn.len());
    assert_eq!(ovpn.len(), all.len());
}

const CA: &str = "-----BEGIN CERTIFICATE-----\nMIIFCA\n-----END CERTIFICATE-----\n";
const TA: &str = "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\nabcdef\n-----END OpenVPN Static key V1-----\n";

/// A `MAKO_HOME` whose config points at `server` and whose OpenVPN cert files are pre-seeded.
fn fetch_home(server: &mockito::ServerGuard) -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("config.toml"),
        format!("api-base-url = \"{}\"\n", server.url()),
    )
    .unwrap();
    let cert = home.path().join("cert");
    std::fs::create_dir_all(&cert).unwrap();
    std::fs::write(cert.join("ca.crt"), CA).unwrap();
    std::fs::write(cert.join("ta.key"), TA).unwrap();
    home
}

fn clusters_server() -> mockito::ServerGuard {
    let mut server = mockito::Server::new();
    server
        .mock("GET", "/v5/server/clusters/all")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(CLUSTERS)
        .create();
    server
}

fn fetch(home: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mako"))
        .arg("fetch")
        .args(args)
        .env("MAKO_HOME", home)
        .output()
        .unwrap()
}

fn count(dir: &std::path::Path, ext: &str) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == ext)
        })
        .count()
}

fn mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn fetch_openvpn_writes_files_from_template() {
    let server = clusters_server();
    let home = fetch_home(&server);
    let total = serde_json::from_str::<Vec<serde_json::Value>>(CLUSTERS)
        .unwrap()
        .len();

    let out = fetch(home.path(), &["--protocol", "openvpn"]);

    assert!(out.status.success(), "{}", stderr(&out));
    let dir = home.path().join("data/configs/openvpn");
    assert_eq!(count(&dir, "ovpn"), 2 * total);
    let udp = dir.join("de-fra_udp.ovpn");
    let text = std::fs::read_to_string(&udp).unwrap();
    assert!(
        text.contains("remote de-fra.prod.surfshark.com 1194"),
        "{text}"
    );
    assert!(text.contains("proto udp"));
    assert!(text.contains("MIIFCA"));
    assert!(
        std::fs::read_to_string(dir.join("de-fra_tcp.ovpn"))
            .unwrap()
            .contains("remote de-fra.prod.surfshark.com 1443")
    );
    assert_eq!(mode(&udp), 0o644);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&home.path().join("data/configs")), 0o700);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!(
            "wrote 0 wireguard and {} openvpn configs to",
            2 * total
        )),
        "{stdout}"
    );
}

#[test]
fn fetch_removes_only_stale_configs() {
    let server = clusters_server();
    let home = fetch_home(&server);
    let ovpn = home.path().join("data/configs/openvpn");
    let wg = home.path().join("data/configs/wireguard");
    std::fs::create_dir_all(&ovpn).unwrap();
    std::fs::create_dir_all(&wg).unwrap();
    std::fs::write(ovpn.join("gone_udp.ovpn"), "old").unwrap();
    std::fs::write(ovpn.join("notes.txt"), "keep").unwrap();
    std::fs::write(wg.join("gone.conf"), "old").unwrap();

    let out = fetch(home.path(), &["--protocol", "openvpn"]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!ovpn.join("gone_udp.ovpn").exists());
    assert!(ovpn.join("notes.txt").exists());
    // the wireguard dir is only cleaned when wireguard configs are fetched
    assert!(wg.join("gone.conf").exists());
}

#[test]
fn fetch_all_without_login_skips_wireguard() {
    let server = clusters_server();
    let home = fetch_home(&server);

    let out = fetch(home.path(), &[]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("skipped wireguard configs - not logged in (run mako login)"));
    assert_eq!(
        count(&home.path().join("data/configs/openvpn"), "ovpn") % 2,
        0
    );
    assert!(count(&home.path().join("data/configs/openvpn"), "ovpn") > 0);
    assert!(!home.path().join("data/configs/wireguard").exists());
}

#[test]
fn fetch_wireguard_without_login_fails() {
    let server = clusters_server();
    let home = fetch_home(&server);

    let out = fetch(home.path(), &["--protocol", "wireguard"]);

    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("not logged in - run mako login"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn fetch_wireguard_writes_private_confs() {
    let mut server = clusters_server();
    server
        .mock("POST", "/v1/account/users/public-keys/validate")
        .with_status(200)
        .with_body(r#"{"expiresAt":"2099-01-01T00:00:00Z"}"#)
        .create();
    let home = fetch_home(&server);
    let state = home.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(
        state.join("session.json"),
        r#"{"tokens":{"token":"t","renewToken":"r"},"wg_key":{"private_key":"priv=","public_key":"pub=","expires_at":null}}"#,
    )
    .unwrap();
    let wg_total = serde_json::from_str::<Vec<serde_json::Value>>(CLUSTERS)
        .unwrap()
        .iter()
        .filter(|c| {
            c["pubKey"].as_str().is_some_and(|k| !k.is_empty()) && c["type"] != "obfuscated"
        })
        .count();

    let out = fetch(home.path(), &["--protocol", "wireguard"]);

    assert!(out.status.success(), "{}", stderr(&out));
    let dir = home.path().join("data/configs/wireguard");
    assert_eq!(count(&dir, "conf"), wg_total);
    let conf = dir.join("de-fra.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    assert!(text.contains("PrivateKey = priv="), "{text}");
    assert!(text.contains("Endpoint = de-fra.prod.surfshark.com:51820"));
    assert_eq!(mode(&conf), 0o600);
    assert_eq!(mode(&dir), 0o700);
}

fn server_with(clusters: &str) -> mockito::ServerGuard {
    let mut server = mockito::Server::new();
    server
        .mock("GET", "/v5/server/clusters/all")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(clusters)
        .create();
    server
}

fn cluster_json(host: &str) -> String {
    format!(
        r#"{{"connectionName":"{host}","country":"Germany","countryCode":"DE","location":"Frankfurt","pubKey":"serverpub=","load":10,"type":"generic","tags":[]}}"#
    )
}

fn login(home: &std::path::Path) {
    let state = home.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(
        state.join("session.json"),
        r#"{"tokens":{"token":"t","renewToken":"r"},"wg_key":{"private_key":"priv=","public_key":"pub=","expires_at":null}}"#,
    )
    .unwrap();
}

#[test]
fn fetch_skips_unsafe_server_names() {
    // no dots in the path, so `short_name` keeps all of it
    let outside = tempfile::Builder::new()
        .prefix("mako-outside-")
        .tempdir()
        .unwrap();
    let evil = format!("{}/evil.y", outside.path().display());
    let body = format!(
        "[{},{},{}]",
        cluster_json(&evil),
        cluster_json("a/b.x"),
        cluster_json("de-fra.prod.surfshark.com")
    );
    let mut server = server_with(&body);
    server
        .mock("POST", "/v1/account/users/public-keys/validate")
        .with_status(200)
        .with_body(r#"{"expiresAt":"2099-01-01T00:00:00Z"}"#)
        .create();
    let home = fetch_home(&server);
    login(home.path());

    let out = fetch(home.path(), &[]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    let err = stderr(&out);
    assert!(
        err.contains(&format!("{evil:?}")) || err.contains(&evil),
        "{err}"
    );
    assert!(err.contains("a/b"), "{err}");
    let configs = home.path().join("data/configs");
    assert_eq!(count(&configs.join("openvpn"), "ovpn"), 2);
    assert_eq!(count(&configs.join("wireguard"), "conf"), 1);
    assert!(!configs.join("openvpn/a").exists());
}

#[test]
fn fetch_ignores_clusters_without_a_hostname() {
    let body = format!(
        "[{},{}]",
        cluster_json(""),
        cluster_json("de-fra.prod.surfshark.com")
    );
    let server = server_with(&body);
    let home = fetch_home(&server);

    let out = fetch(home.path(), &["--protocol", "openvpn"]);

    assert!(out.status.success(), "{}", stderr(&out));
    let dir = home.path().join("data/configs/openvpn");
    assert_eq!(count(&dir, "ovpn"), 2);
    assert!(!dir.join("_udp.ovpn").exists());
}

#[test]
fn fetch_all_keeps_openvpn_when_wireguard_fails() {
    let mut server = clusters_server();
    server
        .mock("POST", "/v1/account/users/public-keys/validate")
        .with_status(500)
        .with_body("{}")
        .create();
    let home = fetch_home(&server);
    login(home.path());

    let out = fetch(home.path(), &[]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("skipped wireguard configs - "),
        "{}",
        stderr(&out)
    );
    assert!(count(&home.path().join("data/configs/openvpn"), "ovpn") > 0);
    assert!(!home.path().join("data/configs/wireguard").exists());
    assert!(String::from_utf8_lossy(&out.stdout).contains("wrote 0 wireguard and"));

    let out = fetch(home.path(), &["--protocol", "wireguard"]);
    assert!(!out.status.success());
}

#[test]
fn fetch_wireguard_ignores_clusters_without_a_hostname() {
    let body = format!(
        "[{},{},{}]",
        cluster_json(""),
        cluster_json(".prod.surfshark.com"),
        cluster_json("de-fra.prod.surfshark.com")
    );
    let mut server = server_with(&body);
    server
        .mock("POST", "/v1/account/users/public-keys/validate")
        .with_status(200)
        .with_body(r#"{"expiresAt":"2099-01-01T00:00:00Z"}"#)
        .create();
    let home = fetch_home(&server);
    login(home.path());

    let out = fetch(home.path(), &["--protocol", "wireguard"]);

    assert!(out.status.success(), "{}", stderr(&out));
    let dir = home.path().join("data/configs/wireguard");
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["de-fra.conf"]);
}
