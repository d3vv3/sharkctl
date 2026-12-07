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
