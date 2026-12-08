#![cfg(debug_assertions)]

use std::process::Command;

#[test]
fn help_lists_all_commands() {
    let home = tempfile::tempdir().unwrap();
    let out = bin(home.path()).arg("--help").output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let listed: Vec<&str> = stdout
        .lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.split_whitespace().next())
        .collect();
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
        assert!(listed.contains(&cmd), "help is missing `{cmd}`:\n{stdout}");
    }
}

#[test]
fn help_mentions_sharkctl() {
    let home = tempfile::tempdir().unwrap();
    let out = bin(home.path()).arg("--help").output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Usage: sharkctl"), "{stdout}");
    assert!(!stdout.contains("mako"), "{stdout}");
}

#[test]
fn openvpn_value_help_explains_udp_tcp() {
    use clap::CommandFactory;

    let cmd = sharkctl::cli::Cli::command();
    for name in ["locations", "fetch"] {
        let sub = cmd.find_subcommand(name).unwrap();
        let arg = sub
            .get_arguments()
            .find(|a| a.get_id() == "protocol")
            .unwrap();
        let value = arg
            .get_possible_values()
            .into_iter()
            .find(|v| v.get_name() == "openvpn")
            .unwrap();
        let help = value.get_help().map(|h| h.to_string()).unwrap_or_default();
        assert!(help.contains("UDP and TCP"), "{name}: {help:?}");
    }
}

/// Where the binary keeps secrets in these tests; a seam that is missed fails on the missing
/// session bus instead of reaching the real keyring.
fn secrets_file(home: &std::path::Path) -> std::path::PathBuf {
    home.join("secrets.json")
}

fn bin(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sharkctl"));
    cmd.env("SHARKCTL_HOME", home)
        .env("SHARKCTL_SECRETS_FILE", secrets_file(home))
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        // commands that look at NetworkManager fail instead of reading the real system bus
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent");
    cmd
}

/// Like `bin`, but with the real system bus, for the tests that need NetworkManager to answer.
fn bin_with_system_bus(home: &std::path::Path) -> Command {
    let mut cmd = bin(home);
    cmd.env_remove("DBUS_SYSTEM_BUS_ADDRESS");
    cmd
}

fn ctl(home: &std::path::Path, args: &[&str]) -> std::process::Output {
    bin(home).args(args).output().unwrap()
}

#[test]
fn failing_command_prints_error_and_exits_1() {
    let home = tempfile::tempdir().unwrap();

    let out = ctl(home.path(), &["config", "set", "nope", "1"]);

    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(
        err.starts_with("sharkctl: unknown config key 'nope'"),
        "{err}"
    );
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(out.stdout.is_empty());
}

#[test]
fn config_set_then_get() {
    let home = tempfile::tempdir().unwrap();

    let out = ctl(home.path(), &["config", "set", "mtu", "1280"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(out.stdout.is_empty());

    let out = ctl(home.path(), &["config", "get", "mtu"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "1280\n");
    let out = ctl(home.path(), &["config", "get", "default-protocol"]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "wireguard\n",
        "{}",
        stderr(&out)
    );
}

#[test]
fn config_set_unknown_key_fails() {
    let home = tempfile::tempdir().unwrap();

    let out = ctl(home.path(), &["config", "set", "nope", "1"]);

    assert_eq!(out.status.code(), Some(1));
    for key in [
        "default-protocol",
        "cleanweb",
        "home-country",
        "api-base-url",
        "mtu",
    ] {
        assert!(stderr(&out).contains(key), "{}", stderr(&out));
    }
}

#[test]
fn completions_zsh_outputs_script() {
    let home = tempfile::tempdir().unwrap();
    for (shell, marker) in [
        ("zsh", "#compdef sharkctl"),
        ("bash", "_sharkctl()"),
        ("fish", "complete -c sharkctl"),
    ] {
        let out = ctl(home.path(), &["completions", shell]);
        assert!(out.status.success(), "{}", stderr(&out));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(marker), "{shell}: {text}");
    }
}

#[test]
fn empty_sharkctl_home_is_treated_as_unset() {
    let cwd = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();

    let out = bin_in_fake_home(home.path())
        .args(["config", "set", "mtu", "1280"])
        .env("SHARKCTL_HOME", "")
        .current_dir(cwd.path())
        .output()
        .unwrap();

    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(std::fs::read_dir(cwd.path()).unwrap().count(), 0);
    assert!(home.path().join(".config/sharkctl/config.toml").exists());
}

/// A binary run that discovers its dirs from a throwaway HOME, never from the real one.
fn bin_in_fake_home(home: &std::path::Path) -> Command {
    let mut cmd = bin(home);
    cmd.env_remove("SHARKCTL_HOME").env("HOME", home);
    for var in [
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

#[test]
fn legacy_dirs_move_once_and_not_with_sharkctl_home() {
    let home = tempfile::tempdir().unwrap();
    let old_config = home.path().join(".config/mako");
    let old_cert = home.path().join(".cert/mako");
    for dir in [&old_config, &old_cert] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("marker"), "old").unwrap();
    }

    // SHARKCTL_HOME means "use exactly these dirs": nothing is moved
    let out = bin_in_fake_home(home.path())
        .env("SHARKCTL_HOME", home.path().join("root"))
        .args(["config", "get", "mtu"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("moved"), "{}", stderr(&out));
    assert!(old_config.join("marker").exists());

    let out = bin_in_fake_home(home.path())
        .args(["config", "get", "mtu"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert_eq!(err.lines().count(), 2, "{err}");
    assert!(
        err.contains(&format!(
            "moved {} to {}",
            old_config.display(),
            home.path().join(".config/sharkctl").display()
        )),
        "{err}"
    );
    assert_eq!(
        std::fs::read_to_string(home.path().join(".config/sharkctl/marker")).unwrap(),
        "old"
    );
    assert_eq!(
        std::fs::read_to_string(home.path().join(".cert/sharkctl/marker")).unwrap(),
        "old"
    );
    assert!(!old_config.exists() && !old_cert.exists());

    let out = bin_in_fake_home(home.path())
        .args(["config", "get", "mtu"])
        .output()
        .unwrap();
    assert_eq!(stderr(&out), "");
}

const SESSION_KEY: &str = "pub=";
const SECRETS: &str = r#"{"tokens":{"token":"t","renewToken":"r"},"wg_key":{"private_key":"priv=","public_key":"pub=","expires_at":null},"service_credentials":null}"#;

/// The keyring item of `home` (the test secrets file).
fn secrets_json(home: &std::path::Path) -> serde_json::Value {
    let text = std::fs::read_to_string(secrets_file(home)).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn key_server() -> mockito::ServerGuard {
    server_with("[]")
}

#[test]
fn key_show_prints_public_key_and_never_the_private_key() {
    let server = key_server();
    let home = fetch_home(&server);
    login(home.path());

    let out = ctl(home.path(), &["key", "show"]);

    assert!(out.status.success(), "{}", stderr(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(SESSION_KEY), "{text}");
    assert!(text.contains("unknown"), "{text}");
    assert!(!text.contains("priv="), "{text}");
    assert!(!stderr(&out).contains("priv="));
}

#[test]
fn key_show_without_key_explains() {
    let home = tempfile::tempdir().unwrap();

    let out = ctl(home.path(), &["key", "show"]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "no wireguard key yet - it is created on the first wireguard connect\n"
    );
}

#[test]
fn read_only_command_leaves_session_and_secrets_untouched() {
    use std::os::unix::fs::MetadataExt;
    let server = key_server();
    let home = fetch_home(&server);
    login(home.path());
    let state = home.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("session.json"), r#"{"last_target":"de"}"#).unwrap();
    let files = [state.join("session.json"), secrets_file(home.path())];
    let snapshot = || -> Vec<_> {
        files
            .iter()
            .map(|f| {
                let meta = std::fs::metadata(f).unwrap();
                (std::fs::read(f).unwrap(), meta.ino(), meta.mtime_nsec())
            })
            .collect()
    };
    let before = snapshot();

    let out = ctl(home.path(), &["key", "show"]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(before, snapshot());
}

#[test]
fn read_only_command_without_login_creates_no_session_file() {
    let home = tempfile::tempdir().unwrap();

    let out = ctl(home.path(), &["key", "show"]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!home.path().join("state/session.json").exists());
    assert!(!secrets_file(home.path()).exists());
}

#[test]
fn key_rotate_replaces_the_key() {
    let mut server = key_server();
    let register = server
        .mock("POST", "/v1/account/users/public-keys")
        .with_status(200)
        .with_body("{}")
        .create();
    server
        .mock("POST", "/v1/account/users/public-keys/validate")
        .with_status(200)
        .with_body(r#"{"expiresAt":"2099-01-01T00:00:00Z"}"#)
        .create();
    let home = fetch_home(&server);
    login(home.path());

    let out = ctl(home.path(), &["key", "rotate"]);

    assert!(out.status.success(), "{}", stderr(&out));
    register.assert();
    let key = &secrets_json(home.path())["wg_key"];
    let new_public = key["public_key"].as_str().unwrap();
    assert_ne!(new_public, SESSION_KEY);
    assert_ne!(key["private_key"], "priv=");
    assert_eq!(key["expires_at"], "2099-01-01T00:00:00Z");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(new_public), "{text}");
    assert!(!text.contains(key["private_key"].as_str().unwrap()));
}

#[test]
fn key_rotate_warns_when_fetched_wireguard_configs_exist() {
    let mut server = key_server();
    server
        .mock("POST", "/v1/account/users/public-keys")
        .with_status(200)
        .with_body("{}")
        .expect(2)
        .create();
    server
        .mock("POST", "/v1/account/users/public-keys/validate")
        .with_status(200)
        .with_body(r#"{"expiresAt":"2099-01-01T00:00:00Z"}"#)
        .create();
    let home = fetch_home(&server);
    login(home.path());
    let hint = "wireguard configs from sharkctl fetch use the old key - run sharkctl fetch again";

    let out = ctl(home.path(), &["key", "rotate"]);
    assert!(!String::from_utf8_lossy(&out.stdout).contains(hint));

    let wg = home.path().join("data/configs/wireguard");
    std::fs::create_dir_all(&wg).unwrap();
    std::fs::write(wg.join("de-fra.conf"), "x").unwrap();
    let out = ctl(home.path(), &["key", "rotate"]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains(hint));
}

#[test]
fn key_rotate_failed_register_keeps_old_key() {
    let mut server = key_server();
    server
        .mock("POST", "/v1/account/users/public-keys")
        .with_status(500)
        .with_body("{}")
        .create();
    let home = fetch_home(&server);
    login(home.path());

    let out = ctl(home.path(), &["key", "rotate"]);

    assert_eq!(out.status.code(), Some(1));
    let key = &secrets_json(home.path())["wg_key"];
    assert_eq!(key["public_key"], SESSION_KEY);
    assert_eq!(key["private_key"], "priv=");
}

#[test]
fn key_rotate_without_login_fails() {
    let home = tempfile::tempdir().unwrap();

    let out = ctl(home.path(), &["key", "rotate"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not logged in"), "{}", stderr(&out));
}

const CLUSTERS: &str = include_str!("fixtures/clusters.json");

/// Runs `sharkctl locations <args>` against a mock API serving the fixture; no login exists.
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
    bin(home.path())
        .arg("locations")
        .args(args)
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
            let cell = l.split("  ").filter(|c| !c.trim().is_empty()).nth(4)?;
            cell.trim().strip_suffix('%')?.parse().ok()
        })
        .collect();
    assert!(loads.len() > 1, "{text}");
    assert!(loads.is_sorted(), "{loads:?}");
}

#[test]
fn piped_output_has_no_escape_codes() {
    let out = locations(&["--country", "de"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("Protocols"), "{text}");
    assert!(!text.contains('\x1b'), "{text:?}");
    assert!(!text.contains('|'), "{text}");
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

/// A `SHARKCTL_HOME` whose config points at `server` and whose OpenVPN cert files are pre-seeded.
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
    bin(home).arg("fetch").args(args).output().unwrap()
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
    assert!(
        stderr(&out).contains("skipped wireguard configs - not logged in - run sharkctl login")
    );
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
        stderr(&out).contains("not logged in - run sharkctl login"),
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
    login(home.path());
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

/// Seeds the secret store with a logged-in session that has a WireGuard key.
fn login(home: &std::path::Path) {
    std::fs::write(secrets_file(home), SECRETS).unwrap();
}

#[test]
fn fetch_skips_unsafe_server_names() {
    // no dots in the path, so `short_name` keeps all of it
    let outside = tempfile::Builder::new()
        .prefix("sharkctl-outside-")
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

#[test]
fn closed_pipe_exits_quietly() {
    let home = tempfile::tempdir().unwrap();
    let mut child = bin(home.path())
        .args(["completions", "zsh"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // close the read end before sharkctl has written anything
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();

    let err = stderr(&out);
    assert!(!err.contains("panicked"), "{err}");
    assert!(!err.contains("Broken pipe"), "{err}");
}

#[test]
fn renew_rejected_persists_cleared_tokens_e2e() {
    let mut server = key_server();
    server
        .mock("GET", "/v1/account/users/me")
        .with_status(401)
        .create();
    server
        .mock("POST", "/v1/auth/renew")
        .with_status(401)
        .create();
    let home = fetch_home(&server);
    login(home.path());

    let out = ctl(home.path(), &["whoami"]);

    assert_eq!(out.status.code(), Some(1));
    let secrets = secrets_json(home.path());
    assert!(secrets["tokens"].is_null(), "{secrets}");
    assert_eq!(secrets["wg_key"]["public_key"], SESSION_KEY);
    assert!(!home.path().join("state/session.json").exists());
}

#[test]
#[ignore = "needs NetworkManager on the system bus"]
fn status_without_keyring_skips_ip_check() {
    let mut server = key_server();
    let ip = server
        .mock("GET", "/v1/server/user")
        .with_status(200)
        .with_body("{}")
        .expect(0)
        .create();
    let home = fetch_home(&server);
    // a directory cannot be read as the secrets file, which stands in for a missing keyring
    let broken = home.path().join("broken");
    std::fs::create_dir_all(&broken).unwrap();

    let out = bin_with_system_bus(home.path())
        .arg("status")
        .env("SHARKCTL_SECRETS_FILE", &broken)
        .output()
        .unwrap();

    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("skipping IP check"),
        "{}",
        stderr(&out)
    );
    ip.assert();
    assert!(!home.path().join("state/session.json").exists());
}

#[test]
fn key_show_migrates_v1_session_file() {
    let server = key_server();
    let home = fetch_home(&server);
    let state = home.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(
        state.join("session.json"),
        format!(
            r#"{{"last_target":"de",{}}}"#,
            &SECRETS[1..SECRETS.len() - 1]
        ),
    )
    .unwrap();

    let out = ctl(home.path(), &["key", "show"]);

    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stderr(&out),
        "moved secrets from session.json to the system keyring\n"
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains(SESSION_KEY));
    assert_eq!(secrets_json(home.path())["wg_key"]["private_key"], "priv=");
    let text = std::fs::read_to_string(state.join("session.json")).unwrap();
    assert!(
        !text.contains("priv=") && !text.contains("renewToken"),
        "{text}"
    );
    assert!(text.contains("last_target"), "{text}");
}

#[test]
#[ignore = "needs NetworkManager on the system bus"]
fn status_before_migration_never_renews_or_changes_files() {
    let mut server = key_server();
    let ip = server
        .mock("GET", "/v1/server/user")
        .with_status(200)
        .with_body("{}")
        .expect(0)
        .create();
    let home = fetch_home(&server);
    let state = home.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    let v1 = format!(
        r#"{{"last_target":"de",{}}}"#,
        &SECRETS[1..SECRETS.len() - 1]
    );
    std::fs::write(state.join("session.json"), &v1).unwrap();

    let out = bin_with_system_bus(home.path())
        .arg("status")
        .output()
        .unwrap();

    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains(
            "secrets not moved to the keyring yet - run sharkctl whoami once; skipping IP check"
        ),
        "{err}"
    );
    assert!(!err.contains("moved secrets from"), "{err}");
    ip.assert();
    assert_eq!(
        std::fs::read_to_string(state.join("session.json")).unwrap(),
        v1
    );
    assert!(!secrets_file(home.path()).exists());
}
