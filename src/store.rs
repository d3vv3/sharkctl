use std::{
    fmt,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};

use crate::protocol::Protocol;

#[derive(Debug, Clone)]
pub struct Paths {
    pub config: PathBuf,
    pub state: PathBuf,
    pub cache: PathBuf,
    pub data: PathBuf,
    /// Where NetworkManager reads the OpenVPN CA and tls-auth key; `~/.cert` gets an SELinux
    /// label NetworkManager may read, `~/.local/share` does not.
    pub cert: PathBuf,
}

impl Paths {
    pub fn discover() -> Result<Paths> {
        if let Some(root) = std::env::var_os("MAKO_HOME").filter(|v| !v.is_empty()) {
            return Ok(Paths::under(Path::new(&root)));
        }
        let dirs = directories::ProjectDirs::from("", "", "mako")
            .ok_or_else(|| anyhow!("cannot determine home directory - set MAKO_HOME"))?;
        let home = directories::BaseDirs::new()
            .ok_or_else(|| anyhow!("cannot determine home directory - set MAKO_HOME"))?;
        Ok(Paths {
            cert: home.home_dir().join(".cert").join("mako"),
            config: dirs.config_dir().to_path_buf(),
            state: dirs
                .state_dir()
                .unwrap_or_else(|| dirs.data_local_dir())
                .to_path_buf(),
            cache: dirs.cache_dir().to_path_buf(),
            data: dirs.data_dir().to_path_buf(),
        })
    }

    pub fn under(root: &Path) -> Paths {
        Paths {
            config: root.join("config"),
            state: root.join("state"),
            cache: root.join("cache"),
            data: root.join("data"),
            cert: root.join("cert"),
        }
    }

    pub fn config_file(&self) -> PathBuf {
        self.config.join("config.toml")
    }

    pub fn session_file(&self) -> PathBuf {
        self.state.join("session.json")
    }

    pub fn servers_cache(&self) -> PathBuf {
        self.cache.join("servers.json")
    }

    pub fn configs_dir(&self) -> PathBuf {
        self.data.join("configs")
    }
}

pub(crate) const REDACTED: &str = "<redacted>";

const CONFIG_KEYS: &str = "default-protocol, cleanweb, home-country, api-base-url, mtu";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct Config {
    pub default_protocol: Protocol,
    pub cleanweb: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_country: Option<String>,
    pub api_base_url: String,
    pub mtu: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            default_protocol: Protocol::WireGuard,
            cleanweb: false,
            home_country: None,
            api_base_url: "https://api.surfshark.com".into(),
            mtu: 1350,
        }
    }
}

impl Config {
    pub fn load(paths: &Paths) -> Result<Config> {
        let file = paths.config_file();
        let Some(text) = read_optional(&file)? else {
            return Ok(Config::default());
        };
        toml::from_str(&text)
            .map_err(|e| anyhow!("cannot parse {}: {e} - fix or delete it", file.display()))
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        let file = paths.config_file();
        fs::create_dir_all(&paths.config)
            .with_context(|| format!("cannot create {}", paths.config.display()))?;
        let text = toml::to_string_pretty(self).context("cannot serialize config")?;
        write_atomic(&file, text.as_bytes(), 0o644)
    }

    /// `home-country` is shown as an empty string when unset.
    pub fn get(&self, key: &str) -> Result<String> {
        Ok(match key {
            "default-protocol" => self.default_protocol.to_string(),
            "cleanweb" => self.cleanweb.to_string(),
            "home-country" => self.home_country.clone().unwrap_or_default(),
            "api-base-url" => self.api_base_url.clone(),
            "mtu" => self.mtu.to_string(),
            _ => bail!("unknown config key '{key}' - valid keys: {CONFIG_KEYS}"),
        })
    }

    /// An empty `home-country` clears it.
    pub fn set(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "default-protocol" => self.default_protocol = value.parse()?,
            "cleanweb" => {
                self.cleanweb = value.parse().map_err(|_| {
                    anyhow!("invalid value '{value}' for cleanweb - valid: true, false")
                })?
            }
            "home-country" => {
                self.home_country = (!value.is_empty()).then(|| value.to_string());
            }
            "api-base-url" => {
                ensure!(is_https_or_local(value), "api-base-url must use https");
                self.api_base_url = value.to_string();
            }
            "mtu" => {
                self.mtu = value.parse().map_err(|_| {
                    anyhow!("invalid value '{value}' for mtu - valid: a positive integer")
                })?
            }
            _ => bail!("unknown config key '{key}' - valid keys: {CONFIG_KEYS}"),
        }
        Ok(())
    }
}

/// Plain http is only accepted for a server on this machine (tests, local proxies).
fn is_https_or_local(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") {
        return true;
    }
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.split(':').next().unwrap_or_default();
    !authority.contains('@') && (host == "localhost" || host == "127.0.0.1")
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tokens {
    pub token: String,
    #[serde(rename = "renewToken")]
    pub renew_token: String,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("token", &REDACTED)
            .field("renew_token", &REDACTED)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ServiceCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceCredentials")
            .field("username", &self.username)
            .field("password", &REDACTED)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WgKey {
    pub private_key: String,
    pub public_key: String,
    pub expires_at: Option<String>,
}

impl fmt::Debug for WgKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgKey")
            .field("private_key", &REDACTED)
            .field("public_key", &self.public_key)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub tokens: Option<Tokens>,
    pub wg_key: Option<WgKey>,
    pub service_credentials: Option<ServiceCredentials>,
    pub last_target: Option<String>,
    pub connected_at: Option<u64>,
    /// Name of the connection `connected_at` belongs to.
    pub connected_name: Option<String>,
}

impl Session {
    pub fn load(paths: &Paths) -> Result<Session> {
        let file = paths.session_file();
        let Some(text) = read_optional(&file)? else {
            return Ok(Session::default());
        };
        // serde's message can quote the offending value, which may be a token
        serde_json::from_str::<Session>(&text).map_err(|e| {
            anyhow!(
                "{} is corrupt (line {}, column {}) - fix or delete it",
                file.display(),
                e.line(),
                e.column()
            )
        })
    }

    pub fn save(&self, paths: &Paths) -> Result<()> {
        private_dir(&paths.state)?;
        let json = serde_json::to_vec_pretty(self).context("cannot serialize session")?;
        write_atomic(&paths.session_file(), &json, 0o600)
    }
}

/// Creates `dir` (and parents) and makes it 0700 even when it already existed.
pub(crate) fn private_dir(dir: &Path) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .and_then(|()| fs::set_permissions(dir, fs::Permissions::from_mode(0o700)))
        .with_context(|| format!("cannot create {}", dir.display()))
}

fn read_optional(file: &Path) -> Result<Option<String>> {
    match fs::read_to_string(file) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow!("cannot read {}: {e}", file.display())),
    }
}

/// Writes `<file>.tmp` (created with `mode`) and renames it over `file`.
pub(crate) fn write_atomic(file: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let write = || -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)?;
        // a stale tmp file may have looser permissions
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, file)
    };
    write().with_context(|| format!("cannot write {}", file.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Protocol;
    use std::os::unix::fs::PermissionsExt;

    fn paths() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::under(dir.path());
        (dir, p)
    }

    #[test]
    fn config_defaults_when_missing() {
        let (_d, p) = paths();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.default_protocol, Protocol::WireGuard);
        assert!(!c.cleanweb);
        assert_eq!(c.home_country, None);
        assert_eq!(c.api_base_url, "https://api.surfshark.com");
        assert_eq!(c.mtu, 1350);
    }

    #[test]
    fn config_roundtrip() {
        let (_d, p) = paths();
        let c = Config {
            default_protocol: Protocol::OpenVpnTcp,
            cleanweb: true,
            home_country: Some("de".into()),
            api_base_url: "http://localhost:1".into(),
            mtu: 1280,
        };
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap(), c);
        let text = std::fs::read_to_string(p.config_file()).unwrap();
        assert!(
            text.contains("default-protocol = \"openvpn-tcp\""),
            "{text}"
        );
    }

    #[test]
    fn config_set_rejects_unknown_key() {
        let mut c = Config::default();
        let err = c.set("nope", "1").unwrap_err().to_string();
        assert!(
            err.contains("default-protocol") && err.contains("mtu"),
            "{err}"
        );
        assert!(c.get("nope").is_err());
    }

    #[test]
    fn config_set_parses_protocol_and_bool_and_mtu() {
        let mut c = Config::default();
        c.set("default-protocol", "openvpn-tcp").unwrap();
        c.set("cleanweb", "true").unwrap();
        c.set("mtu", "1280").unwrap();
        c.set("home-country", "de").unwrap();
        assert_eq!(c.default_protocol, Protocol::OpenVpnTcp);
        assert!(c.cleanweb);
        assert_eq!(c.mtu, 1280);
        assert_eq!(c.get("default-protocol").unwrap(), "openvpn-tcp");
        assert_eq!(c.get("cleanweb").unwrap(), "true");
        assert_eq!(c.get("mtu").unwrap(), "1280");
        assert_eq!(c.get("home-country").unwrap(), "de");
        assert!(c.set("mtu", "abc").is_err());
        assert!(c.set("cleanweb", "maybe").is_err());
        assert!(c.set("default-protocol", "ikev2").is_err());
        assert_eq!(c.mtu, 1280);
    }

    #[test]
    fn session_roundtrip_and_permissions() {
        let (_d, p) = paths();
        assert_eq!(Session::load(&p).unwrap(), Session::default());
        let s = Session {
            tokens: Some(Tokens {
                token: "t".into(),
                renew_token: "r".into(),
            }),
            wg_key: Some(WgKey {
                private_key: "priv".into(),
                public_key: "pub".into(),
                expires_at: None,
            }),
            service_credentials: Some(ServiceCredentials {
                username: "u".into(),
                password: "p".into(),
            }),
            last_target: Some("de-fra".into()),
            connected_at: Some(42),
            connected_name: Some("mako-de-fra-wg".into()),
        };
        s.save(&p).unwrap();
        assert_eq!(Session::load(&p).unwrap(), s);
        let file_mode = std::fs::metadata(p.session_file())
            .unwrap()
            .permissions()
            .mode();
        let dir_mode = std::fs::metadata(&p.state).unwrap().permissions().mode();
        assert_eq!(file_mode & 0o777, 0o600);
        assert_eq!(dir_mode & 0o777, 0o700);
        assert!(!p.state.join("session.json.tmp").exists());
        let json = std::fs::read_to_string(p.session_file()).unwrap();
        assert!(json.contains("\"renewToken\""), "{json}");
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let s = Session {
            tokens: Some(Tokens {
                token: "tok-secret".into(),
                renew_token: "renew-secret".into(),
            }),
            wg_key: Some(WgKey {
                private_key: "priv-secret".into(),
                public_key: "pub-ok".into(),
                expires_at: None,
            }),
            service_credentials: Some(ServiceCredentials {
                username: "user-ok".into(),
                password: "pw-secret".into(),
            }),
            ..Session::default()
        };
        let text = format!("{s:?}");
        for secret in ["tok-secret", "renew-secret", "priv-secret", "pw-secret"] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert!(
            text.contains("pub-ok") && text.contains("user-ok"),
            "{text}"
        );
        assert!(text.contains("<redacted>"), "{text}");
    }

    #[test]
    fn session_save_tightens_existing_state_dir() {
        let (_d, p) = paths();
        std::fs::create_dir_all(&p.state).unwrap();
        std::fs::set_permissions(&p.state, std::fs::Permissions::from_mode(0o755)).unwrap();
        Session::default().save(&p).unwrap();
        let mode = std::fs::metadata(&p.state).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn corrupt_session_error_names_file() {
        let (_d, p) = paths();
        std::fs::create_dir_all(&p.state).unwrap();
        std::fs::write(p.session_file(), "{not json").unwrap();
        let err = Session::load(&p).unwrap_err().to_string();
        assert!(err.contains(p.session_file().to_str().unwrap()), "{err}");
        assert!(err.contains("fix or delete it"), "{err}");
    }

    #[test]
    fn corrupt_session_error_does_not_quote_contents() {
        let (_d, p) = paths();
        std::fs::create_dir_all(&p.state).unwrap();
        std::fs::write(p.session_file(), "{\n  \"tokens\": \"sekrit-token\"\n}").unwrap();
        let err = Session::load(&p).unwrap_err().to_string();
        assert!(!err.contains("sekrit-token"), "{err}");
        assert!(err.contains(" is corrupt (line 2, column "), "{err}");
        assert!(err.contains("line 2"), "{err}");
    }

    #[test]
    fn api_base_url_must_be_https_or_local() {
        let mut c = Config::default();
        for ok in [
            "https://api.example.com",
            "HTTPS://api.example.com/v1",
            "http://localhost",
            "http://localhost:8080/x",
            "http://127.0.0.1:1234",
        ] {
            c.set("api-base-url", ok)
                .unwrap_or_else(|e| panic!("{ok}: {e}"));
            assert_eq!(c.api_base_url, ok);
        }
        for bad in [
            "http://api.example.com",
            "ftp://localhost",
            "api.example.com",
            "http://localhost@evil.example",
            "http://localhost.evil.example",
            "",
        ] {
            let before = c.api_base_url.clone();
            let err = c.set("api-base-url", bad).unwrap_err().to_string();
            assert_eq!(err, "api-base-url must use https", "{bad}");
            assert_eq!(c.api_base_url, before);
        }
    }

    #[test]
    fn corrupt_config_error_names_file() {
        let (_d, p) = paths();
        std::fs::create_dir_all(&p.config).unwrap();
        std::fs::write(p.config_file(), "mtu = [").unwrap();
        let err = Config::load(&p).unwrap_err().to_string();
        assert!(err.contains(p.config_file().to_str().unwrap()), "{err}");
        assert!(err.contains("fix or delete it"), "{err}");
    }

    #[test]
    fn paths_under_layout() {
        let p = Paths::under(std::path::Path::new("/x"));
        assert_eq!(
            p.config_file(),
            std::path::Path::new("/x/config/config.toml")
        );
        assert_eq!(
            p.session_file(),
            std::path::Path::new("/x/state/session.json")
        );
        assert_eq!(
            p.servers_cache(),
            std::path::Path::new("/x/cache/servers.json")
        );
        assert_eq!(p.configs_dir(), std::path::Path::new("/x/data/configs"));
        assert_eq!(p.cert, std::path::Path::new("/x/cert"));
    }
}
