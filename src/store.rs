use std::{
    fmt,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    protocol::Protocol,
    secrets::{SecretError, SecretStore},
};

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
    /// The standard dirs, and with them the move of any dirs of the tool's former name,
    /// `mako`. `SHARKCTL_HOME` selects exact dirs, so nothing is moved then.
    pub fn discover() -> Result<Paths> {
        if let Some(root) = std::env::var_os("SHARKCTL_HOME").filter(|v| !v.is_empty()) {
            return Ok(Paths::under(Path::new(&root)));
        }
        let paths = Paths::standard("sharkctl")?;
        migrate_legacy_dirs(&Paths::standard("mako")?, &paths);
        Ok(paths)
    }

    /// The XDG dirs (and `~/.cert`) of an app called `name`.
    fn standard(name: &str) -> Result<Paths> {
        let dirs = directories::ProjectDirs::from("", "", name)
            .ok_or_else(|| anyhow!("cannot determine home directory - set SHARKCTL_HOME"))?;
        let home = directories::BaseDirs::new()
            .ok_or_else(|| anyhow!("cannot determine home directory - set SHARKCTL_HOME"))?;
        Ok(Paths {
            cert: home.home_dir().join(".cert").join(name),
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

/// Moves each dir of `old` that has no counterpart in `new` to its new place, and returns the
/// old paths that moved. Never merges or overwrites. A dir that cannot be checked or moved
/// (another filesystem, permissions) is a warning, so a command can go on with the new dir.
pub fn migrate_legacy_dirs(old: &Paths, new: &Paths) -> Vec<PathBuf> {
    migrate_legacy_dirs_to(old, new, &mut io::stderr())
}

fn migrate_legacy_dirs_to(old: &Paths, new: &Paths, out: &mut dyn Write) -> Vec<PathBuf> {
    let pairs = [
        (&old.config, &new.config),
        (&old.state, &new.state),
        (&old.cache, &new.cache),
        (&old.data, &new.data),
        (&old.cert, &new.cert),
    ];
    let mut moved = Vec::new();
    for (from, to) in pairs {
        let wanted = match (from.try_exists(), to.try_exists()) {
            (Ok(from_there), Ok(to_there)) => from_there && !to_there,
            (Err(e), _) | (_, Err(e)) => {
                let _ = writeln!(
                    out,
                    "warning: cannot check {} and {}: {e} - skipping",
                    from.display(),
                    to.display()
                );
                false
            }
        };
        if !wanted {
            continue;
        }
        match fs::rename(from, to) {
            Ok(()) => {
                let _ = writeln!(out, "moved {} to {}", from.display(), to.display());
                moved.push(from.clone());
            }
            // another process moved it first
            Err(e) if e.kind() == io::ErrorKind::NotFound && !from.exists() => {}
            Err(e) => {
                let _ = writeln!(
                    out,
                    "warning: cannot move {} to {}: {e} - move {} to {} by hand",
                    from.display(),
                    to.display(),
                    from.display(),
                    to.display()
                );
            }
        }
    }
    moved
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

/// Everything in the session that lives in the secret store, as one JSON item.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSecrets {
    pub tokens: Option<Tokens>,
    pub wg_key: Option<WgKey>,
    pub service_credentials: Option<ServiceCredentials>,
}

impl fmt::Debug for SessionSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = |present: bool| present.then_some(REDACTED);
        f.debug_struct("SessionSecrets")
            .field("tokens", &shown(self.tokens.is_some()))
            .field("wg_key", &shown(self.wg_key.is_some()))
            .field(
                "service_credentials",
                &shown(self.service_credentials.is_some()),
            )
            .finish()
    }
}

impl SessionSecrets {
    /// Values in `self` win over `base`, field by field.
    fn over(self, base: SessionSecrets) -> SessionSecrets {
        SessionSecrets {
            tokens: self.tokens.or(base.tokens),
            wg_key: self.wg_key.or(base.wg_key),
            service_credentials: self.service_credentials.or(base.service_credentials),
        }
    }

    fn to_json(&self) -> Result<String> {
        serde_json::to_string(self).context("cannot serialize secrets")
    }
}

/// What stays in `session.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PublicPart {
    pub last_target: Option<String>,
    pub connected_at: Option<u64>,
    /// Name of the connection `connected_at` belongs to.
    pub connected_name: Option<String>,
}

/// Whether a command needs the secrets, and so the keyring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretNeed {
    /// A missing keyring is an error; v1 secrets in `session.json` are migrated.
    Required,
    /// A missing keyring is tolerated; nothing is migrated.
    Optional,
}

const UNSAVED_WARNING: &str =
    "not saving login changes until secrets are moved to the keyring - run sharkctl whoami";

/// The v1 `session.json` held the secrets under these keys.
const V1_SECRET_KEYS: [&str; 3] = ["tokens", "wg_key", "service_credentials"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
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
    pub fn secrets(&self) -> SessionSecrets {
        SessionSecrets {
            tokens: self.tokens.clone(),
            wg_key: self.wg_key.clone(),
            service_credentials: self.service_credentials.clone(),
        }
    }

    pub fn public(&self) -> PublicPart {
        PublicPart {
            last_target: self.last_target.clone(),
            connected_at: self.connected_at,
            connected_name: self.connected_name.clone(),
        }
    }

    fn from_parts(secrets: SessionSecrets, public: PublicPart) -> Session {
        Session {
            tokens: secrets.tokens,
            wg_key: secrets.wg_key,
            service_credentials: secrets.service_credentials,
            last_target: public.last_target,
            connected_at: public.connected_at,
            connected_name: public.connected_name,
        }
    }

    /// Only the public part, without touching the secret store.
    pub fn load_public(paths: &Paths) -> Result<Session> {
        let file = read_session_file(paths)?;
        Ok(Session::from_parts(
            SessionSecrets::default(),
            file.session.public(),
        ))
    }

    /// The bool says whether the secrets were loaded; an optional load that cannot reach the
    /// store returns the public part only. A required load first moves v1 secrets out of
    /// `session.json`: store first, file only after the store succeeded.
    pub fn load(
        paths: &Paths,
        store: &dyn SecretStore,
        need: SecretNeed,
        may_prompt: bool,
    ) -> Result<(Session, bool)> {
        let file = read_session_file(paths)?;
        let public = file.session.public();
        let unlock = need == SecretNeed::Required && may_prompt;
        let stored = match read_item(paths, store, unlock) {
            Ok(stored) => stored,
            Err(_) if need == SecretNeed::Optional => {
                return Ok((
                    Session::from_parts(SessionSecrets::default(), public),
                    false,
                ));
            }
            Err(e) => return Err(e),
        };
        if !file.has_v1_secrets() {
            return Ok((Session::from_parts(stored, public), true));
        }
        let v1 = file.session.secrets();
        let secrets = v1.clone().over(stored);
        if need == SecretNeed::Required {
            let moved = v1 != SessionSecrets::default();
            if moved {
                store.set(&secrets.to_json()?)?;
            }
            let mut map = file.map;
            V1_SECRET_KEYS.iter().for_each(|k| _ = map.remove(*k));
            write_session_file(paths, &map)?;
            if moved {
                eprintln!("moved secrets from session.json to the system keyring");
            }
        }
        Ok((Session::from_parts(secrets, public), true))
    }

    /// Whether `session.json` still holds v1 secret keys, i.e. a required load has not
    /// migrated them yet.
    pub fn v1_secrets_pending(paths: &Paths) -> Result<bool> {
        Ok(read_session_file(paths)?.has_v1_secrets())
    }

    /// Writes what changed since `before`: the secret item first (deleted when empty), then
    /// the public file. Secrets are only written when they were loaded, and not while v1
    /// secrets still sit in `session.json` (an optional load left them there, and the file
    /// would win over a newer item at the next migration).
    pub fn save(
        &self,
        paths: &Paths,
        store: &dyn SecretStore,
        before: &Session,
        secrets_loaded: bool,
    ) -> Result<()> {
        self.save_to(paths, store, before, secrets_loaded, &mut io::stderr())
    }

    fn save_to(
        &self,
        paths: &Paths,
        store: &dyn SecretStore,
        before: &Session,
        secrets_loaded: bool,
        warn: &mut dyn Write,
    ) -> Result<()> {
        let secrets = self.secrets();
        if secrets_loaded && secrets != before.secrets() {
            if read_session_file(paths)?.has_v1_secrets() {
                // best effort: a closed stderr must not fail the save
                let _ = writeln!(warn, "{UNSAVED_WARNING}");
            } else if secrets == SessionSecrets::default() {
                store.delete()?;
            } else {
                store.set(&secrets.to_json()?)?;
            }
        }
        let public = self.public();
        if public != before.public() {
            update_public(paths, |p| *p = public)?;
        }
        Ok(())
    }
}

fn read_item(paths: &Paths, store: &dyn SecretStore, unlock: bool) -> Result<SessionSecrets> {
    match store.get(unlock)? {
        None => Ok(SessionSecrets::default()),
        // never serde's message: it can quote the secret
        Some(text) => serde_json::from_str(&text).map_err(|_| SecretError::corrupt(paths).into()),
    }
}

/// `session.json` as written by any sharkctl version: the typed view plus every raw key, so
/// writers can keep keys they do not own.
struct SessionFile {
    map: Map<String, Value>,
    session: Session,
}

impl SessionFile {
    fn has_v1_secrets(&self) -> bool {
        V1_SECRET_KEYS.iter().any(|k| self.map.contains_key(*k))
    }
}

fn read_session_file(paths: &Paths) -> Result<SessionFile> {
    let file = paths.session_file();
    let Some(text) = read_optional(&file)? else {
        return Ok(SessionFile {
            map: Map::new(),
            session: Session::default(),
        });
    };
    // serde's message can quote the offending value, which may be a token
    let corrupt = |e: serde_json::Error| {
        anyhow!(
            "{} is corrupt (line {}, column {}) - fix or delete it",
            file.display(),
            e.line(),
            e.column()
        )
    };
    Ok(SessionFile {
        session: serde_json::from_str(&text).map_err(corrupt)?,
        map: serde_json::from_str(&text).map_err(corrupt)?,
    })
}

fn write_session_file(paths: &Paths, map: &Map<String, Value>) -> Result<()> {
    private_dir(&paths.state)?;
    let json = serde_json::to_vec_pretty(map).context("cannot serialize session")?;
    write_atomic(&paths.session_file(), &json, 0o600)
}

/// Changes the public keys of `session.json` and keeps every other key, v1 secrets included.
/// A file that cannot be parsed is an error, never overwritten. Nothing is written when `f`
/// changes nothing.
pub fn update_public(paths: &Paths, f: impl FnOnce(&mut PublicPart)) -> Result<()> {
    let mut file = read_session_file(paths)?;
    let before = file.session.public();
    let mut after = before.clone();
    f(&mut after);
    if after == before {
        return Ok(());
    }
    if let Value::Object(public) =
        serde_json::to_value(&after).context("cannot serialize session")?
    {
        file.map.extend(public);
    }
    write_session_file(paths, &file.map)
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

    fn paths() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let p = Paths::under(dir.path());
        (dir, p)
    }

    #[test]
    fn migrate_moves_missing_dirs_only() {
        let root = tempfile::tempdir().unwrap();
        let old = Paths::under(&root.path().join("old"));
        let new = Paths::under(&root.path().join("new"));
        for dir in [&old.config, &old.state, &old.cache, &old.data, &old.cert] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("marker"), "old").unwrap();
        }
        fs::create_dir_all(&new.cache).unwrap();
        fs::write(new.cache.join("marker"), "new").unwrap();

        let moved = migrate_legacy_dirs_to(&old, &new, &mut Vec::new());

        assert_eq!(
            moved,
            [&old.config, &old.state, &old.data, &old.cert].map(|p| p.clone())
        );
        for dir in [&new.config, &new.state, &new.data, &new.cert] {
            assert_eq!(fs::read_to_string(dir.join("marker")).unwrap(), "old");
        }
        for dir in [&old.config, &old.state, &old.data, &old.cert] {
            assert!(!dir.exists());
        }
        // the pre-existing new dir is untouched and the old one is not merged into it
        assert_eq!(fs::read_to_string(new.cache.join("marker")).unwrap(), "new");
        assert_eq!(fs::read_to_string(old.cache.join("marker")).unwrap(), "old");
        // nothing left to move the second time
        assert!(migrate_legacy_dirs_to(&old, &new, &mut Vec::new()).is_empty());
    }

    #[test]
    fn migrate_warns_and_goes_on_when_rename_fails() {
        let root = tempfile::tempdir().unwrap();
        let old = Paths::under(&root.path().join("old"));
        let mut new = Paths::under(&root.path().join("new"));
        fs::create_dir_all(&old.config).unwrap();
        fs::create_dir_all(&old.state).unwrap();
        fs::create_dir_all(root.path().join("new")).unwrap();
        // the parent of the new config dir is missing, so only that rename fails
        new.config = root.path().join("missing-parent").join("config");

        let mut out = Vec::new();
        let moved = migrate_legacy_dirs_to(&old, &new, &mut out);

        assert_eq!(moved, vec![old.state.clone()]);
        assert!(old.config.exists());
        assert!(new.state.exists());
        let out = String::from_utf8(out).unwrap();
        let by_hand = format!(
            "move {} to {} by hand",
            old.config.display(),
            new.config.display()
        );
        assert!(out.contains("warning: cannot move "), "{out}");
        assert!(out.contains(&by_hand), "{out}");
    }

    #[test]
    fn migrate_warns_and_goes_on_when_a_dir_cannot_be_checked() {
        let root = tempfile::tempdir().unwrap();
        let old = Paths::under(&root.path().join("old"));
        let mut new = Paths::under(&root.path().join("new"));
        fs::create_dir_all(&old.state).unwrap();
        fs::create_dir_all(root.path().join("new")).unwrap();
        // a path below a regular file: checking it fails with "not a directory"
        fs::write(root.path().join("file"), "").unwrap();
        new.config = root.path().join("file").join("config");

        let mut out = Vec::new();
        let moved = migrate_legacy_dirs_to(&old, &new, &mut out);

        assert_eq!(moved, vec![old.state.clone()]);
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("warning: cannot check "), "{out}");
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
        let text = format!("{:?}", s.secrets());
        for secret in ["tok-secret", "renew-secret", "priv-secret", "pw-secret"] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert!(text.contains("<redacted>"), "{text}");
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

#[cfg(all(test, debug_assertions))]
mod session_tests {
    use super::*;
    use crate::secrets::FileStore;
    use std::os::unix::fs::PermissionsExt;

    const V1: &str = r#"{"tokens":{"token":"file-tok","renewToken":"file-renew"},"wg_key":{"private_key":"file-priv","public_key":"file-pub","expires_at":null},"service_credentials":null,"last_target":"de","connected_at":7,"connected_name":"sharkctl-de-wg","extra":"keep-me"}"#;

    struct Env {
        _dir: tempfile::TempDir,
        paths: Paths,
        store: FileStore,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path().join("secrets.json"));
        Env {
            paths: Paths::under(dir.path()),
            _dir: dir,
            store,
        }
    }

    impl Env {
        fn write_file(&self, text: &str) {
            std::fs::create_dir_all(&self.paths.state).unwrap();
            std::fs::write(self.paths.session_file(), text).unwrap();
        }

        fn file_text(&self) -> String {
            std::fs::read_to_string(self.paths.session_file()).unwrap()
        }

        fn file_map(&self) -> Map<String, Value> {
            serde_json::from_str(&self.file_text()).unwrap()
        }

        fn item(&self) -> Option<SessionSecrets> {
            let text = self.store.get(false).unwrap()?;
            Some(serde_json::from_str(&text).unwrap())
        }

        /// get succeeds (nothing there), set fails.
        fn failing_store(&self) -> FileStore {
            FileStore::new(self.paths.state.join("missing-dir/secrets"))
        }

        fn load(&self, need: SecretNeed) -> Result<(Session, bool)> {
            Session::load(&self.paths, &self.store, need, false)
        }
    }

    fn tokens(token: &str) -> Tokens {
        Tokens {
            token: token.into(),
            renew_token: format!("{token}-renew"),
        }
    }

    fn wg_key(private: &str) -> WgKey {
        WgKey {
            private_key: private.into(),
            public_key: "pub".into(),
            expires_at: None,
        }
    }

    fn full_session() -> Session {
        Session {
            tokens: Some(tokens("tok")),
            wg_key: Some(wg_key("priv")),
            service_credentials: Some(ServiceCredentials {
                username: "u".into(),
                password: "pw".into(),
            }),
            last_target: Some("de-fra".into()),
            connected_at: Some(42),
            connected_name: Some("sharkctl-de-fra-wg".into()),
        }
    }

    #[test]
    fn secrets_never_written_to_session_json() {
        let e = env();
        full_session()
            .save(&e.paths, &e.store, &Session::default(), true)
            .unwrap();
        let text = e.file_text();
        for secret in ["tok", "priv", "pw", "renewToken", "wg_key"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(text.contains("de-fra"), "{text}");
        assert_eq!(e.item().unwrap(), full_session().secrets());
    }

    #[test]
    fn roundtrip_through_store() {
        let e = env();
        full_session()
            .save(&e.paths, &e.store, &Session::default(), true)
            .unwrap();
        let (loaded, got) = e.load(SecretNeed::Required).unwrap();
        assert!(got);
        assert_eq!(loaded, full_session());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&e.paths.session_file()), 0o600);
        assert_eq!(mode(&e.paths.state), 0o700);
        assert!(!e.paths.state.join("session.json.tmp").exists());
    }

    #[test]
    fn save_tightens_existing_state_dir() {
        let e = env();
        std::fs::create_dir_all(&e.paths.state).unwrap();
        std::fs::set_permissions(&e.paths.state, std::fs::Permissions::from_mode(0o755)).unwrap();
        let changed = Session {
            last_target: Some("de".into()),
            ..Session::default()
        };
        changed
            .save(&e.paths, &e.store, &Session::default(), true)
            .unwrap();
        let mode = std::fs::metadata(&e.paths.state)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn v1_file_migrates_to_store() {
        let e = env();
        e.write_file(V1);
        let (s, got) = e.load(SecretNeed::Required).unwrap();
        assert!(got);
        assert_eq!(
            s.tokens,
            Some(Tokens {
                token: "file-tok".into(),
                renew_token: "file-renew".into(),
            })
        );
        assert_eq!(s.last_target.as_deref(), Some("de"));
        assert_eq!(e.item().unwrap(), s.secrets());
        let map = e.file_map();
        for key in V1_SECRET_KEYS {
            assert!(!map.contains_key(key), "{key} still in the file");
        }
        assert_eq!(map["last_target"], "de");
        assert_eq!(map["connected_at"], 7);
        assert_eq!(map["extra"], "keep-me");
        // a second load finds nothing left to migrate
        assert_eq!(e.load(SecretNeed::Required).unwrap().0, s);
    }

    #[test]
    fn migration_merges_with_existing_item() {
        let e = env();
        let existing = SessionSecrets {
            tokens: Some(tokens("old")),
            wg_key: None,
            service_credentials: Some(ServiceCredentials {
                username: "keyring-user".into(),
                password: "keyring-pw".into(),
            }),
        };
        e.store.set(&existing.to_json().unwrap()).unwrap();
        e.write_file(V1);
        let (s, _) = e.load(SecretNeed::Required).unwrap();
        // file values win, the rest comes from the item
        assert_eq!(s.tokens.as_ref().unwrap().token, "file-tok");
        assert_eq!(s.wg_key.as_ref().unwrap().private_key, "file-priv");
        assert_eq!(s.service_credentials, existing.service_credentials);
        assert_eq!(e.item().unwrap(), s.secrets());
    }

    #[test]
    fn migration_keeps_file_when_store_fails() {
        let e = env();
        e.write_file(V1);
        let failing = e.failing_store();
        let err = Session::load(&e.paths, &failing, SecretNeed::Required, false).unwrap_err();
        assert!(!format!("{err:#}").contains("file-tok"));
        assert_eq!(e.file_text(), V1);
        assert!(!e.paths.state.join("session.json.tmp").exists());
    }

    #[test]
    fn migration_of_empty_v1_keys_only_strips_them() {
        let e = env();
        e.write_file(
            r#"{"tokens":null,"wg_key":null,"service_credentials":null,"last_target":"de"}"#,
        );
        let (s, got) = e.load(SecretNeed::Required).unwrap();
        assert!(got);
        assert_eq!(s.secrets(), SessionSecrets::default());
        assert_eq!(e.item(), None);
        assert_eq!(e.file_map().len(), 1);
    }

    #[test]
    fn never_mode_update_keeps_v1_secrets() {
        let e = env();
        e.write_file(V1);
        update_public(&e.paths, |p| {
            p.connected_at = None;
            p.connected_name = None;
        })
        .unwrap();
        let map = e.file_map();
        assert_eq!(map["tokens"]["token"], "file-tok");
        assert_eq!(map["wg_key"]["private_key"], "file-priv");
        assert_eq!(map["extra"], "keep-me");
        assert_eq!(map["last_target"], "de");
        assert!(map["connected_at"].is_null() && map["connected_name"].is_null());
    }

    #[test]
    fn update_public_refuses_to_overwrite_a_corrupt_file() {
        let e = env();
        for bad in ["{not json", "[1,2]", "\"tokens\""] {
            e.write_file(bad);
            let err = update_public(&e.paths, |p| p.last_target = Some("x".into())).unwrap_err();
            assert!(err.to_string().contains("is corrupt"), "{err}");
            assert_eq!(e.file_text(), bad);
        }
    }

    #[test]
    fn update_public_without_change_writes_nothing() {
        let e = env();
        update_public(&e.paths, |_| {}).unwrap();
        assert!(!e.paths.session_file().exists());
    }

    #[test]
    fn optional_load_keeps_v1_secrets() {
        let e = env();
        e.write_file(V1);
        let (s, got) = e.load(SecretNeed::Optional).unwrap();
        assert!(got);
        assert_eq!(s.tokens.as_ref().unwrap().token, "file-tok");
        assert_eq!(e.file_text(), V1);
        assert_eq!(e.item(), None);

        // renewed tokens are not stored while the file still holds the v1 ones
        let changed = Session {
            tokens: Some(tokens("renewed")),
            last_target: Some("fr".into()),
            ..s.clone()
        };
        changed.save(&e.paths, &e.store, &s, true).unwrap();
        assert_eq!(e.item(), None);
        let map = e.file_map();
        assert_eq!(map["tokens"]["token"], "file-tok");
        assert_eq!(map["last_target"], "fr");
    }

    #[test]
    fn optional_failure_saves_nothing() {
        let e = env();
        e.write_file(V1);
        // reading a directory fails
        let broken = FileStore::new(e.paths.state.clone());
        let (s, got) = Session::load(&e.paths, &broken, SecretNeed::Optional, false).unwrap();
        assert!(!got);
        assert_eq!(s.secrets(), SessionSecrets::default());
        assert_eq!(s.last_target.as_deref(), Some("de"));

        s.save(&e.paths, &broken, &s, got).unwrap();
        let changed = Session {
            tokens: Some(tokens("x")),
            ..s.clone()
        };
        changed.save(&e.paths, &broken, &s, got).unwrap();
        assert_eq!(e.file_text(), V1);
    }

    #[test]
    fn required_failure_is_an_error() {
        let e = env();
        let broken = FileStore::new(e.paths.state.clone());
        std::fs::create_dir_all(&e.paths.state).unwrap();
        assert!(Session::load(&e.paths, &broken, SecretNeed::Required, false).is_err());
    }

    #[test]
    fn clearing_all_secrets_deletes_item() {
        let e = env();
        let full = full_session();
        full.save(&e.paths, &e.store, &Session::default(), true)
            .unwrap();
        assert!(e.item().is_some());
        let cleared = Session {
            tokens: None,
            wg_key: None,
            service_credentials: None,
            ..full.clone()
        };
        cleared.save(&e.paths, &e.store, &full, true).unwrap();
        assert_eq!(e.item(), None);
        assert!(e.store.get(false).unwrap().is_none());
    }

    #[test]
    fn partly_cleared_secrets_keep_the_rest() {
        let e = env();
        let full = full_session();
        full.save(&e.paths, &e.store, &Session::default(), true)
            .unwrap();
        let logged_out = Session {
            tokens: None,
            service_credentials: None,
            ..full.clone()
        };
        logged_out.save(&e.paths, &e.store, &full, true).unwrap();
        let item = e.item().unwrap();
        assert!(item.tokens.is_none() && item.wg_key.is_some());
    }

    #[test]
    fn secrets_saved_before_public_file() {
        let e = env();
        let public = r#"{"last_target":"de"}"#;
        e.write_file(public);
        let before = Session {
            last_target: Some("de".into()),
            ..Session::default()
        };
        let changed = Session {
            tokens: Some(tokens("t")),
            last_target: Some("fr".into()),
            ..before.clone()
        };
        let err = changed
            .save(&e.paths, &e.failing_store(), &before, true)
            .unwrap_err();
        assert!(!format!("{err:#}").contains("tokens"));
        assert_eq!(e.file_text(), public);
    }

    #[test]
    fn unchanged_session_writes_nothing() {
        let e = env();
        let s = full_session();
        s.save(&e.paths, &e.store, &s, true).unwrap();
        assert!(!e.paths.session_file().exists());
        assert_eq!(e.item(), None);
    }

    #[test]
    fn corrupt_item_error_has_hint_no_serde() {
        let e = env();
        e.store
            .set(r#"{"tokens":"sekrit-token","wg_key": nope"#)
            .unwrap();
        let err = e.load(SecretNeed::Required).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<SecretError>(),
            Some(SecretError::Corrupt(_))
        ));
        let text = format!("{err} {err:#} {err:?}");
        let hint = format!(
            "secret-tool clear application sharkctl state-dir {}",
            e.paths.state.display()
        );
        assert!(text.contains(&hint), "{text}");
        for leaked in ["sekrit", "line", "column", "expected", "nope"] {
            assert!(!text.contains(leaked), "{leaked} in {text}");
        }
        assert!(!e.load(SecretNeed::Optional).unwrap().1);
    }

    #[test]
    fn corrupt_session_error_names_file() {
        let e = env();
        e.write_file("{not json");
        let err = e.load(SecretNeed::Required).unwrap_err().to_string();
        assert!(
            err.contains(e.paths.session_file().to_str().unwrap()),
            "{err}"
        );
        assert!(err.contains("fix or delete it"), "{err}");
    }

    #[test]
    fn corrupt_session_error_does_not_quote_contents() {
        let e = env();
        e.write_file("{\n  \"tokens\": \"sekrit-token\"\n}");
        let err = e.load(SecretNeed::Required).unwrap_err().to_string();
        assert!(!err.contains("sekrit-token"), "{err}");
        assert!(err.contains(" is corrupt (line 2, column "), "{err}");
    }

    #[test]
    fn load_public_ignores_secrets() {
        let e = env();
        e.write_file(V1);
        let s = Session::load_public(&e.paths).unwrap();
        assert_eq!(s.secrets(), SessionSecrets::default());
        assert_eq!(s.connected_at, Some(7));
        assert_eq!(e.file_text(), V1);
    }

    #[test]
    fn skipped_secret_changes_warn() {
        let e = env();
        e.write_file(V1);
        let (s, _) = e.load(SecretNeed::Optional).unwrap();
        let changed = Session {
            tokens: Some(tokens("renewed")),
            ..s.clone()
        };
        let mut warned = Vec::new();
        changed
            .save_to(&e.paths, &e.store, &s, true, &mut warned)
            .unwrap();
        assert_eq!(
            String::from_utf8(warned).unwrap(),
            "not saving login changes until secrets are moved to the keyring - run sharkctl whoami\n"
        );
        assert_eq!(e.item(), None);
        assert_eq!(e.file_text(), V1);
    }

    #[test]
    fn saves_that_skip_nothing_do_not_warn() {
        let e = env();
        let mut warned = Vec::new();
        full_session()
            .save_to(&e.paths, &e.store, &Session::default(), true, &mut warned)
            .unwrap();
        assert!(warned.is_empty());
        e.write_file(V1);
        let (s, _) = e.load(SecretNeed::Optional).unwrap();
        s.save_to(&e.paths, &e.store, &s, true, &mut warned)
            .unwrap();
        assert!(warned.is_empty());
    }

    #[test]
    fn v1_secrets_pending_reports_the_keys() {
        let e = env();
        assert!(!Session::v1_secrets_pending(&e.paths).unwrap());
        e.write_file(V1);
        assert!(Session::v1_secrets_pending(&e.paths).unwrap());
        e.load(SecretNeed::Required).unwrap();
        assert!(!Session::v1_secrets_pending(&e.paths).unwrap());
    }
}
