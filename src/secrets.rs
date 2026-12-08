//! Where session secrets live: the Secret Service keyring (a file store exists in debug builds
//! for tests).

use std::collections::HashMap;
#[cfg(debug_assertions)]
use std::{fmt, fs, io, path::PathBuf};

use anyhow::Result;
#[cfg(debug_assertions)]
use anyhow::anyhow;
use secret_service::{
    EncryptionType, Error as SsError,
    blocking::{Collection, Item, SecretService},
};
use zbus::DBusError;

use crate::store::Paths;
#[cfg(debug_assertions)]
use crate::store::{REDACTED, write_atomic};

const APPLICATION: &str = "sharkctl";
const LABEL: &str = "sharkctl session secrets";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error(
        "cannot use the system keyring ({0}) - unlock it, e.g. by logging in to the desktop, and retry"
    )]
    Unavailable(String),
    #[error(
        "the sharkctl keyring item is corrupt - remove it with: secret-tool clear application sharkctl state-dir {0}"
    )]
    Corrupt(String),
}

pub trait SecretStore {
    /// `unlock = false` never prompts: a locked keyring is an error.
    fn get(&self, unlock: bool) -> Result<Option<String>>;
    fn set(&self, secret: &str) -> Result<()>;
    /// Deleting a missing item is Ok.
    fn delete(&self) -> Result<()>;
}

/// Whether a prompt could be shown; `secret-service` waits for prompts without a timeout, so
/// without a display (e.g. over SSH) sharkctl must not ask.
pub fn may_prompt(wayland: Option<&str>, display: Option<&str>) -> bool {
    [wayland, display]
        .iter()
        .any(|v| v.is_some_and(|v| !v.is_empty()))
}

/// The `state-dir` attribute: the absolute state dir, which need not exist yet.
fn state_dir_attribute(paths: &Paths) -> Result<String> {
    let dir = std::path::absolute(&paths.state)?;
    Ok(dir.to_string_lossy().into_owned())
}

impl SecretError {
    /// For a secret that is not valid JSON; the hint names this state dir's item.
    pub fn corrupt(paths: &Paths) -> SecretError {
        let dir = state_dir_attribute(paths)
            .unwrap_or_else(|_| paths.state.to_string_lossy().into_owned());
        SecretError::Corrupt(dir)
    }
}

/// One keyring item per state dir. Connects on every call, never in `new`.
#[derive(Debug)]
pub struct KeyringStore {
    state_dir: String,
}

impl KeyringStore {
    pub fn new(paths: &Paths) -> Result<KeyringStore> {
        Ok(KeyringStore {
            state_dir: state_dir_attribute(paths)?,
        })
    }

    fn attributes(&self) -> HashMap<&str, &str> {
        HashMap::from([("application", APPLICATION), ("state-dir", &self.state_dir)])
    }

    /// Runs `f` on the default collection (never "any": that may be the non-persistent session
    /// one). A locked collection is an error unless `unlock` is set and a prompt can be shown.
    fn with_collection<T>(
        &self,
        unlock: bool,
        f: impl FnOnce(&Collection<'_>) -> Result<T, SsError>,
    ) -> Result<T> {
        let run = || {
            let service = SecretService::connect(EncryptionType::Dh)?;
            let collection = service.get_default_collection()?;
            if collection.is_locked()? {
                let wayland = std::env::var("WAYLAND_DISPLAY").ok();
                let display = std::env::var("DISPLAY").ok();
                if !unlock || !may_prompt(wayland.as_deref(), display.as_deref()) {
                    return Err(SsError::Locked);
                }
                collection.unlock()?;
            }
            f(&collection)
        };
        run().map_err(keyring_error)
    }
}

impl SecretStore for KeyringStore {
    fn get(&self, unlock: bool) -> Result<Option<String>> {
        let found = self.with_collection(unlock, |c| {
            let mut items = c.search_items(self.attributes())?;
            let mut newest: Option<(u64, Item<'_>)> = None;
            for item in items.drain(..) {
                let modified = item.get_modified()?;
                if newest.as_ref().is_none_or(|(m, _)| modified > *m) {
                    newest = Some((modified, item));
                }
            }
            newest.map(|(_, item)| item.get_secret()).transpose()
        })?;
        found
            .map(|bytes| {
                String::from_utf8(bytes)
                    .map_err(|_| SecretError::Corrupt(self.state_dir.clone()).into())
            })
            .transpose()
    }

    fn set(&self, secret: &str) -> Result<()> {
        let stored = self.with_collection(true, |c| {
            let created = c.create_item(
                LABEL,
                self.attributes(),
                secret.as_bytes(),
                true,
                "text/plain",
            )?;
            // replace should leave one item; keep the one we wrote and drop any others
            let mut kept = false;
            for item in c.search_items(self.attributes())? {
                if item.item_path == created.item_path {
                    kept = true;
                } else {
                    // the write succeeded, a leftover duplicate is not worth failing for
                    let _ = item.delete();
                }
            }
            Ok(kept)
        })?;
        if stored {
            Ok(())
        } else {
            Err(SecretError::Unavailable("secret not stored".into()).into())
        }
    }

    fn delete(&self) -> Result<()> {
        self.with_collection(true, |c| {
            c.search_items(self.attributes())?
                .iter()
                .try_for_each(|item| item.delete())
        })
    }
}

/// Only fixed text and D-Bus error names: the source's message could contain values.
fn keyring_error(e: SsError) -> anyhow::Error {
    let named = |what: &str, name: Option<String>| match name {
        Some(name) => format!("{what} {name}"),
        None => what.to_string(),
    };
    let reason = match &e {
        SsError::Locked => "locked".to_string(),
        SsError::Unavailable => "no secret service".to_string(),
        SsError::Prompt => "prompt dismissed".to_string(),
        SsError::PromptDisconnected => "prompt disconnected".to_string(),
        SsError::NoResult => "no default collection".to_string(),
        SsError::Crypto(_) => "crypto error".to_string(),
        SsError::ZbusFdo(e) => named("dbus error", Some(e.name().to_string())),
        SsError::Zbus(zbus::Error::MethodError(name, ..)) => {
            named("dbus error", Some(name.to_string()))
        }
        SsError::Zbus(zbus::Error::FDO(e)) => named("dbus error", Some(e.name().to_string())),
        SsError::Zbus(_) => "dbus error".to_string(),
        _ => "unknown error".to_string(),
    };
    SecretError::Unavailable(reason).into()
}

/// Test-only store: the secret is the file's content, mode 0600.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub struct FileStore {
    path: PathBuf,
}

#[cfg(debug_assertions)]
impl FileStore {
    pub fn new(path: PathBuf) -> FileStore {
        FileStore { path }
    }
}

#[cfg(debug_assertions)]
impl fmt::Debug for FileStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileStore")
            .field("secret", &REDACTED)
            .finish()
    }
}

#[cfg(debug_assertions)]
impl SecretStore for FileStore {
    fn get(&self, _unlock: bool) -> Result<Option<String>> {
        match fs::read_to_string(&self.path) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow!("cannot read {}: {e}", self.path.display())),
        }
    }

    fn set(&self, secret: &str) -> Result<()> {
        write_atomic(&self.path, secret.as_bytes(), 0o600)
    }

    fn delete(&self) -> Result<()> {
        match fs::remove_file(&self.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                Err(anyhow!("cannot remove {}: {e}", self.path.display()))
            }
            _ => Ok(()),
        }
    }
}

/// `secrets_file` is the caller's `SHARKCTL_SECRETS_FILE`; it is honoured in debug builds only.
pub fn open_store(paths: &Paths, secrets_file: Option<&str>) -> Result<Box<dyn SecretStore>> {
    #[cfg(debug_assertions)]
    if let Some(file) = secrets_file.filter(|f| !f.is_empty()) {
        return Ok(Box::new(FileStore::new(file.into())));
    }
    #[cfg(not(debug_assertions))]
    let _ = secrets_file;
    Ok(Box::new(KeyringStore::new(paths)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Paths;
    #[cfg(debug_assertions)]
    use std::os::unix::fs::PermissionsExt;

    #[test]
    #[cfg(debug_assertions)]
    fn file_store_roundtrip_0600_and_delete_missing_ok() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secrets");
        let store = FileStore::new(file.clone());
        assert_eq!(store.get(false).unwrap(), None);
        store.delete().unwrap();
        store.set("one").unwrap();
        store.set("two").unwrap();
        assert_eq!(store.get(true).unwrap().as_deref(), Some("two"));
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        store.delete().unwrap();
        assert_eq!(store.get(false).unwrap(), None);
        assert!(!format!("{store:?}").contains("two"));
    }

    #[test]
    #[cfg(debug_assertions)]
    fn open_store_uses_file_only_when_given() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let file = dir.path().join("secrets");
        let store = open_store(&paths, Some(file.to_str().unwrap())).unwrap();
        store.set("x").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "x");
        // None and empty select the keyring; building it must not touch D-Bus
        open_store(&paths, None).unwrap();
        open_store(&paths, Some("")).unwrap();
    }

    #[test]
    fn unavailable_text_never_contains_source_message() {
        use secret_service::Error as E;
        let errors = [
            E::Zbus(zbus::Error::Failure("SECRET123".into())),
            E::ZbusFdo(zbus::fdo::Error::Failed("SECRET123".into())),
            E::ZbusFdo(zbus::fdo::Error::ServiceUnknown("SECRET123".into())),
            E::Zbus(zbus::Error::Address("SECRET123".into())),
            E::Crypto("SECRET123"),
            E::Locked,
            E::NoResult,
            E::Prompt,
            E::PromptDisconnected,
            E::Unavailable,
        ];
        for e in errors {
            let err = keyring_error(e);
            let text = format!("{err} {err:#} {err:?}");
            assert!(!text.contains("SECRET123"), "{text}");
            assert!(
                text.starts_with("cannot use the system keyring ("),
                "{text}"
            );
            assert!(matches!(
                err.downcast_ref::<SecretError>(),
                Some(SecretError::Unavailable(_))
            ));
        }
        assert!(
            keyring_error(secret_service::Error::Locked)
                .to_string()
                .contains("(locked)")
        );
        assert!(
            keyring_error(secret_service::Error::ZbusFdo(
                zbus::fdo::Error::ServiceUnknown("x".into())
            ))
            .to_string()
            .contains("org.freedesktop.DBus.Error.ServiceUnknown")
        );
        assert_eq!(
            SecretError::Corrupt("/s/state".into()).to_string(),
            "the sharkctl keyring item is corrupt - remove it with: secret-tool clear application sharkctl state-dir /s/state"
        );
    }

    #[test]
    fn may_prompt_table() {
        assert!(may_prompt(Some("wayland-1"), None));
        assert!(may_prompt(None, Some(":0")));
        assert!(may_prompt(Some("wayland-1"), Some(":0")));
        assert!(!may_prompt(None, None));
        assert!(!may_prompt(Some(""), None));
        assert!(!may_prompt(Some(""), Some("")));
    }

    /// Deletes the item even when an assertion fails.
    struct Cleanup<'a>(&'a KeyringStore);
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            let _ = self.0.delete();
        }
    }

    /// How many keyring items match the store's attributes.
    fn matching_items(store: &KeyringStore) -> usize {
        let service = SecretService::connect(EncryptionType::Dh).unwrap();
        let collection = service.get_default_collection().unwrap();
        collection.search_items(store.attributes()).unwrap().len()
    }

    #[test]
    #[ignore = "uses the real system keyring; run by hand"]
    fn keyring_roundtrip_real() {
        let dir = tempfile::tempdir().unwrap();
        let store = KeyringStore::new(&Paths::under(dir.path())).unwrap();
        let _cleanup = Cleanup(&store);
        assert_eq!(store.get(true).unwrap(), None);
        store.set("first").unwrap();
        assert_eq!(store.get(true).unwrap().as_deref(), Some("first"));
        store.set("second").unwrap();
        assert_eq!(matching_items(&store), 1);
        assert_eq!(store.get(false).unwrap().as_deref(), Some("second"));
        store.delete().unwrap();
        assert_eq!(store.get(true).unwrap(), None);
        store.delete().unwrap();
    }
}
