use crate::{
    backend::{Backend, nm::NmBackend},
    store::{Paths, update_public},
};

/// Never opens the secret store: only the public file changes.
pub fn run() -> anyhow::Result<()> {
    let paths = Paths::discover()?;
    let was_active = disconnect_with(&paths, &NmBackend::new()?)?;
    println!(
        "{}",
        if was_active {
            "disconnected"
        } else {
            "not connected"
        }
    );
    Ok(())
}

/// Returns whether a connection was active.
pub fn disconnect_with(paths: &Paths, backend: &dyn Backend) -> anyhow::Result<bool> {
    let was_active = backend.disconnect()?;
    update_public(paths, |p| {
        p.connected_at = None;
        p.connected_name = None;
    })?;
    Ok(was_active)
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, bail};

    use super::*;
    use crate::backend::{ActiveInfo, Profile};

    struct Fake(Result<bool, &'static str>);

    impl Backend for Fake {
        fn connect(&self, _: &Profile) -> Result<()> {
            Ok(())
        }
        fn disconnect(&self) -> Result<bool> {
            match self.0 {
                Ok(b) => Ok(b),
                Err(e) => bail!(e),
            }
        }
        fn active(&self) -> Result<Option<ActiveInfo>> {
            Ok(None)
        }
    }

    const FILE: &str = r#"{"tokens":{"token":"t","renewToken":"r"},"last_target":"de","connected_at":5,"connected_name":"sharkctl-de-fra-wg"}"#;

    fn paths() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        std::fs::create_dir_all(&paths.state).unwrap();
        std::fs::write(paths.session_file(), FILE).unwrap();
        (dir, paths)
    }

    fn file(paths: &Paths) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(paths.session_file()).unwrap()).unwrap()
    }

    #[test]
    fn disconnect_clears_connection_state_but_keeps_the_rest() {
        let (_dir, paths) = paths();
        assert!(disconnect_with(&paths, &Fake(Ok(true))).unwrap());
        let v = file(&paths);
        assert!(v["connected_at"].is_null() && v["connected_name"].is_null());
        assert_eq!(v["last_target"], "de");
        // v1 secrets are left for a command that may use the keyring
        assert_eq!(v["tokens"]["token"], "t");
    }

    #[test]
    fn disconnect_reports_when_nothing_was_active() {
        let (_dir, paths) = paths();
        assert!(!disconnect_with(&paths, &Fake(Ok(false))).unwrap());
        assert!(file(&paths)["connected_at"].is_null());
    }

    #[test]
    fn disconnect_error_keeps_state() {
        let (_dir, paths) = paths();
        assert!(disconnect_with(&paths, &Fake(Err("boom"))).is_err());
        assert_eq!(std::fs::read_to_string(paths.session_file()).unwrap(), FILE);
    }

    #[test]
    fn disconnect_without_a_session_file_creates_none() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        disconnect_with(&paths, &Fake(Ok(false))).unwrap();
        assert!(!paths.session_file().exists());
    }
}
