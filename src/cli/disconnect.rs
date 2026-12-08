use super::Ctx;
use crate::backend::{Backend, nm::NmBackend};

pub fn run(ctx: &mut Ctx) -> anyhow::Result<()> {
    let was_active = disconnect_with(ctx, &NmBackend::new()?)?;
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
pub fn disconnect_with(ctx: &mut Ctx, backend: &dyn Backend) -> anyhow::Result<bool> {
    let was_active = backend.disconnect()?;
    ctx.session.connected_at = None;
    ctx.session.connected_name = None;
    Ok(was_active)
}

#[cfg(test)]
mod tests {
    use anyhow::{Result, bail};
    use mockito::Server;

    use super::*;
    use crate::{
        api::Api,
        backend::{ActiveInfo, Profile},
        store::{Config, Paths, Session},
    };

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

    fn ctx() -> (tempfile::TempDir, Ctx) {
        let dir = tempfile::tempdir().unwrap();
        let server = Server::new();
        let ctx = Ctx {
            paths: Paths::under(dir.path()),
            config: Config::default(),
            session: Session {
                last_target: Some("de".into()),
                connected_at: Some(5),
                connected_name: Some("mako-de-fra-wg".into()),
                ..Session::default()
            },
            api: Api::new(&server.url(), None).unwrap(),
        };
        (dir, ctx)
    }

    #[test]
    fn disconnect_clears_connection_state_but_keeps_last_target() {
        let (_dir, mut ctx) = ctx();
        assert!(disconnect_with(&mut ctx, &Fake(Ok(true))).unwrap());
        assert_eq!(ctx.session.connected_at, None);
        assert_eq!(ctx.session.connected_name, None);
        assert_eq!(ctx.session.last_target.as_deref(), Some("de"));
    }

    #[test]
    fn disconnect_reports_when_nothing_was_active() {
        let (_dir, mut ctx) = ctx();
        assert!(!disconnect_with(&mut ctx, &Fake(Ok(false))).unwrap());
        assert_eq!(ctx.session.connected_at, None);
    }

    #[test]
    fn disconnect_error_keeps_state() {
        let (_dir, mut ctx) = ctx();
        assert!(disconnect_with(&mut ctx, &Fake(Err("boom"))).is_err());
        assert_eq!(ctx.session.connected_at, Some(5));
    }
}
