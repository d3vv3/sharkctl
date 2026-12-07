use super::Ctx;
use crate::store::Session;

pub fn run(ctx: &mut Ctx) -> anyhow::Result<()> {
    if ctx.api.tokens().is_some() {
        // best effort: the local session is wiped either way
        let _ = ctx.api.logout();
    }
    wipe_login(&mut ctx.session);
    ctx.api.set_tokens(None);
    println!("logged out");
    Ok(())
}

/// Keeps `wg_key`: there is one key per machine.
pub fn wipe_login(s: &mut Session) {
    s.tokens = None;
    s.service_credentials = None;
}
