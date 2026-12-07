use super::Ctx;
use crate::{api::account::Me, store::Session};

pub fn run(ctx: &mut Ctx) -> anyhow::Result<()> {
    let me = ctx.api.me()?;
    print!("{}", render_whoami(&me, &ctx.session));
    Ok(())
}

pub fn render_whoami(me: &Me, s: &Session) -> String {
    let mut out = format!("email: {}\n", me.email.as_deref().unwrap_or("unknown"));
    if let Some(exp) = me.subscription_expiry() {
        out += &format!("subscription expires: {exp}\n");
    }
    let creds = if s.service_credentials.is_some() {
        "yes"
    } else {
        "no"
    };
    out += &format!("service credentials: {creds}\n");
    out += &match &s.wg_key {
        None => "wireguard key: none\n".to_string(),
        Some(k) => match &k.expires_at {
            Some(e) => format!("wireguard key expires: {e}\n"),
            None => "wireguard key expires: unknown\n".to_string(),
        },
    };
    out
}
