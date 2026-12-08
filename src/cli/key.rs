use super::Ctx;
use crate::{
    backend::{Backend, nm::NmBackend},
    store::Session,
    wireguard::register_new_key,
};

pub fn show(ctx: &mut Ctx) -> anyhow::Result<()> {
    print!("{}", render_show(&ctx.session));
    Ok(())
}

/// Only the public half of the key is ever shown.
fn render_show(s: &Session) -> String {
    match &s.wg_key {
        None => "no wireguard key yet - it is created on the first wireguard connect\n".into(),
        Some(k) => format!(
            "public key: {}\nexpires: {}\n",
            k.public_key,
            k.expires_at.as_deref().unwrap_or("unknown")
        ),
    }
}

pub fn rotate(ctx: &mut Ctx) -> anyhow::Result<()> {
    // the session only changes once the new key is registered and validated
    let key = register_new_key(&mut ctx.api, &mut ctx.session)?;
    println!("new public key: {}", key.public_key);
    if wireguard_active() {
        println!("reconnect to use the new key");
    }
    Ok(())
}

/// NetworkManager problems are not worth reporting after a successful rotation.
fn wireguard_active() -> bool {
    NmBackend::new()
        .and_then(|nm| nm.active())
        .ok()
        .flatten()
        .is_some_and(|a| a.name.ends_with("-wg"))
}
