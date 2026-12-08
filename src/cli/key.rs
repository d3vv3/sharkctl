use super::Ctx;
use crate::{
    backend::{Backend, nm::NmBackend},
    store::{Paths, Session},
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
    if has_fetched_wireguard_configs(&ctx.paths) {
        println!(
            "wireguard configs from sharkctl fetch use the old key - run sharkctl fetch again"
        );
    }
    if wireguard_active() {
        println!("reconnect to use the new key");
    }
    Ok(())
}

fn has_fetched_wireguard_configs(paths: &Paths) -> bool {
    std::fs::read_dir(paths.configs_dir().join("wireguard")).is_ok_and(|mut entries| {
        entries.any(|e| e.is_ok_and(|e| e.path().extension().is_some_and(|x| x == "conf")))
    })
}

/// NetworkManager problems are not worth reporting after a successful rotation.
fn wireguard_active() -> bool {
    NmBackend::new()
        .and_then(|nm| nm.active())
        .ok()
        .flatten()
        .is_some_and(|a| a.name.ends_with("-wg"))
}
