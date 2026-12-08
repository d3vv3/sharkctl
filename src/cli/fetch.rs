use std::{
    collections::HashSet,
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    time::SystemTime,
};

use anyhow::{Context, Result, bail};

use super::{Ctx, FetchProtocol};
use crate::{
    openvpn,
    protocol::Protocol,
    servers::{load_clusters, short_name, supports},
    store::write_atomic,
    wireguard::{ensure_key, profile, render_conf},
};

pub fn run(ctx: &mut Ctx, protocol: FetchProtocol, force: bool) -> Result<()> {
    let logged_in = ctx.session.tokens.is_some();
    let want_wg = protocol != FetchProtocol::Openvpn && logged_in;
    if protocol == FetchProtocol::Wireguard && !logged_in {
        bail!("not logged in - run mako login");
    }
    let want_ovpn = protocol != FetchProtocol::Wireguard;

    let clusters = load_clusters(&mut ctx.api, &ctx.paths, force)?;
    let root = ctx.paths.configs_dir();

    let mut wg_count = 0;
    if want_wg {
        let key = ensure_key(&mut ctx.api, &mut ctx.session, SystemTime::now())?;
        let files = clusters
            .iter()
            .filter(|c| supports(c, Protocol::WireGuard))
            .map(|c| {
                let conf = render_conf(&profile(c, &key, &ctx.config, ctx.config.cleanweb));
                (format!("{}.conf", short_name(c)), conf)
            })
            .collect();
        wg_count = write_set(&root.join("wireguard"), "conf", 0o600, files)?;
    }

    let mut ovpn_count = 0;
    if want_ovpn {
        let (ca, ta) = if force {
            openvpn::download_files(&ctx.paths, openvpn::ZIP_URL)?
        } else {
            openvpn::ensure_files(&ctx.paths, openvpn::ZIP_URL)?
        };
        let read = |p: &Path| {
            fs::read_to_string(p).with_context(|| format!("cannot read {}", p.display()))
        };
        let (ca, ta) = (read(&ca)?, read(&ta)?);
        let files = clusters
            .iter()
            .flat_map(|c| {
                [(false, "udp"), (true, "tcp")].map(|(tcp, suffix)| {
                    let name = format!("{}_{suffix}.ovpn", short_name(c));
                    (name, openvpn::render_ovpn(c, tcp, &ca, &ta))
                })
            })
            .collect();
        ovpn_count = write_set(&root.join("openvpn"), "ovpn", 0o644, files)?;
    }

    if protocol == FetchProtocol::All && !logged_in {
        eprintln!("skipped wireguard configs - not logged in (run mako login)");
    }
    println!(
        "wrote {wg_count} wireguard and {ovpn_count} openvpn configs to {}",
        root.display()
    );
    Ok(())
}

fn private_dir(dir: &Path) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .and_then(|()| fs::set_permissions(dir, fs::Permissions::from_mode(0o700)))
        .with_context(|| format!("cannot create {}", dir.display()))
}

/// Writes `files` into `dir`, then removes the other `*.<ext>` files there. Returns the count.
fn write_set(dir: &Path, ext: &str, mode: u32, files: Vec<(String, String)>) -> Result<usize> {
    if let Some(parent) = dir.parent() {
        private_dir(parent)?;
    }
    private_dir(dir)?;
    let mut names = HashSet::new();
    for (name, text) in &files {
        write_atomic(&dir.join(name), text.as_bytes(), mode)?;
        names.insert(name.as_str());
    }
    let entries = fs::read_dir(dir).with_context(|| format!("cannot read {}", dir.display()))?;
    for entry in entries {
        let path = entry?.path();
        let stale = path.extension().is_some_and(|e| e == ext)
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| !names.contains(n));
        if stale && path.is_file() {
            fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
        }
    }
    Ok(names.len())
}
