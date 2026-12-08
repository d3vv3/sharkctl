use std::{
    io::{self, Write},
    time::Duration,
};

use anyhow::{Context, bail};

use super::Ctx;
use crate::{
    api::auth::{LoginCode, LoginOutcome, expiry_deadline, poll_until},
    backend::{Backend, nm::NmBackend},
    servers::Cluster,
};

const POLL_INTERVAL: Duration = Duration::from_secs(3);

pub fn run(ctx: &mut Ctx, code: bool) -> anyhow::Result<()> {
    if code {
        code_login_flow(ctx, POLL_INTERVAL, |c| {
            println!(
                "Enter this code in a logged-in Surfshark app or on my.surfshark.com: {}",
                c.code
            );
        })?;
        remember_home_country(ctx);
        println!("logged in");
        return Ok(());
    }
    let email = prompt_line("Email: ")?;
    if email.is_empty() {
        bail!("no email entered");
    }
    let password = rpassword::prompt_password("Password: ").context("cannot read password")?;
    login_flow(ctx, &email, &password, || prompt_line("2FA code: "))?;
    remember_home_country(ctx);
    println!("logged in as {email}");
    Ok(())
}

/// Password login, then 2FA if the server asks, then fetches the service credentials.
pub fn login_flow(
    ctx: &mut Ctx,
    email: &str,
    password: &str,
    ask_otp: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    restoring_tokens(ctx, |ctx| {
        if let LoginOutcome::NeedsOtp(_) = ctx.api.login(email, password)? {
            let otp = ask_otp()?;
            ctx.api.activate(&otp)?;
        }
        store_service_credentials(ctx)
    })
}

/// Code login: `announce` shows the code, then we wait for approval and fetch the
/// service credentials.
pub fn code_login_flow(
    ctx: &mut Ctx,
    interval: Duration,
    announce: impl FnOnce(&LoginCode),
) -> anyhow::Result<()> {
    restoring_tokens(ctx, |ctx| {
        let code = ctx.api.create_login_code()?;
        announce(&code);
        poll_until(&mut ctx.api, &code, interval, expiry_deadline(&code))?;
        store_service_credentials(ctx)
    })
}

/// Any failure restores the tokens that were in place before, so a failed attempt
/// never replaces or deletes an existing session.
fn restoring_tokens(
    ctx: &mut Ctx,
    attempt: impl FnOnce(&mut Ctx) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let previous = ctx.api.tokens().cloned();
    let result = attempt(ctx);
    if result.is_err() {
        ctx.api.set_tokens(previous);
    }
    result
}

fn store_service_credentials(ctx: &mut Ctx) -> anyhow::Result<()> {
    let me = ctx.api.me()?;
    ctx.session.service_credentials = me.service_credentials;
    Ok(())
}

/// Country code for a country name as `ip_info` reports it.
pub fn country_code_for(clusters: &[Cluster], name: &str) -> Option<String> {
    let name = name.trim();
    clusters
        .iter()
        .find(|c| c.country.eq_ignore_ascii_case(name) && !c.country_code.is_empty())
        .map(|c| c.country_code.clone())
}

/// Remembers the country we are in as the home country. Only meaningful while no mako
/// connection is up, since the VPN would report its own exit country. Best effort: any
/// failure is skipped so it can never fail a login.
fn remember_home_country(ctx: &mut Ctx) {
    if ctx.config.home_country.is_none() {
        let _ = try_remember_home_country(ctx);
    }
}

fn try_remember_home_country(ctx: &mut Ctx) -> anyhow::Result<()> {
    if NmBackend::new()?.active()?.is_some() {
        return Ok(());
    }
    let country = ctx.api.ip_info()?.country.context("no country reported")?;
    // not `load_clusters`: it prints warnings, and this step must stay silent
    let clusters = ctx.api.clusters()?;
    let code = country_code_for(&clusters, &country).context("unknown country")?;
    ctx.config.home_country = Some(code);
    ctx.config.save(&ctx.paths)
}

fn prompt_line(prompt: &str) -> anyhow::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .context("cannot read input")?;
    Ok(line.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cluster(country: &str, code: &str) -> Cluster {
        Cluster {
            country: country.into(),
            country_code: code.into(),
            ..Cluster::default()
        }
    }

    #[test]
    fn country_code_matches_name_ignoring_case() {
        let cs = [cluster("Germany", "DE"), cluster("United Kingdom", "GB")];
        assert_eq!(country_code_for(&cs, "germany").as_deref(), Some("DE"));
        assert_eq!(
            country_code_for(&cs, " United KINGDOM ").as_deref(),
            Some("GB")
        );
    }

    #[test]
    fn country_code_is_none_for_unknown_or_codeless() {
        let cs = [cluster("Germany", "DE"), cluster("Nowhere", "")];
        assert_eq!(country_code_for(&cs, "France"), None);
        assert_eq!(country_code_for(&cs, "Nowhere"), None);
        assert_eq!(country_code_for(&cs, ""), None);
    }
}
