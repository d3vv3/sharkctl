use std::{
    io::{self, Write},
    time::Duration,
};

use anyhow::{Context, bail};

use super::Ctx;
use crate::{
    api::auth::{LoginCode, LoginOutcome, expiry_deadline, poll_until},
    backend::{Backend, nm::NmBackend},
    servers::{Cluster, IpInfo},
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

/// The reported country code, upper-cased, unless the connection is already secured; only without one is the country name looked up
/// in the clusters, which are fetched on demand.
fn home_country_code(
    info: &IpInfo,
    clusters: impl FnOnce() -> anyhow::Result<Vec<Cluster>>,
) -> anyhow::Result<String> {
    // another VPN reports its exit country, not ours
    anyhow::ensure!(info.secured != Some(true), "a VPN is already active");
    if let Some(code) = info.country_code.as_deref().map(str::trim)
        && !code.is_empty()
    {
        return Ok(code.to_ascii_uppercase());
    }
    let name = info.country.as_deref().context("no country reported")?;
    country_code_for(&clusters()?, name).context("unknown country")
}

/// Remembers the country we are in as the home country. Only meaningful while no sharkctl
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
    let info = ctx.api.ip_info()?;
    // not `load_clusters`: it prints warnings, and this step must stay silent
    let code = home_country_code(&info, || Ok(ctx.api.clusters()?))?;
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

    fn info(code: Option<&str>, country: Option<&str>) -> IpInfo {
        IpInfo {
            ip: "203.0.113.7".into(),
            isp: None,
            country_code: code.map(Into::into),
            country: country.map(Into::into),
            city: None,
            secured: None,
        }
    }

    #[test]
    fn home_country_uses_reported_code_without_clusters() {
        let got = home_country_code(&info(Some("es"), Some("Spain")), || {
            panic!("fetched clusters")
        });
        assert_eq!(got.unwrap(), "ES");
    }

    #[test]
    fn home_country_is_not_taken_from_a_secured_connection() {
        let secured = IpInfo {
            secured: Some(true),
            ..info(Some("de"), Some("Germany"))
        };
        let got = home_country_code(&secured, || panic!("fetched clusters"));
        assert!(got.is_err());
    }

    #[test]
    fn home_country_falls_back_to_name_lookup() {
        let clusters = || Ok(vec![cluster("Spain", "ES")]);
        for code in [None, Some(""), Some(" ")] {
            let got = home_country_code(&info(code, Some("spain")), clusters);
            assert_eq!(got.unwrap(), "ES", "{code:?}");
        }
    }

    #[test]
    fn home_country_errors_when_nothing_identifies_it() {
        assert!(home_country_code(&info(None, None), || Ok(vec![])).is_err());
        assert!(home_country_code(&info(None, Some("Spain")), || Ok(vec![])).is_err());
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
