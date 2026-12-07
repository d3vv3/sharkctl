use std::{
    io::{self, Write},
    time::Duration,
};

use anyhow::{Context, bail};

use super::Ctx;
use crate::api::auth::{LoginCode, LoginOutcome, expiry_deadline, poll_until};

const POLL_INTERVAL: Duration = Duration::from_secs(3);

pub fn run(ctx: &mut Ctx, code: bool) -> anyhow::Result<()> {
    if code {
        code_login_flow(ctx, POLL_INTERVAL, |c| {
            println!(
                "Enter this code in a logged-in Surfshark app or on my.surfshark.com: {}",
                c.code
            );
        })?;
        println!("logged in");
        return Ok(());
    }
    let email = prompt_line("Email: ")?;
    if email.is_empty() {
        bail!("no email entered");
    }
    let password = rpassword::prompt_password("Password: ").context("cannot read password")?;
    login_flow(ctx, &email, &password, || prompt_line("2FA code: "))?;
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

fn prompt_line(prompt: &str) -> anyhow::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .context("cannot read input")?;
    Ok(line.trim().to_string())
}
