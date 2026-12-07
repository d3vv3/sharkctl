use std::io::{self, Write};

use anyhow::{Context, bail};

use super::Ctx;
use crate::api::auth::LoginOutcome;

pub fn run(ctx: &mut Ctx, code: bool) -> anyhow::Result<()> {
    if code {
        bail!("code login is not implemented yet");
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
/// Any failure restores the tokens that were in place before, so a failed attempt
/// never replaces or deletes an existing session.
pub fn login_flow(
    ctx: &mut Ctx,
    email: &str,
    password: &str,
    ask_otp: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    let previous = ctx.api.tokens().cloned();
    let result = authenticate(ctx, email, password, ask_otp);
    if result.is_err() {
        ctx.api.set_tokens(previous);
    }
    result
}

fn authenticate(
    ctx: &mut Ctx,
    email: &str,
    password: &str,
    ask_otp: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    if let LoginOutcome::NeedsOtp(_) = ctx.api.login(email, password)? {
        let otp = ask_otp()?;
        ctx.api.activate(&otp)?;
    }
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
