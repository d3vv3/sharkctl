use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::bail;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use super::{Api, ApiError};
use crate::{store::Tokens, time::parse_rfc3339};

#[derive(Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    LoggedIn(Tokens),
    /// 2FA is on: these tokens only authorise `activate`.
    NeedsOtp(Tokens),
}

/// Answer of `authorization/create`: show `code`, poll with `hash`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginCode {
    pub code: String,
    pub hash: String,
    /// Seconds until the code expires; what the API sends.
    #[serde(default, deserialize_with = "seconds")]
    pub expires_after: Option<u64>,
    pub expires_at: Option<String>,
}

/// A non-negative number or numeric string, fractions cut off; anything else is `None`.
fn seconds<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    let n = match Option::<Value>::deserialize(d)? {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    Ok(n.filter(|n| n.is_finite() && *n >= 0.0).map(|n| n as u64))
}

impl Api {
    pub fn login(&mut self, email: &str, password: &str) -> Result<LoginOutcome, ApiError> {
        let body = json!({"username": email, "password": password});
        let (status, text) = self.post_raw("/v1/auth/login", &body, None)?;
        match status {
            200 | 423 => {
                let tokens: Tokens =
                    serde_json::from_str(&text).map_err(|e| ApiError::Decode(e.to_string()))?;
                self.set_tokens(Some(tokens.clone()));
                Ok(if status == 200 {
                    LoginOutcome::LoggedIn(tokens)
                } else {
                    LoginOutcome::NeedsOtp(tokens)
                })
            }
            401 => Err(ApiError::Http {
                status,
                body: "wrong email or password".into(),
            }),
            _ => Err(ApiError::Http { status, body: text }),
        }
    }

    /// Completes a 2FA login with the tokens from the 423 answer.
    pub fn activate(&mut self, otp: &str) -> Result<(), ApiError> {
        let token = self.tokens().ok_or(ApiError::NotLoggedIn)?.token.clone();
        let (status, body) =
            self.post_raw("/v1/auth/activate", &json!({"otp": otp}), Some(&token))?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(ApiError::Http { status, body })
        }
    }

    /// Leaves the local tokens alone; the caller wipes them.
    pub fn logout(&mut self) -> Result<(), ApiError> {
        self.post::<_, Value>("/v1/auth/logout", &json!({}), true)
            .map(|_| ())
    }

    pub fn create_login_code(&mut self) -> Result<LoginCode, ApiError> {
        self.post("/v1/account/authorization/create", &json!({}), false)
    }

    /// `None` while nobody has approved the code yet.
    pub fn poll_login_code(&mut self, hash: &str) -> Result<Option<Tokens>, ApiError> {
        let (status, text) = self.post_raw("/v1/auth/remote", &json!({"hash": hash}), None)?;
        match status {
            200 => {
                let tokens: Tokens =
                    serde_json::from_str(&text).map_err(|e| ApiError::Decode(e.to_string()))?;
                self.set_tokens(Some(tokens.clone()));
                Ok(Some(tokens))
            }
            404 => Ok(None),
            _ => Err(ApiError::Http { status, body: text }),
        }
    }
}

/// Polls until the code is approved; fails once `deadline` has passed.
pub fn poll_until(
    api: &mut Api,
    code: &LoginCode,
    interval: Duration,
    deadline: Instant,
) -> anyhow::Result<Tokens> {
    loop {
        if let Some(tokens) = api.poll_login_code(&code.hash)? {
            return Ok(tokens);
        }
        let now = Instant::now();
        if now >= deadline {
            bail!("login code expired - run mako login --code again");
        }
        std::thread::sleep(interval.min(deadline - now));
    }
}

/// When the code stops working: `expires_after` seconds from now, else `expires_at`
/// (RFC 3339), else 5 minutes.
pub fn expiry_deadline(code: &LoginCode) -> Instant {
    let left = code.expires_after.unwrap_or_else(|| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        code.expires_at
            .as_deref()
            .and_then(parse_rfc3339)
            .map_or(300, |t| (t - now).max(0) as u64)
    });
    Instant::now()
        .checked_add(Duration::from_secs(left))
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(300))
}
