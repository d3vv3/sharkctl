use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::bail;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Api, ApiError};
use crate::store::Tokens;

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
    #[serde(default)]
    pub expires_at: String,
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

/// When the code stops working; 5 minutes from now if `expires_at` is not RFC 3339.
pub fn expiry_deadline(code: &LoginCode) -> Instant {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let left = parse_rfc3339(&code.expires_at).map_or(300, |t| (t - now).max(0));
    Instant::now() + Duration::from_secs(left as u64)
}

/// `YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)` to UNIX seconds; fractions are dropped.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    let num = |from: usize, to: usize| -> Option<i64> {
        let digits = s.get(from..to)?;
        digits
            .bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| digits.parse().ok())?
    };
    if [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
        .iter()
        .any(|&(i, c)| b[i] != c)
    {
        return None;
    }
    let (year, month, day) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (hour, min, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=month_days).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let mut rest = 19;
    if b[rest] == b'.' {
        rest += 1;
        let digits = b[rest..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest += digits;
    }
    let offset = match s.get(rest..)? {
        "Z" => 0,
        tz if tz.len() == 6 && tz.as_bytes()[3] == b':' => {
            let sign = match tz.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let (h, m) = (num(rest + 1, rest + 3)?, num(rest + 4, rest + 6)?);
            if h > 23 || m > 59 {
                return None;
            }
            sign * (h * 3600 + m * 60)
        }
        _ => return None,
    };
    // Days since 1970-01-01 (Howard Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec - offset)
}
