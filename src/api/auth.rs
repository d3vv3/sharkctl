use serde_json::{Value, json};

use super::{Api, ApiError};
use crate::store::Tokens;

#[derive(Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    LoggedIn(Tokens),
    /// 2FA is on: these tokens only authorise `activate`.
    NeedsOtp(Tokens),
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
}
