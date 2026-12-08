pub mod account;
pub mod auth;
pub mod servers;

use std::time::Duration;

use reqwest::{
    Method,
    blocking::Client,
    header::{AUTHORIZATION, HeaderMap, HeaderValue, USER_AGENT},
};
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::store::{Session, Tokens};

/// Fields of the wrong type become `None` instead of failing the parse.
fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Ok(Option::<Value>::deserialize(d)?.and_then(|v| serde_json::from_value(v).ok()))
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("not logged in - run sharkctl login")]
    NotLoggedIn,
    #[error("session expired - run sharkctl login")]
    SessionExpired,
    #[error("server returned HTTP {status}: {}", one_line(body))]
    Http { status: u16, body: String },
    #[error("network error")]
    Network(#[from] reqwest::Error),
    #[error("{0}")]
    Decode(String),
}

impl ApiError {
    /// Serde's own message can quote the value it choked on, and that may be a token.
    fn decode(e: &serde_json::Error) -> ApiError {
        ApiError::Decode(format!(
            "unexpected response from Surfshark (line {}, column {})",
            e.line(),
            e.column()
        ))
    }
}

/// Whitespace collapsed and truncated so an error stays on one line.
fn one_line(body: &str) -> String {
    let collapsed = body.split_whitespace().collect::<Vec<_>>().join(" ");
    match collapsed.char_indices().nth(200) {
        Some((i, _)) => format!("{}...", &collapsed[..i]),
        None => collapsed,
    }
}

pub struct Api {
    client: Client,
    base_url: String,
    tokens: Option<Tokens>,
}

impl Api {
    pub fn new(base_url: &str, tokens: Option<Tokens>) -> Result<Api, ApiError> {
        let mut headers = HeaderMap::new();
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("SurfsharkLinux/3.14.0 device/desktop"),
        );
        headers.insert("x-device-type", HeaderValue::from_static("desktop"));
        headers.insert("x-device-platform", HeaderValue::from_static("linux"));
        headers.insert("x-device-version", HeaderValue::from_static("3.14.0"));
        let client = Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Api {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            tokens,
        })
    }

    pub fn tokens(&self) -> Option<&Tokens> {
        self.tokens.as_ref()
    }

    pub fn set_tokens(&mut self, t: Option<Tokens>) {
        self.tokens = t;
    }

    pub fn get<T: DeserializeOwned>(&mut self, path: &str, auth: bool) -> Result<T, ApiError> {
        self.request(Method::GET, path, None, auth)
    }

    pub fn post<B: Serialize, T: DeserializeOwned>(
        &mut self,
        path: &str,
        body: &B,
        auth: bool,
    ) -> Result<T, ApiError> {
        self.request(Method::POST, path, Some(to_json(body)?), auth)
    }

    /// No renew and no status check: the caller interprets the status itself.
    pub fn post_raw(
        &mut self,
        path: &str,
        body: &impl Serialize,
        bearer: Option<&str>,
    ) -> Result<(u16, String), ApiError> {
        self.send(Method::POST, path, Some(&to_json(body)?), bearer)
    }

    fn request<T: DeserializeOwned>(
        &mut self,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
        auth: bool,
    ) -> Result<T, ApiError> {
        let (status, text) = if auth {
            let token = self
                .tokens
                .as_ref()
                .ok_or(ApiError::NotLoggedIn)?
                .token
                .clone();
            let first = self.send(method.clone(), path, body.as_ref(), Some(&token))?;
            if first.0 == 401 {
                self.renew()?;
                let token = self.tokens.as_ref().map(|t| t.token.clone());
                self.send(method, path, body.as_ref(), token.as_deref())?
            } else {
                first
            }
        } else {
            self.send(method, path, body.as_ref(), None)?
        };
        if !(200..300).contains(&status) {
            return Err(ApiError::Http { status, body: text });
        }
        let text = if text.trim().is_empty() {
            "null"
        } else {
            &text
        };
        serde_json::from_str(text).map_err(|e| ApiError::decode(&e))
    }

    fn renew(&mut self) -> Result<(), ApiError> {
        let renew_token = self
            .tokens
            .as_ref()
            .ok_or(ApiError::NotLoggedIn)?
            .renew_token
            .clone();
        let (status, text) = self.send(Method::POST, "/v1/auth/renew", None, Some(&renew_token))?;
        match status {
            200 => {
                let t = serde_json::from_str(&text).map_err(|e| ApiError::decode(&e))?;
                self.tokens = Some(t);
                Ok(())
            }
            400 | 401 => {
                self.tokens = None;
                Err(ApiError::SessionExpired)
            }
            _ => Err(ApiError::Http { status, body: text }),
        }
    }

    fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        bearer: Option<&str>,
    ) -> Result<(u16, String), ApiError> {
        let mut req = self
            .client
            .request(method.clone(), format!("{}{path}", self.base_url));
        if let Some(b) = bearer {
            req = req.header(AUTHORIZATION, format!("Bearer {b}"));
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send()?;
        let status = resp.status().as_u16();
        let text = resp.text()?;
        #[cfg(debug_assertions)]
        dump::record(&method, path, status, &text);
        Ok((status, text))
    }
}

fn to_json(body: &impl Serialize) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(body).map_err(|e| ApiError::Decode(format!("cannot encode request: {e}")))
}

/// Debug builds only: bodies hold tokens, so release builds never write them out.
#[cfg(debug_assertions)]
mod dump {
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

    use reqwest::Method;

    /// Best-effort fixture recording into `$SHARKCTL_DUMP_DIR`, files 0600.
    pub fn record(method: &Method, path: &str, status: u16, body: &str) {
        let Some(dir) = std::env::var_os("SHARKCTL_DUMP_DIR") else {
            return;
        };
        let name = format!("{method}_{}_{status}.json", path.replace('/', "_"));
        let _ = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(Path::new(&dir).join(name))
            .and_then(|mut f| f.write_all(body.as_bytes()));
    }
}

/// Copies tokens back so renewed or cleared tokens persist.
pub fn update_session(api: &Api, s: &mut Session) {
    s.tokens = api.tokens().cloned();
}
