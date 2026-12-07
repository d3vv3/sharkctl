use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use super::{Api, ApiError};
use crate::store::ServiceCredentials;

const KEYS_PATH: &str = "/v1/account/users/public-keys";

/// Fields of the wrong type become `None` instead of failing the parse.
fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Ok(Option::<Value>::deserialize(d)?.and_then(|v| serde_json::from_value(v).ok()))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Me {
    #[serde(default, deserialize_with = "lenient")]
    pub email: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    pub service_credentials: Option<ServiceCredentials>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Me {
    /// First string field whose name mentions expiry; the real field name is unconfirmed.
    pub fn subscription_expiry(&self) -> Option<&str> {
        self.extra
            .iter()
            .filter(|(k, _)| k.to_lowercase().contains("expir"))
            .find_map(|(_, v)| v.as_str())
    }
}

impl Api {
    pub fn me(&mut self) -> Result<Me, ApiError> {
        self.get("/v1/account/users/me", true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStatus {
    Valid { expires_at: Option<String> },
    Invalid,
}

impl Api {
    /// An already registered key (409) counts as success.
    pub fn register_key(&mut self, pub_key: &str) -> Result<(), ApiError> {
        match self.post::<_, Value>(KEYS_PATH, &json!({"pubKey": pub_key}), true) {
            Ok(_) | Err(ApiError::Http { status: 409, .. }) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn validate_key(&mut self, pub_key: &str) -> Result<KeyStatus, ApiError> {
        let path = format!("{KEYS_PATH}/validate");
        match self.post::<_, Value>(&path, &json!({"pubKey": pub_key}), true) {
            Ok(body) => Ok(KeyStatus::Valid {
                expires_at: body["expiresAt"].as_str().map(str::to_string),
            }),
            Err(ApiError::Http {
                status: 400 | 404 | 409,
                ..
            }) => Ok(KeyStatus::Invalid),
            Err(e) => Err(e),
        }
    }
}
