use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use serde_json::{Map, Value};

use super::{Api, ApiError};
use crate::store::ServiceCredentials;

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
