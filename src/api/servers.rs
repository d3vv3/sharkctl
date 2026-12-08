use serde::{Deserialize, Deserializer, Serialize};

use super::{Api, ApiError, lenient};

/// A JSON `null` counts as a missing field.
fn null_to_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Cluster {
    #[serde(deserialize_with = "null_to_default")]
    pub id: String,
    #[serde(deserialize_with = "null_to_default")]
    pub country: String,
    #[serde(deserialize_with = "null_to_default")]
    pub country_code: String,
    #[serde(deserialize_with = "null_to_default")]
    pub region: String,
    #[serde(deserialize_with = "null_to_default")]
    pub location: String,
    #[serde(deserialize_with = "null_to_default")]
    pub connection_name: String,
    pub pub_key: Option<String>,
    #[serde(deserialize_with = "null_to_default")]
    pub load: u8,
    #[serde(rename = "type", deserialize_with = "null_to_default")]
    pub kind: String,
    #[serde(deserialize_with = "null_to_default")]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpInfo {
    pub ip: String,
    pub isp: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub secured: Option<bool>,
}

impl Api {
    pub fn clusters(&mut self) -> Result<Vec<Cluster>, ApiError> {
        self.get("/v5/server/clusters/all", false)
    }

    pub fn ip_info(&mut self) -> Result<IpInfo, ApiError> {
        self.get("/v1/server/user", true)
    }
}
