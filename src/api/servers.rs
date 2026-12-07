use serde::{Deserialize, Serialize};

use super::{Api, ApiError};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Cluster {
    pub id: String,
    pub country: String,
    pub country_code: String,
    pub region: String,
    pub location: String,
    pub connection_name: String,
    pub pub_key: Option<String>,
    pub load: u8,
    #[serde(rename = "type")]
    pub kind: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IpInfo {
    pub ip: String,
    pub isp: Option<String>,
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
