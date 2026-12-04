//! Remembers devices between runs, keyed by MAC address.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Known {
    pub first_seen: DateTime<Local>,
    pub last_seen: DateTime<Local>,
    pub last_ip: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    /// Name the user gave this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
}

#[derive(Debug, Default)]
pub struct Store {
    pub devices: BTreeMap<String, Known>,
    /// True if no store file existed: this run is the baseline, nothing is "NEW".
    pub first_run: bool,
    path: Option<PathBuf>,
}

impl Store {
    pub fn load() -> Self {
        let path = dirs::data_local_dir().map(|d| d.join("home_wifi_scanner").join("devices.json"));
        let Some(p) = &path else {
            return Store { first_run: true, ..Default::default() };
        };
        match std::fs::read_to_string(p) {
            Ok(text) => Store {
                devices: serde_json::from_str(&text).unwrap_or_default(),
                first_run: false,
                path,
            },
            Err(_) => Store { devices: BTreeMap::new(), first_run: true, path },
        }
    }

    /// A store that never touches disk (for tests).
    #[cfg(test)]
    pub fn in_memory(first_run: bool) -> Self {
        Store { devices: BTreeMap::new(), first_run, path: None }
    }

    pub fn save(&self) -> std::io::Result<()> {
        let Some(p) = &self.path else { return Ok(()) };
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&self.devices)?)?;
        std::fs::rename(tmp, p)
    }
}
