//! Trusted ("home") networks. The app only scans a network once the user has
//! approved it, identified by Wi-Fi SSID and the gateway's MAC address.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// What identifies "the network I'm on".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkId {
    /// Wi-Fi SSID, or None on a wired connection.
    pub ssid: Option<String>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub gateway_mac: Option<String>,
}

impl NetworkId {
    /// Same network if SSIDs agree and the gateway matches — by MAC when both
    /// sides know it (IPs are easily reused: every router is 192.168.1.1).
    pub fn matches(&self, other: &NetworkId) -> bool {
        if self.ssid != other.ssid {
            return false;
        }
        match (&self.gateway_mac, &other.gateway_mac) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => self.gateway_ip == other.gateway_ip,
        }
    }

    pub fn describe(&self) -> String {
        let ssid = match &self.ssid {
            Some(s) => format!("Wi-Fi \"{s}\""),
            None => "wired network".into(),
        };
        let gw = self.gateway_ip.map(|g| g.to_string()).unwrap_or("-".into());
        let mac = self.gateway_mac.as_deref().unwrap_or("unknown MAC");
        format!("{ssid}, gateway {gw} ({mac})")
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub trusted: Vec<NetworkId>,
    #[serde(skip)]
    path: Option<PathBuf>,
}

impl Config {
    pub fn load() -> Self {
        let path = dirs::config_dir().map(|d| d.join("home_wifi_scanner").join("config.json"));
        let mut cfg: Config = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        cfg.path = path;
        cfg
    }

    pub fn is_trusted(&self, id: &NetworkId) -> bool {
        self.trusted.iter().any(|t| t.matches(id))
    }

    pub fn trust(&mut self, id: NetworkId) -> std::io::Result<()> {
        if !self.is_trusted(&id) {
            self.trusted.push(id);
        }
        let Some(p) = &self.path else { return Ok(()) };
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(p, serde_json::to_vec_pretty(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(ssid: Option<&str>, ip: &str, mac: Option<&str>) -> NetworkId {
        NetworkId {
            ssid: ssid.map(Into::into),
            gateway_ip: Some(ip.parse().unwrap()),
            gateway_mac: mac.map(Into::into),
        }
    }

    #[test]
    fn same_ssid_and_mac_matches() {
        let a = id(Some("Home"), "192.168.1.1", Some("aa:bb:cc:dd:ee:ff"));
        let b = id(Some("Home"), "192.168.1.1", Some("AA:BB:CC:DD:EE:FF"));
        assert!(a.matches(&b));
    }

    #[test]
    fn same_ssid_different_router_does_not_match() {
        // A café using the same SSID and the same 192.168.1.1 must not pass.
        let home = id(Some("Home"), "192.168.1.1", Some("aa:bb:cc:dd:ee:ff"));
        let other = id(Some("Home"), "192.168.1.1", Some("11:22:33:44:55:66"));
        assert!(!home.matches(&other));
    }

    #[test]
    fn different_ssid_does_not_match() {
        let home = id(Some("Home"), "192.168.1.1", Some("aa:bb:cc:dd:ee:ff"));
        let other = id(Some("Office"), "192.168.1.1", Some("aa:bb:cc:dd:ee:ff"));
        assert!(!home.matches(&other));
    }

    #[test]
    fn falls_back_to_gateway_ip_without_mac() {
        let a = id(None, "192.168.1.1", None);
        assert!(a.matches(&id(None, "192.168.1.1", Some("aa:bb:cc:dd:ee:ff"))));
        assert!(!a.matches(&id(None, "192.168.0.1", None)));
    }
}
