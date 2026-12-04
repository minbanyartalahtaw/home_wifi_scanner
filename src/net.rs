//! Detects the local network to scan: the interface that carries the default
//! route, its IPv4 address/prefix, and the gateway. Refuses non-private ranges.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::net::Ipv4Addr;
use std::process::Command;

/// Largest subnet we sweep in full. Anything bigger falls back to our own /24.
const MAX_PREFIX_FULL_SCAN: u8 = 22;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetInfo {
    pub iface: String,
    pub local_ip: Ipv4Addr,
    pub local_mac: Option<String>,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    /// The network actually scanned (may be narrower than `prefix`).
    pub scan_net: Ipv4Addr,
    pub scan_prefix: u8,
    /// Set when the real subnet was too large and we narrowed the scan.
    pub note: Option<String>,
}

impl NetInfo {
    /// All usable host addresses in the scan range.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let base = u32::from(self.scan_net);
        let size = 1u32 << (32 - self.scan_prefix as u32);
        if size <= 2 {
            return vec![Ipv4Addr::from(base)];
        }
        (base + 1..base + size - 1).map(Ipv4Addr::from).collect()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        network(ip, self.scan_prefix) == self.scan_net
    }
}

fn ip_json(args: &[&str]) -> Result<Value> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .context("running `ip` command")?;
    serde_json::from_slice(&out.stdout).context("parsing `ip -j` output")
}

fn network(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
    Ipv4Addr::from(u32::from(ip) & mask)
}

pub fn detect() -> Result<NetInfo> {
    let routes = ip_json(&["-j", "-4", "route", "show", "default"])?;
    let route = routes
        .as_array()
        .and_then(|r| r.first())
        .context("no IPv4 default route found — are you connected to a network?")?;
    let iface = route["dev"]
        .as_str()
        .context("default route has no device")?
        .to_string();
    let gateway = route["gateway"].as_str().and_then(|g| g.parse().ok());

    let addrs = ip_json(&["-j", "-4", "addr", "show", "dev", &iface])?;
    let info = addrs
        .as_array()
        .and_then(|a| a.first())
        .and_then(|a| a["addr_info"].as_array())
        .and_then(|ai| ai.iter().find(|x| x["family"] == "inet"))
        .context("default-route interface has no IPv4 address")?;
    let local_ip: Ipv4Addr = info["local"]
        .as_str()
        .context("missing local address")?
        .parse()?;
    let prefix = info["prefixlen"].as_u64().context("missing prefix length")? as u8;

    if !local_ip.is_private() {
        bail!(
            "{iface} has address {local_ip}, which is not a private (RFC 1918) range. \
             Refusing to scan — this tool only scans local networks."
        );
    }

    let (scan_prefix, note) = if prefix < MAX_PREFIX_FULL_SCAN {
        (
            24,
            Some(format!(
                "subnet is /{prefix} (too large); scanning only your /24"
            )),
        )
    } else {
        (prefix, None)
    };

    let local_mac = std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))
        .ok()
        .map(|s| s.trim().to_lowercase());

    Ok(NetInfo {
        iface,
        local_ip,
        local_mac,
        prefix,
        gateway,
        scan_net: network(local_ip, scan_prefix),
        scan_prefix,
        note,
    })
}

/// Neighbour (ARP) table entries for the interface whose state shows the host
/// answered recently. Returns (ip, mac, reachable_now).
pub fn neighbours(iface: &str) -> Vec<(Ipv4Addr, String, bool)> {
    let Ok(v) = ip_json(&["-j", "-4", "neigh", "show", "dev", iface]) else {
        return Vec::new();
    };
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|n| {
            let ip: Ipv4Addr = n["dst"].as_str()?.parse().ok()?;
            let mac = n["lladdr"].as_str()?.to_lowercase();
            let states: Vec<&str> = n["state"]
                .as_array()
                .map(|s| s.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            if states.contains(&"FAILED") || states.contains(&"INCOMPLETE") {
                return None;
            }
            let fresh = states
                .iter()
                .any(|s| matches!(*s, "REACHABLE" | "DELAY" | "PROBE" | "PERMANENT"));
            Some((ip, mac, fresh))
        })
        .collect()
}

/// MAC of the gateway, from the kernel's neighbour table (no packets sent).
pub fn gateway_mac(iface: &str, gateway: Ipv4Addr) -> Option<String> {
    let v = ip_json(&["-j", "-4", "neigh", "show", &gateway.to_string(), "dev", iface]).ok()?;
    v.as_array()?
        .iter()
        .find_map(|n| n["lladdr"].as_str().map(str::to_lowercase))
}

/// Identity of the current network, used for the home-network lock.
pub fn network_id(net: &NetInfo) -> crate::config::NetworkId {
    crate::config::NetworkId {
        ssid: wifi(&net.iface).map(|w| w.ssid),
        gateway_ip: net.gateway,
        gateway_mac: net.gateway.and_then(|g| gateway_mac(&net.iface, g)),
    }
}

#[derive(Debug, Clone, Default)]
pub struct WifiInfo {
    pub ssid: String,
    pub signal: String,
    pub channel: String,
    pub rate: String,
    pub security: String,
}

/// Split an `nmcli -t` line on unescaped colons.
fn split_terse(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    out.last_mut().unwrap().push(n);
                }
            }
            ':' => out.push(String::new()),
            _ => out.last_mut().unwrap().push(c),
        }
    }
    out
}

/// Current Wi-Fi connection on `iface`, via nmcli. None if not Wi-Fi.
pub fn wifi(iface: &str) -> Option<WifiInfo> {
    let out = Command::new("nmcli")
        .args([
            "-t",
            "-f",
            "ACTIVE,SSID,SIGNAL,CHAN,RATE,SECURITY",
            "dev",
            "wifi",
            "list",
            "ifname",
            iface,
            "--rescan",
            "no",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().find_map(|l| {
        let f = split_terse(l);
        (f.len() >= 6 && f[0] == "yes").then(|| WifiInfo {
            ssid: f[1].clone(),
            signal: f[2].clone(),
            channel: f[3].clone(),
            rate: f[4].clone(),
            security: f[5].clone(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terse_split_handles_escaped_colons() {
        assert_eq!(
            split_terse(r"yes:My\:Net:80:6"),
            vec!["yes", "My:Net", "80", "6"]
        );
    }

    #[test]
    fn hosts_of_slash_24() {
        let n = NetInfo {
            iface: "x".into(),
            local_ip: "192.168.1.36".parse().unwrap(),
            local_mac: None,
            prefix: 24,
            gateway: None,
            scan_net: "192.168.1.0".parse().unwrap(),
            scan_prefix: 24,
            note: None,
        };
        let h = n.hosts();
        assert_eq!(h.len(), 254);
        assert_eq!(h[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(h[253], Ipv4Addr::new(192, 168, 1, 254));
        assert!(n.contains("192.168.1.200".parse().unwrap()));
        assert!(!n.contains("192.168.2.1".parse().unwrap()));
    }
}
