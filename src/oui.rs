//! MAC vendor lookup using the system OUI database (hwdata).

use std::collections::HashMap;

const OUI_PATHS: &[&str] = &["/usr/share/hwdata/oui.txt", "/usr/share/misc/oui.txt"];

pub struct Oui {
    map: HashMap<[u8; 3], String>,
}

fn parse_mac_prefix(mac: &str) -> Option<[u8; 3]> {
    let mut it = mac.split([':', '-']).map(|p| u8::from_str_radix(p, 16));
    Some([it.next()?.ok()?, it.next()?.ok()?, it.next()?.ok()?])
}

impl Oui {
    pub fn load() -> Self {
        let mut map = HashMap::new();
        if let Some(text) = OUI_PATHS.iter().find_map(|p| std::fs::read_to_string(p).ok()) {
            for line in text.lines() {
                // Format: "00-1A-2B   (hex)\t\tVendor Name"
                if let Some((prefix, vendor)) = line.split_once("(hex)")
                    && let Some(key) = parse_mac_prefix(prefix.trim())
                {
                    map.insert(key, vendor.trim().to_string());
                }
            }
        }
        Oui { map }
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Vendor for a MAC, or a label for randomized (locally administered) MACs.
    pub fn vendor(&self, mac: &str) -> Option<String> {
        let key = parse_mac_prefix(mac)?;
        if key[0] & 0x02 != 0 {
            return Some("Private/random MAC".into());
        }
        self.map.get(&key).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_mac_detected() {
        let o = Oui { map: HashMap::new() };
        assert_eq!(o.vendor("46:b6:67:d9:ac:36").as_deref(), Some("Private/random MAC"));
        assert_eq!(o.vendor("74:3a:f4:87:6b:ee"), None);
    }
}
