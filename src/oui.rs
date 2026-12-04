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

/// Locally administered ("randomized") MAC, as used by phones for privacy.
pub fn is_random(mac: &str) -> bool {
    parse_mac_prefix(mac).is_some_and(|k| k[0] & 0x02 != 0)
}

impl Oui {
    pub fn load() -> Self {
        let text = OUI_PATHS.iter().find_map(|p| std::fs::read_to_string(p).ok());
        Self::from_text(text.as_deref().unwrap_or(""))
    }

    /// Parse hwdata's oui.txt. Lines look like "00-1A-2B   (hex)\t\tVendor".
    pub fn from_text(text: &str) -> Self {
        let mut map = HashMap::new();
        for line in text.lines() {
            if let Some((prefix, vendor)) = line.split_once("(hex)")
                && let Some(key) = parse_mac_prefix(prefix.trim())
            {
                map.insert(key, vendor.trim().to_string());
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
        if is_random(mac) {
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

    #[test]
    fn parses_hwdata_format() {
        let text = "OUI/MA-L\t\t\tOrganization\n\
                    2C-CF-67   (hex)\t\tRaspberry Pi (Trading) Ltd\n\
                    2CCF67     (base 16)\t\tRaspberry Pi (Trading) Ltd\n\
                    \t\t\t\tMaurice Wilkes Building\n";
        let o = Oui::from_text(text);
        assert_eq!(o.vendor("2c:cf:67:e8:bf:70").as_deref(), Some("Raspberry Pi (Trading) Ltd"));
        assert_eq!(o.vendor("2C-CF-67-00-00-00").as_deref(), Some("Raspberry Pi (Trading) Ltd"));
        assert!(!o.is_empty());
    }
}
