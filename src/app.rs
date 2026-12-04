//! Application state and how scan events update it.

use crate::config::{Config, NetworkId};
use crate::net::{NetInfo, WifiInfo};
use crate::oui::Oui;
use crate::scan::{Event, Via};
use crate::store::{Known, Store};
use chrono::{DateTime, Local};
use ratatui::widgets::TableState;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const DEFAULT_RESCAN_EVERY: Duration = Duration::from_secs(60);
/// Remembered devices not seen this session are listed if seen within this window.
const SHOW_KNOWN_FOR_DAYS: i64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Router,
    You,
    Other,
}

#[derive(Debug, Clone)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub nickname: Option<String>,
    pub latency: Option<Duration>,
    pub via: Option<Via>,
    pub online: bool,
    pub first_seen: DateTime<Local>,
    pub last_seen: Option<DateTime<Local>>,
    /// Never seen before, with a manufacturer MAC: a genuinely new device.
    pub is_new: bool,
    /// Never seen before, but with a random MAC and no recognised name: may be
    /// a known phone that rotated its MAC.
    pub maybe_new: bool,
    pub role: Role,
}

impl Device {
    /// Case-insensitive match on IP, nickname, hostname, vendor, or MAC.
    /// `needle` must already be lowercase.
    pub fn matches(&self, needle: &str) -> bool {
        needle.is_empty()
            || self.ip.to_string().contains(needle)
            || [&self.nickname, &self.hostname, &self.vendor, &self.mac]
                .iter()
                .any(|f| f.as_deref().is_some_and(|v| v.to_lowercase().contains(needle)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortBy {
    Ip,
    Status,
    Vendor,
    LastSeen,
}

impl SortBy {
    pub fn next(self) -> Self {
        match self {
            SortBy::Ip => SortBy::Status,
            SortBy::Status => SortBy::Vendor,
            SortBy::Vendor => SortBy::LastSeen,
            SortBy::LastSeen => SortBy::Ip,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SortBy::Ip => "IP",
            SortBy::Status => "status",
            SortBy::Vendor => "vendor",
            SortBy::LastSeen => "last seen",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Nickname(Ipv4Addr),
    Filter,
}

pub struct Input {
    pub kind: InputKind,
    pub text: String,
}

pub enum InputKey {
    Char(char),
    Backspace,
    Submit,
    Cancel,
}

pub struct Detail {
    pub ip: Ipv4Addr,
    pub open: Vec<u16>,
    pub done: usize,
    pub total: usize,
    pub finished: bool,
}

pub struct App {
    pub net: NetInfo,
    pub wifi: Option<WifiInfo>,
    pub devices: BTreeMap<Ipv4Addr, Device>,
    /// Row order for display (IPs), rebuilt after every change.
    pub order: Vec<Ipv4Addr>,
    pub table: TableState,
    pub sort: SortBy,
    pub scanning: bool,
    pub progress: (usize, usize),
    pub seen_this_sweep: Vec<Ipv4Addr>,
    pub last_scan_start: Option<Instant>,
    pub last_scan_end: Option<DateTime<Local>>,
    pub detail: Option<Detail>,
    /// Open text box (nickname editor or filter), if any.
    pub input: Option<Input>,
    /// Active filter text; empty shows everything.
    pub filter: String,
    pub warning: Option<String>,
    pub oui: Oui,
    pub store: Store,
    pub config: Config,
    /// Identity of the current network.
    pub net_id: NetworkId,
    /// True until the current network is approved. Nothing is sent while locked.
    pub locked: bool,
    pub rescan_every: Duration,
    pub quit: bool,
}

impl App {
    pub fn new(net: NetInfo, net_id: NetworkId, oui: Oui, store: Store, config: Config) -> Self {
        let locked = !config.is_trusted(&net_id);
        let mut app = App {
            net,
            wifi: None,
            devices: BTreeMap::new(),
            order: Vec::new(),
            table: TableState::default(),
            sort: SortBy::Ip,
            scanning: false,
            progress: (0, 0),
            seen_this_sweep: Vec::new(),
            last_scan_start: None,
            last_scan_end: None,
            detail: None,
            input: None,
            filter: String::new(),
            warning: None,
            oui,
            store,
            config,
            net_id,
            locked,
            rescan_every: DEFAULT_RESCAN_EVERY,
            quit: false,
        };
        if app.oui.is_empty() {
            app.warning = Some("OUI database not found; vendors unavailable".into());
        }
        app.load_known();
        app.resort();
        app
    }

    /// Show recently remembered devices as offline until the sweep finds them.
    fn load_known(&mut self) {
        let cutoff = Local::now() - chrono::Duration::days(SHOW_KNOWN_FOR_DAYS);
        let known: Vec<(String, Known)> = self
            .store
            .devices
            .iter()
            .filter(|(_, k)| k.last_seen > cutoff)
            .map(|(m, k)| (m.clone(), k.clone()))
            .collect();
        for (mac, k) in known {
            let Ok(ip) = k.last_ip.parse::<Ipv4Addr>() else { continue };
            if !self.net.contains(ip) {
                continue;
            }
            // If two remembered MACs share an IP, keep the most recent.
            if let Some(d) = self.devices.get(&ip)
                && d.last_seen >= Some(k.last_seen)
            {
                continue;
            }
            let role = self.role_of(ip);
            self.devices.insert(
                ip,
                Device {
                    ip,
                    vendor: k.vendor.clone().or_else(|| self.oui.vendor(&mac)),
                    nickname: k.nickname.clone(),
                    mac: Some(mac),
                    hostname: k.hostname.clone(),
                    latency: None,
                    via: None,
                    online: false,
                    first_seen: k.first_seen,
                    last_seen: Some(k.last_seen),
                    is_new: false,
                    maybe_new: false,
                    role,
                },
            );
        }
    }

    fn role_of(&self, ip: Ipv4Addr) -> Role {
        if ip == self.net.local_ip {
            Role::You
        } else if Some(ip) == self.net.gateway {
            Role::Router
        } else {
            Role::Other
        }
    }

    pub fn start_sweep(&mut self) {
        self.scanning = true;
        self.progress = (0, self.net.hosts().len());
        self.seen_this_sweep.clear();
        self.last_scan_start = Some(Instant::now());
    }

    pub fn secs_until_rescan(&self) -> u64 {
        match self.last_scan_start {
            Some(t) => self.rescan_every.saturating_sub(t.elapsed()).as_secs(),
            None => 0,
        }
    }

    pub fn rescan_due(&self) -> bool {
        !self.locked
            && !self.scanning
            && self.last_scan_start.is_none_or(|t| t.elapsed() >= self.rescan_every)
    }

    /// Approve the current network as home and remember it.
    pub fn trust_current(&mut self) {
        if let Err(e) = self.config.trust(self.net_id.clone()) {
            self.warning = Some(format!("could not save config: {e}"));
        }
        self.locked = false;
    }

    /// Called before each sweep with a fresh detection. If we moved to a
    /// different network, drop the old view and re-check trust.
    pub fn network_changed(&mut self, net: NetInfo, id: NetworkId) -> bool {
        if net == self.net && id.matches(&self.net_id) {
            return false;
        }
        self.net = net;
        self.locked = !self.config.is_trusted(&id);
        self.net_id = id;
        self.devices.clear();
        self.detail = None;
        self.wifi = None;
        self.last_scan_start = None;
        self.load_known();
        self.resort();
        true
    }

    fn mark_up(&mut self, ip: Ipv4Addr, latency: Option<Duration>, via: Via) {
        let now = Local::now();
        let role = self.role_of(ip);
        let d = self.devices.entry(ip).or_insert_with(|| Device {
            ip,
            mac: None,
            vendor: None,
            hostname: None,
            latency: None,
            via: None,
            online: true,
            first_seen: now,
            last_seen: None,
            is_new: false,
            maybe_new: false,
            nickname: None,
            role,
        });
        d.online = true;
        d.last_seen = Some(now);
        if latency.is_some() {
            d.latency = latency;
        }
        d.via = Some(via);
        if !self.seen_this_sweep.contains(&ip) {
            self.seen_this_sweep.push(ip);
        }
    }

    /// Attach a MAC to a device; if the IP now belongs to a different MAC,
    /// treat it as a different device.
    fn set_mac(&mut self, ip: Ipv4Addr, mac: String) {
        let vendor = self.oui.vendor(&mac);
        let known = self.store.devices.get(&mac).cloned();
        let first_run = self.store.first_run;
        let Some(d) = self.devices.get_mut(&ip) else { return };
        if d.mac.as_deref() != Some(mac.as_str()) {
            if d.mac.is_some() {
                d.hostname = None;
                d.nickname = None;
            }
            d.mac = Some(mac);
            d.vendor = vendor;
            match &known {
                Some(k) => {
                    d.first_seen = k.first_seen;
                    d.is_new = false;
                    d.maybe_new = false;
                    d.nickname = k.nickname.clone();
                    if d.hostname.is_none() {
                        d.hostname = k.hostname.clone();
                    }
                }
                None => {
                    d.first_seen = Local::now();
                    let flag = !first_run && d.role == Role::Other;
                    let random = d.mac.as_deref().is_some_and(crate::oui::is_random);
                    d.is_new = flag && !random;
                    d.maybe_new = flag && random;
                }
            }
        }
    }

    pub fn handle(&mut self, ev: Event) -> Option<Vec<Ipv4Addr>> {
        match ev {
            Event::HostUp { ip, latency, via } => self.mark_up(ip, latency, via),
            Event::Progress { done, total } => self.progress = (done, total),
            Event::SweepDone { neigh } => return Some(self.finish_sweep(neigh)),
            Event::Hostname { ip, name } => {
                self.link_by_hostname(ip, &name);
                if let Some(d) = self.devices.get_mut(&ip) {
                    d.hostname = Some(name.clone());
                    // Persist right away instead of waiting for the next sweep.
                    if let Some(k) = d.mac.as_ref().and_then(|m| self.store.devices.get_mut(m)) {
                        k.hostname = Some(name);
                        if let Err(e) = self.store.save() {
                            self.warning = Some(format!("could not save devices: {e}"));
                        }
                    }
                }
            }
            Event::PortProgress { ip, done, total } => {
                if let Some(det) = self.detail.as_mut().filter(|d| d.ip == ip) {
                    det.done = done;
                    det.total = total;
                }
            }
            Event::PortOpen { ip, port } => {
                if let Some(det) = self.detail.as_mut().filter(|d| d.ip == ip) {
                    det.open.push(port);
                    det.open.sort();
                }
            }
            Event::PortsDone { ip } => {
                if let Some(det) = self.detail.as_mut().filter(|d| d.ip == ip) {
                    det.finished = true;
                }
            }
            Event::Warning(w) => self.warning = Some(w),
        }
        self.resort();
        None
    }

    /// Merge ARP results, mark missing hosts offline, persist. Returns the
    /// online hosts that still need a hostname.
    fn finish_sweep(&mut self, neigh: Vec<(Ipv4Addr, String, bool)>) -> Vec<Ipv4Addr> {
        for (ip, mac, fresh) in neigh {
            if !self.net.contains(ip) {
                continue;
            }
            let seen = self.seen_this_sweep.contains(&ip);
            if fresh && !seen {
                self.mark_up(ip, None, Via::Arp);
            }
            if fresh || seen {
                self.set_mac(ip, mac);
            }
        }
        // Our own machine is never in the ARP table.
        let me = self.net.local_ip;
        if !self.seen_this_sweep.contains(&me) {
            self.mark_up(me, Some(Duration::ZERO), Via::Local);
        }
        if let Some(mac) = self.net.local_mac.clone() {
            self.set_mac(me, mac);
        }
        if let Some(d) = self.devices.get_mut(&me) {
            d.via = Some(Via::Local);
            d.latency = Some(Duration::ZERO);
            if d.hostname.is_none() {
                d.hostname = std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            }
        }

        for d in self.devices.values_mut() {
            if !self.seen_this_sweep.contains(&d.ip) {
                d.online = false;
                d.latency = None;
            }
        }

        let now = Local::now();
        for d in self.devices.values().filter(|d| d.online) {
            let Some(mac) = &d.mac else { continue };
            let k = self.store.devices.entry(mac.clone()).or_insert_with(|| Known {
                first_seen: d.first_seen,
                last_seen: now,
                last_ip: d.ip.to_string(),
                hostname: None,
                vendor: None,
                nickname: None,
            });
            k.last_seen = now;
            k.last_ip = d.ip.to_string();
            if d.hostname.is_some() {
                k.hostname = d.hostname.clone();
            }
            k.vendor = d.vendor.clone();
        }
        if let Err(e) = self.store.save() {
            self.warning = Some(format!("could not save devices: {e}"));
        }

        self.scanning = false;
        self.last_scan_end = Some(now);
        self.resort();
        self.devices
            .values()
            .filter(|d| d.online && d.hostname.is_none() && d.role != Role::You)
            .map(|d| d.ip)
            .collect()
    }

    /// A device with an unfamiliar MAC turned out to have the same hostname as
    /// a remembered device that is not online: it is that device with a new
    /// (randomized) MAC. Carry its history over and forget the old MAC.
    fn link_by_hostname(&mut self, ip: Ipv4Addr, name: &str) {
        let Some(d) = self.devices.get(&ip) else { return };
        if !(d.is_new || d.maybe_new) {
            return;
        }
        let Some(new_mac) = d.mac.clone() else { return };
        let online_macs: Vec<&String> =
            self.devices.values().filter(|x| x.online).filter_map(|x| x.mac.as_ref()).collect();
        let Some((old_mac, old)) = self
            .store
            .devices
            .iter()
            .find(|(m, k)| {
                **m != new_mac && !online_macs.contains(m) && k.hostname.as_deref() == Some(name)
            })
            .map(|(m, k)| (m.clone(), k.clone()))
        else {
            return;
        };

        self.store.devices.remove(&old_mac);
        if let Some(k) = self.store.devices.get_mut(&new_mac) {
            k.first_seen = old.first_seen;
            k.nickname = old.nickname.clone();
        }
        // Drop the stale offline row for the old MAC, if it is listed elsewhere.
        self.devices.retain(|_, x| x.online || x.mac.as_deref() != Some(old_mac.as_str()));
        if let Some(d) = self.devices.get_mut(&ip) {
            d.is_new = false;
            d.maybe_new = false;
            d.first_seen = old.first_seen;
            d.nickname = old.nickname;
        }
    }

    /// Start editing the selected device's nickname.
    pub fn begin_nickname(&mut self) {
        let Some(ip) = self.selected_ip() else { return };
        let Some(d) = self.devices.get(&ip) else { return };
        if d.mac.is_none() {
            self.warning = Some("can't nickname a device without a known MAC".into());
            return;
        }
        self.input = Some(Input { kind: InputKind::Nickname(ip), text: d.nickname.clone().unwrap_or_default() });
    }

    /// Set (or clear, if blank) a device's nickname and save it.
    pub fn set_nickname(&mut self, ip: Ipv4Addr, text: &str) {
        let name = Some(text.trim().to_string()).filter(|t| !t.is_empty());
        let Some(d) = self.devices.get_mut(&ip) else { return };
        let Some(mac) = d.mac.clone() else { return };
        d.nickname = name.clone();
        if let Some(k) = self.store.devices.get_mut(&mac) {
            k.nickname = name;
            if let Err(e) = self.store.save() {
                self.warning = Some(format!("could not save devices: {e}"));
            }
        }
    }

    /// Open the filter box, starting from the current filter.
    pub fn begin_filter(&mut self) {
        self.input = Some(Input { kind: InputKind::Filter, text: self.filter.clone() });
    }

    pub fn set_filter(&mut self, text: &str) {
        self.filter = text.to_string();
        self.resort();
    }

    /// Feed a key to the open input box. The filter updates live as you type.
    pub fn input_key(&mut self, key: InputKey) {
        let Some(input) = self.input.as_mut() else { return };
        match key {
            InputKey::Char(c) => input.text.push(c),
            InputKey::Backspace => {
                input.text.pop();
            }
            InputKey::Cancel => {
                if input.kind == InputKind::Filter {
                    self.set_filter("");
                }
                self.input = None;
                return;
            }
            InputKey::Submit => {
                let Some(input) = self.input.take() else { return };
                match input.kind {
                    InputKind::Nickname(ip) => self.set_nickname(ip, &input.text),
                    InputKind::Filter => self.set_filter(&input.text),
                }
                return;
            }
        }
        if input.kind == InputKind::Filter {
            let text = input.text.clone();
            self.set_filter(&text);
        }
    }

    pub fn resort(&mut self) {
        let selected = self.selected_ip();
        let needle = self.filter.to_lowercase();
        let mut devs: Vec<&Device> = self.devices.values().filter(|d| d.matches(&needle)).collect();
        match self.sort {
            SortBy::Ip => {}
            SortBy::Status => devs.sort_by_key(|d| (!d.online, d.ip)),
            SortBy::Vendor => devs.sort_by_key(|d| (d.vendor.is_none(), d.vendor.clone(), d.ip)),
            SortBy::LastSeen => devs.sort_by_key(|d| (std::cmp::Reverse(d.last_seen), d.ip)),
        }
        self.order = devs.iter().map(|d| d.ip).collect();
        let idx = selected
            .and_then(|ip| self.order.iter().position(|&o| o == ip))
            .or(if self.order.is_empty() { None } else { Some(0) });
        self.table.select(idx);
    }

    pub fn selected_ip(&self) -> Option<Ipv4Addr> {
        self.table.selected().and_then(|i| self.order.get(i).copied())
    }

    pub fn move_sel(&mut self, delta: isize) {
        if self.order.is_empty() {
            return;
        }
        let cur = self.table.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, self.order.len() as isize - 1);
        self.table.select(Some(next as usize));
    }

    pub fn online_count(&self) -> usize {
        self.devices.values().filter(|d| d.online).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::net::tests::net24;

    const ROUTER_MAC: &str = "9c:fa:96:38:d3:f8";
    const PI_MAC: &str = "2c:cf:67:e8:bf:70";
    const OTHER_MAC: &str = "74:3a:f4:87:6b:ee";
    const PHONE_MAC_1: &str = "46:b6:67:d9:ac:36";
    const PHONE_MAC_2: &str = "5a:11:22:33:44:55";

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, last)
    }

    fn home_id() -> NetworkId {
        NetworkId {
            ssid: Some("Home".into()),
            gateway_ip: Some(ip(1)),
            gateway_mac: Some(ROUTER_MAC.into()),
        }
    }

    fn oui() -> Oui {
        Oui::from_text("9C-FA-96   (hex)\t\tRouterCo\n2C-CF-67   (hex)\t\tRaspberry Pi\n")
    }

    fn trusted() -> Config {
        let mut c = Config::default();
        c.trust(home_id()).unwrap(); // no path: nothing written
        c
    }

    fn app_with(store: Store) -> App {
        App::new(net24(), home_id(), oui(), store, trusted())
    }

    fn app(first_run: bool) -> App {
        app_with(Store::in_memory(first_run))
    }

    /// Simulate one sweep: `up` answered ping, `neigh` is the ARP table.
    fn sweep(app: &mut App, up: &[u8], neigh: &[(u8, &str, bool)]) -> Vec<Ipv4Addr> {
        app.start_sweep();
        for &h in up {
            app.handle(Event::HostUp { ip: ip(h), latency: Some(Duration::from_millis(5)), via: Via::Icmp });
        }
        let neigh = neigh.iter().map(|&(h, m, f)| (ip(h), m.to_string(), f)).collect();
        app.handle(Event::SweepDone { neigh }).unwrap()
    }

    #[test]
    fn untrusted_network_is_locked_until_approved() {
        let mut a = App::new(net24(), home_id(), oui(), Store::in_memory(true), Config::default());
        assert!(a.locked);
        assert!(!a.rescan_due(), "must not scan while locked");
        a.trust_current();
        assert!(!a.locked);
        assert!(a.rescan_due());
    }

    #[test]
    fn sweep_finds_devices_roles_and_vendors() {
        let mut a = app(true);
        let need_names = sweep(&mut a, &[1, 35], &[(1, ROUTER_MAC, true), (35, PI_MAC, true)]);
        assert_eq!(a.online_count(), 3, "router, pi, and this machine");
        assert_eq!(a.devices[&ip(1)].role, Role::Router);
        assert_eq!(a.devices[&ip(36)].role, Role::You);
        assert_eq!(a.devices[&ip(1)].vendor.as_deref(), Some("RouterCo"));
        assert_eq!(a.devices[&ip(35)].mac.as_deref(), Some(PI_MAC));
        assert!(need_names.contains(&ip(35)));
        assert!(!need_names.contains(&ip(36)), "own name comes from /etc/hostname");
        assert!(!a.scanning);
    }

    #[test]
    fn missing_host_goes_offline_but_stays_listed() {
        let mut a = app(true);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        sweep(&mut a, &[], &[]);
        let pi = &a.devices[&ip(35)];
        assert!(!pi.online);
        assert!(pi.latency.is_none());
        assert!(pi.last_seen.is_some());
    }

    #[test]
    fn arp_only_host_is_online_but_stale_entry_is_not() {
        let mut a = app(true);
        sweep(&mut a, &[], &[(35, PI_MAC, true), (40, OTHER_MAC, false)]);
        assert!(a.devices[&ip(35)].online);
        assert_eq!(a.devices[&ip(35)].via, Some(Via::Arp));
        assert!(!a.devices.contains_key(&ip(40)));
    }

    #[test]
    fn first_run_marks_nothing_new() {
        let mut a = app(true);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        assert!(!a.devices[&ip(35)].is_new);
    }

    #[test]
    fn unknown_mac_is_new_after_baseline() {
        let mut a = app(false);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        assert!(a.devices[&ip(35)].is_new);
        assert!(!a.devices[&ip(36)].is_new, "never flag ourselves");
    }

    #[test]
    fn known_mac_keeps_first_seen_and_is_not_new() {
        let old = Local::now() - chrono::Duration::days(3);
        let mut store = Store::in_memory(false);
        store.devices.insert(
            PI_MAC.into(),
            Known { first_seen: old, last_seen: old, last_ip: "192.168.1.35".into(), hostname: Some("pi".into()), vendor: None, nickname: None },
        );
        let mut a = app_with(store);
        assert!(!a.devices[&ip(35)].online, "remembered devices start offline");
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        let pi = &a.devices[&ip(35)];
        assert!(pi.online && !pi.is_new);
        assert_eq!(pi.first_seen, old);
        assert_eq!(pi.hostname.as_deref(), Some("pi"));
    }

    #[test]
    fn remembered_devices_from_other_subnets_or_old_are_hidden() {
        let mut store = Store::in_memory(false);
        let now = Local::now();
        let long_ago = now - chrono::Duration::days(30);
        let k = |ip: &str, seen| Known { first_seen: seen, last_seen: seen, last_ip: ip.into(), hostname: None, vendor: None, nickname: None };
        store.devices.insert("aa:00:00:00:00:01".into(), k("10.0.0.5", now));
        store.devices.insert("aa:00:00:00:00:02".into(), k("192.168.1.50", long_ago));
        store.devices.insert("aa:00:00:00:00:03".into(), k("192.168.1.51", now));
        let a = app_with(store);
        assert_eq!(a.devices.len(), 1);
        assert!(a.devices.contains_key(&ip(51)));
    }

    #[test]
    fn ip_taken_over_by_other_mac_drops_old_name() {
        let mut a = app(true);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        a.handle(Event::Hostname { ip: ip(35), name: "raspberrypi.local".into() });
        sweep(&mut a, &[35], &[(35, OTHER_MAC, true)]);
        let d = &a.devices[&ip(35)];
        assert_eq!(d.mac.as_deref(), Some(OTHER_MAC));
        assert!(d.hostname.is_none());
    }

    #[test]
    fn hostname_is_saved_to_store_immediately() {
        let mut a = app(true);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        a.handle(Event::Hostname { ip: ip(35), name: "raspberrypi.local".into() });
        assert_eq!(a.store.devices[PI_MAC].hostname.as_deref(), Some("raspberrypi.local"));
    }

    #[test]
    fn sorting_keeps_the_selected_device() {
        let mut a = app(true);
        sweep(&mut a, &[1, 35], &[(1, ROUTER_MAC, true), (35, PI_MAC, true)]);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]); // router now offline
        a.table.select(a.order.iter().position(|&o| o == ip(35)));
        a.sort = SortBy::Status;
        a.resort();
        assert_eq!(*a.order.last().unwrap(), ip(1), "offline sorts last");
        assert_eq!(a.selected_ip(), Some(ip(35)));
    }

    #[test]
    fn switching_network_resets_view_and_relocks() {
        let mut a = app(true);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        let other = crate::net::build("wlan0".into(), "10.0.0.8".parse().unwrap(), 24, Some("10.0.0.1".parse().unwrap()), None).unwrap();
        let other_id = NetworkId { ssid: Some("Cafe".into()), gateway_ip: Some("10.0.0.1".parse().unwrap()), gateway_mac: None };
        assert!(a.network_changed(other, other_id));
        assert!(a.locked);
        assert!(a.devices.is_empty());
        assert!(!a.rescan_due());
    }

    #[test]
    fn same_network_is_not_a_change() {
        let mut a = app(true);
        assert!(!a.network_changed(net24(), home_id()));
        assert!(!a.locked);
    }

    #[test]
    fn unknown_random_mac_is_only_maybe_new() {
        let mut a = app(false);
        sweep(&mut a, &[33], &[(33, PHONE_MAC_1, true)]);
        let d = &a.devices[&ip(33)];
        assert!(!d.is_new);
        assert!(d.maybe_new);
    }

    #[test]
    fn router_is_never_flagged_new() {
        let mut a = app(false);
        sweep(&mut a, &[1], &[(1, ROUTER_MAC, true)]);
        assert!(!a.devices[&ip(1)].is_new);
    }

    #[test]
    fn rotated_mac_is_linked_by_hostname() {
        let old = Local::now() - chrono::Duration::days(2);
        let mut store = Store::in_memory(false);
        store.devices.insert(
            PHONE_MAC_1.into(),
            Known { first_seen: old, last_seen: old, last_ip: "192.168.1.33".into(), hostname: Some("Pixel-8.local".into()), vendor: None, nickname: None },
        );
        let mut a = app_with(store);
        // Same phone comes back with a new random MAC on a new IP.
        sweep(&mut a, &[44], &[(44, PHONE_MAC_2, true)]);
        assert!(a.devices[&ip(44)].maybe_new);
        a.handle(Event::Hostname { ip: ip(44), name: "Pixel-8.local".into() });

        let d = &a.devices[&ip(44)];
        assert!(!d.maybe_new && !d.is_new);
        assert_eq!(d.first_seen, old);
        assert!(!a.devices.contains_key(&ip(33)), "old offline row removed");
        assert!(!a.store.devices.contains_key(PHONE_MAC_1));
        assert_eq!(a.store.devices[PHONE_MAC_2].first_seen, old);
    }

    #[test]
    fn same_hostname_on_two_online_devices_is_not_linked() {
        let mut a = app(true);
        sweep(&mut a, &[33], &[(33, PHONE_MAC_1, true)]);
        a.handle(Event::Hostname { ip: ip(33), name: "iPhone.local".into() });
        a.store.first_run = false;
        sweep(&mut a, &[33, 44], &[(33, PHONE_MAC_1, true), (44, PHONE_MAC_2, true)]);
        a.handle(Event::Hostname { ip: ip(44), name: "iPhone.local".into() });
        assert!(a.devices[&ip(44)].maybe_new, "phone 1 is online, so 44 is a different device");
        assert!(a.store.devices.contains_key(PHONE_MAC_1));
    }

    #[test]
    fn nickname_is_saved_and_survives_restart() {
        let mut a = app(true);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        a.table.select(a.order.iter().position(|&o| o == ip(35)));
        a.begin_nickname();
        for c in "Media box".chars() {
            a.input_key(InputKey::Char(c));
        }
        a.input_key(InputKey::Submit);
        assert!(a.input.is_none());
        assert_eq!(a.devices[&ip(35)].nickname.as_deref(), Some("Media box"));
        assert_eq!(a.store.devices[PI_MAC].nickname.as_deref(), Some("Media box"));

        // A new session with the same store shows the nickname right away.
        let mut store = Store::in_memory(false);
        store.devices = a.store.devices.clone();
        let b = app_with(store);
        assert_eq!(b.devices[&ip(35)].nickname.as_deref(), Some("Media box"));
    }

    #[test]
    fn blank_nickname_clears_and_cancel_keeps() {
        let mut a = app(true);
        sweep(&mut a, &[35], &[(35, PI_MAC, true)]);
        a.set_nickname(ip(35), "Pi");
        a.table.select(a.order.iter().position(|&o| o == ip(35)));
        a.begin_nickname();
        a.input_key(InputKey::Backspace);
        a.input_key(InputKey::Cancel);
        assert_eq!(a.devices[&ip(35)].nickname.as_deref(), Some("Pi"), "cancel keeps it");
        a.begin_nickname();
        a.input_key(InputKey::Backspace);
        a.input_key(InputKey::Backspace);
        a.input_key(InputKey::Submit);
        assert!(a.devices[&ip(35)].nickname.is_none());
        assert!(a.store.devices[PI_MAC].nickname.is_none());
    }

    #[test]
    fn nickname_needs_a_mac() {
        let mut a = app(true);
        a.start_sweep();
        a.handle(Event::HostUp { ip: ip(50), latency: None, via: Via::Tcp });
        a.table.select(a.order.iter().position(|&o| o == ip(50)));
        a.begin_nickname();
        assert!(a.input.is_none());
        assert!(a.warning.is_some());
    }

    #[test]
    fn filter_matches_ip_name_vendor_mac_case_insensitive() {
        let mut a = app(true);
        sweep(&mut a, &[1, 35], &[(1, ROUTER_MAC, true), (35, PI_MAC, true)]);
        a.set_nickname(ip(1), "Main Router");
        let shown = |a: &App| a.order.clone();
        a.set_filter("raspberry");
        assert_eq!(shown(&a), vec![ip(35)], "vendor");
        a.set_filter("MAIN");
        assert_eq!(shown(&a), vec![ip(1)], "nickname, any case");
        a.set_filter("9c:fa");
        assert_eq!(shown(&a), vec![ip(1)], "mac");
        a.set_filter(".36");
        assert_eq!(shown(&a), vec![ip(36)], "ip");
        a.set_filter("nothing-matches");
        assert!(shown(&a).is_empty());
        assert_eq!(a.selected_ip(), None);
        a.set_filter("");
        assert_eq!(shown(&a).len(), 3);
    }

    #[test]
    fn filter_box_is_live_and_esc_clears() {
        let mut a = app(true);
        sweep(&mut a, &[1, 35], &[(1, ROUTER_MAC, true), (35, PI_MAC, true)]);
        a.begin_filter();
        for c in "rasp".chars() {
            a.input_key(InputKey::Char(c));
        }
        assert_eq!(a.order, vec![ip(35)], "filters while typing");
        a.input_key(InputKey::Submit);
        assert!(a.input.is_none());
        assert_eq!(a.filter, "rasp", "Enter keeps it");
        a.begin_filter();
        a.input_key(InputKey::Cancel);
        assert!(a.filter.is_empty(), "Esc clears it");
        assert_eq!(a.order.len(), 3);
    }
}
