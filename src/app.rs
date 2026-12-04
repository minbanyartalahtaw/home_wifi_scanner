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

pub const RESCAN_EVERY: Duration = Duration::from_secs(60);
/// Remembered devices not seen this session are listed if seen within this window.
const SHOW_KNOWN_FOR_DAYS: i64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub latency: Option<Duration>,
    pub via: Option<Via>,
    pub online: bool,
    pub first_seen: DateTime<Local>,
    pub last_seen: Option<DateTime<Local>>,
    pub is_new: bool,
    pub role: Role,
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
    pub warning: Option<String>,
    pub oui: Oui,
    pub store: Store,
    pub config: Config,
    /// Identity of the current network.
    pub net_id: NetworkId,
    /// True until the current network is approved. Nothing is sent while locked.
    pub locked: bool,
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
            warning: None,
            oui,
            store,
            config,
            net_id,
            locked,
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
                    mac: Some(mac),
                    hostname: k.hostname.clone(),
                    latency: None,
                    via: None,
                    online: false,
                    first_seen: k.first_seen,
                    last_seen: Some(k.last_seen),
                    is_new: false,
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
            Some(t) => RESCAN_EVERY.saturating_sub(t.elapsed()).as_secs(),
            None => 0,
        }
    }

    pub fn rescan_due(&self) -> bool {
        !self.locked
            && !self.scanning
            && self.last_scan_start.is_none_or(|t| t.elapsed() >= RESCAN_EVERY)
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
            }
            d.mac = Some(mac);
            d.vendor = vendor;
            match &known {
                Some(k) => {
                    d.first_seen = k.first_seen;
                    d.is_new = false;
                    if d.hostname.is_none() {
                        d.hostname = k.hostname.clone();
                    }
                }
                None => {
                    d.first_seen = Local::now();
                    d.is_new = !first_run && d.role != Role::You;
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

    pub fn resort(&mut self) {
        let selected = self.selected_ip();
        let mut devs: Vec<&Device> = self.devices.values().collect();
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
