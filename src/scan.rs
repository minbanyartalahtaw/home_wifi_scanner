//! Network probing: host sweep (ICMP + TCP + ARP), hostname lookup, port scan.
//! Everything here is unprivileged: ICMP uses Linux "ping sockets" (DGRAM).

use futures::{StreamExt, stream};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use surge_ping::{Client, Config, PingIdentifier, PingSequence};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::mpsc::UnboundedSender;
use tokio::time::timeout;

/// Ports tried during discovery to catch hosts that ignore ping.
/// 62078 = iPhone sync, 7000 = AirPlay, 554 = RTSP cameras, 9100 = printers.
const PROBE_PORTS: &[u16] = &[80, 443, 22, 445, 62078, 7000, 554, 8080, 9100];
/// Pings are cheap (one socket shared by all), so send them all at once.
const PING_CONCURRENCY: usize = 1024;
/// Each TCP-probed host opens one socket per probe port.
const TCP_HOST_CONCURRENCY: usize = 256;
/// Generous enough for phones waking from Wi-Fi power save.
const PING_TIMEOUT: Duration = Duration::from_millis(1000);
const TCP_TIMEOUT: Duration = Duration::from_millis(500);
const NAME_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Icmp,
    Tcp,
    Arp,
    Local,
}

impl Via {
    pub fn label(self) -> &'static str {
        match self {
            Via::Icmp => "ping",
            Via::Tcp => "tcp",
            Via::Arp => "arp",
            Via::Local => "self",
        }
    }
}

#[derive(Debug)]
pub enum Event {
    HostUp { ip: Ipv4Addr, latency: Option<Duration>, via: Via },
    Progress { done: usize, total: usize },
    /// Sweep finished; carries the ARP table (ip, mac, answered_recently).
    SweepDone { neigh: Vec<(Ipv4Addr, String, bool)> },
    Hostname { ip: Ipv4Addr, name: String },
    PortProgress { ip: Ipv4Addr, done: usize, total: usize },
    PortOpen { ip: Ipv4Addr, port: u16 },
    PortsDone { ip: Ipv4Addr },
    Warning(String),
}

/// Result of a TCP connect: Some(rtt) if the host answered at all.
/// "Connection refused" counts — the host sent a RST, so it is alive.
async fn tcp_alive(ip: Ipv4Addr, port: u16) -> Option<Duration> {
    let start = Instant::now();
    match timeout(TCP_TIMEOUT, TcpStream::connect(SocketAddr::from((ip, port)))).await {
        Ok(Ok(_)) => Some(start.elapsed()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => Some(start.elapsed()),
        _ => None,
    }
}

async fn ping(client: Client, ip: Ipv4Addr, ident: u16) -> Option<Duration> {
    let mut pinger = client.pinger(IpAddr::V4(ip), PingIdentifier(ident)).await;
    pinger.timeout(PING_TIMEOUT);
    pinger.ping(PingSequence(0), &[0u8; 16]).await.ok().map(|(_, rtt)| rtt)
}

/// First TCP probe port that answers, if any.
async fn tcp_probe(ip: Ipv4Addr) -> Option<Duration> {
    let mut tries = stream::iter(PROBE_PORTS.to_vec())
        .map(move |p| tcp_alive(ip, p))
        .buffer_unordered(PROBE_PORTS.len());
    while let Some(r) = tries.next().await {
        if r.is_some() {
            return r;
        }
    }
    None
}

/// Sweep every host in three phases, streaming results:
/// 1. ping everything at once,
/// 2. TCP-probe only the hosts that ignored ping,
/// 3. read the ARP table (catches hosts that only answered ARP).
pub async fn sweep(hosts: Vec<Ipv4Addr>, iface: String, tx: UnboundedSender<Event>) {
    let mut total = hosts.len();
    let mut done = 0;
    let mut silent = Vec::new();

    match Client::new(&Config::default()) {
        Ok(client) => {
            let mut pings = stream::iter(hosts.into_iter().enumerate())
                .map(|(i, ip)| {
                    let client = client.clone();
                    async move { (ip, ping(client, ip, i as u16).await) }
                })
                .buffer_unordered(PING_CONCURRENCY);
            while let Some((ip, rtt)) = pings.next().await {
                done += 1;
                match rtt {
                    Some(rtt) => {
                        let _ = tx.send(Event::HostUp { ip, latency: Some(rtt), via: Via::Icmp });
                    }
                    None => silent.push(ip),
                }
                if done % 8 == 0 {
                    let _ = tx.send(Event::Progress { done, total: total * 2 });
                }
            }
            // Phase 2 covers only the silent hosts; rescale progress to match.
            total = done + silent.len();
        }
        Err(e) => {
            let _ = tx.send(Event::Warning(format!("ping unavailable ({e}); using TCP/ARP only")));
            silent = hosts;
        }
    }

    let mut probes = stream::iter(silent)
        .map(|ip| async move { (ip, tcp_probe(ip).await) })
        .buffer_unordered(TCP_HOST_CONCURRENCY);
    while let Some((ip, rtt)) = probes.next().await {
        done += 1;
        if let Some(rtt) = rtt {
            let _ = tx.send(Event::HostUp { ip, latency: Some(rtt), via: Via::Tcp });
        }
        if done % 8 == 0 {
            let _ = tx.send(Event::Progress { done, total });
        }
    }
    let _ = tx.send(Event::Progress { done: total, total });

    let neigh = tokio::task::spawn_blocking(move || crate::net::neighbours(&iface))
        .await
        .unwrap_or_default();
    let _ = tx.send(Event::SweepDone { neigh });
}

fn clean_name(name: &str, ip: Ipv4Addr) -> Option<String> {
    let n = name.trim().trim_end_matches('.');
    (!n.is_empty() && n != ip.to_string()).then(|| n.to_string())
}

async fn mdns_name(ip: Ipv4Addr) -> Option<String> {
    let out = timeout(
        NAME_TIMEOUT,
        Command::new("avahi-resolve-address")
            .arg(ip.to_string())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // Output: "192.168.1.5\tname.local"
    text.lines().next()?.split_whitespace().nth(1).and_then(|n| clean_name(n, ip))
}

async fn rdns_name(ip: Ipv4Addr) -> Option<String> {
    let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip)));
    let name = timeout(NAME_TIMEOUT, lookup).await.ok()?.ok()?.ok()?;
    clean_name(&name, ip)
}

/// Resolve names for the given hosts: mDNS, then NetBIOS, then reverse DNS.
pub async fn resolve_names(ips: Vec<Ipv4Addr>, tx: UnboundedSender<Event>) {
    stream::iter(ips)
        .for_each_concurrent(16, |ip| {
            let tx = tx.clone();
            async move {
                let mut name = mdns_name(ip).await;
                if name.is_none() {
                    name = crate::netbios::lookup(ip, NAME_TIMEOUT).await;
                }
                if name.is_none() {
                    name = rdns_name(ip).await;
                }
                if let Some(name) = name {
                    let _ = tx.send(Event::Hostname { ip, name });
                }
            }
        })
        .await;
}

/// Common ports for the on-demand device scan.
pub const COMMON_PORTS: &[(u16, &str)] = &[
    (20, "ftp-data"), (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"),
    (53, "dns"), (67, "dhcp"), (69, "tftp"), (80, "http"), (81, "http-alt"),
    (88, "kerberos"), (110, "pop3"), (111, "rpcbind"), (119, "nntp"), (123, "ntp"),
    (135, "msrpc"), (137, "netbios-ns"), (139, "netbios"), (143, "imap"), (161, "snmp"),
    (179, "bgp"), (389, "ldap"), (427, "slp"), (443, "https"), (445, "smb"),
    (465, "smtps"), (500, "isakmp"), (515, "lpd"), (548, "afp"), (554, "rtsp"),
    (587, "submission"), (631, "ipp/cups"), (636, "ldaps"), (873, "rsync"), (902, "vmware"),
    (993, "imaps"), (995, "pop3s"), (1080, "socks"), (1194, "openvpn"), (1433, "mssql"),
    (1521, "oracle"), (1723, "pptp"), (1883, "mqtt"), (1900, "upnp"), (2049, "nfs"),
    (2082, "cpanel"), (2375, "docker"), (2376, "docker-tls"), (3000, "dev-http"), (3128, "squid"),
    (3306, "mysql"), (3389, "rdp"), (3689, "daap/itunes"), (4443, "https-alt"), (4848, "glassfish"),
    (5000, "upnp/synology"), (5001, "synology-https"), (5060, "sip"), (5353, "mdns"), (5357, "wsdapi"),
    (5432, "postgres"), (5555, "adb"), (5672, "amqp"), (5900, "vnc"), (5901, "vnc-1"),
    (6000, "x11"), (6379, "redis"), (6443, "kubernetes"), (6667, "irc"), (7000, "airplay"),
    (7100, "airplay-alt"), (7547, "tr-069"), (8000, "http-alt"), (8008, "chromecast"), (8009, "chromecast-tls"),
    (8080, "http-proxy"), (8081, "http-alt"), (8083, "home-auto"), (8088, "http-alt"), (8123, "home-assistant"),
    (8200, "dlna"), (8443, "https-alt"), (8554, "rtsp-alt"), (8883, "mqtt-tls"), (8888, "http-alt"),
    (9000, "portainer/php"), (9090, "cockpit"), (9091, "transmission"), (9100, "jetdirect"), (9200, "elasticsearch"),
    (9443, "https-alt"), (10000, "webmin"), (11211, "memcached"), (27017, "mongodb"), (32400, "plex"),
    (37777, "dahua-dvr"), (49152, "upnp-dyn"), (51820, "wireguard"), (62078, "iphone-sync"),
];

pub fn port_name(port: u16) -> &'static str {
    COMMON_PORTS.iter().find(|(p, _)| *p == port).map(|(_, n)| *n).unwrap_or("?")
}

/// TCP connect scan of COMMON_PORTS on one host.
pub async fn port_scan(ip: Ipv4Addr, tx: UnboundedSender<Event>) {
    let total = COMMON_PORTS.len();
    let mut done = 0;
    let ports: Vec<u16> = COMMON_PORTS.iter().map(|(p, _)| *p).collect();
    let mut results = stream::iter(ports).map(move |port| async move {
        let open = matches!(
            timeout(TCP_TIMEOUT, TcpStream::connect(SocketAddr::from((ip, port)))).await,
            Ok(Ok(_))
        );
        (port, open)
    })
    .buffer_unordered(64);
    while let Some((port, open)) = results.next().await {
        done += 1;
        if open {
            let _ = tx.send(Event::PortOpen { ip, port });
        }
        let _ = tx.send(Event::PortProgress { ip, done, total });
    }
    let _ = tx.send(Event::PortsDone { ip });
}
