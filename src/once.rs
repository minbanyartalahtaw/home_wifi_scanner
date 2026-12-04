//! `--once`: one sweep, print results, exit. No TUI.

use crate::app::{App, Role};
use crate::scan;
use anyhow::{Result, bail};
use serde::Serialize;
use tokio::sync::mpsc;

#[derive(Serialize)]
struct Row {
    ip: String,
    online: bool,
    role: Role,
    is_new: bool,
    maybe_new: bool,
    nickname: Option<String>,
    hostname: Option<String>,
    vendor: Option<String>,
    mac: Option<String>,
    latency_ms: Option<f64>,
    via: Option<&'static str>,
    first_seen: String,
    last_seen: Option<String>,
}

pub async fn run(mut app: App, json: bool) -> Result<()> {
    if app.locked {
        bail!(
            "this network is not approved as home: {}.\n\
             Run the app without --once and press `y` to approve it, \
             but only if it is your own network.",
            app.net_id.describe()
        );
    }

    let (tx, mut rx) = mpsc::unbounded_channel();
    app.start_sweep();
    tokio::spawn(scan::sweep(app.net.hosts(), app.net.iface.clone(), tx.clone()));

    // Collect sweep results, then hostnames.
    while let Some(ev) = rx.recv().await {
        if let Some(need_names) = app.handle(ev) {
            scan::resolve_names(need_names, tx.clone()).await;
            break;
        }
    }
    drop(tx);
    while let Some(ev) = rx.recv().await {
        app.handle(ev);
    }

    let rows: Vec<Row> = app
        .order
        .iter()
        .filter_map(|ip| app.devices.get(ip))
        .map(|d| Row {
            ip: d.ip.to_string(),
            online: d.online,
            role: d.role,
            is_new: d.is_new,
            maybe_new: d.maybe_new,
            nickname: d.nickname.clone(),
            hostname: d.hostname.clone(),
            vendor: d.vendor.clone(),
            mac: d.mac.clone(),
            latency_ms: d.latency.map(|l| (l.as_secs_f64() * 10_000.0).round() / 10.0),
            via: d.via.map(|v| v.label()),
            first_seen: d.first_seen.to_rfc3339(),
            last_seen: d.last_seen.map(|t| t.to_rfc3339()),
        })
        .collect();

    if json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    println!(
        "{} ({}/{}): {} online, {} listed",
        app.net_id.describe(),
        app.net.scan_net,
        app.net.scan_prefix,
        app.online_count(),
        rows.len()
    );
    println!("{:<3}{:<16}{:<8}{:<28}{:<30}{:<19}LATENCY", "", "IP", "TAG", "NAME", "VENDOR", "MAC");
    for r in &rows {
        let tag = match r.role {
            Role::Router => "ROUTER",
            Role::You => "YOU",
            _ if r.is_new => "NEW",
            _ if r.maybe_new => "new?",
            _ => "",
        };
        let latency = r.latency_ms.map(|l| format!("{l}ms")).unwrap_or("-".into());
        println!(
            "{:<3}{:<16}{:<8}{:<28}{:<30}{:<19}{}",
            if r.online { "●" } else { "○" },
            r.ip,
            tag,
            trunc(r.nickname.as_deref().or(r.hostname.as_deref()).unwrap_or(""), 27),
            trunc(r.vendor.as_deref().unwrap_or(""), 29),
            r.mac.as_deref().unwrap_or(""),
            latency
        );
    }
    Ok(())
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n - 1).collect::<String>())
    }
}
