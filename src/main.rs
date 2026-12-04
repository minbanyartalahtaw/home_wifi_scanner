mod app;
mod config;
mod net;
mod netbios;
mod once;
mod oui;
mod scan;
mod store;
mod ui;

use anyhow::Result;
use app::{App, Detail, InputKey};
use clap::Parser;
use futures::StreamExt;
use ratatui::crossterm::event::{Event as TermEvent, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use scan::Event;
use std::time::Duration;
use tokio::sync::mpsc;

const WIFI_REFRESH: Duration = Duration::from_secs(10);

/// See what is connected to your own home network.
/// Only scans networks you have approved as home.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Seconds between automatic rescans (TUI mode)
    #[arg(short, long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(10..))]
    interval: u64,
    /// Scan once, print the devices, and exit (no TUI)
    #[arg(long)]
    once: bool,
    /// With --once: print JSON instead of a table
    #[arg(long, requires = "once")]
    json: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Detect before touching the terminal so errors print normally.
    let net = net::detect()?;
    let net_id = net::network_id(&net);
    let mut app = App::new(net, net_id, oui::Oui::load(), store::Store::load(), config::Config::load());
    app.rescan_every = Duration::from_secs(cli.interval);

    if cli.once {
        return once::run(app, cli.json).await;
    }

    let mut terminal = ratatui::init();
    let res = run(&mut terminal, app).await;
    ratatui::restore();
    res
}

fn refresh_wifi(iface: String, tx: mpsc::UnboundedSender<Option<net::WifiInfo>>) {
    tokio::task::spawn_blocking(move || {
        let _ = tx.send(net::wifi(&iface));
    });
}

async fn run(terminal: &mut ratatui::DefaultTerminal, mut app: App) -> Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Event>();
    let (wifi_tx, mut wifi_rx) = mpsc::unbounded_channel();
    let mut keys = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut wifi_tick = tokio::time::interval(WIFI_REFRESH);
    let mut port_task: Option<tokio::task::JoinHandle<()>> = None;

    while !app.quit {
        if app.rescan_due() {
            // Re-check which network we are on before sending anything.
            match net::detect() {
                Ok(n) => {
                    let id = net::network_id(&n);
                    if app.network_changed(n, id) {
                        refresh_wifi(app.net.iface.clone(), wifi_tx.clone());
                    }
                }
                Err(e) => {
                    app.warning = Some(format!("network lost: {e}"));
                    app.last_scan_start = Some(std::time::Instant::now());
                }
            }
        }
        if app.rescan_due() {
            app.start_sweep();
            tokio::spawn(scan::sweep(app.net.hosts(), app.net.iface.clone(), tx.clone()));
        }
        terminal.draw(|f| ui::draw(f, &mut app))?;

        tokio::select! {
            Some(ev) = rx.recv() => {
                if let Some(need_names) = app.handle(ev)
                    && !need_names.is_empty() {
                        tokio::spawn(scan::resolve_names(need_names, tx.clone()));
                    }
                // Drain any backlog so a burst of results is one redraw.
                while let Ok(ev) = rx.try_recv() {
                    if let Some(need_names) = app.handle(ev)
                        && !need_names.is_empty()
                    {
                        tokio::spawn(scan::resolve_names(need_names, tx.clone()));
                    }
                }
            }
            Some(w) = wifi_rx.recv() => app.wifi = w,
            _ = wifi_tick.tick() => refresh_wifi(app.net.iface.clone(), wifi_tx.clone()),
            _ = tick.tick() => {}
            Some(Ok(TermEvent::Key(k))) = keys.next() => {
                if k.kind != KeyEventKind::Press {
                    continue;
                }
                if app.locked {
                    match k.code {
                        KeyCode::Char('y') | KeyCode::Char('Y') => app.trust_current(),
                        KeyCode::Char('n') | KeyCode::Char('q') => app.quit = true,
                        _ => {}
                    }
                    continue;
                }
                if app.input.is_some() {
                    match k.code {
                        KeyCode::Char(c) => app.input_key(InputKey::Char(c)),
                        KeyCode::Backspace => app.input_key(InputKey::Backspace),
                        KeyCode::Enter => app.input_key(InputKey::Submit),
                        KeyCode::Esc => app.input_key(InputKey::Cancel),
                        _ => {}
                    }
                    continue;
                }
                if app.detail.is_some() {
                    match k.code {
                        KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q') => {
                            app.detail = None;
                            if let Some(t) = port_task.take() {
                                t.abort();
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                match k.code {
                    KeyCode::Char('q') => app.quit = true,
                    KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => app.quit = true,
                    KeyCode::Down | KeyCode::Char('j') => app.move_sel(1),
                    KeyCode::Up | KeyCode::Char('k') => app.move_sel(-1),
                    KeyCode::PageDown => app.move_sel(10),
                    KeyCode::PageUp => app.move_sel(-10),
                    KeyCode::Home | KeyCode::Char('g') => app.move_sel(-100_000),
                    KeyCode::End | KeyCode::Char('G') => app.move_sel(100_000),
                    KeyCode::Char('s') => {
                        app.sort = app.sort.next();
                        app.resort();
                    }
                    KeyCode::Char('r') if !app.scanning => app.last_scan_start = None,
                    KeyCode::Char('n') => app.begin_nickname(),
                    KeyCode::Char('/') => app.begin_filter(),
                    KeyCode::Esc if !app.filter.is_empty() => app.set_filter(""),
                    KeyCode::Enter => {
                        if let Some(ip) = app.selected_ip() {
                            app.detail = Some(Detail { ip, open: Vec::new(), done: 0, total: 0, finished: false });
                            port_task = Some(tokio::spawn(scan::port_scan(ip, tx.clone())));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}
