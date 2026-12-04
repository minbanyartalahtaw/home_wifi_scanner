//! Rendering.

use crate::app::{App, Device, InputKind, Role};
use crate::scan::port_name;
use chrono::Local;
use ratatui::{
    Frame,
    layout::{Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, BorderType, Cell, Clear, Gauge, Paragraph, Row, Table, Wrap},
};

pub fn draw(f: &mut Frame, app: &mut App) {
    let [header, body, status] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(5),
        Constraint::Length(1),
    ])
    .areas(f.area());

    draw_header(f, app, header);
    draw_table(f, app, body);
    draw_status(f, app, status);
    if app.locked {
        draw_lock(f, app);
    } else if app.detail.is_some() {
        draw_detail(f, app);
    }
    if app.input.is_some() {
        draw_input(f, app);
    }
}

fn draw_input(f: &mut Frame, app: &App) {
    let Some(input) = &app.input else { return };
    let title = match input.kind {
        InputKind::Nickname(ip) => format!(" Nickname for {ip} "),
        InputKind::Filter => " Filter: IP, name, vendor, MAC ".into(),
    };
    let hint = match input.kind {
        InputKind::Nickname(_) => " Enter save · Esc cancel · empty = remove ",
        InputKind::Filter => " Enter keep · Esc clear ",
    };
    let area = centered(f.area(), 50, 3);
    f.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::Cyan))
        .title(title.bold())
        .title_bottom(hint);
    let line = Line::from(vec![Span::raw(input.text.clone()), Span::styled("█", Style::new().fg(Color::Cyan))]);
    f.render_widget(Paragraph::new(line).block(block), area);
}

fn draw_lock(f: &mut Frame, app: &App) {
    let area = centered(f.area(), 72, 9);
    f.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(Color::Yellow))
        .title(" Not a home network ".bold());
    let text = vec![
        Line::from("This network is not marked as home:"),
        Line::from(app.net_id.describe()).bold().fg(Color::Cyan),
        Line::from(""),
        Line::from("Nothing has been scanned. Only scan networks you own"),
        Line::from("or have permission to scan (not school, work, or public Wi-Fi)."),
        Line::from(""),
        Line::from(vec![
            Span::styled(" y ", Style::new().fg(Color::Black).bg(Color::Green).bold()),
            Span::raw(" it's mine — trust and scan     "),
            Span::styled(" n ", Style::new().fg(Color::Black).bg(Color::Red).bold()),
            Span::raw(" quit"),
        ]),
    ];
    f.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }).block(block), area);
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let n = &app.net;
    let label = |s: &'static str| Span::styled(s, Style::new().fg(Color::DarkGray));
    let wifi = match &app.wifi {
        Some(w) => Line::from(vec![
            label("Wi-Fi "),
            Span::styled(w.ssid.clone(), Style::new().bold().fg(Color::Cyan)),
            label("  signal "),
            Span::styled(format!("{}%", w.signal), signal_style(&w.signal)),
            label("  ch "),
            Span::raw(w.channel.clone()),
            label("  rate "),
            Span::raw(w.rate.clone()),
            label("  security "),
            Span::raw(if w.security.is_empty() { "open".into() } else { w.security.clone() }),
        ]),
        None => Line::from(vec![label("Wi-Fi "), Span::raw("not on Wi-Fi (or nmcli unavailable)")]),
    };
    let mut netline = vec![
        label("Iface "),
        Span::raw(n.iface.clone()),
        label("  IP "),
        Span::raw(format!("{}/{}", n.local_ip, n.prefix)),
        label("  Gateway "),
        Span::raw(n.gateway.map(|g| g.to_string()).unwrap_or("-".into())),
        label("  Scanning "),
        Span::raw(format!("{}/{} ({} hosts)", n.scan_net, n.scan_prefix, n.hosts().len())),
    ];
    if let Some(note) = &n.note {
        netline.push(Span::styled(format!("  ⚠ {note}"), Style::new().fg(Color::Yellow)));
    }
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .title(" home_wifi_scanner ".bold());
    f.render_widget(Paragraph::new(vec![wifi, Line::from(netline)]).block(block), area);
}

fn signal_style(sig: &str) -> Style {
    match sig.parse::<u32>().unwrap_or(0) {
        70.. => Style::new().fg(Color::Green),
        40..70 => Style::new().fg(Color::Yellow),
        _ => Style::new().fg(Color::Red),
    }
}

fn ago(d: chrono::DateTime<Local>) -> String {
    let s = (Local::now() - d).num_seconds().max(0);
    match s {
        0..60 => format!("{s}s ago"),
        60..3600 => format!("{}m ago", s / 60),
        3600..86400 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86400),
    }
}

fn row(d: &Device) -> Row<'static> {
    let (dot, dot_style) = if d.online {
        ("●", Style::new().fg(Color::Green))
    } else {
        ("○", Style::new().fg(Color::DarkGray))
    };
    let mut tags = Vec::new();
    match d.role {
        Role::Router => tags.push(Span::styled("ROUTER ", Style::new().fg(Color::Magenta).bold())),
        Role::You => tags.push(Span::styled("YOU ", Style::new().fg(Color::Blue).bold())),
        Role::Other => {}
    }
    if d.is_new {
        tags.push(Span::styled("NEW", Style::new().fg(Color::Black).bg(Color::Yellow).bold()));
    } else if d.maybe_new {
        tags.push(Span::styled("new?", Style::new().fg(Color::DarkGray)));
    }
    let latency = match (d.latency, d.via) {
        (Some(l), Some(v)) => format!("{:.1}ms {}", l.as_secs_f64() * 1000.0, v.label()),
        (None, Some(v)) => format!("- {}", v.label()),
        _ => "-".into(),
    };
    let vendor_style = match d.vendor.as_deref() {
        Some("Private/random MAC") => Style::new().fg(Color::DarkGray).italic(),
        _ => Style::new(),
    };
    let r = Row::new(vec![
        Cell::from(Span::styled(dot, dot_style)),
        Cell::from(d.ip.to_string()),
        Cell::from(Line::from(tags)),
        Cell::from(match (&d.nickname, &d.hostname) {
            (Some(n), _) => Span::styled(n.clone(), Style::new().bold()),
            (None, Some(h)) => Span::raw(h.clone()),
            (None, None) => Span::raw(""),
        }),
        Cell::from(Span::styled(d.vendor.clone().unwrap_or_default(), vendor_style)),
        Cell::from(d.mac.clone().unwrap_or_default()),
        Cell::from(latency),
        Cell::from(d.first_seen.format("%Y-%m-%d").to_string()),
        Cell::from(d.last_seen.map(ago).unwrap_or("-".into())),
    ]);
    if d.online { r } else { r.style(Style::new().fg(Color::DarkGray)) }
}

fn draw_table(f: &mut Frame, app: &mut App, area: Rect) {
    let rows: Vec<Row> = app.order.iter().filter_map(|ip| app.devices.get(ip)).map(row).collect();
    let header = Row::new(["", "IP", "Tag", "Name", "Vendor", "MAC", "Latency", "First seen", "Last seen"])
        .style(Style::new().bold().fg(Color::Gray))
        .bottom_margin(0);
    let widths = [
        Constraint::Length(1),
        Constraint::Length(15),
        Constraint::Length(10),
        Constraint::Fill(2),
        Constraint::Fill(2),
        Constraint::Length(17),
        Constraint::Length(12),
        Constraint::Length(10),
        Constraint::Length(9),
    ];
    let mut title = format!(
        " Devices: {} online / {} listed  (sort: {}) ",
        app.online_count(),
        app.devices.len(),
        app.sort.label()
    );
    if !app.filter.is_empty() {
        title.push_str(&format!("[filter: \"{}\" — {} shown, Esc clears] ", app.filter, app.order.len()));
    }
    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::bordered().border_type(BorderType::Rounded).title(title))
        .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ")
        .column_spacing(1);
    f.render_stateful_widget(table, area, &mut app.table);
}

fn draw_status(f: &mut Frame, app: &App, area: Rect) {
    let mut spans = Vec::new();
    if app.locked {
        spans.push(Span::styled(" Locked: not scanning ", Style::new().fg(Color::Black).bg(Color::Yellow)));
    } else if app.scanning {
        let (d, t) = app.progress;
        spans.push(Span::styled(format!(" Scanning… {d}/{t} "), Style::new().fg(Color::Black).bg(Color::Cyan)));
    } else {
        spans.push(Span::styled(
            format!(" Next scan in {}s ", app.secs_until_rescan()),
            Style::new().fg(Color::Black).bg(Color::Green),
        ));
    }
    if let Some(w) = &app.warning {
        spans.push(Span::styled(format!(" ⚠ {w} "), Style::new().fg(Color::Yellow)));
    } else if app.store.first_run {
        spans.push(Span::styled(" first run: building device baseline ", Style::new().fg(Color::DarkGray)));
    }
    spans.push(Span::styled(
        "  ↑↓/jk move · Enter ports · n nickname · / filter · r rescan · s sort · q quit",
        Style::new().fg(Color::DarkGray),
    ));
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn draw_detail(f: &mut Frame, app: &App) {
    let Some(det) = &app.detail else { return };
    let area = centered(f.area(), 64, 22);
    f.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .title(format!(" {} ", det.ip).bold())
        .title_bottom(" Esc close ");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let [info, gauge, ports] = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(inner);

    let d = app.devices.get(&det.ip);
    let field = |k: &'static str, v: String| {
        Line::from(vec![Span::styled(format!("{k:<12}"), Style::new().fg(Color::DarkGray)), Span::raw(v)])
    };
    let get = |f: fn(&Device) -> Option<String>| d.and_then(f).unwrap_or("-".into());
    f.render_widget(
        Paragraph::new(vec![
            field("Nickname", get(|d| d.nickname.clone())),
            field("Hostname", get(|d| d.hostname.clone())),
            field("Vendor", get(|d| d.vendor.clone())),
            field("MAC", get(|d| d.mac.clone())),
            field("Status", get(|d| Some(if d.online { "online".into() } else { "offline".into() }))),
            field("First seen", get(|d| Some(d.first_seen.format("%Y-%m-%d %H:%M").to_string()))),
        ]),
        info,
    );

    let ratio = if det.total == 0 { 0.0 } else { det.done as f64 / det.total as f64 };
    let label = if det.finished {
        format!("port scan done: {} open of {}", det.open.len(), det.total)
    } else {
        format!("scanning ports {}/{}", det.done, det.total)
    };
    f.render_widget(Gauge::default().ratio(ratio).label(label).gauge_style(Color::Cyan), gauge);

    let lines: Vec<Line> = if det.open.is_empty() {
        vec![Line::from(if det.finished { "No common ports open." } else { "…" }).fg(Color::DarkGray)]
    } else {
        det.open
            .iter()
            .map(|p| {
                Line::from(vec![
                    Span::styled(format!("{p:>6}/tcp  "), Style::new().fg(Color::Green).bold()),
                    Span::raw(port_name(*p)),
                ])
            })
            .collect()
    };
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(Block::new().title("Open ports".underlined())),
        ports,
    );
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let [v] = Layout::vertical([Constraint::Length(h.min(area.height))]).flex(Flex::Center).areas(area);
    let [r] = Layout::horizontal([Constraint::Length(w.min(area.width))]).flex(Flex::Center).areas(v);
    r
}
