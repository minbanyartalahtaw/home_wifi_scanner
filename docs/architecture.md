# `home_wifi_scanner` Architecture

This document explains how `home_wifi_scanner` discovers, enriches, persists, and displays devices on a user-approved home network without requiring root privileges.

All diagrams below are source-backed and generated with [Archify](https://github.com/tt-a1i/archify). Interactive standalone HTML versions (with clickable drilldowns, Guided Views, Semantic Passports, and line-level source citations) are available in [`docs/architecture/`](architecture/), along with their editable JSON specifications in [`docs/architecture/specs/`](architecture/specs/).

---

## 1. System Architecture Overview

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="architecture/system-architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="architecture/system-architecture-light.svg">
  <img alt="home_wifi_scanner System Architecture" src="architecture/system-architecture-light.svg">
</picture>

> Interactive version: [`docs/architecture/system-architecture.html`](architecture/system-architecture.html) (click **Async Scan Engine**, **Home-Lock Config**, or **App State & Identity** to drill down into the detail views below).

### Runtime Structure & Boundaries

`home_wifi_scanner` runs as a single unprivileged Rust/Tokio process partitioned into four layers:

1. **Entry & Event Orchestration ([`src/main.rs`](../src/main.rs))**
   - Parses CLI flags (`-i/--interval`, `--once`, `--json`) via `clap` and performs initial network detection (`net::detect()` + `net::network_id()`) **before** initializing raw terminal mode so configuration or network errors print cleanly to stderr.
   - Branches to headless [`src/once.rs`](../src/once.rs) when `--once` is passed, or initializes Ratatui and enters a Tokio `select!` loop coordinating periodic/manual rescans, 10-second Wi-Fi metadata refreshes (`spawn_blocking` → `nmcli`), scan event draining (`rx.try_recv()` backlog coalescing), and terminal keyboard input.

2. **Local-Only Safety & Trust Gate ([`src/net.rs`](../src/net.rs), [`src/config.rs`](../src/config.rs))**
   - **Private-Range & Scope Guard (`net::detect`, `net::build`)**: Reads the default-route interface via `ip -j -4 route show default` and `ip -j -4 addr show dev <iface>`. Refuses any non-RFC 1918 IPv4 address (`!local_ip.is_private()`) and caps subnets wider than `/22` down to the host's local `/24`.
   - **Home-Network Lock (`Config`, `NetworkId`)**: Identifies networks by Wi-Fi SSID (via `nmcli --rescan no`) **and** gateway MAC (read passively from the kernel neighbour table via `ip -j -4 neigh show`, falling back to gateway IP only when a MAC is unavailable). Untrusted networks set `App.locked = true` so zero packets are sent until explicitly approved with `y` in the TUI and persisted to `~/.config/home_wifi_scanner/config.json`.

3. **Async Scan & Enrichment Engine ([`src/scan.rs`](../src/scan.rs), [`src/netbios.rs`](../src/netbios.rs))**
   - Streams `scan::Event` messages over an unbounded Tokio `mpsc` channel back to the event loop without blocking UI rendering.
   - Runs unprivileged DGRAM ICMP pings (`surge-ping`), TCP connect fallbacks, kernel ARP neighbour reads, sequential per-host name resolution (mDNS → NetBIOS UDP/137 → reverse DNS), and strictly on-demand TCP port checks (`Enter` on one selected host).

4. **Application State, Identity & Persistence ([`src/app.rs`](../src/app.rs), [`src/oui.rs`](../src/oui.rs), [`src/store.rs`](../src/store.rs))**
   - Maintains an IPv4-keyed in-memory device table (`BTreeMap<Ipv4Addr, Device>`) alongside a filtered/sorted display index (`order: Vec<Ipv4Addr>`).
   - Enriches MACs using the system OUI table (`/usr/share/hwdata/oui.txt` or `/usr/share/misc/oui.txt`), detects locally administered/randomized MACs (`first_byte & 0x02 != 0`), links rotated random MACs back to prior history by matching hostname, and persists device history atomically to `~/.local/share/home_wifi_scanner/devices.json`.

---

## 2. Async Scan, Name Lookup & Port Scan Sequence

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="architecture/scan-sequence-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="architecture/scan-sequence-light.svg">
  <img alt="Async Scan, Name Lookup and Port Scan Sequence" src="architecture/scan-sequence-light.svg">
</picture>

> Interactive version: [`docs/architecture/scan-sequence.html`](architecture/scan-sequence.html)

### Execution Phases

1. **Pre-Scan Safety Re-Check (`main.rs:72–90`)**
   - Every time `app.rescan_due()` becomes true (initial unlock, periodic interval, or manual `r`), the loop re-runs `net::detect()` and `net::network_id()` before spawning any probes.
   - If the host moved to a different network, `app.network_changed()` clears the current table, closes any active detail panel, refreshes Wi-Fi metadata, and immediately re-locks if the new network is not trusted.

2. **3-Phase Host Sweep (`scan::sweep`, `scan.rs:91–143`)**
   - **Phase 1 — ICMP DGRAM Ping**: Sends ICMP echo requests across all subnet hosts at `PING_CONCURRENCY = 1024` with a `1000ms` timeout using Linux unprivileged ping sockets (`surge-ping`). If ping sockets are unavailable, emits `Event::Warning` and falls back to TCP + ARP for all hosts.
   - **Phase 2 — TCP Probe Fallback**: Probes only hosts that ignored ping across 9 common ports (`80, 443, 22, 445, 62078, 7000, 554, 8080, 9100`) at `TCP_HOST_CONCURRENCY = 256` with a `500ms` timeout. Both a successful connect and `ConnectionRefused` (TCP RST) prove the host is alive.
   - **Phase 3 — Kernel ARP Table Read**: Calls `net::neighbours(&iface)` via `spawn_blocking` (`ip -j -4 neigh show dev <iface>`), discarding `FAILED` and `INCOMPLETE` entries and marking `REACHABLE | DELAY | PROBE | PERMANENT` entries as fresh. Emits `Event::SweepDone { neigh }`.

3. **Merge & Persist (`App::finish_sweep`, `app.rs:382–451`)**
   - Attaches MACs and vendors to seen hosts, adds fresh ARP-only responders (`Via::Arp`), inserts the local host (`Via::Local`, `0.0ms`, hostname from `/etc/hostname`), marks unseen hosts offline, persists `devices.json` atomically, and returns the list of online unnamed hosts (`need_names`).

4. **Async Name Resolution (`scan::resolve_names`, `scan.rs:173–191`)**
   - Resolves `need_names` at concurrency `16` with a `1s` timeout per step, stopping on the first match:
     1. **mDNS** (`avahi-resolve-address <ip>`, `kill_on_drop(true)`)
     2. **NetBIOS** (RFC 1002 wildcard `*` `NBSTAT` query over UDP `137`, extracting the first unique `0x00` workstation name in `netbios.rs`)
     3. **Reverse DNS** (`dns_lookup::lookup_addr` on `spawn_blocking`)
   - Emits `Event::Hostname { ip, name }`, which triggers `link_by_hostname()` and immediately saves `devices.json`.

5. **On-Demand Port Scan (`scan::port_scan`, `scan.rs:222–242`)**
   - Triggered only in TUI mode when the user presses `Enter` on a selected device. Probes 99 common TCP ports (`COMMON_PORTS`) at concurrency `64` (`500ms` timeout) and streams `PortOpen` / `PortProgress` / `PortsDone`. Closing the modal (`Esc`, `Enter`, or `q`) aborts the task's `JoinHandle` immediately.

---

## 3. Device Discovery, Identity & Persistence Dataflow

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="architecture/data-pipeline-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="architecture/data-pipeline-light.svg">
  <img alt="Device Discovery, Identity and Persistence Dataflow" src="architecture/data-pipeline-light.svg">
</picture>

> Interactive version: [`docs/architecture/data-pipeline.html`](architecture/data-pipeline.html)

### Key Identity & Persistence Mechanics

- **Two-Key Model (IP in Memory, MAC on Disk)**: Live rows in `App.devices` are keyed by `Ipv4Addr`, while durable records in `Store.devices` (`devices.json`) are keyed by lowercase MAC address (`Known { first_seen, last_seen, last_ip, hostname, vendor, nickname }`).
- **7-Day Startup Warm-Load (`App::load_known`)**: Devices seen within the last 7 days (`SHOW_KNOWN_FOR_DAYS = 7`) belonging to the current scan subnet appear immediately as offline rows on startup until confirmed online by a sweep.
- **Baseline & Tagging (`App::set_mac`)**:
  - When no `devices.json` file exists yet, `Store.first_run = true` establishes a baseline so nothing is marked `NEW`.
  - After the baseline run, unseen non-router/non-local devices are tagged `NEW` if they carry a manufacturer OUI MAC, or `new?` if they use a locally administered randomized MAC (`oui::is_random`: `mac[0] & 0x02 != 0`, displayed as `Private/random MAC`).
- **Rotated Random MAC Recovery (`App::link_by_hostname`)**: When a `NEW`/`new?` host resolves a hostname matching an offline remembered device in `Store.devices`, `home_wifi_scanner` transfers `first_seen` and `nickname` to the new MAC, clears the `NEW`/`new?` badge, and removes the stale old MAC entry.
- **Crash-Safe Storage (`Store::save`)**: Serializes `devices.json` to `devices.json.tmp` and atomically renames it into place. Both hostname resolutions and user nickname edits (`n`) persist immediately without waiting for the next sweep.

---

## 4. Home-Network Lock & Scanner Lifecycle

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="architecture/network-trust-lifecycle-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="architecture/network-trust-lifecycle-light.svg">
  <img alt="Home-Network Lock and Scanner Lifecycle" src="architecture/network-trust-lifecycle-light.svg">
</picture>

> Interactive version: [`docs/architecture/network-trust-lifecycle.html`](architecture/network-trust-lifecycle.html)

### Safety Invariants

| Guard | Enforcement Site | Behavior |
| --- | --- | --- |
| **RFC 1918 private range only** | `src/net.rs:96–101` | Refuses to start on public IPv4 addresses before touching the terminal. |
| **Subnet size cap** | `src/net.rs:102–106` | Subnets larger than `/22` are automatically narrowed to the local `/24` with a header warning. |
| **Home-network lock** | `src/config.rs:20–28`, `src/app.rs:143,243–255` | Requires matching Wi-Fi SSID **and** gateway MAC in `config.json`. While locked, `rescan_due()` is always `false`. |
| **Headless `--once` guard** | `src/once.rs:27–34` | Never prompts interactively; exits with an error if the current network has not already been approved in the TUI. |
| **Pre-sweep re-detection** | `src/main.rs:72–86`, `src/app.rs:259–273` | Re-checks the interface and network identity before every automatic or manual sweep, automatically re-locking if the user switches Wi-Fi. |
| **User-scoped port check** | `src/main.rs:133–144,162–167` | Never runs during sweeps; targets only the single highlighted IP on `Enter` and aborts immediately when closed. |

---

## Module Map

| File | Responsibility |
| --- | --- |
| [`src/main.rs`](../src/main.rs) | CLI argument parsing (`clap`), Tokio `select!` event loop, 10s Wi-Fi refresh, terminal key handling |
| [`src/app.rs`](../src/app.rs) | In-memory device table, roles/tags, 7-day history load, ARP merge, rotated-MAC linking, nicknames, live filter & sort |
| [`src/ui.rs`](../src/ui.rs) | Ratatui layout: Wi-Fi/subnet header, device table, status bar, lock modal, input box, port scan detail modal |
| [`src/once.rs`](../src/once.rs) | Headless `--once` runner with formatted table or `--json` serialization |
| [`src/net.rs`](../src/net.rs) | Default-route/address detection (`ip -j`), RFC 1918 & `/22` safety cap, ARP neighbour parsing, `nmcli` Wi-Fi info |
| [`src/config.rs`](../src/config.rs) | `NetworkId` matching (SSID + gateway MAC) and `~/.config/home_wifi_scanner/config.json` persistence |
| [`src/scan.rs`](../src/scan.rs) | Unprivileged 3-phase sweep (ICMP/TCP/ARP), mDNS/NetBIOS/rDNS name resolution, on-demand ~100-port TCP scan |
| [`src/netbios.rs`](../src/netbios.rs) | Pure-Rust RFC 1002 `NBSTAT` packet builder/parser over UDP port 137 |
| [`src/oui.rs`](../src/oui.rs) | System `oui.txt` parser and locally administered (random) MAC detection |
| [`src/store.rs`](../src/store.rs) | Atomic JSON persistence for `~/.local/share/home_wifi_scanner/devices.json` |
