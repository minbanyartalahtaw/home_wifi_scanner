# home_wifi_scanner

A small terminal (TUI) app, written in Rust, that shows what is connected to **your own home network**.

> ⚠️ **Personal use only.** This is a tool for checking _your own_ home network.
> Do not use it to scan, attack, or spy on networks or devices you do not own
> or do not have permission to check. See [Responsible use](#responsible-use).

```
╭ home_wifi_scanner ──────────────────────────────────────────────────────────╮
│Wi-Fi MyHomeWiFi  signal 83%  ch 10  rate 1170 Mbit/s  security WPA2         │
│Iface wlp0s20f3  IP 192.168.1.36/24  Gateway 192.168.1.1  Scanning 192.168.1.0/24 (254 hosts)
╰─────────────────────────────────────────────────────────────────────────────╯
╭ Devices: 5 online / 5 listed  (sort: IP) ───────────────────────────────────╮
│    IP            Tag     Name               Vendor                 Latency  │
│▶ ● 192.168.1.1   ROUTER  _gateway           T3 Technology Co.      18.1ms   │
│  ● 192.168.1.33  new?                       Private/random MAC     316.4ms  │
│  ● 192.168.1.35          Media box          Raspberry Pi Ltd       5.8ms    │
│  ● 192.168.1.36  YOU     my-laptop          Private/random MAC     0.0ms    │
╰─────────────────────────────────────────────────────────────────────────────╯
 Next scan in 42s   ↑↓/jk move · Enter ports · n nickname · / filter · r rescan · s sort · q quit
```

## Features

- **Home network lock**: only scans networks you have approved as home (see below).
- **Finds devices** on your local subnet in about 3–5 seconds: IP, MAC, vendor, name, latency, online/offline.
- **Names** from mDNS, NetBIOS (Windows PCs, NAS boxes) and reverse DNS.
- **Nicknames**: press `n` to name a device ("Mom's phone"). Saved by MAC address.
- **Filter**: press `/` to show only devices matching an IP, name, vendor or MAC.
- **Wi-Fi info header**: SSID, signal, channel, link rate, security.
- **Tags**: `ROUTER` (your gateway), `YOU` (this machine), `NEW` (never seen before), `new?` (unknown random MAC; may be a known phone that changed its MAC).
- **Remembers devices** between runs, with first-seen / last-seen times. A phone that rotates its random MAC is recognised again by its hostname.
- **Port check on demand**: select a device, press `Enter` to see which common ports are open.
- **Auto rescan** every 60 seconds (change with `--interval`), or press `r`.
- **One-shot mode**: `--once` prints a table (or `--json`) and exits.
- **No root needed.**

## Requirements

- Linux (tested on Fedora) with NetworkManager (`nmcli`) and iproute2 (`ip`)
- Rust toolchain ([rustup](https://rustup.rs)) and a C linker (`sudo dnf install gcc` / `sudo apt install build-essential`)
- Optional: `avahi` (for `.local` names), `hwdata` (for vendor names)
- Unprivileged ping enabled (default on Fedora and most modern distros):
  `sysctl net.ipv4.ping_group_range` should include your group id

## Build & run

```sh
git clone <your-repo-url>
cd home_wifi_scanner
cargo run --release
```

The first time you run it on a network, it asks whether this is your home
network. Nothing is sent until you press `y`.

### Options

```
home_wifi_scanner [OPTIONS]

  -i, --interval <SECS>  Seconds between automatic rescans (min 10) [default: 60]
      --once             Scan once, print the devices, and exit (no TUI)
      --json             With --once: print JSON instead of a table
  -h, --help             Print help
  -V, --version          Print version
```

`--once` only works on a network you have already approved in the TUI.

```sh
cargo run --release -- --once
cargo run --release -- --once --json > devices.json
```

## Keys

| Key               | Action                                       |
| ----------------- | -------------------------------------------- |
| `↑` `↓` / `j` `k` | Move selection                               |
| `g` / `G`         | Jump to top / bottom                         |
| `Enter`           | Port check of selected device                |
| `n`               | Set nickname (save empty to remove)          |
| `/`               | Filter by IP, name, vendor or MAC            |
| `Esc`             | Close panel / clear filter (never quits)     |
| `r`               | Rescan now                                   |
| `s`               | Change sort (IP, status, vendor, last seen)  |
| `q`               | Quit                                         |
| `y` / `n`         | On the lock screen: trust this network / quit |

## How it works

| What            | How                                                                                                                                                                                                           |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Which network   | The interface with the default route. Only private ranges (`10.x`, `172.16–31.x`, `192.168.x`) are allowed. Subnets larger than `/22` are narrowed to your own `/24`. VPN / Tailscale interfaces are ignored. |
| Home lock       | A network is identified by its Wi-Fi SSID **and** the router's MAC address, so a café with the same SSID or the same `192.168.1.1` does not count as home. Approved networks are saved in `~/.config/home_wifi_scanner/config.json`. The network is checked again before every scan, so switching Wi-Fi while the app is open locks it again. |
| Finding devices | 1) ping every address at once, 2) TCP connect to a few common ports only for the ones that didn't answer, 3) read the kernel ARP table. Takes about 3–5 seconds for a `/24`.                                    |
| Vendor          | First 3 bytes of the MAC looked up in `/usr/share/hwdata/oui.txt`. Randomized MACs (phones, laptops) show as `Private/random MAC`.                                                                            |
| Name            | Your nickname if set. Otherwise mDNS (`avahi-resolve-address`), then NetBIOS (UDP 137), then reverse DNS. Blank if nothing answers.                                                                        |
| Ports           | TCP connect to ~100 common ports, only for the device you select.                                                                                                                                             |
| History         | Saved to `~/.local/share/home_wifi_scanner/devices.json` (with nicknames). The first run is a baseline, so nothing is `NEW` until the second run. Delete the file to reset.                                 |

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture/system-architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture/system-architecture-light.svg">
  <img alt="home_wifi_scanner System Architecture" src="docs/architecture/system-architecture-light.svg">
</picture>

`home_wifi_scanner` runs as a single unprivileged Rust/Tokio process: every scan is gated by an RFC 1918 / `/22` scope check and an SSID + gateway-MAC home lock (`config.json`) before running the 3-phase host sweep (DGRAM ICMP → TCP fallback → kernel ARP), mDNS/NetBIOS/rDNS name lookup, and atomic `devices.json` persistence.

See [**docs/architecture.md**](docs/architecture.md) for the full architecture guide, including sequence, dataflow, and home-lock lifecycle diagrams (plus interactive HTML views in [`docs/architecture/`](docs/architecture/)).

## Project layout

```
src/
├── main.rs     CLI flags, event loop and keys
├── app.rs      app state, tags, nicknames, filter, sorting (+ tests)
├── ui.rs       drawing (ratatui)
├── once.rs     --once table / JSON output
├── config.rs   home network lock (+ tests)
├── net.rs      network detection, ARP table, Wi-Fi info (+ tests)
├── scan.rs     device sweep, name lookup, port check
├── netbios.rs  NetBIOS name query (+ tests)
├── oui.rs      MAC vendor lookup (+ tests)
└── store.rs    saved device history
```

## Development

```sh
cargo test                  # 40 tests, no network needed
cargo clippy --all-targets  # lint
```

## Responsible use

This project is a **personal home-network tool**. It is meant to help you see
and understand the devices on a network **you own or manage**.

- ✅ Use it on your own home network.
- ✅ Use it on a network where the owner has given you permission.
- ❌ Do **not** use it on networks you do not own or have no permission to scan
  (public Wi-Fi, work, school, neighbours, etc.).
- ❌ Do **not** use it to attack, break into, track, or invade the privacy of
  other people or their devices.

The app is built to stay local: it only scans networks you have approved as
home, refuses non-private IP ranges, only scans the subnet you are connected to,
and never port-scans anything unless you ask for one device. Only press `y` on
the lock screen for a network that is yours. Scanning networks without permission may be illegal where you live.
You are responsible for how you use this tool.

## License

Personal project. No warranty — use at your own risk.
