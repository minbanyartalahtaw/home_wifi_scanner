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
│    IP            Tag     Hostname           Vendor                 Latency  │
│▶ ● 192.168.1.1   ROUTER  _gateway           T3 Technology Co.      18.1ms  │
│  ● 192.168.1.33                             Private/random MAC     316.4ms  │
│  ● 192.168.1.35          raspberrypi.local  Raspberry Pi Ltd       5.8ms    │
│  ● 192.168.1.36  YOU     my-laptop          Private/random MAC     0.0ms    │
╰─────────────────────────────────────────────────────────────────────────────╯
 Next scan in 42s   ↑↓/jk move · Enter ports · r rescan · s sort · q quit
```

## Features

- **Finds devices** on your local subnet: IP, MAC, vendor, hostname, latency, online/offline.
- **Wi-Fi info header**: SSID, signal, channel, link rate, security.
- **Tags**: `ROUTER` (your gateway), `YOU` (this machine), `NEW` (never seen before).
- **Remembers devices** between runs, with first-seen / last-seen times.
- **Port check on demand**: select a device, press `Enter` to see which common ports are open.
- **Auto rescan** every 60 seconds, or press `r`.
- **No root needed.**

## Requirements

- Linux (tested on Fedora) with NetworkManager (`nmcli`) and iproute2 (`ip`)
- Rust toolchain ([rustup](https://rustup.rs)) and a C linker (`sudo dnf install gcc` / `sudo apt install build-essential`)
- Optional: `avahi` (for `.local` hostnames), `hwdata` (for vendor names)
- Unprivileged ping enabled (default on Fedora and most modern distros):
  `sysctl net.ipv4.ping_group_range` should include your group id

## Build & run

```sh
git clone <your-repo-url>
cd home_wifi_scanner
cargo run --release
```

## Keys

| Key               | Action                                      |
| ----------------- | ------------------------------------------- |
| `↑` `↓` / `j` `k` | Move selection                              |
| `Enter`           | Port check of selected device               |
| `Esc`             | Close panel / quit                          |
| `r`               | Rescan now                                  |
| `s`               | Change sort (IP, status, vendor, last seen) |
| `q`               | Quit                                        |

## How it works

| What            | How                                                                                                                                                                                                           |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Which network   | The interface with the default route. Only private ranges (`10.x`, `172.16–31.x`, `192.168.x`) are allowed. Subnets larger than `/22` are narrowed to your own `/24`. VPN / Tailscale interfaces are ignored. |
| Finding devices | ICMP ping (unprivileged ping socket) + TCP connect to a few common ports + the kernel ARP table.                                                                                                              |
| Vendor          | First 3 bytes of the MAC looked up in `/usr/share/hwdata/oui.txt`. Randomized MACs (phones, laptops) show as `Private/random MAC`.                                                                            |
| Hostname        | mDNS (`avahi-resolve-address`), then reverse DNS. Blank if the device and router don't answer.                                                                                                                |
| Ports           | TCP connect to ~100 common ports, only for the device you select.                                                                                                                                             |
| History         | Saved to `~/.local/share/home_wifi_scanner/devices.json`. Delete it to reset.                                                                                                                                 |

## Project layout

```
src/
├── main.rs   event loop and keys
├── app.rs    app state, tags, sorting
├── ui.rs     drawing (ratatui)
├── net.rs    network/interface detection, ARP table, Wi-Fi info
├── scan.rs   device sweep, hostname lookup, port check
├── oui.rs    MAC vendor lookup
└── store.rs  saved device history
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

The app is built to stay local: it refuses non-private IP ranges, only scans the
subnet you are connected to, and never port-scans anything unless you ask for
one device. Scanning networks without permission may be illegal where you live.
You are responsible for how you use this tool.

## License

Personal project. No warranty — use at your own risk.
