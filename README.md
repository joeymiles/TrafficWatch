# TrafficWatch

Local-only live **3D globe** of where your local PC/Laptop's TCP/UDP traffic is routing (inbound/outbound). Dark UI with globe.gl arcs and a live connection list — not Wireshark/Nmap.

**Bind:** `127.0.0.1` only | **Default port:** `8767` | **Shell:** pywebview desktop  
No telemetry. No accounts. No packet capture / payload decode / port scanning.

## Demo

![TrafficWatch demo — local 3D globe of your local PC/Laptop's connections](docs/readme/demo.gif)

Still frame: [demo.png](docs/readme/demo.png) · Video: [demo.webm](docs/readme/demo.webm)

## Why I built this

Local-first, metadata first — paranoid on purpose, pragmatic about it. I wanted a glanceable map of *where* my local PC/Laptop is talking without spinning up a full packet lab or shipping my traffic somewhere else. Connection endpoints, process names, rough geo — enough signal to notice weird outbound paths, not a packet dump. Runs on the box, stays on the box.

- Binds `127.0.0.1` only (no LAN expose)
- No telemetry, no accounts, no cloud sync
- No packet capture, payload decode, or port scanning — connection metadata and process context only
- Command lines are redacted by default (tokens / long secrets masked); reveal is authenticated and not persisted
- Wi‑Fi network name is not written into alert history; it is only shown on your own screen.
- History, settings and keys stay in a folder of your own on this computer
- UI assets vendored under `app/static/vendor/` (no runtime CDN)

## Install

Get the file for your computer from the [Releases page](https://github.com/joeymiles/TrafficWatch/releases). You do not need Python.

| | File | Needs |
|---|---|---|
| Windows | `TrafficWatch-...-setup.exe` | Windows 10 or 11, 64-bit |
| Mac | `TrafficWatch-...-mac.dmg` | a Mac with Apple silicon |
| Linux | `traffic-watch_..._amd64.deb` | Ubuntu 24.04 or newer, or Debian 12 or newer |

The [user guide](docs/guide.md) goes through installing, daily use and removing it, step by step.

The places on the globe come from the free DB-IP City Lite database, which Traffic Watch downloads if you say yes. [IP Geolocation by DB-IP](https://db-ip.com).

## Alerts

TrafficWatch opens on a simple screen that says whether anything needs you. The globe and the full connection list are under **Advanced**.

- **Needs a look:** a match on a high-confidence threat list, or several independent warning signs from one program. You also get a system notification.
- **Nothing urgent:** one warning sign. It waits quietly in the list.
- Everything else is only recorded, under **Advanced > Alerts**.

Each alert can be blocked for 1 hour (your system asks for permission), marked "I know this", or opened for details. Blocks and answers can be undone.

Alerts say what they matched and why. **Details** adds the malware name, the known groups linked to it, and the MITRE ATT&CK technique a sign can point to. Remote-control programs (from the LOLRMM catalog) and a router that suddenly is a different device are reported too. The names ship with the app; see [app/catalog/NOTICE.md](app/catalog/NOTICE.md) for where they come from.

If you have installed Microsoft's Sysmon, **Advanced > Settings > Use Sysmon** lets TrafficWatch name programs that closed before it could look. It works while live DNS is on. Connections are only in Sysmon's log if your Sysmon configuration records them.

## Threat lists

TrafficWatch compares connections with public lists of known bad addresses, on your own computer. Two of them, ThreatFox and URLhaus from abuse.ch, need a free key: create one at [auth.abuse.ch](https://auth.abuse.ch/), then open **Intel** and paste it in. The key stays on this computer and is only sent to abuse.ch. The other lists work without it, and **Intel** tells you when any list is out of date.

## Run from source

This needs Python 3.11 or newer. A copy that runs from source keeps its history, settings and log in `data/`, next to the code.

**Windows:** `.\start.ps1`. For a browser instead of the window add `-Browser`, for the server alone `-NoBrowser`, and for another port `-Port 8770`.

**Linux and Mac:** `./start.sh`. For a browser instead of the window add `--browser`, for the server alone `--server`, and for another port start it with `TRAFFICWATCH_PORT=8770 ./start.sh`.

On Linux the window needs a system package. Without it, Traffic Watch opens in your browser.

- Debian and Ubuntu: `sudo apt install python3-venv python3-gi python3-gi-cairo gir1.2-gtk-3.0 gir1.2-webkit2-4.1`
- Fedora: `sudo dnf install python3-gobject gtk3 webkit2gtk4.1`

To remove a copy that runs from source on Windows, use **Settings > Uninstall...**. On Linux and Mac, quit it and delete its folder and `~/.trafficwatch`.

## Ask an AI app (optional, off by default)

Claude Code, Codex and other apps that support MCP can answer "what is suspicious right now?" from Traffic Watch. They get access only after you say yes to each one in the Traffic Watch window. They can put a suggestion on an alert, such as blocking an address for an hour, but nothing happens unless you choose it. Never shared: home location, Wi-Fi name, user folder names, command lines, and the names of devices on your network.

For Claude Desktop, download `TrafficWatch-....mcpb` from the [Releases page](https://github.com/joeymiles/TrafficWatch/releases) and open it.

The lines for your own copy are under **Advanced > Settings > AI access**, with the list of who can read and what they read. For Claude Code, from this folder:

```
claude plugin marketplace add .
claude plugin install trafficwatch@trafficwatch
```

Grok Bot runs its MCP servers on its own cloud computer, which cannot reach this PC. It can run the command line here instead; the AI access page has a message to paste into its chat.

To have an open session told when something needs a look, use `/trafficwatch:watch`. Other AI apps that can run a command in the background can use `app/tw_ai.py watch`, or `watch --once` if they notice only when a command ends. For OpenClaw, set `OPENCLAW_HOOK_TOKEN` to its hooks token and run `app/tw_ai.py watch --name OpenClaw --openclaw`. Your own system notification does not depend on any of this.

Then use `/trafficwatch:status`, `/trafficwatch:alerts`, `/trafficwatch:open` or `/trafficwatch:uninstall`. In a terminal, `app/tw_ai.py status` gives the same answers. The key an app gets stops other apps and web pages from reading. It cannot stop a program that already runs as you.

## What works on each system

The same checks run on all three systems. Where a system does not allow one, the app says so under **See what is connected**.

| | Windows | macOS | Linux |
|---|---|---|---|
| Connections of every program | yes | yes | yes, but only a service name for programs of other users |
| Speed of each connection | with live DNS on | yes | yes |
| Who made a program | its signature | Apple's code signing | the installed package or snap it belongs to, and whether the file changed since (Debian and Ubuntu; elsewhere only snaps) |
| Block an address | Windows Firewall | pf, until a restart | nftables, until a restart (needs `nftables` and `pkexec`) |
| Live address lookups | yes | no | where systemd-resolved does them, without the program's name |
| Changed DNS, proxy, hosts file or firewall | yes | yes | yes |
| Another device posing as the router | yes | in the signed app | yes |

Traffic Watch itself never runs as administrator. The system asks for your password for each block, and once for live DNS on Linux.

macOS 27 gives its connection list and the identity of your router only to signed programs. The Mac app from the Releases page is signed and sees both. A copy that runs from source reads its connections from Apple's `nettop` tool instead, and cannot warn when another device takes the router's place.
