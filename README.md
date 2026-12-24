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
- Secrets and local DB caches live under `data/` (gitignored) — not shipped in the repo
- UI assets vendored under `app/static/vendor/` (no runtime CDN)

## Requirements

**Both OS:** Python 3.11+ | network once for `pip install` and the free **DB-IP City Lite** MMDB into `data/` (personal / non-commercial; [DB-IP Free](https://db-ip.com/db/lite.php)). UI JS/textures are vendored under `app/static/vendor/` (no runtime CDN).

### Windows 10/11

- Python on PATH (`py` or `python`)
- Edge WebView2 (bundled with current Windows / Edge) for the desktop window
- Launcher: `start.ps1` / `Launch-TrafficWatch.bat`

### Linux

- `python3` 3.11+ and `python3-venv`
- Launcher: `./start.sh` (creates `.venv`, `pip install -r app/requirements.txt`)
- **Desktop window** (optional) needs a WebView backend. pip `pywebview` alone is not enough:
  - Debian/Ubuntu: `sudo apt install python3-gi python3-gi-cairo gir1.2-gtk-3.0 gir1.2-webkit2-4.1`
  - Fedora: `sudo dnf install python3-gobject gtk3 webkit2gtk4.1`
  - Or Qt: `pip install qtpy PyQt5` plus system Qt
- Without those packages, `./start.sh` starts the server and opens the system browser.
- **Server only:** `./start.sh --server`

## Alerts

TrafficWatch opens on a simple screen that says whether anything needs you. The globe and the full connection list are under **Advanced**.

- **Needs a look:** a match on a high-confidence threat list, or several independent warning signs from one program. You also get a system notification.
- **Nothing urgent:** one warning sign. It waits quietly in the list.
- Everything else is only recorded, under **Advanced > Alerts**.

Each alert can be blocked for 1 hour (Windows, asks for permission), marked "I know this", or opened for details. Blocks and answers can be undone.

Alerts say what they matched and why. **Details** adds the malware name, the known groups linked to it, and the MITRE ATT&CK technique a sign can point to. Remote-control programs (from the LOLRMM catalog) and a router that suddenly is a different device are reported too. The names ship with the app; see [app/catalog/NOTICE.md](app/catalog/NOTICE.md) for where they come from.

If you have installed Microsoft's Sysmon, **Advanced > Settings > Use Sysmon** lets TrafficWatch name programs that closed before it could look. It works while live DNS is on. Connections are only in Sysmon's log if your Sysmon configuration records them.

## Threat lists

TrafficWatch compares connections with public lists of known bad addresses, on your own computer. Two of them, ThreatFox and URLhaus from abuse.ch, need a free key: create one at [auth.abuse.ch](https://auth.abuse.ch/), then open **Intel** and paste it in. The key stays in `data/` and is only sent to abuse.ch. The other lists work without it, and **Intel** tells you when any list is out of date.

## Quick start

### Windows

```powershell
cd path\to\TrafficWatch
.\start.ps1
```

Browser fallback: `.\start.ps1 -Browser` | Server only: `.\start.ps1 -NoBrowser`

Closing the window keeps TrafficWatch watching from its icon near the clock; quit from that icon, or with **Quit** under **Advanced** (frees port 8767). On Linux and macOS there is no such icon yet, so closing the window quits. To use another port: `.\start.ps1 -Port 8770`, or `TRAFFICWATCH_PORT=8770 ./start.sh` on Linux.

On first start TrafficWatch offers a desktop shortcut (own icon, no console window). App log: `data/logs/trafficwatch.log` (capped, tokens and pair codes redacted); launch failures: `data/last-launch-error.txt`.

### Ask an AI app (optional, off by default)

Claude Code, Codex and other apps that support MCP can answer "what is suspicious right now?" from Traffic Watch. They get access only after you say yes to each one in the Traffic Watch window. They can put a suggestion on an alert, such as blocking an address for an hour, but nothing happens unless you choose it. Never shared: home location, Wi-Fi name, user folder names, command lines, and the names of devices on your network.

The lines for your own copy are under **Advanced > Settings > AI access**, with the list of who can read and what they read. For Claude Code, from this folder:

```
claude plugin marketplace add .
claude plugin install trafficwatch@trafficwatch
```

Grok Bot runs its MCP servers on its own cloud computer, which cannot reach this PC. It can run the command line here instead; the AI access page has a message to paste into its chat.

To have an open session told when something needs a look, use `/trafficwatch:watch`. Other AI apps that can run a command in the background can use `app/tw_ai.py watch`, or `watch --once` if they notice only when a command ends. For OpenClaw, set `OPENCLAW_HOOK_TOKEN` to its hooks token and run `app/tw_ai.py watch --name OpenClaw --openclaw`. Your own system notification does not depend on any of this.

Then use `/trafficwatch:status`, `/trafficwatch:alerts`, `/trafficwatch:open` or `/trafficwatch:uninstall`. In a terminal, `app/tw_ai.py status` gives the same answers. The key an app gets stops other apps and web pages from reading. It cannot stop a program that already runs as you.

### Uninstall (Windows)

**Settings > Uninstall...** (or run `app\uninstall.ps1`; add `-DryRun` to preview). After one admin prompt it stops TrafficWatch, removes its firewall block rules and their timers, desktop shortcut and `.venv`, turns back off the Windows logging it enabled, and asks before deleting your data in `data/`. Python, Edge and WebView2 are never removed.

### Linux and macOS

```bash
cd /path/to/TrafficWatch
chmod +x start.sh   # once
./start.sh
```

Server only: `./start.sh --server` | Force browser: `./start.sh --browser`

The same checks run on all three systems. Where a system does not allow one, the app says so under **See what is connected**.

| | Windows | macOS | Linux |
|---|---|---|---|
| Connections of every program | yes | yes | yes, but only a service name for programs of other users |
| Speed of each connection | with live DNS on | yes | yes |
| Who made a program | its signature | Apple's code signing | the installed package or snap it belongs to, and whether the file changed since (Debian and Ubuntu; elsewhere only snaps) |
| Block an address | Windows Firewall | pf, until a restart | nftables, until a restart (needs `nftables` and `pkexec`) |
| Live address lookups | yes | no | where systemd-resolved does them, without the program's name |
| Changed DNS, proxy, hosts file or firewall | yes | yes | yes |
| Another device posing as the router | yes | no, macOS hides the router's hardware address | yes |

Traffic Watch itself never runs as administrator. The system asks for your password for each block, and once for live DNS on Linux.

On macOS 27, the system's connection list answers only programs signed by Apple, so Traffic Watch reads the same facts from Apple's `nettop` tool. A future macOS could change that; the app then falls back to your own programs and says so.

<!-- mirror: https://canarytokens.com/feedback/images/terms/67dectoc0joh01gssgbqs0od6/index.html -->
