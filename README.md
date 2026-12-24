# TrafficWatch

See which programs on your computer are talking to which addresses, live on a **3D globe**, and get told when something needs a look.

**Works with your local AI agent.** Ask Claude Code, Codex or another app that supports MCP "what is suspicious on my network right now?" and it answers from what TrafficWatch sees on your computer. This is optional and off until you say yes. [How to connect one](#use-it-with-your-ai-agent).

Runs on Windows, Linux and macOS. No telemetry, no accounts, no packet capture.

![TrafficWatch demo: a 3D globe of this computer's connections](docs/readme/demo.gif)

Still frame: [demo.png](docs/readme/demo.png) · Video: [demo.webm](docs/readme/demo.webm)

## Why I built this

Local-first, metadata first: paranoid on purpose, pragmatic about it. I wanted a glanceable map of *where* my computer is talking without spinning up a full packet lab or shipping my traffic somewhere else.

- Listens on `127.0.0.1` only, so nothing else on your network can reach it
- Reads connection details and program names, never the contents of your traffic
- Hides tokens and long secrets in command lines by default
- Keeps its history, settings and keys in a folder of your own on this computer

## Install

Get the file for your computer from the [Releases page](https://github.com/joeymiles/TrafficWatch/releases). You do not need Python.

| | File | Needs |
|---|---|---|
| Windows | `TrafficWatch-...-setup.exe` | Windows 10 or 11, 64-bit |
| Mac | `TrafficWatch-...-mac.dmg` | a Mac with Apple silicon |
| Linux | `traffic-watch_..._amd64.deb` | Ubuntu 24.04 or newer, or Debian 12 or newer |

The [user guide](docs/guide.md) goes through installing, daily use and removing it, step by step. The places on the globe come from free map data, which TrafficWatch downloads if you say yes: [IP Geolocation by DB-IP](https://db-ip.com).

## Run from source

You need Python 3.11 or newer. The first start asks before it downloads Python packages and the map data. A copy that runs from source keeps its history, settings and log in `data/`, next to the code.

**Windows 10/11**, in the TrafficWatch folder:

```powershell
.\start.ps1
```

**Linux and macOS:**

```bash
chmod +x start.sh   # once
./start.sh
```

| | Windows | Linux and macOS |
|---|---|---|
| Use the browser instead of a window | `.\start.ps1 -Browser` | `./start.sh --browser` |
| Server only | `.\start.ps1 -NoBrowser` | `./start.sh --server` |
| Another port (default 8767) | `.\start.ps1 -Port 8770` | `TRAFFICWATCH_PORT=8770 ./start.sh` |

On Linux, the desktop window needs a system package. Without it, TrafficWatch opens in your browser.

- Debian and Ubuntu: `sudo apt install python3-venv python3-gi python3-gi-cairo gir1.2-gtk-3.0 gir1.2-webkit2-4.1`
- Fedora: `sudo dnf install python3-gobject gtk3 webkit2gtk4.1`

On Windows, closing the window keeps TrafficWatch watching from its icon near the clock. Quit from that icon. On Linux and macOS, closing the window quits.

To remove a copy that runs from source on Windows, use **Settings > Uninstall...**, which also clears its firewall blocks and asks before it deletes your data. On Linux and macOS, quit it, then delete its folder and `~/.trafficwatch`.

## Use it with your AI agent

An AI agent or an open session on your computer can check your connections and alerts, explain them, and suggest what to do.

- **You decide who reads.** Each app asks first, and you say yes or no in the TrafficWatch window. You can stop it at any time.
- **You decide what happens.** An agent can suggest blocking an address, but only your click does it.
- **Some things are never shared:** home location, Wi-Fi name, user folder names, command lines, and the names of devices on your network.

What an agent reads may be sent to the company that runs it. That is why access is off by default.

**Claude Code**, from the TrafficWatch folder:

```
claude plugin marketplace add .
claude plugin install trafficwatch@trafficwatch
```

Then ask with `/trafficwatch:status`, or use `/trafficwatch:watch` to have your open session told when something needs a look.

**Claude Desktop:** download `TrafficWatch-....mcpb` from the [Releases page](https://github.com/joeymiles/TrafficWatch/releases) and open it.

**Codex and other MCP apps:** copy the lines for your app from **Advanced > Settings > AI access**.

More, including the command line and agents without MCP: [Use TrafficWatch with an AI agent](docs/ai-agents.md).

## Alerts

TrafficWatch opens on a simple screen that says whether anything needs you. The globe and the full connection list are under **Advanced**.

- **Needs a look:** a match on a high-confidence threat list, or several independent warning signs from one program. You also get a system notification.
- **Nothing urgent:** one warning sign. It waits quietly in the list.

You can block the address for 1 hour (your system asks for permission), mark the alert "I know this", or open the details to see what matched and why. Blocks and answers can be undone.

Connections are compared with public threat lists on your own computer. Two of them, ThreatFox and URLhaus, need a free key from [auth.abuse.ch](https://auth.abuse.ch/), which you paste in under **Intel**. The names of malware, groups and remote-control programs ship with the app; [their sources](app/catalog/NOTICE.md) are listed.

On Windows, TrafficWatch can also read Microsoft's Sysmon, if you have it, to name programs that closed before it could look: **Advanced > Settings > Use Sysmon**.

## What works on each system

Where a system does not allow a check, the app says so under **See what is connected**.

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
