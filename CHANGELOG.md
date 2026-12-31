# Changelog

## 1.8.1

- The window opens on Ubuntu 24.04 and other Linux systems that cannot read the kind of icon file Windows uses. There, no window appeared before.
- A web page that another program on this computer serves can no longer use an open Traffic Watch browser tab to quit it, clear its history or open the uninstaller. The Traffic Watch window keeps its sign-in to itself, so this was only possible in a browser.
- Opening Traffic Watch again brings its window back on Linux when it was minimized or behind other windows.
- The page is told when its window is minimized or hidden, so that the globe stops drawing. That message did not get through before.
- **Settings** no longer shows what this system does not have, such as a line about Sysmon on Linux and live DNS on macOS. The credit for the map data is readable while the side panel is closed.
- A small window no longer leaves part of itself empty or cuts off the name of the closed side panel.

## 1.8.0

- A setup file for Windows. It needs no Python and no administrator password, and installs for the person who runs it. Remove Traffic Watch from Windows Settings or with **Settings > Uninstall...**: that also clears its firewall blocks and their timers, and asks before it deletes the history.
- An app for Macs with Apple silicon, and a package for Ubuntu and Debian. Neither needs a separate Python download. **Settings > Uninstall...** removes them, their firewall blocks and their login entry, and asks before it deletes the history.
- An installed copy keeps its history and settings in the user's data folder, apart from the program, so an update cannot touch them. A copy run from its own folder still keeps them in `data/`.
- The map data downloads in the background, so the window opens at once. If you skipped it, the globe now offers it. The globe credits DB-IP for the map data.

## 1.7.3

- A program that is named like a browser, or like a system program that looks up addresses, no longer skips some checks when it has no known maker. A browser that nobody signed can now get an entry for its address lookups. These entries never interrupt you.

## 1.7.2

- On Linux, a program could call itself after a system program or a browser, and some alerts then left it alone. Now its file has to match the name. On macOS, a system name also counts only when Apple signed the program.

## 1.7.1

- Lines that All, Out, In or Listen hide leave the globe at once. Before, they stayed for 8 seconds in a darker blue, so Listen looked as if it had lines of its own. Connections that really close still fade.
- When In or Listen leaves the globe empty, a short line on it says why.
- **Established**, **Mapped** and **Hide private** turn gray when they would change nothing on screen, and each says on hover what it does.

## 1.7.0

### macOS and Linux
- Every connection is listed on both, with its program and its speed. On macOS the list was empty before.
- Who made a program is checked with Apple's code signing on macOS, and with the package or snap it came from on Linux.
- Blocking an address works on both. The system asks for your password, ends a timed block by itself, and forgets blocks at a restart. No other firewall rule is touched.
- Changes to DNS servers, proxy, hosts file and firewall are noticed on both, and networks are recognized.
- Live address lookups on Linux, where systemd-resolved does them.
- The folders, program names and system tools that alerts look at now include those of macOS and Linux.
- **See what is connected** lists what the system does not let Traffic Watch see or do.
- `start.sh` also starts Traffic Watch on macOS. The data folder can only be opened by you.

## 1.6.2

- Quitting TrafficWatch takes its icon near the clock away. Before, Windows often kept it until the mouse passed over it, so several could pile up. If TrafficWatch is ended abruptly, the next start removes the old icon.

## 1.6.1

- An AI app's request to read now also shows in the Advanced view. Before, it only showed on the simple screen, or under **Settings > AI access**.
- While it waits for permission, an AI app is told each step to pass on, with the names of the buttons.

## 1.6.0

### Alerts that explain themselves
- A threat-list alert names the malware when the list does, says how sure the list is, and shows under **Details** which known groups are linked to that malware. A linked group is background, not blame, and never changes how serious an alert is.
- Details name the attacker technique a sign can point to, with its MITRE ATT&CK number.
- ThreatFox lists an address with the port malware used. Another port of it still interrupts when anything else looks wrong: no known maker, an unusual port or folder, regular calls, a second list, several reported ports, or a Windows tool that attackers borrow. Otherwise it is a quiet entry, because an innocent site can share the address.

### New checks
- Remote-control programs such as AnyDesk and TeamViewer get a quiet entry the first time they talk to the internet: did you install this? They never interrupt on their own.
- TrafficWatch notices when the router on your network is suddenly a different device. It interrupts only if the new device was already on the network as something else, which is how a stand-in looks. Changing networks, sleep and VPNs do not count.
- Optional: if you use Microsoft's Sysmon, TrafficWatch can read its log to name programs that closed before it could look. Off by default, under **Advanced > Settings**. It needs live DNS to be on, and never reads command lines.

## 1.5.0

### An AI app can be told, and can suggest
- `/trafficwatch:watch` in Claude Code, or `app/tw_ai.py watch` for other AI apps, tells an open session when something needs a look now. OpenClaw can be woken through its local webhook.
- An AI app you allowed can put a suggestion on an alert: block the address for an hour, end the program, or that it looks expected. The card shows who suggests it and why, in its own words.
- Nothing happens unless you choose it in the window. Ending a program asks once more, and checks that it is still the same program.
- You can dismiss a suggestion, and stop suggestions from any app under **AI access**. Each one is in the log.

## 1.4.0

### Ask an AI app about your traffic
- Claude Code, Codex and other AI apps that support MCP can ask Traffic Watch what is suspicious right now, look into an alert, and list what is connected. They can only read.
- Access is off until you allow each app in the Traffic Watch window. The request says why the answer is no until you decide, and shows a code so you know which app is asking.
- Home location, Wi-Fi name, user folder names, command lines and the names of devices on your network are never shared.
- **Advanced > Settings > AI access** shows who can read, what each app read, and stops access with one click.
- Text chosen by programs and websites is shortened and labelled, so an AI is less likely to follow it.
- Claude Code plugin with `/trafficwatch:status`, `/trafficwatch:alerts`, `/trafficwatch:open` and `/trafficwatch:uninstall`.
- The same answers are available in a terminal with `app/tw_ai.py`.

## 1.3.4

- The arrow on the collapsed Live connections panel no longer covers the first letter.

## 1.3.3

- Every launch opens on **All** connections. The Listen filter used to be remembered, and it has nothing to draw, so the globe opened empty.
- Lines on the globe carry an arrowhead that shows which way the connection was opened: away from home for outbound, toward home for inbound. The legend shows the same arrows.
- Listen is now gray, so it no longer looks like outbound. Inbound stays purple.

## 1.3.2

- Lines on the globe move again. Since 1.2.0 they stood still as short stubs, which made connections easy to miss.

## 1.3.1

- The history file no longer grows by tens of megabytes a day. Upload speeds are saved once a minute per program instead of every two seconds, and older ones are thinned out once at the next start. Every reading is still checked for unusual uploads.
- After a restart, the usual upload speed of a busy program is worked out from its newest readings, not its oldest.

## 1.3.0

### Live DNS helper rewritten (Windows)
- The helper that shows live DNS, direction and bytes is now a small compiled program instead of a PowerShell script, and uses far less processor.
- It listens to Windows directly. It no longer turns on Windows event logs or connection auditing.
- Direction is only called confirmed when the helper saw the connection open. Before, connections that were already open were called outgoing, and an incoming one could turn into outgoing.
- DNS answers now include IPv6 addresses.
- Only the running TrafficWatch can read from the helper, and Windows starts only the exact helper that came with this version.
- Saying no to Windows, or a helper that cannot start, now gives a clear message at once.

## 1.2.0

### Clear alerts
- Three levels. Only a match on a high-confidence threat list, or two or more independent warning signs from one program, interrupts you. One sign is a quiet entry to look at when you have time. Routine things are only recorded.
- Each alert says in one sentence what happened and why it matters, and has a verdict: expected, suspicious or unsure.
- System notifications for alerts that interrupt, at most one per program per hour.
- "I know this" and blocks can be undone. A handled alert comes back only if it gets worse, or goes on after a block ends.
- Alerts, trusted programs and mutes are kept by the background service, so they are recorded with the window closed. Your history, trusted programs and mutes carry over.

### Simple first screen
- TrafficWatch opens on one answer: is anything wrong? The globe, filters and lists are under **Advanced**.
- Closing the window keeps TrafficWatch watching from its icon near the clock (Windows). Turn that off under **Advanced > Settings**. **Quit** stops it.

### Blocking (Windows)
- Blocking now asks Windows for permission. Before, it failed unless TrafficWatch itself ran as administrator.
- Windows ends a timed block by itself, even if TrafficWatch is closed or the PC restarts.

### Faster
- Each background check uses about a tenth of the processor time it did.
- The globe draws at most 30 times a second, and not at all when it is not on screen.
- A slow or failed look at network settings is no longer reported as a change.

## 1.1.1

- URLhaus downloads again on Windows PCs that do not have its certificate issuer in their own list. Certificates are still fully checked.
- The Intel page now follows a download until it has finished, and names any list that did not update instead of saying "updated".
- Saving an abuse.ch key clears the "add a key" note at once, even if a download was already running.

## 1.1.0

### Security
- Other programs on the same computer can no longer get a TrafficWatch login without a one-time ticket or pairing code.
- TrafficWatch checks that it is talking to another copy of itself before it sends its "show the window" token.
- Raised packages with known security problems to fixed versions. Existing installs are asked once per start until they update.

### Threat lists
- abuse.ch closed its keyless ThreatFox and URLhaus downloads on 21 October 2026. Both lists work again with your own free abuse.ch key, which you add under **Intel**. The key stays in `data/` and is only sent to abuse.ch.
- Fewer false alarms from those two lists: only confident ThreatFox reports count, and an ordinary site that was abused to host a bad file is not blamed.
- A list that has not updated for 3 days is marked out of date. After 30 days it is no longer used for alerts.
- Removed Spamhaus EDROP, which is now part of DROP.
- Downloaded lists moved to `data/intel`, so **Open cache** works and uninstalling removes them.

### Other
- A clear message when another program is using TrafficWatch's port. Set `TRAFFICWATCH_PORT` to use a different one.
- The version is shown under **Settings**.
- Python 3.11 or newer is now required. Python 3.10 no longer gets security updates, and fixed versions of some packages do not support it.
- Automated tests on Windows, Linux and macOS for every pull request.
- The tray package is now installed only on Windows, the only system that uses it.
