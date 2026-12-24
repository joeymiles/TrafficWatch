# Traffic Watch user guide

Traffic Watch shows which programs on your computer talk to which addresses, and tells you when something needs a look. Everything it learns stays on your computer, unless you let an AI app read it. It is free, and made by Joey Miles.

- [Install](#install)
- [Every day](#every-day)
- [When something needs a look](#when-something-needs-a-look)
- [Ask an AI app](#ask-an-ai-app)
- [Update](#update)
- [Remove](#remove)
- [If something goes wrong](#if-something-goes-wrong)

## Install

Get the file for your computer from the [Releases page](https://github.com/joeymiles/TrafficWatch/releases). You do not need Python or anything else first.

### Windows 10 and 11

1. Open `TrafficWatch-...-setup.exe`. You do not need an administrator password.
2. Leave **Show places on the globe** on if you want the map. It downloads about 60 MB of free map data.
3. Choose **Install**, then **Finish**.

Windows may say that it protected your PC. That is because the file has no paid signature that tells Windows who made it. Check that you got the file from the page above, then choose **More info** and **Run anyway**. On some Windows 11 computers a feature named Smart App Control blocks such files and offers no way past it. Traffic Watch cannot be installed there for now.

### Mac

You need a Mac with Apple silicon.

1. Open `TrafficWatch-...-mac.dmg`.
2. Drag **Traffic Watch** onto **Applications**.
3. Open it from Applications.

### Linux

You need Ubuntu 24.04 or newer, or Debian 12 or newer, on a 64-bit Intel or AMD computer. In the folder with the file, run:

```bash
sudo apt install ./traffic-watch_*_amd64.deb
```

Then open **Traffic Watch** from your applications, or run `traffic-watch`.

## Every day

Traffic Watch opens on a simple screen that says whether anything needs you. Most days nothing does.

- **See what is connected** lists the programs that are talking to the internet now, and where to.
- **Advanced** shows the globe, every connection, and the settings.

**The globe.** On Mac and Linux, and on Windows if you skipped it, the globe first offers to download its map data. Choose **Download** once.

**Closing the window.** On Windows, Traffic Watch keeps watching from its icon near the clock. To stop it, choose Quit from that icon. You can change this under **Advanced > Settings > Keep watching when I close the window**. If there is no such icon on your system, closing the window stops Traffic Watch.

**The first week.** Traffic Watch learns what each program normally does. It knows more after about seven days.

**More threat lists.** Two of the lists need a free key from [auth.abuse.ch](https://auth.abuse.ch/). Paste it in under **Advanced > Intel**.

## When something needs a look

You get a notification, and a card on the simple screen that says what happened and why it stands out.

- **Block for 1 hour** stops your computer from reaching that address. Your system asks for your permission. The block ends by itself, and you can undo it sooner.
- **I know this** means it is fine. You are not told about it again.
- **Details** shows the program, the address and what was measured.

Not sure? Block it for 1 hour. If something you need stops working, undo the block.

A match on a list means that somebody reported that address. It does not prove that your computer has a problem.

## Ask an AI app

This is off until you turn it on. An AI app can read what Traffic Watch sees only after you say yes in the Traffic Watch window. It can suggest something, but only you can act on it.

**Claude Desktop:** open Traffic Watch once. Then get `TrafficWatch-....mcpb` from the [Releases page](https://github.com/joeymiles/TrafficWatch/releases), open it, and choose **Install**. Ask Claude: what is suspicious on my network right now? Traffic Watch then asks you whether Claude Desktop may read.

**Claude Code, Codex and others:** the lines to use are under **Advanced > Settings > AI access**. You can also see there what each app read, and stop its access. [Use TrafficWatch with an AI agent](ai-agents.md) has the details for each app.

What an AI app reads may be sent to the company that runs it. Your home location, Wi-Fi name, user folder names, command lines and the names of devices on your network are never shared.

## Update

Install the new file the same way, over the old one. Your history and settings stay.

## Remove

Choose **Advanced > Settings > Uninstall...**. On Windows you can also use **Settings > Apps**. On Linux you can also run `traffic-watch uninstall`.

This removes the program and ends its blocks. If it has to change the firewall for that, your system asks for your permission. You are asked whether to keep your history and settings. If you added the Claude Desktop extension, remove that in Claude Desktop.

On a Mac, dragging the app to the Trash leaves your history behind. Use **Uninstall...** to remove everything.

## If something goes wrong

Your history, settings and a log file, `logs/trafficwatch.log`, are in this folder:

| | |
|---|---|
| Windows | `%LOCALAPPDATA%\TrafficWatch` |
| Mac | `~/Library/Application Support/TrafficWatch` |
| Linux | `~/.local/share/trafficwatch` |

You can [report a problem](https://github.com/joeymiles/TrafficWatch/issues). That page is public, so look through anything from the log before you post it: it can name your programs and the addresses they talk to.
