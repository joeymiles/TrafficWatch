# Use TrafficWatch with an AI agent

An AI agent on your computer can answer "what is suspicious right now?" from what TrafficWatch sees. Access is off until you say yes to each app in the TrafficWatch window.

The lines for your own copy are under **Advanced > Settings > AI access**. That page also lists who can read and what they read, and lets you stop their access.

## What an agent can and cannot do

- It can read your connections and alerts, and put a suggestion on an alert, such as blocking an address for an hour.
- It cannot block, end or change anything. Only you can act on a suggestion.
- It never gets your home location, Wi-Fi name, user folder names, command lines, or the names of devices on your network.
- What it reads may be sent to the company that runs it.

The key an app gets stops other apps and web pages from reading. It cannot stop a program that already runs as you.

## Claude Code

From the TrafficWatch folder:

```
claude plugin marketplace add .
claude plugin install trafficwatch@trafficwatch
```

| Command | What it does |
|---|---|
| `/trafficwatch:status` | Says whether anything is suspicious right now |
| `/trafficwatch:alerts` | Lists alerts, or looks into one |
| `/trafficwatch:watch` | Tells your open session when something needs a look |
| `/trafficwatch:open` | Opens TrafficWatch |
| `/trafficwatch:uninstall` | Starts the uninstaller |

## Claude Desktop

Open TrafficWatch once. Then download `TrafficWatch-....mcpb` from the [Releases page](https://github.com/joeymiles/TrafficWatch/releases), open it, and choose **Install**.

## Codex and other MCP apps

Copy the lines for your app from **AI access** and run them in a terminal, or paste them into the app's settings.

## Agents without MCP

`app/tw_ai.py status` gives the same answers in a terminal.

An agent that can run a command in the background can use `app/tw_ai.py watch` to hear about new alerts, or `watch --once` if it notices only when a command ends.

- **OpenClaw:** set `OPENCLAW_HOOK_TOKEN` to its hooks token and run `app/tw_ai.py watch --name OpenClaw --openclaw`.
- **Grok Bot:** its MCP servers run on its own cloud computer, which cannot reach yours. It can run the command line on your computer instead. **AI access** has a message to paste into its chat.

Your own system notifications do not depend on any of this.
