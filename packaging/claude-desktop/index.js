// Connects Claude Desktop to the copy of Traffic Watch on this computer.
// Traffic Watch writes where it is to ~/.trafficwatch each time it starts.
const { spawn } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { homedir } = require("node:os");
const { join } = require("node:path");

function line(name) {
  return readFileSync(join(homedir(), ".trafficwatch", name), "utf8").trim();
}

function stop(why) {
  console.error(why);
  process.exit(1);
}

let python, script;
try {
  python = line("python.txt");
  script = line("script.txt");
} catch {
  stop("Traffic Watch was not found on this computer. Install it and open it once, then try again.");
}

const child = spawn(python, [script, "mcp", "--name", "Claude Desktop"], {
  stdio: ["pipe", "pipe", "inherit"],
  windowsHide: true,
});
child.on("error", (e) => stop("Traffic Watch could not be started: " + e.message));
child.on("close", (code) => process.exit(code ?? 1));
child.stdin.on("error", () => {}); // it closed first; "close" above ends this too
process.stdin.pipe(child.stdin);
child.stdout.pipe(process.stdout);
