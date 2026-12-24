"""Build the extension for Claude Desktop: TrafficWatch-<version>.mcpb.

    python packaging/build_claude_desktop.py

One file for Windows, Mac and Linux. It holds no part of Traffic Watch, only
the few lines that find the installed copy and connect to it.
"""
from __future__ import annotations

import json
import sys
import zipfile

import common

sys.path.insert(0, str(common.REPO / "app"))
import tw_ai  # noqa: E402

WORK = common.REPO / "build" / "claude-desktop"


def manifest() -> dict:
    return {
        "manifest_version": "0.3",
        "name": "trafficwatch",
        "display_name": "Traffic Watch",
        "version": common.version(),
        "description": "Ask what is suspicious on this computer's network right now.",
        "long_description": "Needs Traffic Watch on this computer: install it and open it once. Claude can read only "
                            "after you say yes in the Traffic Watch window. It can put a suggestion on an alert, but "
                            "it cannot block, end or change anything.",
        "author": {"name": "Joey Miles", "url": "https://github.com/joeymiles"},
        "repository": {"type": "git", "url": "https://github.com/joeymiles/TrafficWatch"},
        "license": "MIT",
        "icon": "icon.png",
        "server": {
            "type": "node",
            "entry_point": "index.js",
            "mcp_config": {"command": "node", "args": ["${__dirname}/index.js"]},
        },
        "tools": [{"name": name, "description": tool["description"]} for name, (_, tool) in tw_ai.TOOLS.items()],
        "compatibility": {"platforms": ["win32", "darwin", "linux"], "runtimes": {"node": ">=18.0.0"}},
    }


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    bundle = WORK / f"TrafficWatch-{common.version()}.mcpb"
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest(), indent=2))
        z.write(common.HERE / "claude-desktop" / "index.js", "index.js")
        z.write(common.REPO / "app" / "static" / "trafficwatch-icon.png", "icon.png")
        z.write(common.REPO / "LICENSE", "LICENSE")
    print(bundle)


if __name__ == "__main__":
    main()
