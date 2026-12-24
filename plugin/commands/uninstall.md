---
description: Remove Traffic Watch from this computer
disable-model-invocation: true
allowed-tools: Bash
---
Run this. It opens the Traffic Watch uninstaller, which asks the user before it removes anything:

```
"${CLAUDE_PLUGIN_ROOT}/bin/trafficwatch.cmd" uninstall
```

Then tell the user to answer the uninstaller, and that this removes the plugin itself afterwards:

```
claude plugin uninstall trafficwatch@trafficwatch
claude plugin marketplace remove trafficwatch
```

Do not run those two for them, and do not delete any files yourself.
