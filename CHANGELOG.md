# Changelog

## 1.1.1

- URLhaus downloads again on Windows PCs that do not have its certificate issuer in their own list. Certificates are still fully checked.
- The Intel page now follows a download until it has finished, and names any list that did not update instead of saying "updated".
- Saving an abuse.ch key clears the "add a key" note at once, even if a download was already running.

## 1.1.0

### Security
- Other programs on the same computer can no longer get a TrafficWatch login without a one-time ticket or pairing code (TW-AUTH-001).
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
