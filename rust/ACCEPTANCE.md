# Release acceptance — not yet executed

Baseline: NetworkSwitch1291_1.0.7_Source.zip and working EXE. Compare on same approved Windows 10/11 x64 test machine, using a non-admin account.

| ID | Test | Expected |
|---|---|---|
| 01 | cargo check/test/build, inspect PE | All pass, Windows x64 GUI executable, asInvoker, icon group ID 1 |
| 02 | Fresh run | IT consent, no elevation prompt, no driver/service; correct Chrome detection |
| 03 | Upgrade with copy of 1.0.7 config | Entries, route modes, ports, existing profile preserved; invalid JSON not overwritten |
| 04 | UI at 100/125/150% scale | Match approved 960×650 reference layout; all controls clickable |
| 05 | EXE list icons | Real icons, safe fallback, double click launches selected saved entry |
| 06 | Tray | Custom icon visible at 16px; left click shows, right click launches each entry without opening main window; Explorer restart restores tray |
| 07 | Startup | Toggle HKCU Run only, restart Windows, manager starts hidden and no app auto-launch |
| 08 | Chrome | Original profiles remain; existing Chrome prevents Wi-Fi launch; after normal exit Chrome launches through Wi-Fi; no profile data modification |
| 09 | Three additional EXEs | Approved app functions work concurrently; correct proxy logs and separate ports |
| 10 | Default Windows mode | Apps launched without injecting proxy environment/flags |
| 11 | Change mode / remove | Refuse while session alive or active; cancel has no effect; save/reload works |
| 12 | Shortcuts | New .lnk per app, real icon, stable ID across reorder, honors new route; single instance; removed app yields clear message |
| 13 | Manual proxy | Saved stable localhost port, port collision reports failure, no silent fallback |
| 14 | Network failure | Unplug/reconnect Wi-Fi or change IP; new connections bind to new source; Ethernet remains up; no direct fallback; HTTPS preflight fails closed |
| 15 | Policy limits | Reject private/special IPv4, unsupported ports, malformed destination; proxy listener loopback only; no HTTPS decryption |
| 16 | HTTP and HTTPS | Plain HTTP request/response, POST, large response, keepalive, CONNECT tunnel, TLS certificate validation and failure |
| 17 | Exit / log | Confirm before shutdown, sockets released, no credentials/URLs/payloads in logs, rotation, no network settings altered |
| 18 | Perf parity | Compare CPU/RAM, cold start, HTTPS latency, many parallel requests, and business operations against 1.0.7; report measurements, no material regression |

Release only after all required tests are actually executed and results reviewed. Do not treat compilation as Windows acceptance. No production secrets required for automated tests. Only use networks and endpoints authorized by IT.

## Additional idle regression tests
- Start with --tray, no apps launched: verify no status polling, no proxy runtime or icon extraction until used; compare idle CPU/working set/thread count over 5 minutes.
- Open and close the window repeatedly; status timer resumes only while visible, list and status remain correct; external instance restore and Explorer restart still work.
- Start a permitted Wi-Fi proxy, hide GUI, verify concurrent traffic continues, no adapter fallback; compare latency and throughput under parallel load.
- Confirm unchanged behavior when opening default-mode apps, creating shortcuts and toggling startup.

## UI 1.1.2 acceptance (NOT RUN)
- Theme: light/dark/auto persists across restart; legacy config without theme loads as auto; boundaries 05:59/06:00 and 17:59/18:00 local time; reopening after hidden transition uses correct palette.
- About: all five sections and attribution visible in both themes; page navigation does not interrupt active proxies; focus and keyboard navigation correct; no extra hidden timer.
- Verify contrast for normal/selected/pressed/focus, status failure, empty list, checkbox, scrollbars and native dialogs at each DPI. Record actual screenshots and CPU/RAM.

## 1.1.3 regression
- Click every button and startup checkbox: no dotted focus frame; Tab focus remains visible.
- Check both themes and both pages at 100/125/150/175% DPI: native sharp labels, no schedule caption, no clipping of footer.
- Verify full five-section information content, window fits available work area, tray behavior unchanged.
