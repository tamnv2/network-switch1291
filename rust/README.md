# Network Switch 1291 — Rust 1.1.2 UI candidate

**Status: source migration candidate, not a built or released executable.** Rust migration candidate; build and acceptance results are tracked separately. Do not replace the working 1.0.7 EXE until all acceptance gates pass.

## Scope
- Application implementation is Rust; no Go process, source, DLL injection, VPN, service, driver or elevated helper is used. Windows system APIs and standard Windows TLS are used; dependencies must be resolved during build.
- Win32/GDI client layout 960×650, with Vietnamese labels, native app icons and double-click behavior. Version 1.1.2 adds a software information page, attribution footer, and persisted light/dark/automatic theme.
- Custom Wi-Fi + Ethernet plug icon (blue tile, cyan Wi-Fi, white plug) in `assets/network.ico`, nine sizes 16–256 px. `build.rs` embeds group resource ID 1; `gui.rs` loads 32px main icon and 16px tray icon, sets WM_SETICON for both sizes, and restores the tray after Explorer restarts. Application-list icons continue to be read from each EXE.
- Same single-instance class and mutex, configuration directory `%LOCALAPPDATA%\NetworkSwitch1291`, config.json keys, stable per-application ports, old Chrome shortcut argument and path-derived app shortcut identifier for standard absolute paths. The new EXE path must remain fixed for new shortcuts/startup. Old shortcuts/startup pointing at a versioned filename must be recreated. No profile files copied or edited.
- Wi-Fi selection uses adapter type 71 and an active IPv4; each new outbound connection refreshes adapter IP by name. Winsock IP_UNICAST_IF uses network-order index for setting and host-order index for readback; binds source address and verifies local IP. Only the existing allowed HTTP/HTTPS public IPv4 destination scope and ports 80/443; no Ethernet fallback. DNS uses default Windows resolver. Apps must honor their proxy settings; this is not a traffic enforcement mechanism.
- HTTP uses Hyper pooled connections, CONNECT uses uninspected bidirectional tunnels. HTTPS preflight uses reqwest with Windows TLS validation. Chromium uses original profile directory and only --proxy-server. The app refuses to launch Wi-Fi Chrome if an existing Chrome process is detected in the same Windows session. No processes are killed. Non-Chrome applications receive per-process proxy environment variables. No OS proxy, adapter, routing or DNS changes. Current-user startup only. IT authorization required.

## Files
| File | Purpose |
|---|---|
| src/model.rs | config schema, compatibility, app detection, shortcut IDs, destination policy, unit tests |
| src/net.rs | adapters, Winsock socket binding, HTTP/CONNECT proxy, log, TLS preflight, network tests |
| src/gui.rs | Win32 window, app list icons, double click, tray menu, process launch, startup and settings |
| src/shell.rs | file picker, current-user startup, Chrome process snapshot and COM .lnk generation |
| build.rs | embedded icon, version and asInvoker manifest |
| Build-Windows-x64.ps1 | dependency resolution, compile checks, tests, build, SHA256 and log |

## Build on authorized Windows development PC
Requires Rust stable with `x86_64-pc-windows-msvc`, Visual Studio C++ Build Tools, Windows SDK, and approved access to crates.io (or approved internal mirror). No need to install these on the end-user laptop. If permitted, run from PowerShell in the extracted source folder:

```powershell
powershell.exe -NoProfile -File .\Build-Windows-x64.ps1
```

The script stops if any compilation or test command fails. Cargo.lock is generated at first successful dependency resolution; retain it for subsequent builds. The output is `dist\NetworkSwitch1291_1.1.2_Rust_x64.exe` and `dist\BUILD_RESULT.txt` only after build success. EXE is unsigned. No policy changes are part of this script. Do not use the Rust candidate as a production replacement before acceptance.

## Compatibility / differences needing validation
- Hyper/reqwest/Tokio replace Go net/http, so timeout, connection reuse, error detail, certificate store (Windows TLS instead of Go verification implementation), idle connection limits and header processing may differ. Exact performance parity is not established. No claim of smaller binary, lower RAM or faster response without measurement.
- The interface implementation uses the new layout and preserves baseline functions, but DPI/font behavior, icon rendering, actual shell links, taskbar restart, window focus and popup menu must be tested on Windows. Log timestamps use Unix seconds instead of formatted Go local time. No claim of byte-for-byte or behavior-perfect parity.
- Shortcut hash matches standard normalized absolute paths from 1.0.7; unusual path spelling with dot/double separators requires migration verification or recreation.
- Unit tests provided but unexecuted. Tests currently cover IP policy, port policy, config schema/deduplication, Chrome flags, shortcut IDs and port reservation; end-to-end HTTP/CONNECT and all real Windows acceptance cases remain outstanding.
- Retain the original config backup, baseline EXE, and previous shortcuts until acceptance. Exit the old manager and close proxied apps before opening candidate. If the candidate fails, exit it and restore baseline config if necessary, then use 1.0.7. No automatic migration of original shortcuts or startup path.

See `ACCEPTANCE.md` for release gates.

## Idle optimization (1.1.1)
- No recurring UI status timer while the window is hidden; start/stop on visibility messages. The tray and single-instance message loop remain event driven.
- Defer EXE icon extraction/list population until the window is opened, except when explicitly needed for a user action.
- Create the shared Tokio runtime on first proxy request, with two async worker threads and 10-second idle blocking worker retirement; do not limit the blocking pool or change process priority.
- One adapter enumeration per visible status refresh and skip unchanged labels. Per-new-connection adapter refresh, TLS preflight, proxy policy and logging remain unchanged.
- CPU/RAM and parallel throughput improvements require measurement on a real Windows PC.

## 1.1.3
Native GDI text and panels, clean focus indication, removed theme schedule caption. Existing network behavior unchanged.
