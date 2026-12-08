# Network Switch 1291 — v1.2.0 development checkpoint
This is NOT an RC or production release. Baseline v1.1.9 RC1, commit 19c9ca1c12f8b196c691e646df5cc88ded74e384.
## Implemented in this development checkpoint
- Common policy route resolution for real HTTP request URLs and HTTPS CONNECT origins, via Windows WinHttpGetProxyForUrlEx / typed results; no independent PAC interpreter or direct fallback.
- HTTP CONNECT, HTTPS upstream with native certificate/hostname verification, SOCKS4/4a/5 no-auth protocol handling; actual plain HTTP forwarding via selected route, and opaque HTTPS tunnel.
- No hardcoded Cloud Run host in active runtime. Same application configuration/launcher/local readiness. No changes to system DNS, routes, proxy or permissions.
- Only first selected upstream, no silent alternate path after refusal. Existing IPv4 direct destination scope preserved; SOCKS target must pass original public IPv4 DNS checks.
## Outstanding before release
- Basic/Digest/NTLM/Kerberos/Negotiate, explicit proxy trust and credential lifecycle, PAC authentication, authenticated SOCKS.
- IPv6 Wi-Fi adapter and interface binding, supported ordered proxy failover, per-protocol pooling and resource/performance parity.
- HTTP forwarding currently uses a fresh connection per request; WebSocket upgrade on plaintext HTTP not yet supported. HTTPS application protocol is opaque.
- Runtime Windows PAC callback, actual proxy protocols, Chrome/EXE behavior and original acceptance suite not verified on approved machine; no claims of Cloud Run success.
- No changes to Pickface, no remote test or backend deployment. Do not use this development checkpoint in production; do not distribute EXE as completed v1.2.0.
