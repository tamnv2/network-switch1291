# v1.1.4 development checkpoint (not a release)

Original public v1.1.3 ZIP and production workflow untouched. Package still 1.1.3.

Draft implementation:
- DNS observations separated (empty, loopback only, IPv6 only, filtered IPv4). Resolver, public IPv4 policy, TLS, upstream route and generic CONNECT 502 unchanged.
- Explicit shared/separate/default mode in existing route button; previous config still defaults to separate, preserves previous port. Backs up config before changes.
- Weak registry keyed by Wi-Fi interface name/index, independent Arc leases; shared listener allocated dynamically, no shared HTTP idle pool to avoid reuse of potentially connection-authenticated connections. HTTPS tunnels independent.
- Group statistics, manual leases until explicit removal/change, direct-process idle lease cleanup. Detached helper processes not guaranteed; manual lease required for such apps. Cleanup delays while any group traffic active. Existing foreground precheck is blocking and remains to be redesigned.
- DNS and shared/config tests. First diagnostic-only commit: 9/9 tests and Windows x64 build passed, fmt/clippy failed. New changes not yet verified.
Outstanding: async A/B test suite, approved Gateway URL and capability schema, sanitized JSON export, CPU/RAM and Windows GUI/interface acceptance, lint/regression. No candidate or production release from this checkpoint.

Version 1.1.4 development build now includes artifact packaging and PE/SHA256 verification after CI gates. Not an official release. No network policy bypass and no field acceptance claimed.
