# v1.1.4 development checkpoint

Source extracted from the public v1.1.3 ZIP (original archive untouched). Package version intentionally remains 1.1.3 until feature work is complete.

Implemented: distinguish DNS empty, loopback-only, IPv6-only, or policy-filtered outcomes in existing sanitized network.log. Existing public IPv4 filter, resolver, TCP binding, TLS and HTTP behavior retained; CONNECT remains generic 502 on upstream failure. Loopback alone is not proof of a policy block. Added deterministic unit test; not executed yet.

Outstanding: shared proxy manager, configuration/UI, A/B tests with owner-approved gateway URL/capabilities, JSON export, resource measurements, Windows acceptance, regression and release. No release is authorized from this checkpoint. No credentials or service endpoints included.
