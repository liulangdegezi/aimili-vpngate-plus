# AimiliVPN V1.3.5

- The panel binds to 127.0.0.1 by default on fresh installations. Existing saved host settings and Compose's explicit 0.0.0.0 binding are preserved. Startup warns when the panel binds outside localhost.
- Snapshot fetches retry transient failures once and preserve rejected response bytes with row, skipped-row, byte-count, and SHA-256 evidence. Invalid Content-Length responses follow the transient transport-failure path.
- Automatic probe exemptions feed a persisted local-fault circuit breaker for both scheduled and refill probes. Recovery checks run immediately after a paused restart; escalation applies only to a second pause within 24 hours.
- Login retry reservations are bounded to 30 seconds and return a retry response without tying up request threads. Only failed credentials increase the failure count; successful login clears it.
- TUN allocation logs are written outside the index lock, and release records carry the diagnosed OpenVPN error code.
- Local snapshot parsing accepts LF and CRLF equivalently and rejects snapshots separated only by lone CR characters. These behaviors are pinned by local parser tests; no upstream differential parser tests are claimed.

- Known test-coverage gaps: real-socket truncated-response handling, mirror retry/age paths, and parallel-login behavior are not covered by automated tests in this release.
- Cross-process TUN allocation locking (flock) is conditional: allocation logs will be observed for two weeks after release, and locking will only be added in a patch release if two-sided collision evidence appears.

No node-table or configuration-store format changes are included. Existing installations can upgrade directly from 1.3.4 or earlier.
