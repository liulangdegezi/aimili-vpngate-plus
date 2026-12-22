# AimiliVPN 1.3.6

New installs listen on all interfaces (`::`). Existing persisted `127.0.0.1` panel binds migrate once to `::`; the migration notice is written to `vpngate.log` and the service journal after logging starts. Use `ml` → configure web → bind address to return to loopback. Upgrades preserve the existing secret path and login credentials.

If `ui_auth.json` is corrupt or unreadable, startup preserves the file, uses an in-memory loopback fallback, and reports that manual repair is required. Panel login and public access URLs remain unavailable until the file is repaired and the service restarts. The `ml` tool reports a missing config as not installed and never creates one with a default secret.

Installer access instructions use the verified effective bind, configured port, and preserved secret path. Secret reset output does not print an invalid `[::]` or empty-secret URL. Daily JSON logs cap at 128 MiB, retain 30 local-date days under a 768 MiB directory ceiling, and the current-day API tail is limited to 500 entries/512 KiB. `vpngate.log` rotates at 10 MiB with five retained files; oversized legacy active and `.1` logs are capped to their newest tail. Archive compression preserves existing `.json.gz` files and installs collisions under unique suffixes.
