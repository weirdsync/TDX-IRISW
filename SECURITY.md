# Security

## Scope

TDX-IRISW is a local inspection tool for rooted Android devices and data you own or are authorized to test. It attaches to a running WhatsApp process, stages `frida-inject` under `/data/local/tmp/irisw/`, copies SQLite databases into a backend-owned directory, reads preferences through `su`, and serves a local dashboard over loopback HTTP.

## Properties

- **Network:** HTTP binds to `127.0.0.1` by default. Every `/api/*` request must carry the per-process `X-IRISW-Token` header (random `secrets.token_urlsafe(32)` unless fixed with `--token` or `IRISW_TOKEN`); the dashboard receives it through a `<meta name="irisw-token">` tag injected into `index.html`. Cross-origin `POST`/`PUT`/`DELETE` requests are rejected with 403 and `POST` bodies must be `application/json`. Anyone who can read the token or the server's stdout can still drive the full API, so keep it on loopback. The agent backchannel listens on an ephemeral loopback port and requires a random 32-hex token in its hello line.
- **Attach token:** generated for each attach with `secrets.token_hex(16)`. It is stripped from runtime status, overview, events, and report data. It is passed to the agent through an environment/bootstrap value and is in injector process memory while attached.
- **Injector integrity:** `frida-inject` 17.32.1 comes from the official Frida release. Setup checks SHA-256 before staging, stages it with `su` as `0755`, and hashes it again on device. A mismatch aborts setup.
- **Snapshots:** copies only, never live files. `msgstore.db` and `wa.db` are required; optional databases (`companion_devices`, `axolotl`, `stickers`, `emoji`, `business`) are copied only when present. Every read-only connection sets `PRAGMA query_only=ON` and installs a SQLite authorizer that permits only SELECT, READ, FUNCTION, RECURSIVE, and a fixed list of read-only PRAGMAs. Writes, DDL, ATTACH, and transactions fail inside SQLite.
- **Reports:** profile identifiers are replaced with presence flags and attach tokens are omitted. JSON, Markdown, and self-contained HTML reports are kept up to the newest 100 reports; older ones are pruned. Raw snapshots, SQL results, and query output still contain personal data.
- **Daemon state:** `serve --daemon` writes pid, loopback URL, and the API token to `$IRISW_HOME/serve.json` created with mode `0600` and replaced atomically. The state file is cleared on clean shutdown. Anyone who can read it or the server log can drive the API, so keep the home directory private.
- **Patches and logs:** the patch store in `$IRISW_HOME/patches.json` and the cached `tdx.log` summary are local state; patch bundles are data only and never executed. `tdx.log` import reads a local file only, capped at 8 MiB, and the event log persists to `$IRISW_HOME/logs/events.jsonl` (rotated at 2 MiB).
- **Plugins:** plugin code runs in the backend Python process with the backend user's permissions. Don't install plugins you haven't read.
- **Dashboard:** assets are served under CSP `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'`, plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`. DOM output uses text nodes; there are no inline scripts or event handlers. Inline styles are allowed by `style-src`.
- **Limits:** JSON uploads are capped at `MAX_UPLOAD_BYTES` (2 MiB); SQL results are row-limited with a query timeout; hook history, event buffers, reports, and `tdx.log` entries are bounded. Heavy endpoints (DEX scans, exports, gate, `tdx.log` import, reports) have per-process sliding-window rate limits and return `429 rate_limited`; read endpoints stay unlimited.

## Known risks

- Hooking changes the target process. `skip` and `crash` modes are meant to alter behavior, and a crash hook throws a Java `RuntimeException` into the caller. Remove hooks and detach when done.
- Root access gives full device control. A bad script or plugin has the same reach as the backend user.
- Experimental object field inspection is off by default; bridge field access crashed the target ART build during development. Enabling it can kill or restart the app.
- Snapshots and reports can contain private communications. Keep the state directory on a device and account you control.

## Reporting

Report vulnerabilities privately through GitHub Security Advisories on `weirdsync/TDX-IRISW`, or open a minimal issue without tokens, phone numbers, JIDs, message text, or account identifiers. Include the tool version, WhatsApp build, Android version, and reproduction steps.

## Supported versions

Security fixes target the latest release on `main`. Version 0.3.0 was checked against WhatsApp 2.26.49.97 on Android 16 / SDK 36, arm64-v8a, including a clone under Android user 10. Non-default targets keep snapshots and caches under `targets/<package>.user<id>/`; user 0 keeps the original layout.
