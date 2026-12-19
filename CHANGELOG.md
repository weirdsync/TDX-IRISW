# Changelog

## 0.2.0 - 2026-12-19

- Added target support (package + Android user) across process lookup, package facts, APK path, preferences, avatars, media, snapshots, DEX cache, runtime attach, reports, and the dashboard.
- Added target discovery from `pm list packages -U`, `dumpsys user`, `pm list users`, and a WhatsApp data-layout check for package variants. Clones are flagged from the `CLONE` user type or parent id.
- Added `irisw targets` and global `--package` / `--user` options.
- Added `/api/target`, `/api/targets`, `/api/target/select`, and the top-bar target selector.
- Non-default targets use `snapshots/targets/<package>.user<id>/` and `cache/targets/<package>.user<id>/`. Switching targets detaches the current runtime.
- Reports now show the active target and package user id.
- Added target and clone tests; total suite is 82 tests.
- Cleaned test fixtures and docs for release.

## 0.1.1 - 2026-12-19

- Fixed report id collisions when two reports were generated in the same millisecond.
- Rebuilt `irisw-agent.js` so module path comments are repository-relative and CI's bundle check is stable.

## 0.1.0 - 2026-12-19

- Root access, device facts, package/process discovery, and `frida-inject` 17.32.1 staging for arm64-v8a.
- Runtime session with loopback TCP backchannel, token handshake, timeouts, stale injector cleanup, attach/detach, ping/info, Java stack capture, and Bundle selftest.
- DEX index, class search/method inspection, and live ART class/method lookup using method-name seeds and Frida overload metadata.
- Hooks with observe, skip, crash modes; arg/return/stack capture; object capture list; history; clean unhook.
- Read-only snapshots for `msgstore.db` and `wa.db`, including WAL/SHM copies, authorizer, paging, schema, stats, and SQL queries.
- Messaging, profile, and media inspectors.
- Compatibility anchors for WhatsApp 2.26.49.97 and five documented limits.
- JSON script engine with seven bundled scripts.
- Plugin loader with two example plugins and report sections.
- JSON/Markdown reports, bounded event log, loopback HTTP API, dashboard with 14 views, light/dark themes, CSP, and CLI.
- Unit tests with synthetic APK/DEX, SQLite, fake root/runtime, loopback agent, and HTTP harness.
- CI runs unit tests, JS syntax checks, and agent bundle rebuild verification.
