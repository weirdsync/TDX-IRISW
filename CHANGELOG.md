# Changelog

## 0.3.0 - 2026-12-22

- Added `serve --daemon` with state in `$IRISW_HOME/serve.json` (0600) and a daemon log. `runtime` and `session` commands reuse a live daemon, `--local` forces a one-shot attach, `session attach` starts a daemon when needed, and `session stop` / `serve --stop` shut it down cleanly.
- Added the `patches` resource: FlexDroid patch import/export, show, diff, checksums, whole-patch and per-unit toggles, and DEX validation (`missing_class`, `missing_method`, `signature_mismatch`, `static_mismatch`). Exposed in CLI, HTTP API, and a dashboard view.
- Added `tdx.log` import/summary/export (JSON and CSV) for old ISO, epoch-millisecond, and logcat-style lines, with marker filtering, time windows, and build hints from `antiban body-var add` values. Dashboard view included.
- Added the same-build gate to `doctor --gate` and `/api/doctor/gate`: DEX provenance vs installed package, patch units vs active DEX, `tdx.log` hook markers vs patch generation, and process start time vs `patches.json` mtime.
- Snapshots now cover optional `companion_devices`, `axolotl`, `stickers`, `emoji`, and `business` databases when present; absent optional files are skipped.
- Message inspection now correlates `message_add_on`, `message_quoted`, `message_ui_elements`, `message_mentions`, `message_thumbnail`, `receipt_user`, and `receipt_device`; `messaging report` gains a message anatomy section with text still redacted by default.
- Added DEX provenance headers across class search/inspect/calls/trace/sinks/export, plus `classes calls`, `trace`, `sinks`, and JSONL `export`, backed by a new DEX bytecode decoder and Manifest AXML parser.
- Added `java.invoke` to the Frida agent with constructor/overload handling and reference/capture support, plus handler tests.
- Added `wait_for` to the script engine with polled or static values, predicates, interval, and timeout.
- Added local `logcat import` with PID/package/time filters and redaction by default; crash-mode hooks now require `confirmCrash`.
- Event log persists to `$IRISW_HOME/logs/events.jsonl` with rotation, reload on restart, and `offset` pagination. Reports are also rendered as self-contained HTML and pruned to the newest 100.
- Added per-endpoint sliding-window rate limits on heavy routes and `429 rate_limited` responses; added snapshot freshness metadata on query and report results.
- Hardened the HTTP API with a per-process `X-IRISW-Token` header, Origin checks on mutating requests, and required JSON `Content-Type`; the dashboard receives the token through a meta tag.
- Added tests for patches, `tdx.log`, daemon/session state, the build gate, `wait_for`, multi-DB refresh, message child tables, new API routes, CLI parsing, and event/report retention; total suite is 142 tests.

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
