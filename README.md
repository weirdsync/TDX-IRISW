# TDX-IRISW

Root-based inspection tool for WhatsApp on Android. It attaches a Frida agent to a running WhatsApp process, indexes the APK's DEX files, opens copied `msgstore.db` / `wa.db` snapshots read-only, reads preferences through `su`, and serves a local dashboard and JSON API.

Developed against WhatsApp 2.26.49.97 (versionCode 264909700) on Android 16 / SDK 36, arm64-v8a, with KernelSU. Both the normal app and a cloned instance work:

- same package installed under another Android user (for example user 10)
- package variant that uses WhatsApp's data layout under `/data/user/<id>/<package>`

Other WhatsApp builds will need their anchors rechecked in `irisw/assets/knowledge.json`.

## What it does

- Finds the target process for a package + Android user and attaches with `frida-inject`. It does not use WhatsApp Web, the linked-device protocol, accessibility services, UI automation, screen capture, or APK repackaging.
- Runs a Frida agent over a loopback backchannel with a per-attach token. The agent handles live class checks, hooks, and object capture.
- Builds a static DEX index from the base APK on the device. Live ART lookup uses method-name seeds and Frida overload metadata instead of hardcoded obfuscated names.
- Copies `msgstore.db` and `wa.db` (including `-wal` and `-shm` when present) to a backend-owned directory. Queries run with `PRAGMA query_only=ON` and an authorizer that rejects writes, DDL, ATTACH, and transaction statements.
- Exposes chats, messages, calls, profile preferences, contacts, media files/directories, hex previews, and media records over the snapshots.
- Includes a JSON script runner, filesystem plugins, JSON/Markdown reports, compatibility checks, and an event log.

Hooks support `observe`, `skip`, and `crash` modes. Capture of arguments, return values, JS/Java stacks, `this`, and object references is available; object field/graph inspection is disabled by default because bridge field access crashed the reference ART build (`IRISW_EXPERIMENTAL_OBJECT_FIELDS=1` turns it on). Live loaded-class enumeration is also experimental and can take several seconds.

## Requirements

- Rooted Android device (`su`) with an arm64-v8a userspace.
- Python 3.11 or newer. Developed on 3.13. Backend runtime uses the standard library only.
- `curl` or Python urllib for downloading the injector.
- A writable state directory. Default is `~/.irisw` (override with `IRISW_HOME`).
- Node.js 20+ and npm only if you rebuild the Frida agent bundle.

## Setup

```sh
cd /path/to/TDX-IRISW
python3 -m irisw doctor
python3 -m irisw setup
python3 -m irisw serve --host 127.0.0.1 --port 8787
```

`setup` downloads `frida-inject-17.32.1-android-arm64.xz` from the official Frida GitHub release, checks SHA-256 `76be72585ca2bea95033a6957a304a1844f054d7e60f729665a4e3c8811fe987`, stages it at `/data/local/tmp/irisw/frida-inject` with mode `0755`, and hashes the staged file again.

Optional editable install:

```sh
python3 -m pip install -e .
irisw --help
```

State directories under `IRISW_HOME`: `cache/`, `snapshots/`, `reports/`, `scripts/`, `plugins/`, `logs/`. The default target (`com.whatsapp`, user 0) keeps `cache/` and `snapshots/` at the top level. Other targets use `cache/targets/<package>.user<id>/` and `snapshots/targets/<package>.user<id>/` so their data does not mix.

## Targets

A target is a package name plus Android user id. Paths derive from that pair:

- data: `/data/user/<user>/<package>`
- databases: `/data/user/<user>/<package>/databases`
- preferences: `/data/user/<user>/<package>/shared_prefs/com.whatsapp_preferences_light.xml`
- avatars: `/data/user/<user>/<package>/files/Avatars`
- media: `/storage/emulated/<user>/Android/media/<package>/WhatsApp/Media`

`python3 -m irisw targets` lists WhatsApp installs across users. Discovery reads `pm list packages -U`, `dumpsys user`, `pm list users`, and checks the data layout for non-WhatsApp-named packages. `dumpsys user` type `CLONE` (or a non-primary user with a parent id) marks an entry as a clone.

Global options go before the subcommand:

```sh
python3 -m irisw --user 10 targets
python3 -m irisw --package com.whatsapp --user 10 doctor
```

`--package` defaults to `com.whatsapp`; `--user` defaults to 0. `--media-root`, `--apk`, and `--prefs` override the derived paths for offline testing. Switching targets in the dashboard or API detaches any active runtime first. Old snapshots and DEX caches stay on disk.

## CLI

All subcommands print JSON.

```sh
# Device and package
python3 -m irisw doctor
python3 -m irisw --user 10 doctor --json

# DEX index and class lookup
python3 -m irisw --user 10 classes search SendE2EMessageJob
python3 -m irisw classes inspect com.whatsapp.jobqueue.job.SendE2EMessageJob --source auto
python3 -m irisw classes loaded --prefix com.whatsapp --limit 50

# Snapshots
python3 -m irisw db refresh
python3 -m irisw db overview
python3 -m irisw db tables msgstore
python3 -m irisw db schema msgstore message
python3 -m irisw db page msgstore message --limit 20 --order-by _id --desc
python3 -m irisw db query msgstore "SELECT COUNT(*) AS n FROM message"

# Data views
python3 -m irisw messaging summary
python3 -m irisw messaging chats --kind visible --limit 20
python3 -m irisw messaging messages --chat-id 73 --limit 20
python3 -m irisw profile own
python3 -m irisw media summary
python3 -m irisw media directories --refresh
python3 -m irisw media records --mime image/jpeg

# Runtime
python3 -m irisw runtime attach
python3 -m irisw runtime ping
python3 -m irisw runtime selftest
python3 -m irisw runtime detach

# Compatibility, scripts, plugins, reports, logs
python3 -m irisw compat
python3 -m irisw compat --live
python3 -m irisw script list
python3 -m irisw script run runtime-selftest
python3 -m irisw plugin list
python3 -m irisw report generate --out report.md
python3 -m irisw logs --level error --limit 50
```

Each CLI call is a separate process. `runtime attach` exits when the command ends, so a separate `runtime ping` will not see an attached session. Use `irisw serve` and the HTTP runtime routes (or the dashboard) for a persistent attach.

## HTTP API and dashboard

`python3 -m irisw serve` binds to `127.0.0.1:8787` by default and serves the dashboard plus `/api/*`. There is no authentication. Do not expose the port beyond loopback.

The dashboard has views for Overview, Runtime, Discovery, Hooks, Objects, Messaging, Database, Profile, Media, Compatibility, Scripts, Plugins, Reports, and Logs. The top bar has a target selector fed by `/api/targets`; selecting one calls `/api/target/select`, shows a toast, and reloads the current view. Assets are local, with CSP `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'` and `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. All JS is in external files.

API responses use `{"ok": true, "data": ..., "time": ...}` or `{"ok": false, "error": {"code": ..., "message": ...}}`. Common error codes: `400 query_rejected` (read-only SQL guard), `409 snapshot_missing`, `409 not_attached`, `502 attach_failed`, `504 rpc_timeout`.

Main routes:

- `GET /api/health`, `/api/overview`, `/api/device`, `/api/target`, `/api/targets`, `/api/package`; `POST /api/target/select`, `/api/setup/injector`
- `POST /api/runtime/attach`, `/api/runtime/detach`, `/api/runtime/ping`, `/api/runtime/selftest`, `/api/runtime/java-stack`, `/api/runtime/call`; `GET /api/runtime/status`, `/api/runtime/info`
- `GET /api/dex/status`, `/api/classes/search`; `POST /api/dex/build`, `/api/classes/inspect`, `/api/classes/loaded`, `/api/classes/exists`
- `GET /api/hooks/list`, `/api/hooks/history`, `/api/hooks/status`, `/api/hooks/events`; `POST /api/hooks/add`, `/api/hooks/remove`, `/api/hooks/clear`
- `GET /api/objects/list`; `POST /api/objects/inspect`, `/api/objects/clear`
- `GET /api/db/overview`, `/api/db/tables`, `/api/db/schema`, `/api/db/stats`; `POST /api/db/refresh`, `/api/db/page`, `/api/db/query`
- `GET /api/messaging/summary`, `/api/messaging/chats`, `/api/messaging/messages`, `/api/messaging/message`, `/api/messaging/calls`
- `GET /api/profile/own`, `/api/profile/contact`, `/api/profile/contacts`
- `GET /api/media/summary`, `/api/media/directories`, `/api/media/files`, `/api/media/records`, `/api/media/hex`
- `GET /api/compat`; `POST /api/compat/evaluate`
- `GET /api/scripts`, `/api/scripts/get`; `POST /api/scripts/save`, `/api/scripts/delete`, `/api/scripts/run`
- `GET /api/plugins`; `POST /api/plugins/discover`, `/api/plugins/load`, `/api/plugins/unload`
- `GET /api/reports`, `/api/reports/get`; `POST /api/reports/generate`
- `GET /api/logs`; `POST /api/logs/clear`

## Scripts

Scripts are JSON objects with `name` and `steps`. A step can store its result with `as`, and templates reference it as `{{name.path}}`. Ops: `runtime.call`, `hook.add`, `hook.remove`, `object.list`, `db.query`, `db.tables`, `db.stats`, `messaging.summary`, `profile.own`, `device.facts`, `compat.evaluate`, `set`, `sleep`, `report`, `assert`.

Assertions: `equals [left, right]`, `notNull`, `truthy`, `contains {value, item, count?}`, `atLeast {value, min}`. A step can set `expectError` with a substring for an expected failure. Any hook still active at script end is removed and listed in `cleanup`.

Bundled scripts in `scripts/`:

- `runtime-selftest`: ping, info, Bundle round trip
- `runtime-info`: process and arch summary
- `hook-observe-demo`: observe `android.os.Bundle.putString`, capture one event, remove hook
- `hook-skip-demo`: skip `putString`, read back null, remove hook, check normal behavior returns
- `crash-repro-demo`: throw a Java `RuntimeException` from `putString`, capture the error, remove hook, check normal behavior returns
- `db-message-counts`: message and chat counts from snapshot
- `compat-summary`: offline compatibility summary

User scripts live in `~/.irisw/scripts/<id>.json` or can be saved from the dashboard. Bundled scripts are read from the repository.

## Plugins

A plugin is a directory under `~/.irisw/plugins/<id>/` with `plugin.json`:

```json
{
  "name": "runtime-notes",
  "version": "0.1.0",
  "description": "Adds a report section",
  "api_version": 1,
  "entry": "main.py"
}
```

`main.py` defines `register(api)`. The API has `api.register_report_section(section_id, title, callback)` (callback gets report data and returns a string, list of lines, or serializable value) and `api.log(message)`. Plugins run in the backend Python process with the backend user's permissions, so only install plugins you have read. `examples/plugins/` has `runtime-notes` and `snapshot-totals`.

## Compatibility

`irisw/assets/knowledge.json` stores 13 anchors for WhatsApp 2.26.49.97 (versionCode 264909700): 4 framework classes, 1 WhatsApp class, 7 msgstore/wa tables, and 1 preference key. Anchor status can be `verified`, `observed`, or `candidate`. Compatibility reports each anchor as `present`, `absent`, or `unknown` based on DEX, snapshots, prefs, and optionally live class checks (`compat --live`). Missing evidence reports `unknown` rather than assuming.

Recorded limits in the same file cover the reflection crash on this ART build, object field crashes, loaded-class scan cost, app freezer behavior, and version drift. In practice:

- `java.lang.reflect` from the agent crashes ART here; the agent does not call it.
- Field access through Frida wrappers can kill the target; object inspection is opt-in.
- Cached apps are frozen by Android; attach runs `cmd activity unfreeze --sticky <pid>` first.
- A failed attach can leave a stale `frida-inject` around. The backend kills matching injectors at attach start and cleanup. To recover manually, check `/proc/[0-9]*/exe` for links ending in `frida-inject`.
- Chat visibility uses `hidden = 0` by default; hidden chats are available with `kind=hidden`.
- Message type labels only cover confirmed types: 0 text, 1 image, 2 audio, 3 video, 20 sticker. Other values show as `type N`.
- Snapshot refresh copies files at that moment; later messages in WAL need another refresh to appear.
- Building the agent from `/storage/emulated/0` can fail on native executable/symlink restrictions. Run the build from an executable temp copy or let CI build it.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Tests use synthetic APK/DEX files, SQLite fixtures, a fake root, a fake runtime, a loopback agent, and an HTTP harness. No device or root is needed. CI also runs `node --check` on dashboard JS and rebuilds `irisw/assets/irisw-agent.js` to confirm the committed bundle matches `agents/`.

To rebuild the agent:

```sh
cd agents
npm ci
npm run build
```

## Security

See [SECURITY.md](SECURITY.md). The API has no auth and binds to loopback. Snapshots, raw SQL results, and reports can contain personal data. Reports replace profile identifiers with presence flags and omit attach tokens, but raw snapshots do not.

## License

MIT. See [LICENSE](LICENSE).

Runtime hooking can crash the target app. Use this only on devices and data you own or are authorized to test. You are responsible for handling any personal data in snapshots and reports.
