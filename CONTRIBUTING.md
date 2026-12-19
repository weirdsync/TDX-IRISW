# Contributing

## Rules of the codebase

- Runtime backend stays standard library only. `agents/` uses npm only to build the Frida bundle.
- No APK repackaging, WhatsApp Web, linked-device protocol, accessibility service, screen capture, or UI automation.
- Don't hardcode obfuscated WhatsApp class or method names. Get them from DEX or ART and record version evidence in `irisw/assets/knowledge.json`.
- Don't call `java.lang.reflect` from the agent. It crashes the target on the reference ART build.
- Keep secrets out of responses. Attach tokens never go in status, overview, events, or reports. Reports redact profile identifiers.
- Dashboard assets are local. No CDNs, web fonts, inline scripts, or inline event handlers. CSP allows `script-src 'self'`.
- Anything that touches device paths, processes, snapshots, media, prefs, DEX cache, runtime, or reports goes through `Target`, so user 0 and other Android users (clones) both work. Tests should cover both.

## Local setup

Needs Python 3.11+ (3.13 tested), Node 20+ for agent changes, and optionally a rooted arm64 Android device with WhatsApp for device checks.

```sh
python3 -m unittest discover -s tests -v
cd agents && npm ci && npm run build
```

The agent build overwrites `irisw/assets/irisw-agent.js`. Commit it together with the source change. On shared storage like `/storage/emulated/0`, native binaries and symlinks can be restricted; build from an executable temp copy or let CI do it.

## Before sending a change

1. Add or update tests under `tests/`. Fixtures live in `tests/support.py`; tests must run without a device or root.
2. If you add or change a version anchor or limit, update `irisw/assets/knowledge.json`.
3. For dashboard changes, run `node --check` on every modified JS file.
4. Update README, DESIGN, and CHANGELOG when behavior, routes, scripts, or UI change.
5. Keep commits focused. Conventional prefixes (`feat`, `fix`, `docs`, `test`, `chore`) are fine.

## Scripts and plugins

New script ops go in `IrisW._script_providers`, the README op list, and tests. Plugins need a `plugin.json` with `api_version: 1` and an entry file exposing `register(api)`. Plugins run in the backend process with full user permissions; document what they access.

## Device checks

On a rooted device after `python3 -m irisw setup` (use `--package` / `--user` for clones):

```sh
python3 -m irisw targets
python3 -m irisw doctor --json
python3 -m irisw --user 10 doctor --json
python3 -m irisw classes search <name>
python3 -m irisw db refresh
python3 -m irisw runtime attach
python3 -m irisw script run runtime-selftest
python3 -m irisw script run hook-observe-demo
python3 -m irisw script run hook-skip-demo
python3 -m irisw script run crash-repro-demo
python3 -m irisw runtime detach
```

Don't put message contents, phone numbers, JIDs, tokens, or account identifiers in issues, PRs, or logs.

## Issues

Include the tool version, WhatsApp version and versionCode, Android release/SDK, ABI, root manager, the command or API call, and the error response. Redact personal data.
