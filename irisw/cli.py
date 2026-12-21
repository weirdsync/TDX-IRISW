"""Command line interface for TDX-IRISW.

Every subcommand opens the same ``IrisW`` service the HTTP dashboard uses and
prints JSON, so output can be piped into other tools. ``doctor`` prints a
compact checklist first, followed by the raw facts.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
from pathlib import Path
from typing import Any, Optional

from .config import DEFAULT_HOST, DEFAULT_PORT, PACKAGE, TOOL_NAME, VERSION, Paths
from .daemon import DaemonError, live_state, request as daemon_request, spawn_daemon, status_payload, stop_daemon
from .features import DatabaseError
from .patches import PatchError
from .root import RootError
from .runtime import RuntimeFailure
from .server import serve
from .service import IrisW


def _print_json(value: Any) -> None:
    sys.stdout.write(json.dumps(value, indent=2, ensure_ascii=False, default=str) + "\n")


def _parse_params(raw: Optional[str]) -> dict:
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except ValueError as exc:
        raise SystemExit(f"--params is not valid JSON: {exc}")
    if not isinstance(value, dict):
        raise SystemExit("--params must be a JSON object")
    return value


# -- commands ---------------------------------------------------------------


def cmd_doctor(svc: IrisW, args: argparse.Namespace) -> int:
    facts: dict[str, Any] = {"target": svc.target_info()}
    try:
        facts["device"] = svc.device_facts()
    except Exception as exc:
        facts["device"] = {"root": False, "error": str(exc)}
    try:
        facts["package"] = svc.package_info()
    except Exception as exc:
        facts["package"] = {"error": str(exc)}
    try:
        facts["processes"] = svc.package_processes()
    except Exception as exc:
        facts["processes"] = []
        facts["processes_error"] = str(exc)
    facts["runtime"] = svc.runtime_status()
    facts["snapshots"] = {key: svc.db.snapshot_info(key) for key in svc.db.db_files}
    facts["dex"] = svc.dex_status()
    gate_wanted = bool(args.gate or args.tdx_log or args.patches_file)
    if gate_wanted:
        try:
            facts["gate"] = svc.build_gate(tdx_log_path=args.tdx_log, patches_file=args.patches_file)
        except Exception as exc:
            facts["gate"] = {"ok": False, "error": str(exc), "attention": ["gate"], "unknown": [], "checks": {}}
    bundle = Path(svc.runtime_status().get("agent_bundle", ""))
    facts["agent_bundle_bytes"] = bundle.stat().st_size if bundle.is_file() else None
    facts["paths"] = svc.paths.as_dict()
    if args.json:
        _print_json(facts)
        if gate_wanted and not facts["gate"].get("ok"):
            return 1
        return 0
    device = facts["device"]
    package = facts["package"]
    runtime = facts["runtime"]
    checks = [
        ("root", bool(device.get("root")), f"uid {device.get('su_uid')}" if device.get("root") else device.get("su_error") or "su unavailable"),
        ("injector staged", device.get("injector_present") == "yes", "/data/local/tmp/irisw/frida-inject"),
        (f"{svc.target.label} installed", bool(package.get("version_name")), f"{package.get('version_name')} ({package.get('version_code')})" if package.get("version_name") else package.get("error", "not found")),
        ("runtime attached", bool(runtime.get("attached")), f"pid {runtime.get('pid')}" if runtime.get("attached") else "detached"),
    ]
    for name, ok, detail in checks:
        print(f"[{'ok' if ok else '--'}] {name}: {detail}")
    print(f"target: {svc.target.package} user {svc.target.user_id} ({svc.target.data_dir})")
    print(f"device: {device.get('manufacturer', '?')} {device.get('model', '')} android {device.get('android', '?')} sdk {device.get('sdk', '?')}")
    print(f"kernel: {device.get('kernel', 'n/a')}")
    print(f"root manager: {device.get('root_manager', 'n/a')} selinux: {device.get('selinux', 'n/a')}")
    snap = ", ".join(f"{k}={'yes' if v.get('exists') else 'no'}" for k, v in facts["snapshots"].items() if not v.get("optional") or v.get("exists"))
    print(f"snapshots: {snap}")
    if "gate" in facts:
        gate = facts["gate"]
        print(f"gate: {'ok' if gate.get('ok') else 'attention needed'}")
        for name, item in (gate.get("checks") or {}).items():
            state = item.get("state") or "unknown"
            mark = "ok" if item.get("ok") is True else ("!!" if item.get("ok") is False else "--")
            print(f"[{mark}] {name}: {state}" + (f" ({item.get('error')})" if item.get("error") else ""))
        if gate.get("attention"):
            print("attention: " + ", ".join(gate["attention"]))
        if gate.get("unknown"):
            print("unknown: " + ", ".join(gate["unknown"]))
    print(f"home: {svc.paths.home}")
    if gate_wanted and not facts["gate"].get("ok"):
        return 1
    return 0


def cmd_setup(svc: IrisW, args: argparse.Namespace) -> int:
    _print_json(svc.setup_injector(force=args.force))
    return 0


def cmd_targets(svc: IrisW, args: argparse.Namespace) -> int:
    _print_json(svc.targets_list())
    return 0


def cmd_serve(svc: IrisW, args: argparse.Namespace) -> int:
    if getattr(args, "daemon_child", False):
        def _terminate(signum, frame):
            raise KeyboardInterrupt

        try:
            signal.signal(signal.SIGTERM, _terminate)
        except (ValueError, OSError):
            pass
        serve(
            svc,
            host=args.host,
            port=args.port,
            quiet=args.quiet,
            token=args.token,
            state_file=svc.paths.serve_state,
        )
        return 0
    if getattr(args, "stop", False):
        _print_json(stop_daemon(svc.paths))
        return 0
    if getattr(args, "daemon", False):
        state = spawn_daemon(svc.paths, args, host=args.host, port=args.port, token=args.token)
        _print_json(
            {
                "running": True,
                "pid": state.get("pid"),
                "url": state.get("url"),
                "token": state.get("token"),
                "state_file": str(svc.paths.serve_state),
                "log": str(svc.paths.serve_log),
            }
        )
        return 0
    serve(svc, host=args.host, port=args.port, quiet=args.quiet, token=args.token)
    return 0


def cmd_session(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.session_action
    if action == "status":
        _print_json(status_payload(svc.paths, include_token=bool(getattr(args, "show_token", False))))
        return 0
    if action == "stop":
        _print_json(stop_daemon(svc.paths))
        return 0
    if action == "detach":
        state = live_state(svc.paths)
        if not state:
            _print_json({"detached": False, "daemon": None, "reason": "no daemon running"})
            return 0
        result = daemon_request(state, "POST", "/api/runtime/detach", {})
        _print_json({"daemon": {"pid": state.get("pid"), "url": state.get("url")}, "result": result})
        return 0
    if action == "attach":
        state = live_state(svc.paths)
        spawned = False
        if not state:
            state = spawn_daemon(svc.paths, args, host=args.host, port=args.port, token=args.token)
            spawned = True
        result = daemon_request(state, "POST", "/api/runtime/attach", {"pid": args.pid})
        _print_json(
            {
                "daemon": {"pid": state.get("pid"), "url": state.get("url"), "started": spawned},
                "result": result,
            }
        )
        return 0
    return 0


def _daemon_or_none(svc: IrisW, args: argparse.Namespace) -> Optional[dict]:
    if getattr(args, "local", False):
        return None
    return live_state(svc.paths)


def cmd_runtime(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.action
    state = _daemon_or_none(svc, args)
    if state is not None:
        if action == "status":
            _print_json(daemon_request(state, "GET", "/api/runtime/status"))
        elif action == "attach":
            _print_json(daemon_request(state, "POST", "/api/runtime/attach", {"pid": args.pid}, timeout=max(30.0, float(args.timeout)) if hasattr(args, "timeout") else 30.0))
        elif action == "detach":
            _print_json(daemon_request(state, "POST", "/api/runtime/detach", {}))
        elif action == "call":
            _print_json(
                daemon_request(
                    state,
                    "POST",
                    "/api/runtime/call",
                    {"method": args.method, "params": _parse_params(args.params), "timeout": args.timeout},
                    timeout=float(args.timeout) + 10.0,
                )
            )
        elif action == "ping":
            _print_json(daemon_request(state, "POST", "/api/runtime/ping", {}))
        elif action == "info":
            _print_json(daemon_request(state, "GET", "/api/runtime/info"))
        elif action == "selftest":
            _print_json(daemon_request(state, "POST", "/api/runtime/selftest", {}, timeout=60.0))
        return 0
    if action == "status":
        _print_json(svc.runtime_status())
    elif action == "attach":
        _print_json(svc.attach(pid=args.pid))
    elif action == "detach":
        _print_json(svc.detach())
    elif action == "call":
        _print_json(svc.runtime_call(args.method, _parse_params(args.params), timeout=args.timeout))
    elif action == "ping":
        _print_json(svc.runtime_ping())
    elif action == "info":
        _print_json(svc.runtime_info())
    elif action == "selftest":
        _print_json(svc.runtime_selftest())
    return 0


def cmd_patches(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.patches_action
    if action == "list":
        _print_json(svc.patches_list())
    elif action == "show":
        _print_json(svc.patches_show(args.id))
    elif action == "import":
        _print_json(svc.patches_import(args.path, replace=args.replace))
    elif action == "export":
        _print_json(svc.patches_export(args.id, args.output))
    elif action == "diff":
        _print_json(svc.patches_diff(args.left, args.right))
    elif action == "validate":
        result = svc.patches_validate(args.id)
        _print_json(result)
        return 0 if result.get("resolvable") else 1
    elif action == "enable":
        _print_json(svc.patches_set_enabled(args.id, True))
    elif action == "disable":
        _print_json(svc.patches_set_enabled(args.id, False))
    elif action == "unit-enable":
        _print_json(svc.patches_set_unit_enabled(args.id, args.index, True))
    elif action == "unit-disable":
        _print_json(svc.patches_set_unit_enabled(args.id, args.index, False))
    elif action == "remove":
        _print_json(svc.patches_remove(args.id))
    return 0


def cmd_tdxlog(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.tdxlog_action
    if action == "import":
        result = svc.tdx_log_import(
            args.path,
            marker=args.marker,
            limit=args.limit,
            since=args.since,
            until=args.until,
        )
        if args.out:
            fmt = "csv" if args.format == "csv" else "json"
            exported = svc.tdx_log_export(args.out, fmt=fmt, path=args.path, marker=args.marker)
            result = {**result, "exported": exported}
        _print_json(result)
    elif action == "summary":
        _print_json(svc.tdx_log_summary())
    elif action == "export":
        _print_json(svc.tdx_log_export(args.out, fmt=args.format, path=args.path, marker=args.marker))
    return 0


def cmd_db(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.db_action
    if action == "overview":
        _print_json(svc.db_overview())
    elif action == "refresh":
        _print_json(svc.db_refresh(database=args.database))
    elif action == "tables":
        _print_json({"database": args.database, "tables": svc.db_tables(args.database)})
    elif action == "schema":
        _print_json(svc.db_schema(args.database, args.table))
    elif action == "page":
        _print_json(svc.db_page(args.database, args.table, limit=args.limit, offset=args.offset, order_by=args.order_by, descending=args.desc))
    elif action == "query":
        _print_json(svc.db_query(args.database, args.sql, limit=args.limit, timeout_ms=args.timeout_ms))
    elif action == "stats":
        _print_json(svc.db_stats(args.database))
    return 0


def cmd_messaging(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.msg_action
    if action == "summary":
        _print_json(svc.messaging_summary())
    elif action == "chats":
        _print_json(svc.messaging_chats(query=args.query, kind=args.kind, sort=args.sort, limit=args.limit, offset=args.offset))
    elif action == "messages":
        _print_json(
            svc.messaging_messages(
                chat_id=args.chat_id, query=args.query, limit=args.limit, offset=args.offset, order=args.order,
                include_text=args.include_text,
            )
        )
    elif action == "message":
        _print_json(svc.messaging_message(args.id, include_text=args.include_text))
    elif action == "report":
        message_id = getattr(args, "id", None)
        key_id = getattr(args, "key_id", None)
        _print_json(svc.messaging.message_report(message_id=message_id, key_id=key_id, include_text=args.include_text))
    elif action == "calls":
        _print_json(svc.messaging_calls(limit=args.limit))
    return 0


def cmd_profile(svc: IrisW, args: argparse.Namespace) -> int:
    if args.profile_action == "own":
        _print_json(svc.profile_own())
    elif args.profile_action == "contact":
        _print_json(svc.profile_contact(args.jid))
    elif args.profile_action == "contacts":
        _print_json(svc.profile_contacts(query=args.query, limit=args.limit, only_whatsapp=args.whatsapp))
    return 0


def cmd_media(svc: IrisW, args: argparse.Namespace) -> int:
    if args.media_action == "summary":
        _print_json(svc.media_summary())
    elif args.media_action == "directories":
        _print_json(svc.media_directories(refresh=args.refresh))
    elif args.media_action == "files":
        _print_json(svc.media_files(args.category, query=args.query, limit=args.limit, offset=args.offset, sort=args.sort))
    elif args.media_action == "records":
        _print_json(svc.media_records(query=args.query, mime=args.mime, limit=args.limit, offset=args.offset))
    return 0


def cmd_script(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.script_action
    if action == "list":
        _print_json(svc.scripts_list())
    elif action == "get":
        _print_json(svc.scripts_get(args.id))
    elif action == "run":
        result = svc.scripts_run(script_id=args.id)
        _print_json(result)
        return 0 if result.get("ok") else 1
    elif action == "save":
        data = json.loads(Path(args.file).read_text(encoding="utf-8"))
        _print_json(svc.scripts_save(args.id, data))
    elif action == "delete":
        _print_json(svc.scripts_delete(args.id))
    return 0


def cmd_plugin(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.plugin_action
    if action == "list":
        _print_json(svc.plugins_list())
    elif action == "discover":
        _print_json(svc.plugins_discover())
    elif action == "load":
        _print_json(svc.plugins_load(args.id))
    elif action == "unload":
        _print_json(svc.plugins_unload(args.id))
    return 0


def cmd_classes(svc: IrisW, args: argparse.Namespace) -> int:
    if args.classes_action == "search":
        _print_json(svc.classes_search(args.query, limit=args.limit))
    elif args.classes_action == "inspect":
        _print_json(svc.classes_inspect(args.name, source=args.source))
    elif args.classes_action == "loaded":
        _print_json(svc.classes_loaded(prefix=args.prefix, limit=args.limit))
    elif args.classes_action == "calls":
        _print_json(svc.classes_calls(args.class_name, args.method, signature=args.signature, callee=args.callee))
    elif args.classes_action == "trace":
        _print_json(svc.classes_trace(args.class_name, args.method, signature=args.signature, depth=args.depth, max_nodes=args.max_nodes, callee=args.callee))
    elif args.classes_action == "sinks":
        _print_json(svc.classes_sinks(class_prefix=args.prefix, max_results=args.max_results, max_methods=args.max_methods, include_allocations=not args.no_allocations))
    elif args.classes_action == "export":
        _print_json(svc.classes_export(args.out, class_prefix=args.prefix, with_instructions=args.instructions, limit=args.limit))
    return 0


def cmd_compat(svc: IrisW, args: argparse.Namespace) -> int:
    _print_json(svc.compat_evaluate(live=args.live))
    return 0


def cmd_report(svc: IrisW, args: argparse.Namespace) -> int:
    if args.report_action == "generate":
        result = svc.report_generate()
        if args.out:
            Path(args.out).write_text(result["markdown"], encoding="utf-8")
            print(f"wrote {args.out}")
        if getattr(args, "html_out", None):
            Path(args.html_out).write_text(result["html"], encoding="utf-8")
            print(f"wrote {args.html_out}")
        _print_json({key: value for key, value in result.items() if key not in ("markdown", "html", "json")})
    elif args.report_action == "list":
        _print_json(svc.report_list())
    elif args.report_action == "get":
        _print_json(svc.report_get(args.id, fmt=args.format))
    return 0


def cmd_logs(svc: IrisW, args: argparse.Namespace) -> int:
    _print_json(svc.events_log(since=args.since, limit=args.limit, level=args.level, kind=args.kind, offset=args.offset))
    return 0

def cmd_logcat(svc: IrisW, args: argparse.Namespace) -> int:
    result = svc.logcat_import(
        args.file,
        pid=args.pid,
        package=args.package,
        since=args.since,
        until=args.until,
        include_lines=args.include_lines,
    )
    if args.out:
        output = Path(args.out).expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        result = {**result, "report_written": True}
    _print_json(result)
    return 0


# -- parser -----------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="irisw", description=f"{TOOL_NAME} {VERSION}: runtime inspection toolkit for WhatsApp on rooted Android")
    parser.add_argument("--home", help="state directory (default: $IRISW_HOME or ~/.irisw)")
    parser.add_argument("--package", help=f"target Android package (default: {PACKAGE})")
    parser.add_argument("--user", type=int, help="Android user id of the target, for example 10 for a clone profile (default: 0)")
    parser.add_argument("--media-root", help="override the WhatsApp Media directory derived from the target")
    parser.add_argument("--apk", help="local base APK used for the DEX index instead of copying from the device")
    parser.add_argument("--prefs", help="local WhatsApp preferences XML (testing without root)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("doctor", help="check root, target package, injector, snapshots and runtime")
    p.add_argument("--json", action="store_true")
    p.add_argument("--gate", action="store_true", help="run the same-build gate (DEX, patches, hook markers, patch freshness)")
    p.add_argument("--tdx-log", help="tdx.log path for the hook marker check (implies --gate)")
    p.add_argument("--patches-file", help="remote patches.json path for the patch freshness check (implies --gate)")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("targets", help="list installed WhatsApp targets across Android users")
    p.set_defaults(func=cmd_targets)

    p = sub.add_parser("setup", help="stage and verify the frida-inject binary")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("serve", help="run the local dashboard and JSON API")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--token", default=None, help="fixed API token (default: $IRISW_TOKEN or a random per-process token)")
    p.add_argument("--daemon", action="store_true", help="run in the background and write $IRISW_HOME/serve.json")
    p.add_argument("--daemon-child", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--stop", action="store_true", help="stop the background server recorded in serve.json")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("session", help="background server and shared runtime session")
    ss0 = p.add_subparsers(dest="session_action", required=True)
    a = ss0.add_parser("status")
    a.add_argument("--show-token", action="store_true", help="include the API token in the output")
    a.set_defaults(func=cmd_session)
    a = ss0.add_parser("attach")
    a.add_argument("--pid", type=int)
    a.add_argument("--host", default=DEFAULT_HOST)
    a.add_argument("--port", type=int, default=DEFAULT_PORT)
    a.add_argument("--token", default=None)
    a.set_defaults(func=cmd_session)
    ss0.add_parser("detach").set_defaults(func=cmd_session)
    ss0.add_parser("stop").set_defaults(func=cmd_session)

    p = sub.add_parser("runtime", help="attach, detach and call the in-process agent")
    p.add_argument("--local", action="store_true", help="use this process instead of a running daemon")
    rs = p.add_subparsers(dest="action", required=True)
    rs.add_parser("status").set_defaults(func=cmd_runtime)
    a = rs.add_parser("attach")
    a.add_argument("--pid", type=int)
    a.set_defaults(func=cmd_runtime)
    rs.add_parser("detach").set_defaults(func=cmd_runtime)
    rs.add_parser("ping").set_defaults(func=cmd_runtime)
    rs.add_parser("info").set_defaults(func=cmd_runtime)
    rs.add_parser("selftest").set_defaults(func=cmd_runtime)
    a = rs.add_parser("call")
    a.add_argument("method")
    a.add_argument("--params", help="JSON object")
    a.add_argument("--timeout", type=float, default=25.0)
    a.set_defaults(func=cmd_runtime)

    p = sub.add_parser("db", help="read-only snapshot databases")
    ds = p.add_subparsers(dest="db_action", required=True)
    ds.add_parser("overview").set_defaults(func=cmd_db)
    a = ds.add_parser("refresh")
    a.add_argument("--database")
    a.set_defaults(func=cmd_db)
    for name in ("tables", "stats"):
        a = ds.add_parser(name)
        a.add_argument("database")
        a.set_defaults(func=cmd_db)
    a = ds.add_parser("schema")
    a.add_argument("database")
    a.add_argument("table")
    a.set_defaults(func=cmd_db)
    a = ds.add_parser("page")
    a.add_argument("database")
    a.add_argument("table")
    a.add_argument("--limit", type=int, default=50)
    a.add_argument("--offset", type=int, default=0)
    a.add_argument("--order-by")
    a.add_argument("--desc", action="store_true")
    a.set_defaults(func=cmd_db)
    a = ds.add_parser("query")
    a.add_argument("database")
    a.add_argument("sql")
    a.add_argument("--limit", type=int, default=200)
    a.add_argument("--timeout-ms", type=int, default=4000)
    a.set_defaults(func=cmd_db)

    p = sub.add_parser("messaging", help="snapshot messaging inspection")
    ms = p.add_subparsers(dest="msg_action", required=True)
    ms.add_parser("summary").set_defaults(func=cmd_messaging)
    a = ms.add_parser("chats")
    a.add_argument("--query", default="")
    a.add_argument("--kind", default="visible")
    a.add_argument("--sort", default="recent")
    a.add_argument("--limit", type=int, default=50)
    a.add_argument("--offset", type=int, default=0)
    a.set_defaults(func=cmd_messaging)
    a = ms.add_parser("messages")
    a.add_argument("--chat-id", type=int)
    a.add_argument("--query", default="")
    a.add_argument("--limit", type=int, default=50)
    a.add_argument("--offset", type=int, default=0)
    a.add_argument("--order", default="newest")
    a.add_argument("--include-text", action="store_true", help="include message text (raw private content)")
    a.set_defaults(func=cmd_messaging)
    a = ms.add_parser("message")
    a.add_argument("id", type=int)
    a.add_argument("--include-text", action="store_true", help="include message text (raw private content)")
    a.set_defaults(func=cmd_messaging)
    a = ms.add_parser("report")
    selector = a.add_mutually_exclusive_group(required=True)
    selector.add_argument("--id", type=int)
    selector.add_argument("--key-id")
    a.add_argument("--include-text", action="store_true", help="include message text (raw private content)")
    a.set_defaults(func=cmd_messaging)
    a = ms.add_parser("calls")
    a.add_argument("--limit", type=int, default=50)
    a.set_defaults(func=cmd_messaging)

    p = sub.add_parser("profile", help="profile and contact inspection")
    ps = p.add_subparsers(dest="profile_action", required=True)
    ps.add_parser("own").set_defaults(func=cmd_profile)
    a = ps.add_parser("contact")
    a.add_argument("jid")
    a.set_defaults(func=cmd_profile)
    a = ps.add_parser("contacts")
    a.add_argument("--query", default="")
    a.add_argument("--limit", type=int, default=50)
    a.add_argument("--whatsapp", action="store_true")
    a.set_defaults(func=cmd_profile)

    p = sub.add_parser("media", help="exported media directories and DB records")
    ms2 = p.add_subparsers(dest="media_action", required=True)
    ms2.add_parser("summary").set_defaults(func=cmd_media)
    a = ms2.add_parser("directories")
    a.add_argument("--refresh", action="store_true")
    a.set_defaults(func=cmd_media)
    a = ms2.add_parser("files")
    a.add_argument("category")
    a.add_argument("--query", default="")
    a.add_argument("--limit", type=int, default=100)
    a.add_argument("--offset", type=int, default=0)
    a.add_argument("--sort", default="name")
    a.set_defaults(func=cmd_media)
    a = ms2.add_parser("records")
    a.add_argument("--query", default="")
    a.add_argument("--mime", default="")
    a.add_argument("--limit", type=int, default=100)
    a.add_argument("--offset", type=int, default=0)
    a.set_defaults(func=cmd_media)

    p = sub.add_parser("script", help="JSON step scripts")
    ss = p.add_subparsers(dest="script_action", required=True)
    ss.add_parser("list").set_defaults(func=cmd_script)
    a = ss.add_parser("get")
    a.add_argument("id")
    a.set_defaults(func=cmd_script)
    a = ss.add_parser("run")
    a.add_argument("id")
    a.set_defaults(func=cmd_script)
    a = ss.add_parser("save")
    a.add_argument("id")
    a.add_argument("file")
    a.set_defaults(func=cmd_script)
    a = ss.add_parser("delete")
    a.add_argument("id")
    a.set_defaults(func=cmd_script)

    p = sub.add_parser("plugin", help="filesystem plugins")
    ps2 = p.add_subparsers(dest="plugin_action", required=True)
    ps2.add_parser("list").set_defaults(func=cmd_plugin)
    ps2.add_parser("discover").set_defaults(func=cmd_plugin)
    for name in ("load", "unload"):
        a = ps2.add_parser(name)
        a.add_argument("id")
        a.set_defaults(func=cmd_plugin)

    p = sub.add_parser("classes", help="DEX and live class discovery")
    cs = p.add_subparsers(dest="classes_action", required=True)
    a = cs.add_parser("search")
    a.add_argument("query")
    a.add_argument("--limit", type=int, default=100)
    a.set_defaults(func=cmd_classes)
    a = cs.add_parser("inspect")
    a.add_argument("name")
    a.add_argument("--source", default="auto", choices=["auto", "dex", "live", "both"])
    a.set_defaults(func=cmd_classes)
    a = cs.add_parser("loaded")
    a.add_argument("--prefix", help="class name prefix (default: target package)")
    a.add_argument("--limit", type=int, default=1000)
    a.set_defaults(func=cmd_classes)
    for action in ("calls", "trace"):
        a = cs.add_parser(action)
        a.add_argument("class_name")
        a.add_argument("method")
        a.add_argument("--signature", help="exact DEX method signature, e.g. method(java.lang.String)void")
        a.add_argument("--callee", help="case-insensitive callee signature filter")
        if action == "trace":
            a.add_argument("--depth", type=int, default=2)
            a.add_argument("--max-nodes", type=int, default=60)
        a.set_defaults(func=cmd_classes)
    a = cs.add_parser("sinks")
    a.add_argument("--prefix", help="only scan class names with this prefix")
    a.add_argument("--max-results", type=int, default=100)
    a.add_argument("--max-methods", type=int, default=20000)
    a.add_argument("--no-allocations", action="store_true")
    a.set_defaults(func=cmd_classes)
    a = cs.add_parser("export")
    a.add_argument("out", help="JSONL output path")
    a.add_argument("--prefix")
    a.add_argument("--instructions", action="store_true", help="include decoded instruction records")
    a.add_argument("--limit", type=int)
    a.set_defaults(func=cmd_classes)

    p = sub.add_parser("logcat", help="import an existing local logcat file for filtered offline triage")
    ls = p.add_subparsers(dest="logcat_action", required=True)
    a = ls.add_parser("import")
    a.add_argument("file")
    a.add_argument("--pid", type=int)
    a.add_argument("--package", help="filter lines by package/process text")
    a.add_argument("--since", help="ISO/time substring lower-bound filter")
    a.add_argument("--until", help="ISO/time substring upper-bound filter")
    a.add_argument("--out", help="write a redacted JSON report; input is never modified")
    a.add_argument("--include-lines", action="store_true", help="include matching log text (may contain private data)")
    a.set_defaults(func=cmd_logcat)

    p = sub.add_parser("patches", help="FlexDroid patch bundles: validate units against the DEX index")
    pa = p.add_subparsers(dest="patches_action", required=True)
    pa.add_parser("list").set_defaults(func=cmd_patches)
    a = pa.add_parser("show")
    a.add_argument("id")
    a.set_defaults(func=cmd_patches)
    a = pa.add_parser("import")
    a.add_argument("path")
    a.add_argument("--replace", action="store_true", help="replace an existing patch with the same id")
    a.set_defaults(func=cmd_patches)
    a = pa.add_parser("export")
    a.add_argument("id")
    a.add_argument("output")
    a.set_defaults(func=cmd_patches)
    a = pa.add_parser("diff")
    a.add_argument("left", help="patch id or JSON file path")
    a.add_argument("right", help="patch id or JSON file path")
    a.set_defaults(func=cmd_patches)
    a = pa.add_parser("validate")
    a.add_argument("id", nargs="?")
    a.set_defaults(func=cmd_patches)
    for name in ("enable", "disable", "remove"):
        a = pa.add_parser(name)
        a.add_argument("id")
        a.set_defaults(func=cmd_patches)
    for name in ("unit-enable", "unit-disable"):
        a = pa.add_parser(name)
        a.add_argument("id")
        a.add_argument("index", type=int)
        a.set_defaults(func=cmd_patches)

    p = sub.add_parser("tdx-log", aliases=["tdxlog"], help="parse tdx.log hook evidence, marker counts and build hints")
    tl = p.add_subparsers(dest="tdxlog_action", required=True)
    a = tl.add_parser("import")
    a.add_argument("path")
    a.add_argument("--marker")
    a.add_argument("--limit", type=int, default=500)
    a.add_argument("--since")
    a.add_argument("--until")
    a.add_argument("--out", help="also export matched entries to this path")
    a.add_argument("--format", default="json", choices=["json", "csv"])
    a.set_defaults(func=cmd_tdxlog)
    tl.add_parser("summary").set_defaults(func=cmd_tdxlog)
    a = tl.add_parser("export")
    a.add_argument("out")
    a.add_argument("--format", default="json", choices=["json", "csv"])
    a.add_argument("--path", help="tdx.log source (default: last imported source)")
    a.add_argument("--marker")
    a.set_defaults(func=cmd_tdxlog)

    p = sub.add_parser("compat", help="evaluate version anchors against this build")
    p.add_argument("--live", action="store_true")
    p.set_defaults(func=cmd_compat)

    p = sub.add_parser("report", help="generate and inspect reports")
    rs2 = p.add_subparsers(dest="report_action", required=True)
    a = rs2.add_parser("generate")
    a.add_argument("--out", help="also write the Markdown report to this path")
    a.add_argument("--html-out", help="also write the self-contained HTML report to this path")
    a.set_defaults(func=cmd_report)
    rs2.add_parser("list").set_defaults(func=cmd_report)
    a = rs2.add_parser("get")
    a.add_argument("id")
    a.add_argument("--format", default="json", choices=["json", "md", "html"])
    a.set_defaults(func=cmd_report)

    p = sub.add_parser("logs", help="event log")
    p.add_argument("--since", type=int, default=0)
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--level", choices=["info", "error"])
    p.add_argument("--kind")
    p.set_defaults(func=cmd_logs)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    svc: Optional[IrisW] = None
    try:
        paths = Paths(args.home).ensure()
        svc = IrisW(
            paths=paths,
            media_root=args.media_root,
            apk_local=args.apk,
            prefs_local=args.prefs,
            package=args.package,
            user_id=args.user,
        )
        return args.func(svc, args)
    except (RuntimeFailure, DatabaseError, RootError, PatchError, DaemonError, ValueError, LookupError, FileNotFoundError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if svc is not None and args.command != "serve":
            svc.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
