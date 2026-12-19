"""Command line interface for TDX-IRISW.

Every subcommand opens the same ``IrisW`` service the HTTP dashboard uses and
prints JSON, so output can be piped into other tools. ``doctor`` prints a
compact checklist first, followed by the raw facts.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional

from .config import DEFAULT_HOST, DEFAULT_PORT, PACKAGE, TOOL_NAME, VERSION, Paths
from .features import DatabaseError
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
    bundle = Path(svc.runtime_status().get("agent_bundle", ""))
    facts["agent_bundle_bytes"] = bundle.stat().st_size if bundle.is_file() else None
    facts["paths"] = svc.paths.as_dict()
    if args.json:
        _print_json(facts)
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
    snap = ", ".join(f"{k}={'yes' if v.get('exists') else 'no'}" for k, v in facts["snapshots"].items())
    print(f"snapshots: {snap}")
    print(f"home: {svc.paths.home}")
    return 0


def cmd_setup(svc: IrisW, args: argparse.Namespace) -> int:
    _print_json(svc.setup_injector(force=args.force))
    return 0


def cmd_targets(svc: IrisW, args: argparse.Namespace) -> int:
    _print_json(svc.targets_list())
    return 0


def cmd_serve(svc: IrisW, args: argparse.Namespace) -> int:
    serve(svc, host=args.host, port=args.port, quiet=args.quiet)
    return 0


def cmd_runtime(svc: IrisW, args: argparse.Namespace) -> int:
    action = args.action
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
                chat_id=args.chat_id, query=args.query, limit=args.limit, offset=args.offset, order=args.order
            )
        )
    elif action == "message":
        _print_json(svc.messaging_message(args.id))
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
        _print_json({key: value for key, value in result.items() if key not in ("markdown", "json")})
    elif args.report_action == "list":
        _print_json(svc.report_list())
    elif args.report_action == "get":
        _print_json(svc.report_get(args.id, fmt=args.format))
    return 0


def cmd_logs(svc: IrisW, args: argparse.Namespace) -> int:
    _print_json(svc.events_log(since=args.since, limit=args.limit, level=args.level, kind=args.kind))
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
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("runtime", help="attach, detach and call the in-process agent")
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
    a.set_defaults(func=cmd_messaging)
    a = ms.add_parser("message")
    a.add_argument("id", type=int)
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

    p = sub.add_parser("compat", help="evaluate version anchors against this build")
    p.add_argument("--live", action="store_true")
    p.set_defaults(func=cmd_compat)

    p = sub.add_parser("report", help="generate and inspect reports")
    rs2 = p.add_subparsers(dest="report_action", required=True)
    a = rs2.add_parser("generate")
    a.add_argument("--out", help="also write the Markdown report to this path")
    a.set_defaults(func=cmd_report)
    rs2.add_parser("list").set_defaults(func=cmd_report)
    a = rs2.add_parser("get")
    a.add_argument("id")
    a.add_argument("--format", default="json", choices=["json", "md"])
    a.set_defaults(func=cmd_report)

    p = sub.add_parser("logs", help="event log")
    p.add_argument("--since", type=int, default=0)
    p.add_argument("--limit", type=int, default=100)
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
    except (RuntimeFailure, DatabaseError, RootError, ValueError, LookupError, FileNotFoundError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if svc is not None and args.command != "serve":
            svc.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
