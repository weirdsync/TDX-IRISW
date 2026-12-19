"""Local HTTP API and static dashboard server.

The API is a JSON envelope: success is ``{"ok": true, "data": ...}`` and
failure is ``{"ok": false, "error": {"code": ..., "message": ...}}``.
Only loopback is bound by default; every endpoint maps to an ``IrisW`` method.
"""

from __future__ import annotations

import json
import mimetypes
import sys
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse

from .config import MAX_UPLOAD_BYTES, TOOL_NAME, VERSION, web_dir
from .features import DatabaseError, QueryRejected, SnapshotMissing
from .plugins import PluginError
from .root import RootError
from .runtime import AttachError, NotAttached, RpcError, RpcTimeout, RuntimeFailure
from .scriptlib import ScriptError
from .service import IrisW, _bool_arg, _int_arg

Route = Callable[[IrisW, dict], Any]


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _need(params: dict, key: str, label: Optional[str] = None) -> str:
    value = params.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        raise ApiError(400, "bad_request", f"{label or key} is required")
    return str(value)


def _flatten_query(query: str) -> dict:
    parsed = parse_qs(query, keep_blank_values=True)
    return {key: values[-1] if values else "" for key, values in parsed.items()}


def _select_target(svc: IrisW, p: dict) -> Any:
    key = p.get("key")
    if key and "@" in str(key):
        package, _, raw_user = str(key).rpartition("@")
        user_id = _int_arg(raw_user)
        if user_id is None:
            raise ApiError(400, "bad_request", "target key must end with @<user id>")
        return svc.set_target(package, user_id)
    package = _need(p, "package")
    user_id = _int_arg(p.get("user", p.get("user_id")))
    return svc.set_target(package, 0 if user_id is None else user_id)


# -- route handlers --------------------------------------------------------


def _route_table() -> dict[tuple[str, str], Route]:
    def health(svc: IrisW, p: dict) -> Any:
        return {"name": TOOL_NAME, "version": VERSION, "time": time.time()}

    return {
        ("GET", "/api/health"): health,
        ("GET", "/api/overview"): lambda svc, p: svc.overview(),
        ("GET", "/api/device"): lambda svc, p: svc.device_facts(),
        ("GET", "/api/target"): lambda svc, p: svc.target_info(),
        ("GET", "/api/targets"): lambda svc, p: svc.targets_list(),
        ("POST", "/api/target/select"): _select_target,
        ("GET", "/api/package"): lambda svc, p: {"target": svc.target_info(), "info": svc.package_info(), "processes": svc.package_processes()},
        ("POST", "/api/setup/injector"): lambda svc, p: svc.setup_injector(force=bool(_bool_arg(p.get("force"), False))),
        # runtime
        ("POST", "/api/runtime/attach"): lambda svc, p: svc.attach(pid=_int_arg(p.get("pid"))),
        ("POST", "/api/runtime/detach"): lambda svc, p: svc.detach(),
        ("GET", "/api/runtime/status"): lambda svc, p: svc.runtime_status(),
        ("GET", "/api/runtime/info"): lambda svc, p: svc.runtime_info(),
        ("POST", "/api/runtime/ping"): lambda svc, p: svc.runtime_ping(),
        ("POST", "/api/runtime/selftest"): lambda svc, p: svc.runtime_selftest(),
        ("POST", "/api/runtime/java-stack"): lambda svc, p: svc.runtime_java_stack(limit=_int_arg(p.get("limit"), 24) or 24),
        ("POST", "/api/runtime/call"): lambda svc, p: svc.runtime_call(
            _need(p, "method"), p.get("params") if isinstance(p.get("params"), dict) else {}, timeout=float(p.get("timeout", 25))
        ),
        # class discovery
        ("GET", "/api/classes/search"): lambda svc, p: svc.classes_search(p.get("q") or p.get("query") or "", limit=_int_arg(p.get("limit"), 100) or 100),
        ("POST", "/api/classes/inspect"): lambda svc, p: svc.classes_inspect(_need(p, "name"), source=p.get("source") or "auto"),
        ("POST", "/api/classes/loaded"): lambda svc, p: svc.classes_loaded(p.get("prefix") or None, limit=_int_arg(p.get("limit"), 1000) or 1000),
        ("POST", "/api/classes/exists"): lambda svc, p: svc.classes_exists(_need(p, "name")),
        ("GET", "/api/dex/status"): lambda svc, p: svc.dex_status(),
        ("POST", "/api/dex/build"): lambda svc, p: svc.dex_build(force=bool(_bool_arg(p.get("force"), False))),
        # hooks
        ("GET", "/api/hooks/list"): lambda svc, p: svc.hooks_list(),
        ("POST", "/api/hooks/add"): lambda svc, p: svc.hooks_add(
            className=_need(p, "className"),
            methodName=_need(p, "methodName"),
            mode=p.get("mode") or "observe",
            argumentTypes=list(p["argumentTypes"]) if isinstance(p.get("argumentTypes"), list) and p.get("argumentTypes") else None,
            returnType=p.get("returnType") or None,
            captureStack=bool(_bool_arg(p.get("captureStack"), False)),
            javaStack=bool(_bool_arg(p.get("javaStack"), False)),
            captureThis=bool(_bool_arg(p.get("captureThis"), False)),
            captureArgs=bool(_bool_arg(p.get("captureArgs"), False)),
            maxHits=_int_arg(p.get("maxHits"), 50) if p.get("maxHits") is not None else 50,
            crashMessage=p.get("crashMessage") or None,
        ),
        ("POST", "/api/hooks/remove"): lambda svc, p: svc.hooks_remove(_int_arg(p.get("hookId", p.get("id")))),
        ("POST", "/api/hooks/clear"): lambda svc, p: svc.hooks_clear(),
        ("GET", "/api/hooks/history"): lambda svc, p: svc.hooks_history(hook_id=_int_arg(p.get("hookId")), limit=_int_arg(p.get("limit"), 100) or 100),
        ("GET", "/api/hooks/status"): lambda svc, p: svc.hooks_status(),
        ("GET", "/api/hooks/events"): lambda svc, p: svc.hooks_events(hook_id=_int_arg(p.get("hookId")), limit=_int_arg(p.get("limit"), 100) or 100),
        # objects
        ("GET", "/api/objects/list"): lambda svc, p: svc.objects_list(),
        ("POST", "/api/objects/inspect"): lambda svc, p: svc.objects_inspect(_int_arg(p.get("id", p.get("captureId"))), max_fields=_int_arg(p.get("maxFields"), 30) or 30),
        ("POST", "/api/objects/clear"): lambda svc, p: svc.objects_clear(),
        # databases
        ("GET", "/api/db/overview"): lambda svc, p: svc.db_overview(),
        ("POST", "/api/db/refresh"): lambda svc, p: svc.db_refresh(database=p.get("database") or None),
        ("GET", "/api/db/tables"): lambda svc, p: {"database": p.get("database"), "tables": svc.db_tables(_need(p, "database"))},
        ("GET", "/api/db/schema"): lambda svc, p: svc.db_schema(_need(p, "database"), _need(p, "table")),
        ("POST", "/api/db/page"): lambda svc, p: svc.db_page(
            _need(p, "database"),
            _need(p, "table"),
            limit=_int_arg(p.get("limit"), 50) or 50,
            offset=_int_arg(p.get("offset"), 0) or 0,
            order_by=p.get("order_by") or None,
            descending=bool(_bool_arg(p.get("descending"), False)),
        ),
        ("POST", "/api/db/query"): lambda svc, p: svc.db_query(
            _need(p, "database"),
            _need(p, "sql"),
            limit=_int_arg(p.get("limit"), 200) or 200,
            timeout_ms=_int_arg(p.get("timeout_ms", p.get("timeoutMs")), 4000) or 4000,
        ),
        ("GET", "/api/db/stats"): lambda svc, p: svc.db_stats(_need(p, "database")),
        # messaging
        ("GET", "/api/messaging/summary"): lambda svc, p: svc.messaging_summary(),
        ("GET", "/api/messaging/chats"): lambda svc, p: svc.messaging_chats(
            query=p.get("q") or p.get("query") or "",
            kind=p.get("kind") or "visible",
            sort=p.get("sort") or "recent",
            limit=_int_arg(p.get("limit"), 50) or 50,
            offset=_int_arg(p.get("offset"), 0) or 0,
        ),
        ("GET", "/api/messaging/messages"): lambda svc, p: svc.messaging_messages(
            chat_id=_int_arg(p.get("chat_id", p.get("chatId"))),
            query=p.get("q") or p.get("query") or "",
            limit=_int_arg(p.get("limit"), 50) or 50,
            offset=_int_arg(p.get("offset"), 0) or 0,
            order=p.get("order") or "newest",
            message_type=_int_arg(p.get("message_type", p.get("type"))),
            from_me=_bool_arg(p.get("from_me")),
            starred=_bool_arg(p.get("starred")),
        ),
        ("GET", "/api/messaging/message"): lambda svc, p: svc.messaging_message(_int_arg(p.get("id"))),
        ("GET", "/api/messaging/calls"): lambda svc, p: svc.messaging_calls(limit=_int_arg(p.get("limit"), 50) or 50),
        # profile
        ("GET", "/api/profile/own"): lambda svc, p: svc.profile_own(),
        ("GET", "/api/profile/contact"): lambda svc, p: svc.profile_contact(_need(p, "jid")),
        ("GET", "/api/profile/contacts"): lambda svc, p: svc.profile_contacts(
            query=p.get("q") or p.get("query") or "",
            limit=_int_arg(p.get("limit"), 50) or 50,
            only_whatsapp=bool(_bool_arg(p.get("only_whatsapp"), False)),
        ),
        # media
        ("GET", "/api/media/summary"): lambda svc, p: svc.media_summary(),
        ("GET", "/api/media/directories"): lambda svc, p: svc.media_directories(refresh=bool(_bool_arg(p.get("refresh"), False))),
        ("GET", "/api/media/files"): lambda svc, p: svc.media_files(
            _need(p, "category"),
            query=p.get("q") or p.get("query") or "",
            limit=_int_arg(p.get("limit"), 100) or 100,
            offset=_int_arg(p.get("offset"), 0) or 0,
            sort=p.get("sort") or "name",
            refresh=bool(_bool_arg(p.get("refresh"), False)),
        ),
        ("GET", "/api/media/hex"): lambda svc, p: svc.media_hex(
            _need(p, "category"),
            _need(p, "path"),
            offset=_int_arg(p.get("offset"), 0) or 0,
            length=_int_arg(p.get("length"), 256) or 256,
        ),
        ("GET", "/api/media/records"): lambda svc, p: svc.media_records(
            query=p.get("q") or p.get("query") or "",
            mime=p.get("mime") or "",
            limit=_int_arg(p.get("limit"), 100) or 100,
            offset=_int_arg(p.get("offset"), 0) or 0,
        ),
        # logs
        ("GET", "/api/logs"): lambda svc, p: svc.events_log(
            since=_int_arg(p.get("since"), 0) or 0,
            limit=_int_arg(p.get("limit"), 300) or 300,
            level=p.get("level") or None,
            kind=p.get("kind") or None,
        ),
        ("POST", "/api/logs/clear"): lambda svc, p: svc.events_clear(),
        # scripts
        ("GET", "/api/scripts"): lambda svc, p: {"scripts": svc.scripts_list()},
        ("GET", "/api/scripts/get"): lambda svc, p: svc.scripts_get(_need(p, "id")),
        ("POST", "/api/scripts/save"): lambda svc, p: svc.scripts_save(_need(p, "id"), p.get("script") if isinstance(p.get("script"), dict) else {}),
        ("POST", "/api/scripts/delete"): lambda svc, p: svc.scripts_delete(_need(p, "id")),
        ("POST", "/api/scripts/run"): lambda svc, p: svc.scripts_run(
            script_id=p.get("id") or None,
            script=p.get("script") if isinstance(p.get("script"), dict) else None,
        ),
        # plugins
        ("GET", "/api/plugins"): lambda svc, p: {"plugins": svc.plugins_list()},
        ("POST", "/api/plugins/discover"): lambda svc, p: {"plugins": svc.plugins_discover()},
        ("POST", "/api/plugins/load"): lambda svc, p: svc.plugins_load(_need(p, "id")),
        ("POST", "/api/plugins/unload"): lambda svc, p: svc.plugins_unload(_need(p, "id")),
        # compatibility
        ("GET", "/api/compat"): lambda svc, p: svc.compat_evaluate(live=bool(_bool_arg(p.get("live"), False))),
        ("POST", "/api/compat/evaluate"): lambda svc, p: svc.compat_evaluate(live=bool(_bool_arg(p.get("live"), False))),
        # reports
        ("GET", "/api/reports"): lambda svc, p: {"reports": svc.report_list()},
        ("POST", "/api/reports/generate"): lambda svc, p: svc.report_generate(),
        ("GET", "/api/reports/get"): lambda svc, p: svc.report_get(_need(p, "id"), fmt=p.get("format") or "json"),
    }


ROUTES = _route_table()


def classify_error(exc: Exception) -> tuple[int, str, str]:
    if isinstance(exc, ApiError):
        return exc.status, exc.code, exc.message
    if isinstance(exc, SnapshotMissing):
        return 409, "snapshot_missing", str(exc)
    if isinstance(exc, NotAttached):
        return 409, "not_attached", str(exc)
    if isinstance(exc, AttachError):
        return 502, "attach_failed", str(exc)
    if isinstance(exc, RpcTimeout):
        return 504, "rpc_timeout", str(exc)
    if isinstance(exc, RpcError):
        return 502, "rpc_error", str(exc)
    if isinstance(exc, RuntimeFailure):
        return 502, "runtime_error", str(exc)
    if isinstance(exc, QueryRejected):
        return 400, "query_rejected", str(exc)
    if isinstance(exc, DatabaseError):
        return 400, "database_error", str(exc)
    if isinstance(exc, RootError):
        return 503, "root_error", str(exc)
    if isinstance(exc, PluginError):
        return 400, "plugin_error", str(exc)
    if isinstance(exc, ScriptError):
        return 400, "script_error", str(exc)
    if isinstance(exc, TimeoutError):
        return 504, "timeout", str(exc)
    if isinstance(exc, FileNotFoundError):
        return 404, "not_found", str(exc)
    if isinstance(exc, KeyError):
        message = exc.args[0] if exc.args else str(exc)
        return 404, "not_found", str(message)
    if isinstance(exc, LookupError):
        return 404, "not_found", str(exc)
    if isinstance(exc, PermissionError):
        return 403, "permission_denied", str(exc)
    if isinstance(exc, ValueError):
        return 400, "bad_request", str(exc)
    return 500, "internal_error", f"{type(exc).__name__}: {exc}"


class IriswHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], service: IrisW, web_root: Optional[Path] = None, quiet: bool = False):
        self.service = service
        self.web_root = Path(web_root) if web_root else web_dir()
        self.quiet = quiet
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = f"{TOOL_NAME}/{VERSION}"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def app(self) -> IrisW:
        return self.server.service  # type: ignore[attr-defined]

    # -- plumbing ----------------------------------------------------------

    def log_message(self, fmt: str, *args: Any) -> None:
        if not getattr(self.server, "quiet", False):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, status: int, body: bytes, content_type: str, extra: Optional[dict] = None, head_only: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head_only:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(self, status: int, payload: dict, head_only: bool = False) -> None:
        body = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", head_only=head_only)

    def _error(self, status: int, code: str, message: str, head_only: bool = False) -> None:
        self._send_json(status, {"ok": False, "error": {"code": code, "message": message}}, head_only=head_only)

    def _read_body(self) -> dict:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return {}
        try:
            length = int(length_header)
        except ValueError as exc:
            raise ApiError(400, "bad_request", "invalid Content-Length") from exc
        if length < 0 or length > MAX_UPLOAD_BYTES:
            raise ApiError(413, "payload_too_large", f"request body exceeds {MAX_UPLOAD_BYTES} bytes")
        raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ApiError(400, "bad_request", f"invalid JSON body: {exc}") from exc
        if not isinstance(data, dict):
            raise ApiError(400, "bad_request", "JSON body must be an object")
        return data

    def _serve_static(self, path: str, head_only: bool) -> None:
        root = Path(self.server.web_root)  # type: ignore[attr-defined]
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        try:
            candidate = (root / rel).resolve()
            if not candidate.is_relative_to(root.resolve()) or not candidate.is_file():
                self._error(404, "not_found", "static file not found", head_only=head_only)
                return
        except (OSError, ValueError):
            self._error(404, "not_found", "static file not found", head_only=head_only)
            return
        content_type = mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
        if candidate.suffix == ".js":
            content_type = "text/javascript; charset=utf-8"
        elif candidate.suffix in (".html", ".css"):
            content_type = f"text/{candidate.suffix[1:]}; charset=utf-8"
        body = candidate.read_bytes()
        extra = {
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'"
            ),
            "X-Frame-Options": "DENY",
        }
        self._send(200, body, content_type, extra=extra, head_only=head_only)

    def _dispatch(self, method: str, head_only: bool = False) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            if method in ("GET", "HEAD"):
                self._serve_static(path, head_only)
            else:
                self._error(405, "method_not_allowed", f"{method} not allowed")
            return
        route = ROUTES.get((method, path))
        if route is None:
            if any(key[1] == path for key in ROUTES):
                self._error(405, "method_not_allowed", f"{method} not allowed for {path}", head_only=head_only)
            else:
                self._error(404, "not_found", f"unknown endpoint: {path}", head_only=head_only)
            return
        try:
            params = _flatten_query(parsed.query)
            if method == "POST":
                body = self._read_body()
                params.update(body)
            result = route(self.app, params)
            self._send_json(200, {"ok": True, "data": result, "time": time.time()}, head_only=head_only)
        except Exception as exc:  # every failure becomes a structured envelope
            status, code, message = classify_error(exc)
            if status >= 500 and code == "internal_error":
                self.app.events.error(
                    "api.error",
                    f"{method} {path}: {message}",
                    {"path": path, "error": message, "trace": traceback.format_exc(limit=6)[-1500:]},
                )
            self._error(status, code, message, head_only=head_only)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("GET", head_only=True)

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._error(405, "method_not_allowed", "PUT is not supported")

    def do_DELETE(self) -> None:
        self._error(405, "method_not_allowed", "DELETE is not supported")


def create_server(service: IrisW, host: str = "127.0.0.1", port: int = 8787, quiet: bool = False) -> IriswHTTPServer:
    return IriswHTTPServer((host, int(port)), service, quiet=quiet)


def serve(service: IrisW, host: str = "127.0.0.1", port: int = 8787, quiet: bool = False) -> None:
    server = create_server(service, host, port, quiet=quiet)
    url = f"http://{host}:{server.server_address[1]}/"
    print(f"{TOOL_NAME} {VERSION} dashboard: {url}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        service.shutdown()
