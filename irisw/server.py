"""Local HTTP API and static dashboard server.

The API is a JSON envelope: success is ``{"ok": true, "data": ...}`` and
failure is ``{"ok": false, "error": {"code": ..., "message": ...}}``.
Only loopback is bound by default; every endpoint maps to an ``IrisW`` method.
"""

from __future__ import annotations

import hmac
import html
import json
import mimetypes
import os
import secrets
import sys
import threading
import time
import traceback
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse

from . import daemon as daemon_state
from .config import MAX_UPLOAD_BYTES, TOOL_NAME, VERSION, web_dir
from .errors import DexNotBuilt, NotFound
from .features import DatabaseError, QueryRejected, SnapshotMissing
from .patches import PatchError
from .plugins import PluginError
from .root import RootError
from .runtime import AttachError, NotAttached, RpcError, RpcTimeout, RuntimeFailure
from .scriptlib import ScriptError
from .service import IrisW, _bool_arg, _int_arg

Route = Callable[[IrisW, dict], Any]

TOKEN_HEADER = "X-IRISW-Token"
TOKEN_ENV = "IRISW_TOKEN"
LOCAL_ORIGIN_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Per-endpoint sliding window limits for DEX analysis, exports and bulk work.
# Read endpoints stay unlimited so dashboard polling is never throttled.
HEAVY_RATE_LIMITS = {
    "/api/classes/search": (120, 60.0),
    "/api/classes/inspect": (120, 60.0),
    "/api/classes/loaded": (60, 60.0),
    "/api/classes/calls": (60, 60.0),
    "/api/classes/trace": (60, 60.0),
    "/api/classes/sinks": (12, 60.0),
    "/api/classes/export": (6, 60.0),
    "/api/db/page": (120, 60.0),
    "/api/db/query": (120, 60.0),
    "/api/logcat/import": (12, 60.0),
    "/api/dex/build": (6, 60.0),
    "/api/reports/generate": (12, 60.0),
    "/api/patches/validate": (30, 60.0),
    "/api/doctor/gate": (30, 60.0),
    "/api/tdxlog/import": (30, 60.0),
}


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


def _message_report_route(svc: IrisW, p: dict) -> Any:
    message_id = _int_arg(p.get("id"))
    key_id = p.get("key_id") or None
    if (message_id is None) == (key_id is None):
        raise ApiError(400, "bad_request", "provide exactly one of id or key_id")
    return svc.messaging.message_report(
        message_id=message_id,
        key_id=key_id,
        include_text=bool(_bool_arg(p.get("include_text"), False)),
    )


def _classes_calls_route(svc: IrisW, p: dict) -> Any:
    signature = p.get("signature") or None
    method = p.get("method") or (signature.split("(", 1)[0].rsplit(".", 1)[-1] if signature and "(" in signature else None)
    method = method or _need(p, "method")
    return svc.classes_calls(_need(p, "className"), method, signature=signature, callee=p.get("callee") or None)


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
        ("POST", "/api/classes/calls"): lambda svc, p: _classes_calls_route(svc, p),
        ("POST", "/api/classes/trace"): lambda svc, p: svc.classes_trace(
            _need(p, "className"), _need(p, "method"), signature=p.get("signature") or None,
            depth=_int_arg(p.get("depth"), 2) or 0, max_nodes=_int_arg(p.get("maxNodes"), 60) or 60,
            callee=p.get("callee") or None
        ),
        ("POST", "/api/classes/sinks"): lambda svc, p: svc.classes_sinks(
            class_prefix=p.get("prefix") or None, max_results=_int_arg(p.get("maxResults"), 100) or 100,
            max_methods=_int_arg(p.get("maxMethods"), 20000) or 20000,
            include_allocations=bool(_bool_arg(p.get("includeAllocations"), True))
        ),
        ("POST", "/api/classes/export"): lambda svc, p: svc.classes_export(
            _need(p, "path"), class_prefix=p.get("prefix") or None,
            with_instructions=bool(_bool_arg(p.get("instructions"), False)), limit=_int_arg(p.get("limit"))
        ),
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
            confirmCrash=bool(_bool_arg(p.get("confirmCrash"), False)),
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
            include_text=bool(_bool_arg(p.get("include_text"), False)),
        ),
        ("GET", "/api/messaging/message"): lambda svc, p: svc.messaging_message(
            _int_arg(p.get("id")), include_text=bool(_bool_arg(p.get("include_text"), False))
        ),
        ("GET", "/api/messaging/message-report"): lambda svc, p: _message_report_route(svc, p),
        ("GET", "/api/messaging/calls"): lambda svc, p: svc.messaging_calls(limit=_int_arg(p.get("limit"), 50) or 50),
        # patches
        ("GET", "/api/patches"): lambda svc, p: svc.patches_list(),
        ("GET", "/api/patches/show"): lambda svc, p: svc.patches_show(_need(p, "id")),
        ("POST", "/api/patches/import"): lambda svc, p: svc.patches_import(
            _need(p, "path"), replace=bool(_bool_arg(p.get("replace"), False))
        ),
        ("POST", "/api/patches/export"): lambda svc, p: svc.patches_export(_need(p, "id"), _need(p, "output")),
        ("GET", "/api/patches/diff"): lambda svc, p: svc.patches_diff(_need(p, "left"), _need(p, "right")),
        ("GET", "/api/patches/validate"): lambda svc, p: svc.patches_validate(p.get("id") or None),
        ("POST", "/api/patches/validate"): lambda svc, p: svc.patches_validate(p.get("id") or None),
        ("POST", "/api/patches/enable"): lambda svc, p: svc.patches_set_enabled(_need(p, "id"), True),
        ("POST", "/api/patches/disable"): lambda svc, p: svc.patches_set_enabled(_need(p, "id"), False),
        ("POST", "/api/patches/unit"): lambda svc, p: svc.patches_set_unit_enabled(
            _need(p, "id"), _need(p, "index"), bool(_bool_arg(p.get("enabled"), True))
        ),
        ("POST", "/api/patches/remove"): lambda svc, p: svc.patches_remove(_need(p, "id")),
        # tdx.log
        ("POST", "/api/tdxlog/import"): lambda svc, p: svc.tdx_log_import(
            _need(p, "path"),
            marker=p.get("marker") or None,
            limit=_int_arg(p.get("limit"), 500) or 500,
            since=p.get("since") or None,
            until=p.get("until") or None,
        ),
        ("GET", "/api/tdxlog/summary"): lambda svc, p: svc.tdx_log_summary(),
        ("POST", "/api/tdxlog/export"): lambda svc, p: svc.tdx_log_export(
            _need(p, "output"),
            fmt=p.get("format") or "json",
            path=p.get("path") or None,
            marker=p.get("marker") or None,
        ),
        # same-build gate
        ("GET", "/api/doctor/gate"): lambda svc, p: svc.build_gate(
            tdx_log_path=p.get("tdx_log") or p.get("path") or None,
            patches_file=p.get("patches_file") or None,
        ),
        ("POST", "/api/doctor/gate"): lambda svc, p: svc.build_gate(
            tdx_log_path=p.get("tdx_log") or p.get("path") or None,
            patches_file=p.get("patches_file") or None,
        ),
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
            offset=_int_arg(p.get("offset"), 0) or 0,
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
        ("POST", "/api/logcat/import"): lambda svc, p: svc.logcat_import(
            _need(p, "path"), pid=_int_arg(p.get("pid")), package=p.get("package") or None,
            since=p.get("since") or None, until=p.get("until") or None,
            include_lines=bool(_bool_arg(p.get("include_lines"), False))
        ),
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
    if isinstance(exc, PatchError):
        return 400, "patch_error", str(exc)
    if isinstance(exc, ScriptError):
        return 400, "script_error", str(exc)
    if isinstance(exc, TimeoutError):
        return 504, "timeout", str(exc)
    if isinstance(exc, NotFound):
        message = exc.args[0] if exc.args else str(exc)
        return 404, "not_found", str(message)
    if isinstance(exc, DexNotBuilt):
        return 409, "dex_not_built", str(exc)
    if isinstance(exc, FileNotFoundError):
        return 404, "not_found", str(exc)
    if isinstance(exc, PermissionError):
        return 403, "permission_denied", str(exc)
    if isinstance(exc, ValueError):
        return 400, "bad_request", str(exc)
    return 500, "internal_error", f"{type(exc).__name__}: {exc}"


class IriswHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        service: IrisW,
        web_root: Optional[Path] = None,
        quiet: bool = False,
        token: Optional[str] = None,
    ):
        self.service = service
        self.web_root = Path(web_root) if web_root else web_dir()
        self.quiet = quiet
        fixed = token if token is not None else os.environ.get(TOKEN_ENV)
        self.token = fixed if fixed else secrets.token_urlsafe(32)
        self.rate_limits = dict(HEAVY_RATE_LIMITS)
        self._rate_lock = threading.Lock()
        self._rate_hits: dict[str, deque] = {}
        super().__init__(address, Handler)

    def check_rate_limit(self, path: str) -> Optional[float]:
        limits = self.rate_limits.get(path)
        if not limits:
            return None
        limit, window = limits
        now = time.monotonic()
        with self._rate_lock:
            hits = self._rate_hits.setdefault(path, deque())
            cutoff = now - float(window)
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= int(limit):
                return max(0.1, float(window) - (now - hits[0]))
            hits.append(now)
        return None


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
        if candidate.name == "index.html":
            meta = (
                '<meta name="irisw-token" content="'
                + html.escape(self.server.token, quote=True)  # type: ignore[attr-defined]
                + '">'
            ).encode("utf-8")
            marker = b"<head>"
            if marker in body:
                body = body.replace(marker, marker + b"\n" + meta, 1)
            else:
                body = meta + b"\n" + body
        extra = {
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'"
            ),
            "X-Frame-Options": "DENY",
        }
        self._send(200, body, content_type, extra=extra, head_only=head_only)

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        parsed = urlparse(origin)
        if parsed.scheme != "http":
            return False
        try:
            origin_port = parsed.port
        except ValueError:
            return False
        port = self.server.server_address[1]  # type: ignore[attr-defined]
        if origin_port != port:
            return False
        return (parsed.hostname or "").lower() in LOCAL_ORIGIN_HOSTS

    def _token_ok(self) -> bool:
        supplied = self.headers.get(TOKEN_HEADER) or ""
        if not supplied:
            return False
        expected = self.server.token  # type: ignore[attr-defined]
        return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))

    def _requires_json_body(self) -> bool:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            return False
        try:
            return int(length_header) > 0
        except ValueError:
            return True

    def _dispatch(self, method: str, head_only: bool = False) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            if method in ("GET", "HEAD"):
                self._serve_static(path, head_only)
            else:
                self._error(405, "method_not_allowed", f"{method} not allowed", head_only=head_only)
            return
        if not self._token_ok():
            self._error(401, "unauthorized", f"missing or invalid {TOKEN_HEADER} header", head_only=head_only)
            return
        if method in ("POST", "PUT", "DELETE"):
            if not self._origin_allowed():
                self._error(403, "forbidden_origin", "cross-origin requests are not allowed", head_only=head_only)
                return
        if method == "POST" and self._requires_json_body():
            media_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if media_type != "application/json":
                self._error(415, "unsupported_media_type", "POST body must be sent as application/json", head_only=head_only)
                return
        route = ROUTES.get((method, path))
        if route is None:
            if any(route_key[1] == path for route_key in ROUTES):
                self._error(405, "method_not_allowed", f"{method} not allowed for {path}", head_only=head_only)
            else:
                self._error(404, "not_found", f"unknown endpoint: {path}", head_only=head_only)
            return
        retry_after = self.server.check_rate_limit(path)  # type: ignore[attr-defined]
        if retry_after is not None:
            self._error(429, "rate_limited", f"too many requests for {path}; retry in {retry_after:.0f}s", head_only=head_only)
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
        self._dispatch("PUT")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")


def create_server(
    service: IrisW,
    host: str = "127.0.0.1",
    port: int = 8787,
    quiet: bool = False,
    token: Optional[str] = None,
) -> IriswHTTPServer:
    return IriswHTTPServer((host, int(port)), service, quiet=quiet, token=token)


def serve(
    service: IrisW,
    host: str = "127.0.0.1",
    port: int = 8787,
    quiet: bool = False,
    token: Optional[str] = None,
    state_file: Optional[Path] = None,
) -> None:
    server = create_server(service, host, port, quiet=quiet, token=token)
    bound_port = server.server_address[1]
    url = f"http://{host}:{bound_port}/"
    if state_file is not None:
        daemon_state.write_state_file(
            state_file,
            {
                "pid": os.getpid(),
                "host": host,
                "port": bound_port,
                "url": url,
                "token": server.token,
                "started_at": time.time(),
                "version": VERSION,
                "target": service.target_info(),
            },
        )
    print(f"{TOOL_NAME} {VERSION} dashboard: {url}")
    print(f"API token: {server.token}")
    print(f"Example: curl -H '{TOKEN_HEADER}: {server.token}' http://{host}:{bound_port}/api/health")
    print("Press Ctrl+C to stop.")
    sys.stdout.flush()
    try:
        server.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        service.shutdown()
        if state_file is not None:
            daemon_state.clear_state_file(state_file, os.getpid())
