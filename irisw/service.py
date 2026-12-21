"""Service facade shared by the CLI, HTTP API and dashboard.

Every feature of the toolkit is reachable through this class. It owns the
device layer (root, package manager, runtime session), the snapshot layer
(databases and feature inspectors), and the local tooling (scripts, plugins,
compatibility, reports, event log).
"""

from __future__ import annotations

import hashlib
import json
import lzma
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from .config import (
    ATTACH_TIMEOUT,
    FRIDA_INJECT_SHA256,
    FRIDA_INJECT_URL,
    PACKAGE,
    REMOTE_DIR,
    REMOTE_INJECTOR,
    TOOL_NAME,
    VERSION,
    Paths,
    agent_bundle_path,
    builtin_scripts_dir,
)
from .dex import DexError, DexIndex
from .errors import DexNotBuilt, NotFound
from .features import (
    ContactBook,
    DatabaseError,
    DatabaseManager,
    MediaInspector,
    MessagingInspector,
    ProfileInspector,
    QueryRejected,
    SnapshotMissing,
)
from .features.profile import parse_prefs_xml
from .kb import KnowledgeBase
from .monitoring import EventLog, iso_time
from .packages import PackageInfo, WhatsAppManager
from .patches import PatchError, PatchStore, diff_patches, enabled_units, normalize_patch, validate_patch
from .plugins import PluginError, PluginManager
from .reporting import ReportGenerator
from .root import RootAccess, RootError, quote
from .runtime import (
    AttachError,
    NotAttached,
    RpcError,
    RuntimeFailure,
    RuntimeSession,
    RpcTimeout,
)
from .scriptlib import ScriptEngine, ScriptError
from .target import Target
from . import tdxlog


def _bool_arg(value: Any, default: Optional[bool] = None) -> Optional[bool]:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"invalid boolean: {value!r}")


def _int_arg(value: Any, default: Optional[int] = None) -> Optional[int]:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid integer: {value!r}") from exc


def _session_hello(status: dict) -> dict:
    return {k: v for k, v in (status.get("hello") or {}).items() if k != "token"}


class IrisW:
    def __init__(
        self,
        paths: Optional[Paths] = None,
        root: Optional[RootAccess] = None,
        events: Optional[EventLog] = None,
        manager: Optional[WhatsAppManager] = None,
        runtime_factory: Optional[Callable[[], RuntimeSession]] = None,
        media_root: Optional[str] = None,
        prefs_local: Optional[str] = None,
        apk_local: Optional[str] = None,
        builtin_scripts: Optional[str | Path] = None,
        knowledge: Optional[KnowledgeBase] = None,
        target: Optional[Target] = None,
        package: Optional[str] = None,
        user_id: Optional[int] = None,
    ):
        self.paths = (paths or Paths()).ensure()
        self.events = events or EventLog(path=self.paths.logs / "events.jsonl")
        self.root = root or RootAccess()
        self._manager_override = manager
        self._media_root_override = media_root
        self._prefs_local = prefs_local
        self.apk_local = apk_local
        self._runtime_factory = runtime_factory or self._default_runtime
        self._runtime_lock = threading.RLock()
        self._runtime: Optional[RuntimeSession] = None
        self._dex_lock = threading.RLock()
        self._last_compat: Optional[dict] = None
        self._last_compat_at: Optional[float] = None

        initial_target = target or Target(package or PACKAGE, 0 if user_id is None else user_id)
        self._configure_target(initial_target)
        self.kb = knowledge or KnowledgeBase()
        self.patches = PatchStore(self.paths.patches_file)
        self.plugins = PluginManager(self.paths.plugins, events=self.events)
        self.reports = ReportGenerator(self.paths.reports, plugin_manager=self.plugins)
        builtin = Path(builtin_scripts) if builtin_scripts else builtin_scripts_dir()
        self.scripts = ScriptEngine(
            providers=self._script_providers(),
            builtin_dir=builtin,
            user_dir=self.paths.scripts,
            events=self.events,
        )
        try:
            self.plugins.discover()
        except Exception as exc:
            self.events.error("plugin.discover_failed", str(exc))

    def _configure_target(self, target: Target) -> None:
        """Build every target-scoped manager from one package/user pair."""
        self.target = target
        override = self._manager_override
        if override is not None and getattr(override, "target", target) == target:
            self.manager = override
        else:
            self.manager = WhatsAppManager(self.root, target=target)
        self.db = DatabaseManager(self.paths.snapshots_for(target), root=self.root, source_dir=target.db_dir)
        self.contacts = ContactBook(self.db)
        media_root = self._media_root_override if self._media_root_override is not None else target.media_root
        self.media = MediaInspector(self.db, contacts=self.contacts, media_root=media_root)
        self.profile = ProfileInspector(
            self.db,
            self.contacts,
            root=self.root,
            prefs_local=self._prefs_local,
            prefs_remote=target.prefs_remote,
            avatars_remote=target.avatars_remote,
            media=self.media,
        )
        self.messaging = MessagingInspector(self.db, self.contacts)
        self.dex_index: Optional[DexIndex] = None
        self.dex_summary: Optional[dict] = None
        self._last_compat = None
        self._last_compat_at = None

    # -- target selection --------------------------------------------------

    def target_info(self) -> dict:
        return self.target.as_dict()

    def targets_list(self) -> dict:
        current = self.target.as_dict()
        discovered: list[dict] = []
        error: Optional[str] = None
        try:
            discovered = self.manager.discover_targets()
        except Exception as exc:
            error = str(exc)
        found = False
        for item in discovered:
            item["current"] = item.get("key") == self.target.key
            if item["current"]:
                found = True
        if not found:
            discovered.append(
                {
                    "key": current["key"],
                    "package": self.target.package,
                    "user_id": self.target.user_id,
                    "label": self.target.label,
                    "uid": None,
                    "app_id": None,
                    "user_type": None,
                    "clone": False,
                    "user_state": None,
                    "running": None,
                    "process_count": None,
                    "main_pid": None,
                    "data_dir": current["data_dir"],
                    "db_dir": current["db_dir"],
                    "prefs_remote": current["prefs_remote"],
                    "avatars_remote": current["avatars_remote"],
                    "media_root": current["media_root"],
                    "detected": False,
                    "current": True,
                }
            )
        result: dict[str, Any] = {"current": current, "targets": discovered}
        if error:
            result["error"] = error
        return result

    def set_target(self, package: str, user_id: int = 0) -> dict:
        """Switch the active target; the old snapshots and DEX cache are left intact."""
        target = Target(package, user_id)
        with self._runtime_lock:
            if target == self.target:
                return self.target_info()
            session = self._runtime
            if session is not None and session.is_attached():
                session.detach()
            with self._dex_lock:
                try:
                    self.db.close()
                except Exception:
                    pass
                self._configure_target(target)
        self.events.add(
            "target.changed",
            f"target set to {target.label}",
            {"package": target.package, "user_id": target.user_id},
        )
        return self.target_info()

    # -- runtime lifecycle -------------------------------------------------

    def _default_runtime(self) -> RuntimeSession:
        experimental = os.environ.get("IRISW_EXPERIMENTAL_OBJECT_FIELDS", "").strip().lower() in ("1", "true", "yes")
        return RuntimeSession(
            self.root,
            events=self.events,
            paths=self.paths,
            timeout=ATTACH_TIMEOUT,
            experimental_object_fields=experimental,
        )

    def _ensure_runtime(self) -> RuntimeSession:
        with self._runtime_lock:
            if self._runtime is None:
                self._runtime = self._runtime_factory()
            return self._runtime

    def runtime_status(self) -> dict:
        session = self._runtime
        if session is None:
            return {
                "attached": False,
                "pid": None,
                "hello": {},
                "injector_alive": None,
                "agent_bundle": str(agent_bundle_path()),
                "last_error": None,
                "hook_events_buffered": 0,
            }
        return session.status()

    def attached(self) -> bool:
        session = self._runtime
        return bool(session is not None and session.is_attached())

    def _require_runtime(self) -> RuntimeSession:
        session = self._runtime
        if session is None or not session.is_attached():
            raise NotAttached("runtime is not attached; attach to a WhatsApp process first")
        return session

    def attach(self, pid: Optional[int] = None) -> dict:
        with self._runtime_lock:
            session = self._ensure_runtime()
            if session.is_attached():
                raise AttachError(f"already attached to pid {session.pid}")
            target = self.manager.pick_target(_int_arg(pid))
            status = session.attach(target["pid"])
            status["target"] = target
            return status

    def detach(self) -> dict:
        session = self._runtime
        if session is None:
            return {"detached": False, "attached": False, "pid": None}
        return session.detach()

    def runtime_call(self, method: str, params: Optional[dict] = None, timeout: float = 25.0) -> Any:
        if not isinstance(method, str) or not method.strip():
            raise ValueError("method is required")
        allowed = {
            "runtime.ping",
            "runtime.info",
            "runtime.javaStack",
            "selftest.bundle",
            "classes.exists",
            "classes.inspect",
            "classes.loaded",
            "hooks.add",
            "hooks.list",
            "hooks.remove",
            "hooks.clear",
            "hooks.history",
            "hooks.status",
            "objects.list",
            "objects.inspect",
            "objects.clear",
            "java.invoke",
            "java.refs",
            "java.release",
            "java.clear",
        }
        if method not in allowed:
            raise ValueError(f"method is not exposed through runtime.call: {method}")
        session = self._require_runtime()
        return session.call(method, params or {}, timeout=float(timeout))

    def runtime_ping(self) -> Any:
        return self._require_runtime().ping()

    def runtime_info(self) -> Any:
        return self._require_runtime().info()

    def runtime_selftest(self) -> Any:
        return self._require_runtime().selftest_bundle()

    def runtime_java_stack(self, limit: int = 24) -> Any:
        return self._require_runtime().java_stack(limit=_int_arg(limit, 24) or 24)

    # -- hooks / objects ---------------------------------------------------

    def hooks_list(self) -> dict:
        return self._require_runtime().hooks_list()

    def hooks_add(
        self,
        className: str,
        methodName: str,
        mode: str = "observe",
        argumentTypes: Optional[list[str]] = None,
        returnType: Optional[str] = None,
        captureStack: bool = False,
        javaStack: bool = False,
        captureThis: bool = False,
        captureArgs: bool = False,
        maxHits: int = 50,
        crashMessage: Optional[str] = None,
        confirmCrash: bool = False,
    ) -> dict:
        normalized_mode = str(mode or "observe").strip().lower()
        if normalized_mode == "crash" and not bool(confirmCrash):
            raise ValueError("mode='crash' changes target behavior and may terminate the app; pass confirmCrash=true after reviewing the target and method")
        params: dict[str, Any] = {
            "className": className,
            "methodName": methodName,
            "mode": mode or "observe",
            "captureStack": bool(captureStack),
            "javaStack": bool(javaStack),
            "captureThis": bool(captureThis),
            "captureArgs": bool(captureArgs),
            "maxHits": int(maxHits),
        }
        if normalized_mode == "crash":
            params["confirmCrash"] = True
        if argumentTypes:
            params["argumentTypes"] = list(argumentTypes)
        if returnType:
            params["returnType"] = returnType
        if crashMessage:
            params["crashMessage"] = crashMessage
        result = self._require_runtime().hooks_add(**params)
        hook = result.get("hook") or {}
        self.events.add(
            "hook.added",
            f"hook #{hook.get('id')} {hook.get('signature')} ({hook.get('mode')})",
            {
                "hook_id": hook.get("id"),
                "mode": hook.get("mode"),
                "class_name": hook.get("className"),
                "method_name": hook.get("methodName"),
                "signature": hook.get("signature"),
                "risk": "observational" if hook.get("mode") == "observe" else "behavior-changing",
                "target": {"package": self.target.package, "user_id": self.target.user_id, "pid": self.runtime_status().get("pid")},
            },
        )
        return result

    def hooks_remove(self, hook_id: int) -> dict:
        hid = _int_arg(hook_id)
        if hid is None:
            raise ValueError("hook id is required")
        result = self._require_runtime().hooks_remove(hid)
        self.events.add("hook.removed", f"hook #{hid} removed", {"hook_id": hid})
        return result

    def hooks_clear(self) -> dict:
        result = self._require_runtime().hooks_clear()
        self.events.add("hook.cleared", f"cleared {result.get('removed', 0)} hooks", {"removed": result.get("removed", 0)})
        return result

    def hooks_history(self, hook_id: Optional[int] = None, limit: int = 100) -> dict:
        hid = _int_arg(hook_id)
        return self._require_runtime().hooks_history(hook_id=hid, limit=_int_arg(limit, 100) or 100)

    def hooks_status(self) -> dict:
        return self._require_runtime().hooks_status()

    def logcat_import(
        self,
        path: str,
        pid: Optional[int] = None,
        package: Optional[str] = None,
        since: Optional[str] = None,
        until: Optional[str] = None,
        include_lines: bool = False,
    ) -> dict:
        """Read an existing local logcat file; default output contains no log text."""
        source = Path(path).expanduser().resolve()
        if not source.is_file():
            raise FileNotFoundError(f"logcat file not found: {source}")
        if source.stat().st_size > 128 * 1024 * 1024:
            raise ValueError("logcat input exceeds 128 MiB limit")
        pid_text = str(int(pid)) if pid is not None else None
        package_text = str(package).lower() if package else None
        matches: list[dict] = []
        total = 0
        with source.open("r", encoding="utf-8", errors="replace") as handle:
            for line_number, raw in enumerate(handle, 1):
                line = raw.rstrip("\r\n")
                if pid_text:
                    # Common threadtime format: MM-DD HH:MM:SS.mmm PID TID L TAG: ...
                    fields = line.split()
                    if len(fields) < 4 or fields[2] != pid_text:
                        continue
                if package_text and package_text not in line.lower():
                    continue
                if since and line < since:
                    continue
                if until and line > until:
                    continue
                total += 1
                record = {"line_number": line_number}
                if not include_lines:
                    time_match = re.match(r"^(\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)", line)
                    record["time"] = time_match.group(1) if time_match else None
                    record["length"] = len(line)
                    record["redacted"] = True
                else:
                    record["line"] = line[:2000]
                if len(matches) < 5000:
                    matches.append(record)
        fingerprint = hashlib.sha256(source.read_bytes()).hexdigest()
        result = {
            "source": "local",
            "sha256": fingerprint,
            "size_bytes": source.stat().st_size,
            "imported_at": time.time(),
            "filters": {"pid": int(pid) if pid is not None else None, "package": package, "since": since, "until": until},
            "matching_lines": total,
            "lines": matches,
            "truncated": total > len(matches),
            "content_included": bool(include_lines),
        }
        self.events.add("logcat.imported", "local logcat imported", {k: v for k, v in result.items() if k not in ("lines", "path")})
        return result

    def hooks_events(self, hook_id: Optional[int] = None, limit: int = 100) -> dict:
        session = self._runtime
        if session is None:
            return {"events": [], "total": 0, "attached": False}
        hid = _int_arg(hook_id)
        items = session.hook_events(hid, _int_arg(limit, 100) or 100)
        # Count in place instead of materialising a second list of every event.
        total = session.hook_event_count(hid)
        return {"events": items, "total": total, "attached": self.attached()}

    def objects_list(self) -> dict:
        return self._require_runtime().objects_list()

    def objects_inspect(self, capture_id: int, max_fields: int = 30) -> dict:
        cid = _int_arg(capture_id)
        if cid is None:
            raise ValueError("capture id is required")
        return self._require_runtime().objects_inspect(cid, max_fields=_int_arg(max_fields, 30) or 30)

    def objects_clear(self) -> dict:
        return self._require_runtime().objects_clear()

    # -- class discovery ---------------------------------------------------

    def _fetch_apk(self) -> Path:
        cache_dir = self.paths.cache_for(self.target)
        local = cache_dir / "base.apk"
        remote = self.manager.base_apk()
        if not remote:
            raise RuntimeError(
                f"base APK not found through 'pm path' for {self.target.label}; is the package installed for this user and root available?"
            )
        remote_size = None
        res = self.root.run(f"stat -c %s {quote(remote)}")
        if res.ok and res.stdout.strip().isdigit():
            remote_size = int(res.stdout.strip())
        if local.exists() and (remote_size is None or local.stat().st_size == remote_size):
            return local
        started = time.time()
        self.events.add("dex.copy_apk", f"copying base APK to cache ({remote})", {"remote": remote})
        self.root.copy_to_workdir(remote, str(local), mode=0o600)
        self.events.add(
            "dex.copied_apk",
            f"copied base APK ({local.stat().st_size} bytes)",
            {"bytes": local.stat().st_size, "seconds": round(time.time() - started, 1)},
        )
        return local

    def ensure_dex(self, force: bool = False) -> dict:
        with self._dex_lock:
            if self.dex_summary is not None and not force:
                return self.dex_summary
            local = Path(self.apk_local) if self.apk_local else self._fetch_apk()
            if not local.exists():
                raise RuntimeError(f"APK not found: {local}")
            index = DexIndex(
                str(local),
                cache_dir=str(self.paths.cache_for(self.target)),
                source="local" if self.apk_local else "device",
            )
            summary = index.build(force=force)
            self.dex_index = index
            self.dex_summary = summary
            self.events.add(
                "dex.indexed",
                f"indexed {summary['class_count']} classes in {summary['build_seconds']}s",
                {"classes": summary["class_count"], "dex_files": len(summary["dex_files"])},
            )
            return summary

    def _dex_index(self) -> DexIndex:
        self.ensure_dex()
        index = self.dex_index
        if index is None:
            raise DexNotBuilt("DEX index is not built; run POST /api/dex/build first")
        return index

    def dex_status(self) -> dict:
        return {
            "summary": self.dex_summary,
            "indexed": self.dex_summary is not None,
            "cache": str(self.paths.cache_for(self.target)),
            "target": self.target.key,
        }

    def dex_build(self, force: bool = False) -> dict:
        summary = self.ensure_dex(force=bool(force))
        self.events.add("dex.indexed", f"DEX index ready: {summary['class_count']} classes", {"classes": summary["class_count"]})
        return {"summary": summary, "indexed": True}

    def classes_search(self, query: str = "", limit: int = 100) -> dict:
        summary = self.ensure_dex()
        lim = max(1, min(500, _int_arg(limit, 100) or 100))
        results = self.dex_index.search(query or "", limit=lim) if self.dex_index else []
        return {
            "query": query or "",
            "results": results,
            "count": len(results),
            "limit": lim,
            "index": summary,
            "provenance": self.dex_index.provenance() if self.dex_index else None,
        }

    def classes_inspect(self, name: str, source: str = "auto") -> dict:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("class name is required")
        name = name.strip()
        source = (source or "auto").lower()
        if source not in ("auto", "dex", "live", "both"):
            raise ValueError("source must be auto, dex, live or both")
        result: dict[str, Any] = {"name": name, "sources": {}, "errors": {}, "live_available": self.attached()}
        dex_detail: Optional[dict] = None
        if source in ("auto", "dex", "both"):
            try:
                self.ensure_dex()
                if self.dex_index is None:
                    raise DexError("DEX index is not built")
                dex_detail = self.dex_index.inspect(name)
                result["sources"]["dex"] = dex_detail
                result["provenance"] = self.dex_index.provenance()
            except Exception as exc:
                result["errors"]["dex"] = str(exc)
        want_live = source in ("live", "both") or (source == "auto" and dex_detail is None)
        if want_live:
            if not self.attached():
                result["errors"]["live"] = "runtime is not attached"
            else:
                hints = None
                if dex_detail is not None:
                    hints = [method["name"] for method in dex_detail.get("methods", [])]
                try:
                    result["sources"]["live"] = self._require_runtime().classes_inspect(name, method_names=hints)
                except Exception as exc:
                    result["errors"]["live"] = str(exc)
        if not result["sources"]:
            details = "; ".join(f"{key}: {value}" for key, value in result["errors"].items())
            raise NotFound(f"class not resolved: {name}" + (f" ({details})" if details else ""))
        result["status"] = "ok"
        return result

    def classes_loaded(self, prefix: Optional[str] = None, limit: int = 1000) -> dict:
        return self._require_runtime().classes_loaded(prefix or self.target.package, _int_arg(limit, 1000) or 1000)

    def classes_export(
        self,
        output: str,
        class_prefix: Optional[str] = None,
        with_instructions: bool = False,
        limit: Optional[int] = None,
    ) -> dict:
        if not isinstance(output, str) or not output.strip():
            raise ValueError("export output path is required")
        index = self._dex_index()
        destination = Path(output).expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp = destination.with_suffix(destination.suffix + ".tmp")
        try:
            with tmp.open("w", encoding="utf-8", newline="\n") as handle:
                result = index.export_jsonl(
                    handle,
                    class_prefix=class_prefix,
                    with_instructions=bool(with_instructions),
                    limit=_int_arg(limit),
                )
            tmp.replace(destination)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        return {"path": str(destination), **result, "provenance": index.provenance()}

    def classes_calls(
        self,
        class_name: str,
        method_name: str,
        signature: Optional[str] = None,
        callee: Optional[str] = None,
    ) -> dict:
        index = self._dex_index()
        return {
            **index.analyze_calls(class_name, method_name, signature=signature, callee=callee),
            "provenance": index.provenance(),
        }

    def classes_trace(
        self,
        class_name: str,
        method_name: str,
        signature: Optional[str] = None,
        depth: int = 2,
        max_nodes: int = 60,
        callee: Optional[str] = None,
    ) -> dict:
        index = self._dex_index()
        return {
            **index.trace(
                class_name,
                method_name,
                signature=signature,
                depth=_int_arg(depth, 2) or 0,
                max_nodes=_int_arg(max_nodes, 60) or 60,
                callee_filter=callee,
            ),
            "provenance": index.provenance(),
        }

    def classes_sinks(
        self,
        class_prefix: Optional[str] = None,
        max_results: int = 100,
        max_methods: int = 20000,
        include_allocations: bool = True,
    ) -> dict:
        index = self._dex_index()
        return {
            **index.sinks(
                class_prefix=class_prefix,
                max_results=_int_arg(max_results, 100) or 100,
                max_methods=_int_arg(max_methods, 20000) or 20000,
                include_allocations=bool(include_allocations),
            ),
            "provenance": index.provenance(),
        }

    def classes_exists(self, name: str) -> dict:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("class name is required")
        return self._require_runtime().classes_exists(name.strip())

    # -- device / package --------------------------------------------------

    def device_facts(self) -> dict:
        return self.root.facts()

    def package_info(self) -> dict:
        try:
            info = self.manager.package_info().as_dict()
        except Exception as exc:
            return {"package": self.target.package, "user_id": self.target.user_id, "error": str(exc)}
        return info

    def package_processes(self) -> list[dict]:
        return self.manager.processes()

    def setup_injector(self, force: bool = False) -> dict:
        before = self.root.sha256(REMOTE_INJECTOR)
        if before == FRIDA_INJECT_SHA256 and not force:
            return {
                "staged": True,
                "already_present": True,
                "remote_path": REMOTE_INJECTOR,
                "sha256": before,
                "expected_sha256": FRIDA_INJECT_SHA256,
                "frida_version": "17.32.1",
            }
        started = time.time()
        compressed = self.root.download_bytes(FRIDA_INJECT_URL, timeout=180)
        binary = lzma.decompress(compressed)
        digest = hashlib.sha256(binary).hexdigest()
        if digest != FRIDA_INJECT_SHA256:
            raise RuntimeError(f"downloaded injector checksum mismatch: {digest} != {FRIDA_INJECT_SHA256}")
        self.root.ensure_remote_dir(REMOTE_DIR)
        self.root.stage_bytes(REMOTE_INJECTOR, binary, mode=0o755)
        after = self.root.sha256(REMOTE_INJECTOR)
        if after != FRIDA_INJECT_SHA256:
            raise RuntimeError(f"staged injector checksum mismatch: {after} != {FRIDA_INJECT_SHA256}")
        self.events.add("injector.staged", "frida-inject staged and verified", {"sha256": after})
        return {
            "staged": True,
            "already_present": False,
            "remote_path": REMOTE_INJECTOR,
            "sha256": after,
            "expected_sha256": FRIDA_INJECT_SHA256,
            "bytes": len(binary),
            "frida_version": "17.32.1",
            "seconds": round(time.time() - started, 1),
        }

    # -- databases ---------------------------------------------------------

    def db_overview(self) -> dict:
        result: dict[str, Any] = {}
        for key in self.db.db_files:
            info = self.db.snapshot_info(key)
            entry: dict[str, Any] = {"snapshot": info, "exists": bool(info.get("exists"))}
            if info.get("exists"):
                try:
                    entry["stats"] = self.db.stats(key)
                except Exception as exc:
                    entry["stats"] = None
                    entry["error"] = str(exc)
            result[key] = entry
        return result

    def db_refresh(self, database: Optional[str] = None) -> dict:
        keys = [self.db.key_for(database)] if database else list(self.db.db_files)
        results: dict[str, Any] = {}
        for key in keys:
            started = time.time()
            if self.db.optional(key) and not self.db.source_exists(key) and not self.db.snapshot_exists(key):
                results[key] = {
                    "ok": True,
                    "skipped": True,
                    "database": key,
                    "reason": "not present on device",
                    "seconds": 0.0,
                }
                continue
            try:
                info = self.db.refresh(key)
                results[key] = {"ok": True, **info}
                self.events.add(
                    "db.refreshed",
                    f"{key} snapshot refreshed ({info.get('size_bytes', 0)} bytes in {info.get('seconds')}s)",
                    {"database": key, "size_bytes": info.get("size_bytes")},
                )
            except Exception as exc:
                message = str(exc) or type(exc).__name__
                results[key] = {"ok": False, "error": message, "seconds": round(time.time() - started, 2)}
                self.events.error("db.refresh_failed", f"{key}: {message}", {"database": key})
        self.contacts.invalidate()
        return {"databases": results}

    def db_tables(self, database: str) -> list[dict]:
        return self.db.tables(database)

    def db_schema(self, database: str, table: str) -> dict:
        return self.db.schema(database, table)

    def db_page(
        self,
        database: str,
        table: str,
        limit: int = 50,
        offset: int = 0,
        order_by: Optional[str] = None,
        descending: bool = False,
    ) -> dict:
        return self.db.table_page(
            database,
            table,
            limit=_int_arg(limit, 50) or 50,
            offset=_int_arg(offset, 0) or 0,
            order_by=order_by or None,
            descending=bool(_bool_arg(descending, False)),
        )

    def db_query(self, database: str, sql: str, limit: int = 200, timeout_ms: int = 4000) -> dict:
        if not isinstance(sql, str) or not sql.strip():
            raise ValueError("sql is required")
        return self.db.query(
            database,
            sql,
            limit=_int_arg(limit, 200) or 200,
            timeout_ms=_int_arg(timeout_ms, 4000) or 4000,
        )

    def db_stats(self, database: str) -> dict:
        return self.db.stats(database)

    # -- messaging ---------------------------------------------------------

    def messaging_available(self) -> bool:
        return self.db.snapshot_exists("msgstore")

    def messaging_summary(self) -> dict:
        return self.messaging.summary()

    def messaging_chats(
        self,
        query: str = "",
        kind: str = "visible",
        sort: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        return self.messaging.chats(
            query=query or "",
            kind=kind or "visible",
            sort=sort or "recent",
            limit=_int_arg(limit, 50) or 50,
            offset=_int_arg(offset, 0) or 0,
        )

    def messaging_messages(
        self,
        chat_id: Optional[int] = None,
        query: str = "",
        limit: int = 50,
        offset: int = 0,
        order: str = "newest",
        message_type: Optional[int] = None,
        from_me: Optional[bool] = None,
        starred: Optional[bool] = None,
        include_text: bool = False,
    ) -> dict:
        return self.messaging.messages(
            chat_id=_int_arg(chat_id),
            query=query or "",
            limit=_int_arg(limit, 50) or 50,
            offset=_int_arg(offset, 0) or 0,
            order=order or "newest",
            message_type=_int_arg(message_type),
            from_me=_bool_arg(from_me),
            starred=_bool_arg(starred),
            include_text=bool(include_text),
        )

    def messaging_message(self, message_id: int, include_text: bool = False) -> dict:
        mid = _int_arg(message_id)
        if mid is None:
            raise ValueError("message id is required")
        return self.messaging.message(mid, include_text=include_text)

    def messaging_calls(self, limit: int = 50) -> dict:
        return self.messaging.calls(limit=_int_arg(limit, 50) or 50)

    # -- patches -----------------------------------------------------------

    def patches_list(self) -> dict:
        return {"patches": self.patches.list(), "file": str(self.paths.patches_file)}

    def patches_show(self, patch_id: str) -> dict:
        patch = self.patches.show(patch_id)
        result = dict(patch)
        if self.dex_index is not None or self.paths.cache_for(self.target).exists():
            try:
                result["validation"] = validate_patch(self.patches.get(patch_id), self._dex_index())
            except Exception as exc:
                result["validation"] = {"error": str(exc)}
        return result

    def patches_import(self, path: str, replace: bool = False) -> dict:
        result = self.patches.import_path(path, replace=bool(replace))
        self.events.add(
            "patches.imported",
            f"patches imported: {len(result['imported'])} new, {len(result['updated'])} updated",
            {"source": result["source"], "imported": result["imported"], "updated": result["updated"]},
        )
        return result

    def patches_export(self, patch_id: str, output: str) -> dict:
        result = self.patches.export_patch(patch_id, output)
        self.events.add("patches.exported", f"patch exported to {result['path']}", {"id": result["id"]})
        return result

    def _resolve_patch_spec(self, spec: str) -> dict:
        candidate = Path(spec).expanduser()
        if candidate.is_file():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise PatchError(f"cannot parse patch file: {exc}") from exc
            items = data if isinstance(data, list) else [data]
            if not items:
                raise PatchError(f"patch file is empty: {candidate}")
            return normalize_patch(items[0], source=str(candidate.resolve()))
        return self.patches.get(spec)

    def patches_diff(self, left: str, right: str) -> dict:
        return diff_patches(self._resolve_patch_spec(left), self._resolve_patch_spec(right))

    def patches_validate(self, patch_id: Optional[str] = None) -> dict:
        index = self._dex_index()
        if patch_id:
            patches = [self.patches.get(patch_id)]
        else:
            patches = [self.patches.get(item["id"]) for item in self.patches.list()]
        results = [validate_patch(patch, index) for patch in patches]
        return {
            "patches": results,
            "checked": len(results),
            "resolvable": all(item["resolvable"] for item in results),
            "provenance": index.provenance(),
        }

    def patches_set_enabled(self, patch_id: str, enabled: bool) -> dict:
        result = self.patches.set_enabled(patch_id, bool(enabled))
        self.events.add(
            "patches.toggled",
            f"patch {'enabled' if enabled else 'disabled'}: {result['name']}",
            {"id": patch_id, "enabled": bool(enabled)},
        )
        return result

    def patches_set_unit_enabled(self, patch_id: str, unit_index: int, enabled: bool) -> dict:
        result = self.patches.set_unit_enabled(patch_id, int(unit_index), bool(enabled))
        self.events.add(
            "patches.unit_toggled",
            f"patch unit {unit_index} {'enabled' if enabled else 'disabled'}: {result['name']}",
            {"id": patch_id, "index": int(unit_index), "enabled": bool(enabled)},
        )
        return result

    def patches_remove(self, patch_id: str) -> dict:
        result = self.patches.remove(patch_id)
        self.events.add("patches.removed", f"patch removed: {patch_id}", {"id": patch_id})
        return result

    # -- tdx.log -----------------------------------------------------------

    def tdx_log_import(
        self,
        path: str,
        marker: Optional[str] = None,
        limit: int = 500,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> dict:
        result = tdxlog.import_file(path, marker=marker, limit=_int_arg(limit, 500) or 500, since=since, until=until)
        cache = {
            "source": result["source"],
            "size_bytes": result["size_bytes"],
            "imported_at": time.time(),
            "line_count": result["line_count"],
            "summary": result["summary"],
            "entries": result["entries"][-200:],
        }
        tmp = self.paths.tdx_log_cache.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(cache, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            tmp.replace(self.paths.tdx_log_cache)
        except OSError:
            try:
                tmp.unlink()
            except OSError:
                pass
        self.events.add(
            "tdxlog.imported",
            f"tdx.log parsed: {result['line_count']} lines, build {(result['summary'].get('build') or {}).get('hint') or 'unknown'}",
            {"source": result["source"], "lines": result["line_count"], "marker": marker},
        )
        return result

    def tdx_log_export(
        self,
        output: str,
        fmt: str = "json",
        path: Optional[str] = None,
        marker: Optional[str] = None,
    ) -> dict:
        fmt = (fmt or "json").lower()
        if fmt not in ("json", "csv"):
            raise ValueError(f"unsupported tdx.log export format: {fmt}")
        source = path
        if not source:
            cached = self.tdx_log_summary()
            source = cached.get("source") if cached.get("available") else None
        if not source:
            raise FileNotFoundError("no tdx.log source imported yet; pass a path")
        result = tdxlog.import_file(source, marker=marker, limit=tdxlog.MAX_ENTRIES)
        destination = Path(output).expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "csv":
            text = tdxlog.to_csv(result["entries"])
        else:
            text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        destination.write_text(text, encoding="utf-8")
        return {
            "path": str(destination),
            "format": fmt,
            "entries": len(result["entries"]),
            "summary": result["summary"],
        }

    def tdx_log_summary(self) -> dict:
        if not self.paths.tdx_log_cache.is_file():
            return {"available": False, "summary": None}
        try:
            data = json.loads(self.paths.tdx_log_cache.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return {"available": False, "error": str(exc)}
        return {"available": True, **data}

    # -- same-build gate ---------------------------------------------------

    def _process_start_time(self, pid: int) -> Optional[float]:
        stat = self.root.run("cat /proc/stat")
        proc = self.root.run(f"cat /proc/{int(pid)}/stat")
        if not stat.ok or not proc.ok:
            return None
        btime = None
        for line in stat.stdout.splitlines():
            if line.startswith("btime "):
                try:
                    btime = int(line.split()[1])
                except (IndexError, ValueError):
                    btime = None
        if btime is None or ")" not in proc.stdout:
            return None
        tail = proc.stdout.rsplit(")", 1)[1].split()
        if len(tail) < 20:
            return None
        try:
            start_ticks = int(tail[19])
        except ValueError:
            return None
        return round(btime + start_ticks / 100.0, 3)

    def _remote_mtime(self, path: str) -> Optional[float]:
        res = self.root.run(f"stat -c %Y {quote(path)}")
        if res.ok:
            try:
                return float(res.stdout.strip().split()[0])
            except (IndexError, ValueError):
                pass
        try:
            local = Path(path)
            if local.is_file():
                return local.stat().st_mtime
        except OSError:
            pass
        return None

    def build_gate(self, tdx_log_path: Optional[str] = None, patches_file: Optional[str] = None) -> dict:
        checks: dict[str, Any] = {}

        # 1. DEX provenance vs the installed package.
        installed = self.package_info()
        provenance = None
        try:
            self.ensure_dex()
            provenance = self.dex_index.provenance() if self.dex_index else None
        except Exception as exc:
            provenance = {"error": str(exc)}
        dex_kind = (provenance or {}).get("artifact_kind")
        dex_version = (provenance or {}).get("version_name")
        if (
            not provenance
            or provenance.get("error")
            or dex_kind != "apk"
            or not dex_version
            or not installed.get("version_name")
        ):
            match_state, match_ok = "unknown", None
        else:
            same_package = not provenance.get("package") or provenance.get("package") == installed.get("package")
            same_build = (
                provenance.get("version_name") == installed.get("version_name")
                and provenance.get("version_code") == installed.get("version_code")
            )
            match_ok = bool(same_package and same_build)
            match_state = "ok" if match_ok else "mismatch"
        checks["build_match"] = {
            "state": match_state,
            "ok": match_ok,
            "installed": {
                "package": installed.get("package"),
                "version_name": installed.get("version_name"),
                "version_code": installed.get("version_code"),
                "base_apk": installed.get("base_apk") or installed.get("code_path"),
            },
            "dex": provenance,
            "source": (provenance or {}).get("source"),
            "artifact_kind": dex_kind,
        }

        # 2. Patch units resolvable against the active DEX.
        try:
            patch_rows = []
            total_units = 0
            ok_units = 0
            for item in self.patches.list():
                raw = self.patches.get(item["id"])
                units = enabled_units(raw)
                if not units:
                    patch_rows.append({"id": item["id"], "name": item["name"], "units": 0, "ok": 0, "unresolved": 0, "skipped": True})
                    continue
                validation = validate_patch({**raw, "units": units}, self._dex_index())
                total_units += validation["total"]
                ok_units += validation["ok"]
                patch_rows.append({
                    "id": item["id"],
                    "name": item["name"],
                    "units": validation["total"],
                    "ok": validation["ok"],
                    "unresolved": validation["unresolved"],
                    "bad": [u for u in validation["units"] if u["status"] != "ok"][:10],
                })
            if not patch_rows:
                checks["patch_resolvable"] = {"state": "not_present", "ok": None, "patches": []}
            else:
                unresolved = total_units - ok_units
                checks["patch_resolvable"] = {
                    "state": "ok" if unresolved == 0 else "mismatch",
                    "ok": unresolved == 0,
                    "units": total_units,
                    "resolved": ok_units,
                    "unresolved": unresolved,
                    "patches": patch_rows,
                }
        except Exception as exc:
            checks["patch_resolvable"] = {"state": "unknown", "ok": None, "error": str(exc)}

        # 3. Hook markers seen in tdx.log vs the active patch generation.
        try:
            if tdx_log_path:
                log_summary = tdxlog.import_file(tdx_log_path, limit=1)["summary"]
                log_source = str(Path(tdx_log_path).expanduser().resolve())
            else:
                cached = self.tdx_log_summary()
                log_summary = cached.get("summary") if cached.get("available") else None
                log_source = cached.get("source")
            hint = (log_summary or {}).get("build", {}).get("hint")
            builds = [str(item.get("build") or "") for item in self.patches.list()]
            expected = None
            if any(re.search(r"\bv2\b", str(item.get("name") or ""), re.I) for item in self.patches.list()):
                expected = "v2"
            elif any(re.search(r"\bv1\b", str(item.get("name") or ""), re.I) for item in self.patches.list()):
                expected = "v1"
            if not log_summary:
                state, ok = "not_present", None
            elif hint is None:
                state, ok = "unknown", None
            elif expected is None:
                state, ok = "unknown", None
            elif hint == "mixed":
                state, ok = "mismatch", False
            elif hint == expected:
                state, ok = "ok", True
            else:
                state, ok = "mismatch", False
            checks["hook_markers"] = {
                "state": state,
                "ok": ok,
                "source": log_source,
                "build_hint": hint,
                "expected": expected,
                "patch_builds": [b for b in builds if b],
                "markers": (log_summary or {}).get("markers"),
                "add_values": ((log_summary or {}).get("build") or {}).get("unique", []),
            }
        except Exception as exc:
            checks["hook_markers"] = {"state": "unknown", "ok": None, "error": str(exc)}

        # 4. Process started after patches.json was last written on the device.
        try:
            remote_patch = patches_file or f"{self.target.data_dir}/files/patches.json"
            runtime = self.runtime_status()
            pid = runtime.get("pid") if runtime.get("attached") else None
            if pid is None:
                try:
                    rows = self.manager.processes()
                    main = next((row for row in rows if row.get("name") == self.target.package), None)
                    pid = main.get("pid") if main else None
                except Exception:
                    pid = None
            mtime = self._remote_mtime(remote_patch)
            started = self._process_start_time(pid) if pid else None
            if started is None and pid is not None:
                res = self.root.run(f"stat -c %Y /proc/{int(pid)}")
                if res.ok:
                    try:
                        started = float(res.stdout.strip().split()[0])
                    except (IndexError, ValueError):
                        started = None
            if not pid or mtime is None or started is None:
                state, ok = "unknown", None
            elif started > mtime:
                state, ok = "ok", True
            else:
                state, ok = "stale", False
            checks["patch_loaded"] = {
                "state": state,
                "ok": ok,
                "pid": pid,
                "process_started_at": started,
                "patches_file": remote_patch,
                "patches_mtime": mtime,
                "age_seconds": round(time.time() - mtime, 1) if mtime else None,
            }
        except Exception as exc:
            checks["patch_loaded"] = {"state": "unknown", "ok": None, "error": str(exc)}

        attention = [name for name, item in checks.items() if item.get("ok") is False]
        unknown = [name for name, item in checks.items() if item.get("ok") is None]
        return {
            "ok": not attention,
            "checked_at": time.time(),
            "attention": attention,
            "unknown": unknown,
            "checks": checks,
        }

    # -- profile -----------------------------------------------------------

    def profile_own(self) -> dict:
        return self.profile.own_profile()

    def profile_contact(self, jid: str) -> dict:
        return self.profile.contact_jid(jid)

    def profile_contacts(self, query: str = "", limit: int = 50, only_whatsapp: bool = False) -> dict:
        items = self.contacts.search(query or "", limit=_int_arg(limit, 50) or 50, only_whatsapp=bool(only_whatsapp))
        return {"contacts": items, "count": len(items), "query": query or "", "limit": _int_arg(limit, 50) or 50}

    # -- media -------------------------------------------------------------

    def media_summary(self) -> dict:
        return self.media.summary()

    def media_directories(self, refresh: bool = False) -> dict:
        return self.media.directories(refresh=bool(refresh))

    def media_files(
        self,
        category: str,
        query: str = "",
        limit: int = 100,
        offset: int = 0,
        sort: str = "name",
        refresh: bool = False,
    ) -> dict:
        return self.media.files(
            category or "",
            query=query or "",
            limit=_int_arg(limit, 100) or 100,
            offset=_int_arg(offset, 0) or 0,
            sort=sort or "name",
            refresh=bool(refresh),
        )

    def media_hex(self, category: str, path: str, offset: int = 0, length: int = 256) -> dict:
        return self.media.hex_preview(
            category or "",
            path or "",
            offset=_int_arg(offset, 0) or 0,
            length=_int_arg(length, 256) or 256,
        )

    def media_records(self, query: str = "", mime: str = "", limit: int = 100, offset: int = 0) -> dict:
        return self.media.records(
            query=query or "",
            mime=mime or "",
            limit=_int_arg(limit, 100) or 100,
            offset=_int_arg(offset, 0) or 0,
        )

    # -- compatibility -----------------------------------------------------

    def _prefs_values(self) -> tuple[Optional[dict], Optional[str]]:
        text, source = self.profile._read_prefs()
        if not text:
            return None, source
        try:
            return parse_prefs_xml(text), source
        except Exception as exc:
            return None, f"parse error: {exc}"

    def compat_evaluate(self, live: bool = False) -> dict:
        try:
            package = self.manager.package_info().as_dict()
        except Exception:
            package = None

        def class_lookup(name: str) -> dict:
            res: dict[str, Any] = {}
            try:
                self.ensure_dex()
                if self.dex_index is not None:
                    candidates = self.dex_index.search(name, limit=20)
                    res["dex"] = any(item["name"] == name for item in candidates)
            except Exception as exc:
                res["dex_error"] = str(exc)
            if live and self.attached():
                try:
                    res["live"] = bool(self._require_runtime().classes_exists(name).get("exists"))
                except Exception as exc:
                    res["live_error"] = str(exc)
            return res

        def table_lookup(db_name: str, table: str) -> Optional[bool]:
            return self.db.has_table(db_name, table)

        prefs, prefs_source = self._prefs_values()

        def pref_lookup(file_name: str, key: str) -> Optional[bool]:
            if prefs is None:
                return None
            if file_name != ProfileInspector.PREF_FILE:
                return False
            value = prefs.get(key)
            return value is not None and value != ""

        result = self.kb.evaluate(package, class_lookup, table_lookup, pref_lookup)
        result["observed_at"] = time.time()
        result["prefs_source"] = prefs_source
        self._last_compat = result
        self._last_compat_at = time.time()
        return result

    def compat_cached(self) -> dict:
        return {"result": self._last_compat, "evaluated_at": self._last_compat_at}

    # -- scripts -----------------------------------------------------------

    def _script_providers(self) -> dict[str, Callable[[dict], Any]]:
        def runtime_op(params: dict) -> Any:
            if not params.get("method"):
                raise ScriptError("runtime.call needs a method")
            return self.runtime_call(
                str(params["method"]), params.get("params") or {}, timeout=float(params.get("timeout", 25))
            )

        def hook_add(params: dict) -> Any:
            allowed = {
                "className",
                "methodName",
                "mode",
                "argumentTypes",
                "returnType",
                "captureStack",
                "javaStack",
                "captureThis",
                "captureArgs",
                "maxHits",
                "crashMessage",
                "confirmCrash",
            }
            unknown = set(params) - allowed
            if unknown:
                raise ScriptError(f"unknown hook.add fields: {', '.join(sorted(unknown))}")
            if "className" not in params or "methodName" not in params:
                raise ScriptError("hook.add needs className and methodName")
            return self.hooks_add(**params)

        def hook_remove(params: dict) -> Any:
            hook_id = params.get("hookId", params.get("id"))
            if hook_id is None:
                raise ScriptError("hook.remove needs hookId")
            return self.hooks_remove(hook_id)

        def db_query_op(params: dict) -> Any:
            if "database" not in params or "sql" not in params:
                raise ScriptError("db.query needs database and sql")
            return self.db_query(
                params["database"],
                params["sql"],
                limit=int(params.get("limit", 200)),
                timeout_ms=int(params.get("timeout_ms", 4000)),
            )

        return {
            "runtime.call": runtime_op,
            "hook.add": hook_add,
            "hook.remove": hook_remove,
            "object.list": lambda params: self.objects_list(),
            "db.query": db_query_op,
            "db.tables": lambda params: {"database": params.get("database"), "tables": self.db_tables(params["database"])},
            "db.stats": lambda params: self.db_stats(params["database"]),
            "messaging.summary": lambda params: self.messaging_summary(),
            "profile.own": lambda params: self.profile_own(),
            "device.facts": lambda params: self.device_facts(),
            "compat.evaluate": lambda params: self.compat_evaluate(live=bool(params.get("live", False))),
        }

    def scripts_list(self) -> list[dict]:
        return self.scripts.list()

    def scripts_get(self, script_id: str) -> dict:
        return self.scripts.get(script_id)

    def scripts_save(self, script_id: str, script: dict) -> dict:
        saved = self.scripts.save(script_id, script)
        self.events.add("script.saved", f"script {script_id} saved", {"script": script_id})
        return saved

    def scripts_delete(self, script_id: str) -> dict:
        result = self.scripts.delete(script_id)
        self.events.add("script.deleted", f"script {script_id} deleted", {"script": script_id})
        return result

    def scripts_run(self, script_id: Optional[str] = None, script: Optional[dict] = None) -> dict:
        if script is None:
            if not script_id:
                raise ValueError("script id or inline script is required")
            script = self.scripts.get(script_id)
        return self.scripts.run(script)

    # -- plugins -----------------------------------------------------------

    def plugins_list(self) -> list[dict]:
        return self.plugins.list()

    def plugins_discover(self) -> list[dict]:
        return self.plugins.discover()

    def plugins_load(self, plugin_id: str) -> dict:
        return self.plugins.load(plugin_id)

    def plugins_unload(self, plugin_id: str) -> dict:
        return self.plugins.unload(plugin_id)

    # -- logs --------------------------------------------------------------

    def events_log(
        self,
        since: int = 0,
        limit: int = 300,
        level: Optional[str] = None,
        kind: Optional[str] = None,
        offset: int = 0,
    ) -> dict:
        limit = max(1, min(1000, _int_arg(limit, 300) or 300))
        since_n = _int_arg(since, 0) or 0
        offset_n = max(0, _int_arg(offset, 0) or 0)
        events = self.events.since(since_n, limit=limit, level=level or None, kind=kind or None, offset=offset_n)
        return {
            "events": events,
            "last_seq": self.events.last_seq(),
            "stats": self.events.stats(),
            "offset": offset_n,
            "limit": limit,
        }

    def events_clear(self) -> dict:
        self.events.clear()
        self.events.add("logs.cleared", "event log cleared")
        return {"cleared": True}

    # -- reports -----------------------------------------------------------

    def _profile_redacted(self, own: dict) -> dict:
        account = own.get("account") or {}
        keys_present = {
            key: bool(account.get(alias) not in (None, ""))
            for key, alias in ProfileInspector.ACCOUNT_KEYS.items()
        }
        activity = own.get("activity") or {}
        return {
            "prefs_available": bool(own.get("prefs_source") and not str(own.get("prefs_source", "")).startswith("error") and own.get("prefs_key_count")),
            "keys_present": keys_present,
            "contacts": own.get("contacts") if isinstance(own.get("contacts"), dict) else None,
            "activity": {
                "sent": activity.get("sent"),
                "received": activity.get("received"),
                "visible_chats": activity.get("visible_chats"),
            }
            if isinstance(activity, dict)
            else None,
            "avatars_dir_count": own.get("avatars_dir_count"),
        }

    def report_data(self) -> dict:
        data: dict[str, Any] = {
            "tool": {"name": TOOL_NAME, "version": VERSION},
            "generated_at": iso_time(time.time()),
        }
        try:
            data["device"] = self.device_facts()
        except Exception as exc:
            data["device"] = {"error": str(exc)}
        data["target"] = self.target.as_dict()
        try:
            data["package"] = self.manager.package_info().as_dict()
        except Exception as exc:
            data["package"] = {"package": self.target.package, "user_id": self.target.user_id, "error": str(exc)}
        runtime = self.runtime_status()
        runtime["hello"] = _session_hello(runtime)
        data["runtime"] = runtime
        hooks: list[dict] = []
        if self.attached():
            try:
                hooks = self.hooks_list().get("hooks", [])
            except Exception as exc:
                data["hooks_error"] = str(exc)
        data["hooks"] = hooks
        data["discovery"] = self.dex_summary
        provenance = None
        if self.dex_index is not None:
            try:
                provenance = self.dex_index.provenance()
            except Exception as exc:
                provenance = {"error": str(exc)}
        data["dex_provenance"] = provenance
        try:
            data["patches"] = self.patches.list()
        except Exception as exc:
            data["patches"] = None
            data["patches_error"] = str(exc)
        try:
            cached_log = self.tdx_log_summary()
            if cached_log.get("available"):
                data["tdx_log"] = {
                    "source": cached_log.get("source"),
                    "imported_at": cached_log.get("imported_at"),
                    "line_count": cached_log.get("line_count"),
                    "summary": cached_log.get("summary"),
                }
            else:
                data["tdx_log"] = None
        except Exception as exc:
            data["tdx_log"] = None
            data["tdx_log_error"] = str(exc)
        if self.dex_summary is not None or data.get("patches"):
            try:
                data["gate"] = self.build_gate()
            except Exception as exc:
                data["gate"] = {"ok": False, "error": str(exc), "checks": {}}
        databases: dict[str, Any] = {}
        for key in self.db.db_files:
            if not self.db.snapshot_exists(key):
                databases[key] = {"error": "no snapshot"}
                continue
            try:
                databases[key] = self.db.stats(key)
            except Exception as exc:
                databases[key] = {"error": str(exc)}
        data["database"] = databases
        data["runtime_events"] = [
            {"time": event.get("time"), "kind": event.get("kind"), "message": event.get("message"), "data": event.get("data")}
            for event in self.events.tail(limit=500)
            if str(event.get("kind", "")).startswith(("runtime.", "hook."))
        ]
        try:
            if self.db.snapshot_exists("msgstore"):
                ms_summary = self.messaging.summary()
                data["message_anatomy"] = {
                    "child_tables": ms_summary.get("child_tables"),
                    "addons_by_type": ms_summary.get("addons_by_type"),
                }
            else:
                data["message_anatomy"] = None
        except Exception as exc:
            data["message_anatomy"] = {"error": str(exc)}
        try:
            data["messaging"] = self.messaging.summary() if self.db.snapshot_exists("msgstore") else None
        except Exception as exc:
            data["messaging"] = None
            data["messaging_error"] = str(exc)
        try:
            data["profile"] = self._profile_redacted(self.profile.own_profile())
        except Exception as exc:
            data["profile"] = None
            data["profile_error"] = str(exc)
        try:
            data["media"] = self.media.summary()
        except Exception as exc:
            data["media"] = {"error": str(exc)}
        if self._last_compat is not None:
            cached = self._last_compat
            data["compatibility"] = {
                "reference_build": cached.get("reference_build"),
                "observed_version": cached.get("observed_version"),
                "summary": cached.get("summary"),
                "anchors": [
                    {
                        "id": anchor.get("id"),
                        "label": anchor.get("label"),
                        "target": anchor.get("target"),
                        "status": anchor.get("status"),
                        "presence": {"state": (anchor.get("presence") or {}).get("state")},
                    }
                    for anchor in cached.get("anchors", [])
                ],
            }
        errors = self.events.tail(limit=300, level="error")[-15:]
        data["errors"] = [
            {"time": event.get("time"), "kind": event.get("kind"), "message": event.get("message")}
            for event in errors
        ]
        return data

    def report_generate(self) -> dict:
        result = self.reports.generate(self.report_data())
        self.events.add("report.generated", f"report {result['id']} generated", {"report": result["id"]})
        return result

    def report_list(self) -> list[dict]:
        return self.reports.list()

    def report_get(self, report_id: str, fmt: str = "json") -> dict:
        return self.reports.load(report_id, fmt)

    # -- overview ----------------------------------------------------------

    def overview(self) -> dict:
        snapshots = {}
        for key in self.db.db_files:
            info = self.db.snapshot_info(key)
            snapshots[key] = info
        scripts = self.scripts.list()
        plugins = self.plugins.list()
        runtime = self.runtime_status()
        runtime["hello"] = _session_hello(runtime)
        return {
            "tool": {"name": TOOL_NAME, "version": VERSION},
            "time": time.time(),
            "target": self.target.as_dict(),
            "runtime": runtime,
            "snapshots": snapshots,
            "dex": self.dex_summary,
            "knowledge": {
                "anchors": len(self.kb.anchors),
                "limits": len(self.kb.limits),
                "reference_build": self.kb.raw().get("reference_build"),
                "updated": self.kb.raw().get("updated"),
            },
            "scripts": {"total": len(scripts), "builtin": sum(1 for s in scripts if s["source"] == "builtin")},
            "plugins": {"total": len(plugins), "loaded": sum(1 for p in plugins if p["loaded"])},
            "events": self.events.stats(),
            "paths": self.paths.as_dict(),
        }

    def shutdown(self) -> None:
        session = self._runtime
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass
        try:
            self.db.close()
        except Exception:
            pass
