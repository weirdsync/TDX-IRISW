"""Filesystem plugin loader with a narrow, explicit extension API.

A plugin is a directory inside the user plugins directory containing
``plugin.json`` and the Python entry file it names::

    {"name": "runtime-notes", "version": "0.1.0", "api_version": 1,
     "entry": "main.py", "description": "..."}

The entry module defines ``register(api)``. The API exposes:

* ``api.register_report_section(section_id, title, callback)`` where
  ``callback(context)`` returns a string or list of strings.
* ``api.log(message)``

Plugins run in the backend process, so only install code you have read.
Failures in a plugin are captured per plugin and never break the dashboard.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

API_VERSION = 1
MANIFEST_NAME = "plugin.json"
VALID_ID = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


class PluginError(RuntimeError):
    pass


@dataclass
class ReportSection:
    plugin: str
    section_id: str
    title: str
    callback: Callable[[dict], Any]


@dataclass
class PluginRecord:
    plugin_id: str
    path: Path
    manifest: dict = field(default_factory=dict)
    loaded: bool = False
    error: Optional[str] = None
    loaded_at: Optional[float] = None
    report_sections: list[ReportSection] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    module_name: Optional[str] = None


class PluginAPI:
    def __init__(self, manager: "PluginManager", record: PluginRecord, max_log: int = 200):
        self._manager = manager
        self._record = record
        self._max_log = max_log
        self._lock = threading.RLock()

    def register_report_section(self, section_id: str, title: str, callback: Callable[[dict], Any]) -> None:
        if not isinstance(section_id, str) or not section_id.strip():
            raise ValueError("section_id must be a non-empty string")
        if not isinstance(title, str) or not title.strip():
            raise ValueError("title must be a non-empty string")
        if not callable(callback):
            raise ValueError("callback must be callable")
        with self._lock:
            for existing in self._record.report_sections:
                if existing.section_id == section_id:
                    raise ValueError(f"report section already registered: {section_id}")
            self._record.report_sections.append(
                ReportSection(
                    plugin=self._record.plugin_id,
                    section_id=section_id.strip(),
                    title=title.strip(),
                    callback=callback,
                )
            )

    def log(self, message: Any) -> None:
        text = str(message)[:500]
        with self._lock:
            self._record.logs.append(text)
            if len(self._record.logs) > self._max_log:
                del self._record.logs[: len(self._record.logs) - self._max_log]


class PluginManager:
    def __init__(self, plugins_dir: str | Path, events: Any = None):
        self.plugins_dir = Path(plugins_dir)
        self.events = events
        self._lock = threading.RLock()
        self._records: dict[str, PluginRecord] = {}

    def _emit(self, level: str, kind: str, message: str, data: Optional[dict] = None) -> None:
        if self.events is None:
            return
        try:
            if level == "error":
                self.events.error(kind, message, data)
            else:
                self.events.add(kind, message, data)
        except Exception:
            pass

    def discover(self) -> list[dict]:
        found: dict[str, PluginRecord] = {}
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        for entry in sorted(self.plugins_dir.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_dir() or entry.name.startswith(".") or entry.name.startswith("_"):
                continue
            manifest_path = entry / MANIFEST_NAME
            plugin_id = entry.name
            record = PluginRecord(plugin_id=plugin_id, path=entry)
            if not manifest_path.exists():
                record.error = f"missing {MANIFEST_NAME}"
                found[plugin_id] = record
                continue
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if not isinstance(manifest, dict):
                    raise ValueError("manifest must be a JSON object")
                declared = manifest.get("name")
                if isinstance(declared, str) and declared.strip():
                    clean = declared.strip()
                    if clean != plugin_id and all(ch in VALID_ID for ch in clean) and clean not in found:
                        # Directory name stays the identifier; declared name is informational.
                        pass
                if manifest.get("api_version") != API_VERSION:
                    raise ValueError(
                        f"unsupported api_version {manifest.get('api_version')!r}; expected {API_VERSION}"
                    )
                entry_file = manifest.get("entry", "main.py")
                if not isinstance(entry_file, str) or "/" in entry_file or "\\" in entry_file or ".." in entry_file:
                    raise ValueError("entry must be a plain file name inside the plugin directory")
                if not (entry / entry_file).is_file():
                    raise ValueError(f"entry file not found: {entry_file}")
                record.manifest = manifest
            except Exception as exc:
                record.error = f"invalid plugin.json: {exc}"
            found[plugin_id] = record
        with self._lock:
            # Keep loaded plugins that still exist; drop records whose directory vanished.
            for plugin_id, record in list(self._records.items()):
                if plugin_id not in found:
                    old = self._records.pop(plugin_id)
                    self._unloaded(old)
            for plugin_id, record in found.items():
                existing = self._records.get(plugin_id)
                if existing is not None and existing.loaded and not record.error:
                    continue
                if existing is not None and existing.loaded:
                    # Manifest became invalid since load: unload silently.
                    self._unloaded(existing)
                self._records[plugin_id] = record
        return self.list()

    def _unloaded(self, record: PluginRecord) -> None:
        if record.module_name:
            sys.modules.pop(record.module_name, None)
        record.loaded = False
        record.report_sections = []
        record.module_name = None

    def list(self) -> list[dict]:
        with self._lock:
            records = list(self._records.values())
        return [self._describe(record) for record in sorted(records, key=lambda r: r.plugin_id.lower())]

    def _describe(self, record: PluginRecord) -> dict:
        manifest = record.manifest or {}
        return {
            "id": record.plugin_id,
            "name": manifest.get("name") or record.plugin_id,
            "version": manifest.get("version"),
            "description": manifest.get("description"),
            "api_version": manifest.get("api_version"),
            "path": str(record.path),
            "loaded": record.loaded,
            "error": record.error,
            "loaded_at": record.loaded_at,
            "report_sections": [
                {"id": section.section_id, "title": section.title} for section in record.report_sections
            ],
            "logs": list(record.logs[-30:]),
        }

    def load(self, plugin_id: str) -> dict:
        with self._lock:
            record = self._records.get(plugin_id)
        if record is None:
            raise PluginError(f"unknown plugin: {plugin_id}")
        if record.error:
            raise PluginError(f"plugin {plugin_id} cannot load: {record.error}")
        if record.loaded:
            return self._describe(record)
        entry_file = record.manifest.get("entry", "main.py")
        entry_path = record.path / entry_file
        module_name = f"irisw_plugin_{plugin_id}_{uuid.uuid4().hex[:8]}"
        try:
            spec = importlib.util.spec_from_file_location(module_name, str(entry_path))
            if spec is None or spec.loader is None:
                raise PluginError(f"cannot create module spec for {entry_path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[module_name] = module
            spec.loader.exec_module(module)
            register = getattr(module, "register", None)
            if not callable(register):
                raise PluginError("entry module does not define register(api)")
            api = PluginAPI(self, record)
            register(api)
        except Exception as exc:
            sys.modules.pop(module_name, None)
            record.loaded = False
            record.error = f"load failed: {exc}"
            self._emit("error", "plugin.load_failed", f"{plugin_id}: {exc}", {"plugin": plugin_id})
            raise PluginError(record.error) from exc
        record.module_name = module_name
        record.loaded = True
        record.loaded_at = time.time()
        record.error = None
        self._emit("info", "plugin.loaded", f"plugin {plugin_id} loaded", {"plugin": plugin_id})
        return self._describe(record)

    def unload(self, plugin_id: str) -> dict:
        with self._lock:
            record = self._records.get(plugin_id)
        if record is None:
            raise PluginError(f"unknown plugin: {plugin_id}")
        was_loaded = record.loaded
        self._unloaded(record)
        record.logs = []
        if was_loaded:
            self._emit("info", "plugin.unloaded", f"plugin {plugin_id} unloaded", {"plugin": plugin_id})
        return self._describe(record)

    def report_sections(self) -> list[ReportSection]:
        with self._lock:
            records = list(self._records.values())
        sections: list[ReportSection] = []
        for record in sorted(records, key=lambda r: r.plugin_id.lower()):
            if record.loaded:
                sections.extend(record.report_sections)
        return sections

    def run_report_sections(self, context: dict) -> list[dict]:
        output: list[dict] = []
        for section in self.report_sections():
            item: dict[str, Any] = {
                "plugin": section.plugin,
                "id": section.section_id,
                "title": section.title,
                "ok": False,
                "lines": [],
                "error": None,
            }
            try:
                value = section.callback(dict(context))
                if isinstance(value, str):
                    lines = value.splitlines()
                elif isinstance(value, (list, tuple)):
                    lines = [str(line) for line in value]
                elif value is None:
                    lines = []
                else:
                    lines = [json.dumps(value, ensure_ascii=False, default=str)]
                item["lines"] = lines
                item["ok"] = True
            except Exception as exc:
                item["error"] = f"{type(exc).__name__}: {exc}"
                self._emit(
                    "error",
                    "plugin.section_failed",
                    f"{section.plugin}/{section.section_id}: {exc}",
                    {"plugin": section.plugin, "section": section.section_id},
                )
            output.append(item)
        return output
