"""Patch bundles imported from FlexDroid JSON exports.

A bundle is either a single object with a ``units`` list or an array of such
objects. Each unit targets one DEX method by class, name, parameter descriptors
and return descriptor. The store lives in ``IRISW_HOME/patches.json``; unit
validation resolves the target against the active DEX index.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from pathlib import Path
from typing import Any, Optional

from .dex import DexIndex, descriptor_to_name
from .errors import NotFound


class PatchError(RuntimeError):
    pass


BUILD_IN_NAME = re.compile(r"\((\d+\.\d+\.\d+\.\d+)\)")
CHECKSUM_FIELDS = ("id", "name", "package", "enabled", "units")
UNIT_FIELDS = ("class", "method", "params", "return", "static", "enabled", "name")


def unit_signature(unit: dict) -> str:
    params = unit.get("params") or []
    if not isinstance(params, list):
        params = [params]
    converted = []
    for item in params:
        text = str(item)
        if not text.startswith(("L", "[", "Z", "B", "S", "C", "I", "J", "F", "D", "V")):
            text = _java_to_descriptor(text)
        converted.append(descriptor_to_name(text))
    ret = str(unit.get("return") or "V")
    if not ret.startswith(("L", "[", "Z", "B", "S", "C", "I", "J", "F", "D", "V")):
        ret = _java_to_descriptor(ret)
    return f"{unit.get('method')}({','.join(converted)}){descriptor_to_name(ret)}"


def _java_to_descriptor(text: str) -> str:
    text = text.strip()
    if text.endswith("[]"):
        return "[" + _java_to_descriptor(text[:-2])
    return {
        "void": "V",
        "boolean": "Z",
        "byte": "B",
        "short": "S",
        "char": "C",
        "int": "I",
        "long": "J",
        "float": "F",
        "double": "D",
    }.get(text, "L" + text.replace(".", "/") + ";")


def checksum_of(patch: dict) -> str:
    core = {key: patch.get(key) for key in CHECKSUM_FIELDS}
    blob = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def normalize_patch(raw: Any, source: Optional[str] = None) -> dict:
    if not isinstance(raw, dict):
        raise PatchError("patch entry must be a JSON object")
    units_raw = raw.get("units")
    if not isinstance(units_raw, list):
        raise PatchError("patch entry has no units array")
    patch_id = raw.get("id") or raw.get("sourceId")
    if not isinstance(patch_id, str) or not patch_id.strip():
        raise PatchError("patch entry has no id")
    name = raw.get("name") or patch_id
    package = raw.get("package") or "com.whatsapp"
    units: list[dict] = []
    for index, unit in enumerate(units_raw):
        if not isinstance(unit, dict):
            raise PatchError(f"unit {index} is not an object")
        missing = [key for key in ("class", "method") if not unit.get(key)]
        if missing:
            raise PatchError(f"unit {index} missing {', '.join(missing)}")
        params = unit.get("params") or []
        if not isinstance(params, list):
            raise PatchError(f"unit {index} params must be a list")
        normalized = dict(unit)
        normalized["params"] = [str(item) for item in params]
        normalized["return"] = str(unit.get("return") or "V")
        normalized.setdefault("enabled", True)
        normalized.setdefault("name", "")
        units.append(normalized)
    build_match = BUILD_IN_NAME.search(str(name))
    patch = {
        "id": patch_id.strip(),
        "name": str(name),
        "package": str(package),
        "enabled": bool(raw.get("enabled", True)),
        "color": raw.get("color", 0),
        "author": str(raw.get("author") or ""),
        "description": str(raw.get("description") or ""),
        "cloud_id": str(raw.get("cloudId") or ""),
        "source_id": str(raw.get("sourceId") or patch_id.strip()),
        "needs_restart": bool(raw.get("needsRestart", False)),
        "source_stamp": raw.get("sourceStamp"),
        "build": raw.get("build") or (build_match.group(1) if build_match else None),
        "units": units,
    }
    patch["checksum"] = checksum_of(patch)
    patch["source"] = source
    patch["imported_at"] = time.time()
    return patch


def enabled_units(patch: dict) -> list[dict]:
    if not patch.get("enabled", True):
        return []
    return [unit for unit in patch.get("units", []) if unit.get("enabled", True)]


def validate_patch(patch: dict, index: DexIndex) -> dict:
    """Resolve every unit of a patch against the active DEX index."""
    results: list[dict] = []
    ok_count = 0
    for index_no, unit in enumerate(patch.get("units", [])):
        class_name = str(unit.get("class"))
        method_name = str(unit.get("method"))
        expected = unit_signature(unit)
        entry: dict[str, Any] = {
            "index": index_no,
            "name": unit.get("name") or "",
            "class": class_name,
            "method": method_name,
            "signature": expected,
            "enabled": bool(unit.get("enabled", True)),
            "status": "ok",
        }
        try:
            detail = index.inspect(class_name)
            candidates = [m for m in detail.get("methods", []) if m.get("name") == method_name]
            if not candidates:
                entry["status"] = "missing_method"
                entry["detail"] = f"method {method_name} not in {class_name}"
            else:
                matched = [m for m in candidates if m.get("signature") == expected]
                if not matched:
                    entry["status"] = "signature_mismatch"
                    entry["detail"] = "available: " + " | ".join(m.get("signature", "") for m in candidates)
                else:
                    found = matched[0]
                    want_static = bool(unit.get("static"))
                    if bool(found.get("static")) != want_static:
                        entry["status"] = "static_mismatch"
                        entry["detail"] = f"dex static={bool(found.get('static'))} patch static={want_static}"
                    else:
                        entry["status"] = "ok"
                        entry["class_dex"] = detail.get("dex")
                        ok_count += 1
        except (KeyError, NotFound):
            entry["status"] = "missing_class"
            entry["detail"] = f"class not in DEX index: {class_name}"
        except Exception as exc:
            entry["status"] = "error"
            entry["detail"] = str(exc)
        results.append(entry)
    total = len(results)
    active_total = sum(1 for item in results if item["enabled"])
    unresolved = total - ok_count
    return {
        "patch_id": patch.get("id"),
        "total": total,
        "ok": ok_count,
        "resolvable": ok_count == active_total,
        "unresolved": unresolved,
        "disabled": total - active_total,
        "units": results,
        "provenance": index.provenance(),
    }


def _unit_key(unit: dict) -> tuple:
    return (unit.get("class"), unit.get("method"), unit_signature(unit))


def diff_patches(left: dict, right: dict) -> dict:
    left_map = {_unit_key(unit): unit for unit in left.get("units", [])}
    right_map = {_unit_key(unit): unit for unit in right.get("units", [])}
    added = [right_map[key] for key in right_map.keys() - left_map.keys()]
    removed = [left_map[key] for key in left_map.keys() - right_map.keys()]
    changed: list[dict] = []
    for key in left_map.keys() & right_map.keys():
        a, b = left_map[key], right_map[key]
        if a != b:
            fields = sorted(name for name in set(a) | set(b) if a.get(name) != b.get(name))
            changed.append({"key": list(key), "fields": fields, "left": a, "right": b})
    return {
        "left": {"id": left.get("id"), "name": left.get("name"), "checksum": left.get("checksum")},
        "right": {"id": right.get("id"), "name": right.get("name"), "checksum": right.get("checksum")},
        "added": added,
        "removed": removed,
        "changed": changed,
        "summary": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


class PatchStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.RLock()

    def _read(self) -> list[dict]:
        if not self.path.is_file():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PatchError(f"cannot read patch store {self.path}: {exc}") from exc
        if isinstance(data, dict):
            data = data.get("patches") or []
        if not isinstance(data, list):
            raise PatchError("patch store must contain a JSON array")
        return [item for item in data if isinstance(item, dict)]

    def _write(self, patches: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(patches, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp.replace(self.path)

    def _describe(self, patch: dict) -> dict:
        units = patch.get("units") or []
        return {
            "id": patch.get("id"),
            "name": patch.get("name"),
            "package": patch.get("package"),
            "enabled": bool(patch.get("enabled", True)),
            "author": patch.get("author"),
            "build": patch.get("build"),
            "needs_restart": bool(patch.get("needs_restart", False)),
            "source": patch.get("source"),
            "imported_at": patch.get("imported_at"),
            "checksum": patch.get("checksum"),
            "checksum_ok": checksum_of(patch) == patch.get("checksum"),
            "unit_count": len(units),
            "enabled_units": len(enabled_units(patch)),
            "description": patch.get("description"),
        }

    def list(self) -> list[dict]:
        with self._lock:
            patches = self._read()
        return [self._describe(patch) for patch in sorted(patches, key=lambda p: (str(p.get("name") or "").lower(), str(p.get("id"))))]

    def get(self, patch_id: str) -> dict:
        with self._lock:
            for patch in self._read():
                if patch.get("id") == patch_id:
                    return patch
        matches = [item for item in self._read() if str(item.get("id", "")).startswith(patch_id)]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise PatchError(f"patch id prefix is ambiguous: {patch_id}")
        raise PatchError(f"unknown patch: {patch_id}")

    def show(self, patch_id: str) -> dict:
        patch = self.get(patch_id)
        return {**self._describe(patch), "units": patch.get("units", [])}

    def import_path(self, source: str | Path, replace: bool = False) -> dict:
        path = Path(source).expanduser().resolve()
        if not path.is_file():
            raise PatchError(f"patch file not found: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PatchError(f"cannot parse patch file: {exc}") from exc
        items = data if isinstance(data, list) else [data]
        incoming = [normalize_patch(item, source=str(path)) for item in items]
        with self._lock:
            existing = self._read()
            by_id = {patch.get("id"): index for index, patch in enumerate(existing)}
            imported: list[str] = []
            updated: list[str] = []
            for patch in incoming:
                if patch["id"] in by_id:
                    if replace:
                        existing[by_id[patch["id"]]] = patch
                        updated.append(patch["id"])
                    continue
                by_id[patch["id"]] = len(existing)
                existing.append(patch)
                imported.append(patch["id"])
            self._write(existing)
        return {
            "source": str(path),
            "imported": imported,
            "updated": updated,
            "skipped": [p["id"] for p in incoming if p["id"] not in imported and p["id"] not in updated],
            "patches": [
                self._describe(patch)
                for patch in existing
                if patch.get("id") in {item["id"] for item in incoming}
            ],
        }

    def set_enabled(self, patch_id: str, enabled: bool) -> dict:
        with self._lock:
            patches = self._read()
            for patch in patches:
                if patch.get("id") == patch_id:
                    patch["enabled"] = bool(enabled)
                    # The checksum covers enabled flags; refresh it after an explicit toggle.
                    patch["checksum"] = checksum_of(patch)
                    self._write(patches)
                    return self._describe(patch)
        raise PatchError(f"unknown patch: {patch_id}")

    def set_unit_enabled(self, patch_id: str, index: int, enabled: bool) -> dict:
        with self._lock:
            patches = self._read()
            for patch in patches:
                if patch.get("id") == patch_id:
                    units = patch.get("units") or []
                    try:
                        unit_index = int(index)
                    except (TypeError, ValueError) as exc:
                        raise PatchError("unit index must be an integer") from exc
                    if unit_index < 0 or unit_index >= len(units):
                        raise PatchError(f"unit index out of range: {unit_index}")
                    units[unit_index]["enabled"] = bool(enabled)
                    patch["units"] = units
                    patch["checksum"] = checksum_of(patch)
                    self._write(patches)
                    return self._describe(patch)
        raise PatchError(f"unknown patch: {patch_id}")

    def remove(self, patch_id: str) -> dict:
        with self._lock:
            patches = self._read()
            kept = [patch for patch in patches if patch.get("id") != patch_id]
            if len(kept) == len(patches):
                raise PatchError(f"unknown patch: {patch_id}")
            self._write(kept)
        return {"removed": True, "id": patch_id}

    def export_patch(self, patch_id: str, output: str | Path) -> dict:
        patch = self.get(patch_id)
        destination = Path(output).expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "id": patch.get("id"),
            "name": patch.get("name"),
            "package": patch.get("package"),
            "enabled": bool(patch.get("enabled", True)),
            "color": patch.get("color", 0),
            "description": patch.get("description", ""),
            "author": patch.get("author", ""),
            "cloudId": patch.get("cloud_id", ""),
            "sourceId": patch.get("source_id") or patch.get("id"),
            "sourceStamp": patch.get("source_stamp"),
            "needsRestart": bool(patch.get("needs_restart", False)),
            "units": patch.get("units") or [],
        }
        destination.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return {"path": str(destination), "id": patch.get("id"), "checksum": patch.get("checksum")}
