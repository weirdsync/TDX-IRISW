"""Knowledge base and version compatibility mapping."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Optional

from .config import knowledge_path


class KnowledgeBase:
    def __init__(self, path: Optional[str | Path] = None):
        self.path = Path(path) if path else knowledge_path()
        self._data = json.loads(self.path.read_text(encoding="utf-8"))

    def raw(self) -> dict:
        return self._data

    @property
    def anchors(self) -> list[dict]:
        return list(self._data.get("anchors", []))

    @property
    def limits(self) -> list[dict]:
        return list(self._data.get("limits", []))

    def evaluate(
        self,
        package_info: Optional[dict] = None,
        class_lookup: Optional[Callable[[str], dict]] = None,
        table_lookup: Optional[Callable[[str, str], Optional[bool]]] = None,
        pref_lookup: Optional[Callable[[str, str], Optional[bool]]] = None,
    ) -> dict[str, Any]:
        anchors = []
        counts = {"present": 0, "absent": 0, "unknown": 0}
        for anchor in self.anchors:
            presence: dict[str, Any] = {"present": None, "state": "unknown", "sources": {}}
            kind = anchor.get("type")
            target = anchor.get("target", "")
            if kind == "class":
                if class_lookup is not None:
                    try:
                        result = class_lookup(target) or {}
                    except Exception as exc:  # probe failures are reported, not raised
                        result = {"error": str(exc)}
                    presence["sources"] = result
                    values = [v for k, v in result.items() if k in ("live", "dex") and isinstance(v, bool)]
                    if any(values):
                        presence["present"], presence["state"] = True, "present"
                    elif values:
                        presence["present"], presence["state"] = False, "absent"
            elif kind == "table":
                if table_lookup is not None and ":" in target:
                    db_name, table = target.split(":", 1)
                    try:
                        value = table_lookup(db_name, table)
                    except Exception as exc:
                        value = None
                        presence["sources"] = {"error": str(exc)}
                    if value is not None:
                        presence["sources"] = {"snapshot": bool(value)}
                        presence["present"] = bool(value)
                        presence["state"] = "present" if value else "absent"
            elif kind == "pref":
                if pref_lookup is not None and ":" in target:
                    file_name, key = target.split(":", 1)
                    try:
                        value = pref_lookup(file_name, key)
                    except Exception as exc:
                        value = None
                        presence["sources"] = {"error": str(exc)}
                    if value is not None:
                        presence["sources"] = {"prefs": bool(value)}
                        presence["present"] = bool(value)
                        presence["state"] = "present" if value else "absent"
            counts[presence["state"]] += 1
            anchors.append({**anchor, "presence": presence})

        version = None
        if package_info:
            version = package_info.get("version_name")
        reference = self._data.get("reference_build", {})
        return {
            "schema": self._data.get("schema", 1),
            "updated": self._data.get("updated"),
            "reference_build": reference,
            "observed_version": version,
            "version_matches_reference": None if version is None else version == reference.get("version_name"),
            "summary": counts,
            "anchors": anchors,
            "limits": self.limits,
        }
