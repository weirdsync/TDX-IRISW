"""JSON step-script engine.

Scripts are plain JSON documents::

    {
      "name": "runtime-selftest",
      "description": "...",
      "steps": [
        {"op": "runtime.call", "method": "runtime.info", "as": "info"},
        {"op": "hook.add", "className": "android.os.Bundle", "methodName": "putString",
         "mode": "observe", "as": "hook"},
        {"op": "runtime.call", "method": "selftest.bundle", "as": "selftest"},
        {"op": "assert", "equals": ["{{selftest.readBack}}", "{{selftest.stored}}"]}
      ]
    }

Operations are provided by the service (``runtime.call``, ``hook.add``,
``hook.remove``, ``db.query``, ...). The engine itself owns ``sleep``, ``set``,
``assert`` and final cleanup of hooks created by the run unless the script sets
``"keepHooks": true``.
"""

from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

SCRIPT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
TEMPLATE = re.compile(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}")
FULL_TEMPLATE = re.compile(r"^\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}$")
MAX_STEPS = 100
MAX_SLEEP_SECONDS = 15.0
MAX_WAIT_SECONDS = 60.0
MISSING = object()


class ScriptError(RuntimeError):
    pass


def _lookup_path(variables: dict, path: str) -> Any:
    current: Any = variables
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return MISSING
            current = current[part]
        elif isinstance(current, (list, tuple)):
            if not part.isdigit() or int(part) >= len(current):
                return MISSING
            current = current[int(part)]
        else:
            return MISSING
    return current


def resolve_templates(value: Any, variables: dict, strict: bool = True) -> Any:
    if isinstance(value, str):
        match = FULL_TEMPLATE.match(value)
        if match:
            found = _lookup_path(variables, match.group(1))
            if found is MISSING:
                if strict:
                    raise ScriptError(f"unknown template variable: {match.group(1)}")
                return value
            return found

        def replace(match: re.Match) -> str:
            found = _lookup_path(variables, match.group(1))
            if found is MISSING:
                if strict:
                    raise ScriptError(f"unknown template variable: {match.group(1)}")
                return match.group(0)
            if isinstance(found, (dict, list)):
                return json.dumps(found, ensure_ascii=False, default=str)
            if found is None:
                return "null"
            return str(found)

        return TEMPLATE.sub(replace, value)
    if isinstance(value, list):
        return [resolve_templates(item, variables, strict) for item in value]
    if isinstance(value, dict):
        return {str(key): resolve_templates(item, variables, strict) for key, item in value.items()}
    return value


class ScriptEngine:
    def __init__(
        self,
        providers: dict[str, Callable[[dict], Any]],
        builtin_dir: Optional[str | Path] = None,
        user_dir: Optional[str | Path] = None,
        events: Any = None,
    ):
        self.providers = dict(providers)
        self.builtin_dir = Path(builtin_dir) if builtin_dir else None
        self.user_dir = Path(user_dir) if user_dir else None
        self.events = events
        self._lock = threading.RLock()

    # -- storage -----------------------------------------------------------

    def _dirs(self) -> list[tuple[str, Path]]:
        dirs: list[tuple[str, Path]] = []
        if self.builtin_dir is not None:
            dirs.append(("builtin", self.builtin_dir))
        if self.user_dir is not None:
            dirs.append(("user", self.user_dir))
        return dirs

    def _read_script(self, path: Path) -> dict:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ScriptError(f"cannot read script {path.name}: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
            raise ScriptError(f"script {path.name} must be a JSON object with a steps array")
        return data

    def list(self) -> list[dict]:
        items: dict[str, dict] = {}
        for source, directory in self._dirs():
            if not directory.is_dir():
                continue
            for path in sorted(directory.glob("*.json")):
                script_id = path.stem
                if not SCRIPT_NAME.match(script_id):
                    continue
                try:
                    data = self._read_script(path)
                    error = None
                except ScriptError as exc:
                    data, error = {}, str(exc)
                items[script_id] = {
                    "id": script_id,
                    "name": data.get("name") or script_id,
                    "description": data.get("description") or "",
                    "tags": data.get("tags") or [],
                    "step_count": len(data.get("steps") or []),
                    "source": source if script_id not in items or source == "user" else items[script_id]["source"],
                    "file": path.name,
                    "error": error,
                }
        return sorted(items.values(), key=lambda item: (item["source"] != "builtin", item["id"]))

    def get(self, script_id: str) -> dict:
        if not isinstance(script_id, str) or not SCRIPT_NAME.match(script_id):
            raise ScriptError(f"invalid script id: {script_id!r}")
        for source, directory in reversed(self._dirs()):
            path = directory / f"{script_id}.json"
            if directory.is_dir() and path.is_file():
                data = self._read_script(path)
                data.setdefault("name", script_id)
                data["id"] = script_id
                data["source"] = source
                data["path"] = str(path)
                return data
        raise ScriptError(f"script not found: {script_id}")

    def save(self, script_id: str, script: dict) -> dict:
        if self.user_dir is None:
            raise ScriptError("no user scripts directory configured")
        if not isinstance(script_id, str) or not SCRIPT_NAME.match(script_id):
            raise ScriptError("script id must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
        if not isinstance(script, dict) or not isinstance(script.get("steps"), list):
            raise ScriptError("script must be a JSON object with a steps array")
        if len(script["steps"]) == 0:
            raise ScriptError("script has no steps")
        if len(script["steps"]) > MAX_STEPS:
            raise ScriptError(f"script has more than {MAX_STEPS} steps")
        for index, step in enumerate(script["steps"]):
            if not isinstance(step, dict) or not isinstance(step.get("op"), str):
                raise ScriptError(f"step {index} must be an object with an op string")
        payload = {key: value for key, value in script.items() if key not in ("source", "path", "id")}
        payload.setdefault("name", script_id)
        self.user_dir.mkdir(parents=True, exist_ok=True)
        path = self.user_dir / f"{script_id}.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp.replace(path)
        return self.get(script_id)

    def delete(self, script_id: str) -> dict:
        if self.user_dir is None or not SCRIPT_NAME.match(script_id or ""):
            raise ScriptError("invalid script id")
        path = self.user_dir / f"{script_id}.json"
        if not path.is_file():
            raise ScriptError(f"user script not found: {script_id} (built-in scripts cannot be deleted)")
        path.unlink()
        return {"deleted": True, "id": script_id}

    # -- execution ---------------------------------------------------------

    def run(self, script: dict | str, max_steps: int = MAX_STEPS) -> dict:
        if isinstance(script, str):
            script = self.get(script)
        if not isinstance(script, dict) or not isinstance(script.get("steps"), list):
            raise ScriptError("script must be a JSON object with a steps array")
        steps = script["steps"]
        if len(steps) > MAX_STEPS:
            raise ScriptError(f"script has more than {MAX_STEPS} steps")
        name = script.get("name") or script.get("id") or "inline"
        variables: dict[str, Any] = {}
        report: dict[str, Any] = {}
        records: list[dict] = []
        created_hooks: list[Any] = []
        created_all: list[Any] = []
        removed_hooks: list[Any] = []
        started = time.time()
        ok = True
        failure: Optional[str] = None
        with self._lock:
            for index, raw_step in enumerate(steps):
                if not isinstance(raw_step, dict) or not isinstance(raw_step.get("op"), str):
                    ok, failure = False, f"step {index} has no op"
                    records.append({"index": index, "op": None, "ok": False, "error": failure})
                    break
                op = raw_step["op"]
                step_started = time.time()
                step_record: dict[str, Any] = {
                    "index": index,
                    "op": op,
                    "title": raw_step.get("title"),
                    "ok": False,
                }
                try:
                    params = {k: v for k, v in raw_step.items() if k not in ("op", "as", "title", "continueOnError")}
                    # wait_for predicates reference the polled value, which only exists at runtime.
                    resolved = params if op == "wait_for" else resolve_templates(params, variables)
                    result = self._execute_step(op, resolved, variables, report)
                    step_record["ok"] = True
                    if raw_step.get("as"):
                        variables[str(raw_step["as"])] = result
                        step_record["as"] = str(raw_step["as"])
                    if op == "hook.add" and isinstance(result, dict):
                        hook = result.get("hook") or {}
                        if hook.get("id") is not None:
                            created_hooks.append(hook["id"])
                            created_all.append(hook["id"])
                    if op == "hook.remove" and isinstance(result, dict) and result.get("removed"):
                        hook_id = result.get("id")
                        if hook_id in created_hooks:
                            created_hooks.remove(hook_id)
                            removed_hooks.append(hook_id)
                    step_record["result"] = result
                except Exception as exc:
                    message = str(exc)
                    expected = raw_step.get("expectError")
                    matched = expected is True or (
                        isinstance(expected, str) and expected.strip().lower() in message.lower()
                    )
                    if matched:
                        # A step that is expected to fail (crash-mode hooks, rejected SQL)
                        # succeeds when the raised message matches the expected text.
                        step_record["ok"] = True
                        step_record["expected_error"] = message
                        step_record["result"] = {"error": message, "expected": True}
                        if raw_step.get("as"):
                            variables[str(raw_step["as"])] = step_record["result"]
                            step_record["as"] = str(raw_step["as"])
                    else:
                        ok = False
                        failure = f"step {index} ({op}): {message}"
                        step_record["error"] = message
                        if expected:
                            step_record["error"] = f"{message} (expected error containing {expected!r})"
                step_record["duration_ms"] = round((time.time() - step_started) * 1000, 1)
                records.append(step_record)
                if not step_record["ok"] and not raw_step.get("continueOnError"):
                    break
            cleanup: list[dict] = []
            if created_hooks and not script.get("keepHooks"):
                remover = self.providers.get("hook.remove")
                for hook_id in list(created_hooks):
                    entry: dict[str, Any] = {"hook_id": hook_id, "removed": False}
                    if remover is not None:
                        try:
                            remover({"hookId": hook_id})
                            entry["removed"] = True
                            removed_hooks.append(hook_id)
                        except Exception as exc:
                            entry["error"] = str(exc)
                    else:
                        entry["error"] = "hook.remove provider is not available"
                    cleanup.append(entry)
            finished = time.time()
            result_doc = {
                "script": name,
                "ok": ok,
                "error": failure,
                "started_at": started,
                "finished_at": finished,
                "duration_ms": round((finished - started) * 1000, 1),
                "steps": records,
                "vars": variables,
                "report": report,
                "hooks_created": list(created_all),
                "hooks_removed": list(removed_hooks),
                "cleanup": cleanup,
            }
        if self.events is not None:
            try:
                if ok:
                    self.events.add("script.run", f"script {name} finished", {"script": name, "ms": result_doc["duration_ms"]})
                else:
                    self.events.error("script.failed", f"script {name}: {failure}", {"script": name})
            except Exception:
                pass
        return result_doc

    def _execute_step(self, op: str, params: dict, variables: dict, report: dict) -> Any:
        if op == "sleep":
            seconds = max(0.0, min(MAX_SLEEP_SECONDS, float(params.get("seconds", 0))))
            time.sleep(seconds)
            return {"slept": seconds}
        if op == "wait_for":
            return self._wait_for(params, variables)
        if op == "set":
            return params.get("value")
        if op == "report":
            key = params.get("key")
            if not isinstance(key, str) or not key:
                raise ScriptError("report step needs a key")
            report[key] = params.get("value")
            return {"key": key}
        if op == "assert":
            self._assert(params, variables)
            return {"passed": True}
        if op.startswith("_") or op in ("__proto__", "constructor"):
            raise ScriptError(f"unknown op: {op}")
        provider = self.providers.get(op)
        if provider is None:
            raise ScriptError(f"unknown op: {op}")
        return provider(params)

    def _wait_for(self, params: dict, variables: dict) -> dict:
        timeout = max(0.0, min(MAX_WAIT_SECONDS, float(resolve_templates(params.get("timeout", 5), variables))))
        interval = max(0.02, min(5.0, float(resolve_templates(params.get("interval", 0.2), variables))))
        predicate = params.get("until") if isinstance(params.get("until"), dict) else {
            key: params[key] for key in ("equals", "notNull", "truthy", "contains", "atLeast") if key in params
        }
        if not predicate:
            raise ScriptError("wait_for needs an until predicate (equals, notNull, truthy, contains, atLeast)")
        poll = params.get("poll")
        if poll is not None:
            if not isinstance(poll, dict) or not isinstance(poll.get("op"), str):
                raise ScriptError("wait_for.poll must be an object with an op")
            provider = self.providers.get(poll["op"])
            if provider is None:
                raise ScriptError(f"unknown op: {poll['op']}")
        started = time.monotonic()
        deadline = started + timeout
        attempts = 0
        last_value: Any = None
        last_error = "predicate never evaluated"
        while True:
            attempts += 1
            try:
                if poll is not None:
                    poll_params = resolve_templates({k: v for k, v in poll.items() if k != "op"}, variables)
                    last_value = provider(poll_params)
                else:
                    last_value = resolve_templates(params.get("value"), variables)
                scope = {"value": last_value, **variables}
                check = resolve_templates(predicate, scope)
                self._assert(check, scope)
                return {
                    "matched": True,
                    "attempts": attempts,
                    "seconds": round(time.monotonic() - started, 3),
                    "value": last_value,
                }
            except ScriptError as exc:
                last_error = str(exc)
            except Exception as exc:
                last_error = str(exc)
            if time.monotonic() >= deadline:
                raise ScriptError(f"wait_for timed out after {timeout:g}s ({attempts} attempts): {last_error}")
            time.sleep(min(interval, max(0.0, deadline - time.monotonic())))

    def _assert(self, params: dict, variables: dict) -> None:
        if "equals" in params:
            pair = params["equals"]
            if not isinstance(pair, list) or len(pair) != 2:
                raise ScriptError("assert.equals needs [left, right]")
            if pair[0] != pair[1]:
                raise ScriptError(f"assert equals failed: {pair[0]!r} != {pair[1]!r}")
        if "notNull" in params and params["notNull"] is None:
            raise ScriptError("assert notNull failed")
        if "truthy" in params and not params["truthy"]:
            raise ScriptError(f"assert truthy failed: {params['truthy']!r}")
        if "contains" in params:
            spec = params["contains"]
            if not isinstance(spec, dict) or "value" not in spec or "item" not in spec:
                raise ScriptError("assert.contains needs {value, item}")
            value, item = spec["value"], spec["item"]
            try:
                found = item in value
            except TypeError:
                found = False
            if not found:
                raise ScriptError(f"assert contains failed: {item!r} not found")
            if "count" in spec and len(value) != int(spec["count"]):
                raise ScriptError(f"assert contains count failed: {len(value)} != {spec['count']}")
        if "atLeast" in params:
            spec = params["atLeast"]
            if not isinstance(spec, dict) or "value" not in spec or "min" not in spec:
                raise ScriptError("assert.atLeast needs {value, min}")
            value = spec["value"]
            if value is None or len(value) < int(spec["min"]):
                raise ScriptError(f"assert atLeast failed: {len(value) if value is not None else 0} < {spec['min']}")
