"""Background server state and CLI client helpers.

``irisw serve --daemon`` runs the HTTP API in a detached child process and
writes ``$IRISW_HOME/serve.json`` (0600) with the pid, loopback address and API
token. CLI commands probe that file, reuse the live server when it answers,
and leave the state file alone when the pid is gone.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Optional

from .config import DEFAULT_HOST, DEFAULT_PORT, VERSION, Paths

TOKEN_ENV = "IRISW_TOKEN"
TOKEN_HEADER = "X-IRISW-Token"


class DaemonError(RuntimeError):
    def __init__(self, message: str, code: str = "daemon_error"):
        super().__init__(message)
        self.code = code


def read_state_file(path: str | Path) -> Optional[dict]:
    state_path = Path(path)
    if not state_path.is_file():
        return None
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def write_state_file(path: str | Path, state: dict) -> None:
    state_path = Path(path)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_name(f".{state_path.name}.{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(state, indent=2, sort_keys=True) + "\n")
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.replace(tmp, state_path)
    try:
        os.chmod(state_path, 0o600)
    except OSError:
        pass


def clear_state_file(path: str | Path, pid: Optional[int] = None) -> None:
    state_path = Path(path)
    if pid is not None:
        current = read_state_file(state_path)
        if current is not None and current.get("pid") not in (None, pid):
            return
    try:
        state_path.unlink()
    except OSError:
        pass


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        if ")" in stat_text:
            state = stat_text.rsplit(")", 1)[1].split()[0]
            if state in ("Z", "X"):
                return False
    except (OSError, IndexError):
        pass
    return True


def request(
    state: dict,
    method: str,
    path: str,
    params: Optional[dict] = None,
    timeout: float = 30.0,
) -> Any:
    url = str(state.get("url") or "").rstrip("/") + path
    token = str(state.get("token") or "")
    headers = {TOKEN_HEADER: token}
    data: Optional[bytes] = None
    params = {key: value for key, value in (params or {}).items() if value is not None}
    if method.upper() == "GET":
        if params:
            url += "?" + urllib.parse.urlencode(params)
    else:
        data = json.dumps(params).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            payload = json.loads(exc.read().decode("utf-8"))
        except (ValueError, OSError):
            raise DaemonError(f"daemon returned HTTP {exc.code}", "http_error") from exc
        error = payload.get("error") if isinstance(payload, dict) else None
        if isinstance(error, dict):
            raise DaemonError(str(error.get("message") or f"HTTP {exc.code}"), str(error.get("code") or "daemon_error"))
        raise DaemonError(f"daemon returned HTTP {exc.code}", "http_error") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise DaemonError(f"cannot reach daemon: {exc}", "daemon_unreachable") from exc
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        error = payload.get("error") if isinstance(payload, dict) else {}
        raise DaemonError(str((error or {}).get("message") or "daemon request failed"), str((error or {}).get("code") or "daemon_error"))
    return payload.get("data")


def live_state(paths: Paths, probe: bool = True) -> Optional[dict]:
    """Return the recorded state only when its process is alive and answers."""
    state = read_state_file(paths.serve_state)
    if not state:
        return None
    try:
        pid = int(state.get("pid"))
    except (TypeError, ValueError):
        return None
    if not _pid_alive(pid):
        return None
    if probe:
        try:
            request(state, "GET", "/api/health", timeout=2.0)
        except DaemonError:
            return None
    return state


def _base_argv(args: Any) -> list[str]:
    argv = [sys.executable, "-m", "irisw"]
    if getattr(args, "home", None):
        argv += ["--home", str(Path(args.home).expanduser().resolve())]
    if getattr(args, "package", None):
        argv += ["--package", str(args.package)]
    if getattr(args, "user", None) is not None:
        argv += ["--user", str(args.user)]
    if getattr(args, "media_root", None):
        argv += ["--media-root", str(args.media_root)]
    if getattr(args, "apk", None):
        argv += ["--apk", str(Path(args.apk).expanduser().resolve())]
    if getattr(args, "prefs", None):
        argv += ["--prefs", str(Path(args.prefs).expanduser().resolve())]
    return argv


def spawn_daemon(
    paths: Paths,
    args: Any,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    token: Optional[str] = None,
    wait: float = 10.0,
) -> dict:
    """Start a detached ``serve`` child and wait for its state file to answer."""
    existing = live_state(paths)
    if existing:
        return existing
    fixed_token = token or os.environ.get(TOKEN_ENV) or None
    if not fixed_token:
        import secrets

        fixed_token = secrets.token_urlsafe(32)
    argv = _base_argv(args) + [
        "serve",
        "--host", str(host),
        "--port", str(port),
        "--token", fixed_token,
        "--daemon-child",
        "--quiet",
    ]
    paths.ensure()
    log_path = paths.serve_log
    log_path.parent.mkdir(parents=True, exist_ok=True)
    child_env = dict(os.environ)
    package_root = str(Path(__file__).resolve().parent.parent)
    existing_pythonpath = child_env.get("PYTHONPATH")
    child_env["PYTHONPATH"] = package_root + (os.pathsep + existing_pythonpath if existing_pythonpath else "")
    with log_path.open("ab") as log_handle:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            env=child_env,
            start_new_session=True,
            close_fds=True,
        )
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        state = read_state_file(paths.serve_state)
        if state and state.get("pid") == proc.pid:
            try:
                request(state, "GET", "/api/health", timeout=2.0)
            except DaemonError:
                pass
            else:
                return state
        code = proc.poll()
        if code is not None:
            break
        time.sleep(0.05)
    tail = ""
    try:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-800:].strip()
    except OSError:
        tail = ""
    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
    clear_state_file(paths.serve_state, proc.pid)
    detail = f": {tail}" if tail else ""
    raise DaemonError(f"daemon did not start within {wait:g}s{detail}", "daemon_start_failed")


def stop_daemon(paths: Paths, wait: float = 5.0) -> dict:
    state = read_state_file(paths.serve_state)
    if not state:
        return {"stopped": False, "reason": "no daemon state file"}
    try:
        pid = int(state.get("pid"))
    except (TypeError, ValueError):
        clear_state_file(paths.serve_state)
        return {"stopped": False, "reason": "invalid daemon state file"}
    if not _pid_alive(pid):
        clear_state_file(paths.serve_state, pid)
        return {"stopped": False, "pid": pid, "reason": "process not running"}
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        raise DaemonError(f"cannot stop pid {pid}: {exc}", "stop_failed") from exc
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            clear_state_file(paths.serve_state, pid)
            return {"stopped": True, "pid": pid}
        time.sleep(0.05)
    raise DaemonError(f"daemon pid {pid} did not stop within {wait:g}s", "stop_timeout")


def status_payload(paths: Paths, include_token: bool = False) -> dict:
    state = live_state(paths)
    if not state:
        stale = read_state_file(paths.serve_state)
        result: dict[str, Any] = {
            "running": False,
            "state_file": str(paths.serve_state),
            "token": None,
        }
        if stale and not _pid_alive(int(stale.get("pid") or 0)):
            result["stale_pid"] = stale.get("pid")
        return result
    result = {
        "running": True,
        "state_file": str(paths.serve_state),
        "pid": state.get("pid"),
        "host": state.get("host"),
        "port": state.get("port"),
        "url": state.get("url"),
        "started_at": state.get("started_at"),
        "version": state.get("version") or VERSION,
        "target": state.get("target"),
        "token": state.get("token") if include_token else None,
    }
    try:
        runtime = request(state, "GET", "/api/runtime/status", timeout=5.0)
    except DaemonError as exc:
        runtime = {"error": str(exc)}
    result["runtime"] = runtime
    return result
