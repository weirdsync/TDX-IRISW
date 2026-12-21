"""Host side of the runtime instrumentation engine.

One session is one `frida-inject` process attached to one target pid. The
agent connects back to a loopback listener owned by this process, sends a
token-bound hello line and then speaks newline-delimited JSON: requests from
the host (`{"id", "method", "params"}`), responses (`{"id", "ok", ...}`) and
unsolicited events (`{"event", "data"}`).
"""

from __future__ import annotations

import json
import secrets
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Optional

from .config import (
    ATTACH_TIMEOUT,
    DEFAULT_HOST,
    REMOTE_DIR,
    REMOTE_INJECTOR,
    agent_bundle_path,
)
from .root import RootAccess, quote


class RuntimeFailure(RuntimeError):
    pass


class AttachError(RuntimeFailure):
    pass


class RpcError(RuntimeFailure):
    def __init__(self, message: str, remote_stack: Optional[str] = None):
        super().__init__(message)
        self.remote_stack = remote_stack
        self.message = message


class RpcTimeout(RpcError):
    pass


class NotAttached(RuntimeFailure):
    pass


def encode_line(payload: dict) -> bytes:
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"


def build_agent_script(
    bundle_source: str,
    host: str,
    port: int,
    token: str,
    experimental_object_fields: bool = False,
    identity: Optional[dict] = None,
) -> str:
    cfg = {
        "host": host,
        "port": int(port),
        "token": token,
        "experimentalObjectFields": bool(experimental_object_fields),
        "identity": identity or {},
    }
    header = "var __IRISW_CFG__ = " + json.dumps(cfg, separators=(",", ":")) + ";\n"
    return header + bundle_source


def _read_line(sock: socket.socket, pending: bytearray, timeout: float) -> Optional[bytes]:
    deadline = time.monotonic() + timeout
    while True:
        index = pending.find(b"\n")
        if index != -1:
            line = bytes(pending[:index])
            del pending[: index + 1]
            return line
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("handshake timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(65536)
        if not chunk:
            return None
        pending.extend(chunk)


class RpcChannel:
    """Thread-safe JSON-line RPC over a connected socket."""

    def __init__(
        self,
        sock: socket.socket,
        token: str,
        on_event: Optional[Callable[[str, Any], None]] = None,
        on_close: Optional[Callable[[str], None]] = None,
        handshake_timeout: float = 10.0,
        perform_handshake: bool = True,
    ):
        self.sock = sock
        self.token = token
        self.on_event = on_event
        self.on_close = on_close
        self.hello: dict = {}
        self.last_error: Optional[str] = None
        self._buf = bytearray()
        self._pending: dict[int, list] = {}
        self._next_id = 0
        self._lock = threading.RLock()
        self._write_lock = threading.Lock()
        self._closed = False
        self._close_notified = False
        self._reader: Optional[threading.Thread] = None
        if perform_handshake:
            self._handshake(handshake_timeout)
        self._start_reader()

    def _handshake(self, timeout: float) -> None:
        line = _read_line(self.sock, self._buf, timeout)
        if line is None:
            raise AttachError("agent closed the connection before sending hello")
        try:
            message = json.loads(line.decode("utf-8", "replace"))
        except ValueError as exc:
            raise AttachError(f"agent sent invalid hello: {exc}") from exc
        hello = message.get("hello") if isinstance(message, dict) else None
        if not isinstance(hello, dict):
            raise AttachError("agent did not send a hello message")
        expected = str(self.token)
        got = str(hello.get("token", ""))
        if not secrets.compare_digest(expected, got):
            raise AttachError("agent hello token mismatch")
        self.hello = hello

    def _start_reader(self) -> None:
        self._reader = threading.Thread(target=self._read_loop, name="irisw-rpc-reader", daemon=True)
        self._reader.start()

    @property
    def closed(self) -> bool:
        return self._closed

    def _send(self, payload: dict) -> None:
        data = encode_line(payload)
        with self._write_lock:
            if self._closed:
                raise RpcError("runtime connection is closed")
            self.sock.sendall(data)

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 20.0) -> Any:
        event = threading.Event()
        holder: dict[str, Any] = {}
        with self._lock:
            if self._closed:
                raise RpcError(self.last_error or "runtime connection is closed")
            self._next_id += 1
            call_id = self._next_id
            self._pending[call_id] = [event, holder]
        try:
            self._send({"id": call_id, "method": method, "params": params or {}})
        except OSError as exc:
            with self._lock:
                self._pending.pop(call_id, None)
            raise RpcError(f"failed to send {method}: {exc}") from exc
        if not event.wait(timeout):
            with self._lock:
                self._pending.pop(call_id, None)
            raise RpcTimeout(f"agent call {method} timed out after {timeout:.1f}s")
        if "error" in holder:
            raise holder["error"]
        return holder.get("result")

    def _dispatch_line(self, line: bytes) -> None:
        text = line.decode("utf-8", "replace").strip()
        if not text:
            return
        try:
            message = json.loads(text)
        except ValueError:
            return
        if not isinstance(message, dict):
            return
        if "event" in message:
            if self.on_event:
                try:
                    self.on_event(str(message.get("event")), message.get("data"))
                except Exception:
                    pass
            return
        if "id" not in message:
            return
        call_id = message.get("id")
        with self._lock:
            entry = self._pending.pop(call_id, None)
        if entry is None:
            return
        event, holder = entry
        if message.get("ok"):
            holder["result"] = message.get("result")
        else:
            error = message.get("error") or {}
            if isinstance(error, str):
                error = {"message": error}
            holder["error"] = RpcError(str(error.get("message") or "agent error"), error.get("stack"))
        event.set()

    def _fail_pending(self, reason: str) -> None:
        with self._lock:
            pending = list(self._pending.values())
            self._pending.clear()
        for event, holder in pending:
            holder["error"] = RpcError(reason)
            event.set()

    def _read_loop(self) -> None:
        reason = "runtime connection closed"
        try:
            while True:
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                self._buf.extend(chunk)
                while True:
                    index = self._buf.find(b"\n")
                    if index == -1:
                        break
                    line = bytes(self._buf[:index])
                    del self._buf[: index + 1]
                    self._dispatch_line(line)
        except OSError as exc:
            reason = f"runtime connection lost: {exc}"
        self._mark_closed(reason)

    def _mark_closed(self, reason: str) -> None:
        notify = False
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self.last_error = reason
            if not self._close_notified:
                self._close_notified = True
                notify = True
        self._fail_pending(reason)
        if notify and self.on_close:
            try:
                self.on_close(reason)
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            already = self._closed
        if not already:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self._mark_closed("runtime connection closed by host")
        try:
            self.sock.close()
        except OSError:
            pass
        if self._reader and self._reader is not threading.current_thread():
            self._reader.join(timeout=1.5)


class RuntimeSession:
    """Attach, drive and detach a single target process."""

    def __init__(
        self,
        root: RootAccess,
        agent_path: Optional[str | Path] = None,
        events: Any = None,
        paths: Any = None,
        host: str = DEFAULT_HOST,
        timeout: float = ATTACH_TIMEOUT,
        remote_dir: str = REMOTE_DIR,
        injector_path: str = REMOTE_INJECTOR,
        spawner: Optional[Callable[[str, Optional[Path]], Any]] = None,
        listener_factory: Optional[Callable[[], socket.socket]] = None,
        experimental_object_fields: bool = False,
    ):
        self.root = root
        self.agent_path = Path(agent_path) if agent_path else agent_bundle_path()
        self.events = events
        self.paths = paths
        self.host = host
        self.timeout = timeout
        self.remote_dir = remote_dir
        self.injector_path = injector_path
        self.experimental_object_fields = bool(experimental_object_fields)
        self._spawner = spawner or self._default_spawner
        self._listener_factory = listener_factory
        self._lock = threading.RLock()
        self._channel: Optional[RpcChannel] = None
        self._pid: Optional[int] = None
        self._port: Optional[int] = None
        self._proc: Any = None
        self._log_path: Optional[Path] = None
        self._remote_script: Optional[str] = None
        self._started_at: Optional[float] = None
        self._hello: dict = {}
        self._last_error: Optional[str] = None
        self._stopping = False
        self._hook_events: deque[dict] = deque(maxlen=800)
        self._active_hooks: dict[Any, dict] = {}

    # -- internals ---------------------------------------------------------

    def _default_spawner(self, command: str, log_path: Optional[Path]) -> Any:
        return self.root.spawn(command, log_path=str(log_path) if log_path else None)

    def _make_listener(self) -> socket.socket:
        if self._listener_factory:
            listener = self._listener_factory()
        else:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, 0))
            listener.listen(1)
        return listener

    def _emit(self, kind: str, message: str, data: Optional[dict] = None, level: str = "info") -> None:
        if self.events is not None:
            try:
                if level == "error":
                    self.events.error(kind, message, data)
                else:
                    self.events.add(kind, message, data)
            except Exception:
                pass

    def _log_tail(self, limit: int = 800) -> str:
        path = self._log_path
        if not path:
            return ""
        try:
            raw = Path(path).read_bytes()
        except OSError:
            return ""
        return raw[-limit:].decode("utf-8", "replace").strip()

    def _on_event(self, name: str, data: Any) -> None:
        if name == "hook.hit" and isinstance(data, dict):
            self._hook_events.append(data)
        if name == "runtime.hook" and isinstance(data, dict):
            self._track_hook_event(data)
        if name in ("runtime.hook", "hook.hit") and isinstance(data, dict):
            self._emit(
                "runtime.hook_event" if name == "runtime.hook" else "hook.hit",
                f"{name}: {data.get('action') or data.get('signature') or 'event'}",
                data,
            )
        self._emit(f"agent.{name}", name, data if isinstance(data, dict) else {"value": data})

    def _track_hook_event(self, data: dict) -> None:
        action = data.get("action")
        hook_id = data.get("hookId")
        if action == "add" and hook_id is not None:
            self._active_hooks[hook_id] = {
                "id": hook_id,
                "className": data.get("className"),
                "methodName": data.get("methodName"),
                "signature": data.get("signature"),
                "mode": data.get("mode"),
            }
        elif action == "remove" and hook_id is not None:
            self._active_hooks.pop(hook_id, None)
        elif action == "clear":
            self._active_hooks.clear()
        elif action == "shutdown" and isinstance(data.get("activeHooks"), list):
            self._active_hooks = {
                hook["id"]: dict(hook)
                for hook in data["activeHooks"]
                if isinstance(hook, dict) and hook.get("id") is not None
            }

    def _on_close(self, reason: str) -> None:
        if not self._stopping:
            self._last_error = reason
            self._emit("runtime.disconnected", reason, {"pid": self._pid}, level="error")

    def _terminate_process(self) -> None:
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.05)
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        except Exception:
            pass

    def _kill_injectors(self, script_pattern: str) -> None:
        """Kill frida-inject children whose -s argument matches script_pattern.

        ``su -c`` forks a shell that runs frida-inject, so terminating the
        Popen handle alone can leave the injector alive and holding the target.
        """
        command = (
            "for p in /proc/[0-9]*; do "
            "e=$(readlink \"$p/exe\" 2>/dev/null); "
            "case \"$e\" in *frida-inject) "
            "if tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null | grep -qF "
            + quote(script_pattern)
            + "; then kill -9 \"${p##*/}\" 2>/dev/null; fi;; "
            "esac; done; true"
        )
        try:
            self.root.run(command)
        except Exception:
            pass

    def _cleanup_remote(self) -> None:
        remote_script = self._remote_script
        if remote_script:
            try:
                self._kill_injectors(remote_script)
            except Exception:
                pass
            try:
                self.root.run(f"rm -f {quote(remote_script)}")
            except Exception:
                pass
        self._remote_script = None

    # -- public API --------------------------------------------------------

    @property
    def pid(self) -> Optional[int]:
        return self._pid

    def is_attached(self) -> bool:
        channel = self._channel
        return channel is not None and not channel.closed

    def status(self) -> dict:
        channel = self._channel
        attached = channel is not None and not channel.closed
        proc_alive = None
        try:
            if self._proc is not None:
                proc_alive = self._proc.poll() is None
        except Exception:
            proc_alive = None
        hello = {key: value for key, value in self._hello.items() if key != "token"}
        return {
            "attached": attached,
            "pid": self._pid,
            "port": self._port,
            "host": self.host,
            "started_at": self._started_at,
            "uptime_seconds": None if not (attached and self._started_at) else round(time.time() - self._started_at, 1),
            "hello": hello,
            "injector_alive": proc_alive,
            "agent_bundle": str(self.agent_path),
            "agent_bundle_sha256": None if not self.agent_path.exists() else _sha256(self.agent_path),
            "remote_script": self._remote_script,
            "log_path": str(self._log_path) if self._log_path else None,
            "last_error": self._last_error,
            "hook_events_buffered": len(self._hook_events),
        }

    def attach(self, pid: int) -> dict:
        with self._lock:
            if self.is_attached():
                raise AttachError(f"already attached to pid {self._pid}")
            pid = int(pid)
            self._emit("runtime.attach_started", f"attaching to pid {pid}", {"pid": pid})
            if not self.agent_path.exists():
                raise AttachError(f"agent bundle not found: {self.agent_path} (run the agent build)")
            if not self.root.exists(self.injector_path):
                raise AttachError(
                    f"frida-inject not found at {self.injector_path}; run 'irisw setup' to stage it"
                )
            # Reap injectors left behind by a crashed or interrupted session so
            # they cannot hold the target or race the new attach.
            self._kill_injectors(self.remote_dir + "/agent-")

            source = self.agent_path.read_text(encoding="utf-8")
            token = secrets.token_hex(16)
            self._stopping = False
            self._last_error = None
            listener = self._make_listener()
            port = listener.getsockname()[1]
            remote_script = f"{self.remote_dir}/agent-{pid}-{port}.js"
            self._port = port
            self._remote_script = remote_script
            if self.paths is not None:
                log_path = Path(self.paths.logs) / f"injector-{pid}-{port}.log"
                log_path.parent.mkdir(parents=True, exist_ok=True)
            else:
                log_path = Path(f"/tmp/irisw-injector-{pid}-{port}.log")
            self._log_path = log_path
            proc = None
            try:
                self.root.ensure_remote_dir(self.remote_dir)
                self.root.stage_bytes(
                    remote_script,
                    build_agent_script(
                        source,
                        self.host,
                        port,
                        token,
                        experimental_object_fields=self.experimental_object_fields,
                    identity={"pid": pid},
                    ).encode("utf-8"),
                )
                command = (
                    f"cmd activity unfreeze --sticky {quote(str(pid))} >/dev/null 2>&1; "
                    f"{quote(self.injector_path)} -p {quote(str(pid))} -s {quote(remote_script)}"
                )
                proc = self._spawner(command, log_path)
                self._proc = proc
                conn = self._accept(listener, proc)
                listener.close()
                listener = None
                try:
                    channel = RpcChannel(
                        conn,
                        token,
                        on_event=self._on_event,
                        on_close=self._on_close,
                        handshake_timeout=min(10.0, self.timeout),
                    )
                except Exception:
                    try:
                        conn.close()
                    except OSError:
                        pass
                    raise
                self._channel = channel
                self._pid = pid
                self._hello = dict(channel.hello)
                self._started_at = time.time()
                self._emit(
                    "runtime.attached",
                    f"attached to pid {pid}",
                    {"pid": pid, "arch": channel.hello.get("arch"), "port": port, "agent_pid": channel.hello.get("pid")},
                )
                return self.status()
            except Exception as exc:
                if listener is not None:
                    try:
                        listener.close()
                    except OSError:
                        pass
                self._proc = proc
                self._terminate_process()
                self._proc = None
                self._channel = None
                self._pid = None
                self._started_at = None
                tail = self._log_tail()
                self._cleanup_remote()
                self._last_error = str(exc)
                message = str(exc)
                if tail:
                    message += f" | injector log: {tail[:500]}"
                self._emit("runtime.attach_failed", message, {"pid": pid}, level="error")
                raise AttachError(message) from exc

    def _accept(self, listener: socket.socket, proc: Any) -> socket.socket:
        deadline = time.monotonic() + float(self.timeout)
        last_poll = 0.0
        exited_at: Optional[float] = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AttachError(f"agent did not connect within {self.timeout:.0f}s")
            listener.settimeout(min(0.5, remaining))
            try:
                conn, _addr = listener.accept()
                return conn
            except socket.timeout:
                now = time.monotonic()
                if now - last_poll > 0.2:
                    last_poll = now
                    try:
                        if proc.poll() is not None:
                            if exited_at is None:
                                exited_at = now
                            elif now - exited_at > 0.4:
                                raise AttachError(f"frida-inject exited early with code {proc.returncode}")
                    except AttachError:
                        raise
                    except Exception:
                        pass
            except OSError as exc:
                raise AttachError(f"listener failed: {exc}") from exc

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 20.0) -> Any:
        channel = self._channel
        if channel is None or channel.closed:
            raise NotAttached("runtime is not attached")
        try:
            return channel.call(method, params, timeout=timeout)
        except RpcError as exc:
            self._last_error = str(exc)
            self._emit("rpc.error", f"{method}: {exc}", {"method": method}, level="error")
            raise

    def detach(self) -> dict:
        with self._lock:
            channel = self._channel
            pid = self._pid
            if channel is None:
                return {"detached": False, "attached": False, "pid": None}
            self._stopping = True
            try:
                if not channel.closed:
                    try:
                        channel.call("runtime.shutdown", {}, timeout=2.5)
                    except Exception:
                        pass
                    time.sleep(0.12)
            finally:
                active_hooks = list(self._active_hooks.values())
                channel.close()
                self._terminate_process()
                self._proc = None
                self._channel = None
                self._pid = None
                self._started_at = None
                self._cleanup_remote()
                self._active_hooks.clear()
                self._stopping = False
                self._emit("runtime.detached", f"detached from pid {pid}", {"pid": pid, "active_hooks": active_hooks})
            return {"detached": True, "attached": False, "pid": pid}

    # -- convenience wrappers ---------------------------------------------

    def ping(self) -> Any:
        return self.call("runtime.ping", {}, timeout=5)

    def info(self) -> Any:
        return self.call("runtime.info", {}, timeout=10)

    def classes_exists(self, name: str) -> Any:
        return self.call("classes.exists", {"name": name})

    def classes_inspect(self, name: str, method_names: Optional[list[str]] = None) -> Any:
        params: dict[str, Any] = {"name": name}
        if method_names:
            params["methodNames"] = list(method_names)
        return self.call("classes.inspect", params, timeout=30)

    def classes_loaded(self, prefix: str = "com.whatsapp", limit: int = 1000) -> Any:
        return self.call("classes.loaded", {"prefix": prefix, "limit": int(limit)}, timeout=45)

    def hooks_add(self, **params: Any) -> Any:
        result = self.call("hooks.add", params)
        hook = result.get("hook") if isinstance(result, dict) else None
        if isinstance(hook, dict) and hook.get("id") is not None:
            self._active_hooks[hook["id"]] = {
                "id": hook.get("id"),
                "className": hook.get("className"),
                "methodName": hook.get("methodName"),
                "signature": hook.get("signature"),
                "mode": hook.get("mode"),
            }
        return result

    def hooks_list(self) -> Any:
        result = self.call("hooks.list", {})
        hooks = result.get("hooks") if isinstance(result, dict) else None
        if isinstance(hooks, list):
            self._active_hooks = {
                hook["id"]: {
                    "id": hook.get("id"),
                    "className": hook.get("className"),
                    "methodName": hook.get("methodName"),
                    "signature": hook.get("signature"),
                    "mode": hook.get("mode"),
                }
                for hook in hooks
                if isinstance(hook, dict) and hook.get("id") is not None
            }
        return result

    def hooks_remove(self, hook_id: int) -> Any:
        result = self.call("hooks.remove", {"id": int(hook_id)})
        self._active_hooks.pop(int(hook_id), None)
        return result

    def hooks_clear(self) -> Any:
        result = self.call("hooks.clear", {})
        self._active_hooks.clear()
        return result

    def hooks_history(self, hook_id: Optional[int] = None, limit: int = 100) -> Any:
        params: dict[str, Any] = {"limit": int(limit)}
        if hook_id is not None:
            params["hookId"] = int(hook_id)
        return self.call("hooks.history", params)

    def hooks_status(self) -> Any:
        return self.call("hooks.status", {})

    def objects_list(self) -> Any:
        return self.call("objects.list", {})

    def objects_inspect(self, capture_id: int, max_fields: int = 30) -> Any:
        return self.call("objects.inspect", {"id": int(capture_id), "maxFields": int(max_fields)}, timeout=30)

    def objects_clear(self) -> Any:
        return self.call("objects.clear", {})

    def selftest_bundle(self) -> Any:
        return self.call("selftest.bundle", {}, timeout=10)

    def java_stack(self, limit: int = 24) -> Any:
        return self.call("runtime.javaStack", {"limit": int(limit)}, timeout=10)

    def hook_events(self, hook_id: Optional[int] = None, limit: int = 100) -> list[dict]:
        items = list(self._hook_events)
        if hook_id is not None:
            items = [item for item in items if item.get("hookId") == int(hook_id)]
        return items[-limit:]

    def hook_event_count(self, hook_id: Optional[int] = None) -> int:
        if hook_id is None:
            return len(self._hook_events)
        hid = int(hook_id)
        return sum(1 for item in self._hook_events if item.get("hookId") == hid)


def _sha256(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
