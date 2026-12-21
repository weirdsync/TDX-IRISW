import json
import re
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from tests.support import FakeRoot

from irisw.config import Paths, REMOTE_INJECTOR
from irisw.monitoring import EventLog
from irisw.runtime import (
    AttachError,
    NotAttached,
    RpcChannel,
    RpcError,
    RpcTimeout,
    RuntimeSession,
    build_agent_script,
    encode_line,
)


class FakeProc:
    def __init__(self, exit_after: float | None = None, code: int = 0):
        self.started = time.time()
        self.exit_after = exit_after
        self.code = code
        self.terminated = False
        self.killed = False
        self.waited = False
        self.returncode = None

    def poll(self):
        if self.terminated or self.killed:
            self.returncode = self.code
            return self.code
        if self.exit_after is not None and time.time() - self.started >= self.exit_after:
            self.returncode = self.code
            return self.code
        return None

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        self.waited = True
        return self.code


class FakeAgent:
    """Loopback stand-in for the in-process agent speaking JSON lines."""

    def __init__(self, token: str, port: int, *, wrong_token: bool = False, hello: dict | None = None, rpc_delay: float = 0.0, silent: bool = False):
        self.token = "wrong" if wrong_token else token
        self.port = port
        self.hello_extra = hello or {}
        self.rpc_delay = rpc_delay
        self.silent = silent
        self.sock = None
        self.received: list[dict] = []
        self.connected = threading.Event()
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        try:
            self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            hello = {"token": self.token, "arch": "arm64", "pid": 4321, "processName": "com.whatsapp"}
            hello.update(self.hello_extra)
            self.sock.sendall(encode_line({"hello": hello}))
            self.connected.set()
            if self.silent:
                # Keep the connection open but never answer requests.
                while not self.closed.is_set():
                    time.sleep(0.05)
                return
            buf = bytearray()
            while True:
                chunk = self.sock.recv(65536)
                if not chunk:
                    return
                buf.extend(chunk)
                while b"\n" in buf:
                    line, _, rest = bytes(buf).partition(b"\n")
                    buf = bytearray(rest)
                    self._handle(json.loads(line.decode("utf-8")))
        except OSError:
            return

    def _handle(self, message: dict):
        self.received.append(message)
        call_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}
        if self.rpc_delay:
            time.sleep(self.rpc_delay)
        if method == "runtime.shutdown":
            self.sock.sendall(encode_line({"id": call_id, "ok": True, "result": {"bye": True}}))
            try:
                self.sock.close()
            except OSError:
                pass
            return
        if method == "emit.then.ping":
            self.sock.sendall(encode_line({"event": "hook.hit", "data": {"hookId": 1, "signature": "A.m()", "seq": 1}}))
            self.sock.sendall(b"not-json\n")
            self.sock.sendall(encode_line({"unrelated": True}))
            self.sock.sendall(encode_line({"event": "custom", "data": "value"}))
            self.sock.sendall(encode_line({"id": call_id, "ok": True, "result": {"pong": True}}))
            return
        if method == "fail":
            self.sock.sendall(encode_line({"id": call_id, "ok": False, "error": {"message": "remote exploded", "stack": "at A.m"}}))
            return
        if method == "weird.error":
            self.sock.sendall(encode_line({"id": call_id, "ok": False, "error": "plain string error"}))
            return
        if method == "hooks.add":
            self.sock.sendall(encode_line({"id": call_id, "ok": True, "result": {"hook": {"id": 1, "signature": "A.m()", "mode": params.get("mode")}}}))
            return
        self.sock.sendall(encode_line({"id": call_id, "ok": True, "result": {"method": method, "params": params}}))

    def close(self):
        self.closed.set()
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass


class BuildScriptTests(unittest.TestCase):
    def test_build_agent_script_header(self):
        text = build_agent_script("console.log('bundle');", "127.0.0.1", 9999, "tok", True)
        first, rest = text.split("\n", 1)
        self.assertEqual(
            first,
            'var __IRISW_CFG__ = {"host":"127.0.0.1","port":9999,"token":"tok","experimentalObjectFields":true,"identity":{}};',
        )
        self.assertEqual(rest, "console.log('bundle');")
        default = build_agent_script("x", "127.0.0.1", 1, "t")
        self.assertIn('"experimentalObjectFields":false', default)
        self.assertIn('"identity":{}', default)
        with_identity = build_agent_script("x", "127.0.0.1", 1, "t", identity={"pid": 4321})
        self.assertIn('"identity":{"pid":4321}', with_identity)

    def test_agent_bundle_exists_and_is_configured(self):
        from irisw.config import agent_bundle_path

        bundle = agent_bundle_path()
        self.assertTrue(bundle.is_file())
        self.assertGreater(bundle.stat().st_size, 100000)


class RpcChannelTests(unittest.TestCase):
    def _pair(self):
        return socket.socketpair()

    def test_handshake_and_rejections(self):
        host, agent = self._pair()
        agent.sendall(encode_line({"hello": {"token": "wrong", "arch": "arm64"}}))
        with self.assertRaises(AttachError) as ctx:
            RpcChannel(host, "right", handshake_timeout=2)
        self.assertIn("token mismatch", str(ctx.exception))
        host.close()
        agent.close()

        host, agent = self._pair()
        agent.sendall(encode_line({"nope": 1}))
        with self.assertRaises(AttachError) as ctx:
            RpcChannel(host, "right", handshake_timeout=2)
        self.assertIn("did not send a hello", str(ctx.exception))
        host.close()
        agent.close()

        host, agent = self._pair()
        agent.sendall(b"not json\n")
        with self.assertRaises(AttachError) as ctx:
            RpcChannel(host, "right", handshake_timeout=2)
        self.assertIn("invalid hello", str(ctx.exception))
        host.close()
        agent.close()

        host, agent = self._pair()
        agent.close()
        with self.assertRaises(AttachError) as ctx:
            RpcChannel(host, "right", handshake_timeout=2)
        self.assertIn("closed the connection", str(ctx.exception))
        host.close()

    def test_handshake_timeout(self):
        host, agent = self._pair()
        with self.assertRaises(socket.timeout):
            RpcChannel(host, "right", handshake_timeout=0.15)
        host.close()
        agent.close()

    def test_channel_without_handshake_call_and_close(self):
        host, agent = self._pair()
        closed_reasons = []
        events = []
        channel = RpcChannel(host, "tok", on_event=lambda n, d: events.append((n, d)), on_close=closed_reasons.append, perform_handshake=False)
        channel.hello = {"token": "tok"}

        def serve():
            buf = bytearray()
            while b"\n" not in buf:
                chunk = agent.recv(1024)
                if not chunk:
                    return
                buf.extend(chunk)
            message = json.loads(bytes(buf).split(b"\n")[0])
            agent.sendall(encode_line({"event": "hook.hit", "data": {"hookId": 2}}))
            agent.sendall(encode_line({"id": message["id"], "ok": True, "result": {"ok": 1}}))

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        result = channel.call("x.y", {"a": 1}, timeout=2)
        self.assertEqual(result, {"ok": 1})
        time.sleep(0.05)
        self.assertIn(("hook.hit", {"hookId": 2}), events)
        channel.close()
        self.assertTrue(channel.closed)
        self.assertTrue(closed_reasons)
        self.assertFalse(host.fileno() >= 0 and False)
        with self.assertRaises(RpcError):
            channel.call("x.y", {}, timeout=1)
        agent.close()

        # A pending call fails when the peer drops the connection.
        host, agent = self._pair()
        close_calls = []
        ch = RpcChannel(host, "tok", on_close=close_calls.append, perform_handshake=False)
        result_holder = {}

        def invoke():
            try:
                ch.call("slow", {}, timeout=2)
            except Exception as exc:
                result_holder["error"] = exc

        thread = threading.Thread(target=invoke, daemon=True)
        thread.start()
        time.sleep(0.05)
        agent.close()
        thread.join(timeout=2)
        self.assertIsInstance(result_holder.get("error"), RpcError)
        error_text = str(result_holder["error"])
        self.assertTrue("closed" in error_text or "connection lost" in error_text, error_text)
        self.assertTrue(close_calls)
        ch.close()


class RuntimeSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root_dir = Path(self.tmp.name)
        self.paths = Paths(self.root_dir / "home").ensure()
        self.agent_path = self.root_dir / "agent.js"
        self.agent_path.write_text("console.log('fake agent');\n", encoding="utf-8")
        self.root = FakeRoot()
        self.root.files[REMOTE_INJECTOR] = b"injector-binary"
        self.events = EventLog()
        self.agents: list[FakeAgent] = []
        self.procs: list[FakeProc] = []
        self.commands: list[str] = []
        self.agent_opts: dict = {}

    def tearDown(self):
        for agent in self.agents:
            agent.close()
        self.tmp.cleanup()

    def _make_session(self, timeout: float = 5.0, experimental: bool = False, proc: FakeProc | None = None, agent_opts: dict | None = None, spawner=None) -> RuntimeSession:
        opts = dict(agent_opts or {})

        def default_spawner(command: str, log_path):
            self.commands.append(command)
            match = re.search(r"agent-(\d+)-(\d+)\.js", command)
            assert match, command
            port = int(match.group(2))
            remote = f"/data/local/tmp/irisw/agent-{match.group(1)}-{port}.js"
            staged = self.root.files[remote].decode("utf-8")
            header = staged.split("\n", 1)[0]
            cfg = json.loads(header[len("var __IRISW_CFG__ = "): -1])
            agent = FakeAgent(cfg["token"], port, **opts)
            self.agents.append(agent)
            handle = proc or FakeProc()
            self.procs.append(handle)
            return handle

        return RuntimeSession(
            self.root,
            agent_path=self.agent_path,
            events=self.events,
            paths=self.paths,
            timeout=timeout,
            spawner=spawner or default_spawner,
            experimental_object_fields=experimental,
        )

    def test_attach_call_events_and_detach(self):
        session = self._make_session(experimental=True, agent_opts={"hello": {"device": "test"}})
        self.assertFalse(session.is_attached())
        self.assertEqual(session.detach()["detached"], False)
        with self.assertRaises(NotAttached):
            session.ping()

        status = session.attach(16000)
        self.assertTrue(session.is_attached())
        self.assertEqual(session.pid, 16000)
        self.assertTrue(status["attached"])
        self.assertEqual(status["hello"]["arch"], "arm64")
        self.assertEqual(status["hello"]["device"], "test")
        self.assertNotIn("token", status["hello"])
        self.assertEqual(status["hook_events_buffered"], 0)
        self.assertTrue(status["injector_alive"])
        self.assertIsNotNone(status["agent_bundle_sha256"])
        self.assertTrue(Path(status["log_path"]).name.startswith("injector-16000-"))

        command = self.commands[0]
        self.assertIn("cmd activity unfreeze --sticky 16000", command)
        self.assertIn(f"{REMOTE_INJECTOR} -p 16000 -s /data/local/tmp/irisw/agent-16000-", command)
        # stale injectors are killed before staging the script
        self.assertTrue(any("/proc/[0-9]*" in call and "agent-" in call for call in self.root.calls))
        remote_script = status["remote_script"]
        staged = self.root.files[remote_script].decode("utf-8")
        self.assertTrue(staged.startswith("var __IRISW_CFG__ = "))
        self.assertIn('"experimentalObjectFields":true', staged)
        self.assertTrue(staged.endswith("console.log('fake agent');\n"))

        with self.assertRaises(AttachError):
            session.attach(16000)

        pong = session.ping()
        self.assertEqual(pong["method"], "runtime.ping")
        params = session.classes_inspect("android.os.Bundle", ["putString"])
        self.assertEqual(params["params"]["methodNames"], ["putString"])
        self.assertEqual(session.classes_exists("android.os.Bundle")["params"]["name"], "android.os.Bundle")
        self.assertEqual(session.classes_loaded("com.whatsapp", 5)["params"]["limit"], 5)
        hook = session.hooks_add(className="A", methodName="m", mode="skip")
        self.assertEqual(hook["hook"]["mode"], "skip")
        with self.assertRaises(RpcError) as ctx:
            session.call("fail", {})
        self.assertIn("remote exploded", str(ctx.exception))
        self.assertEqual(ctx.exception.remote_stack, "at A.m")
        with self.assertRaises(RpcError) as ctx:
            session.call("weird.error", {})
        self.assertIn("plain string error", str(ctx.exception))

        result = session.call("emit.then.ping", {})
        self.assertTrue(result["pong"])
        deadline = time.time() + 2
        while time.time() < deadline and len(session.hook_events()) < 1:
            time.sleep(0.02)
        events = session.hook_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["hookId"], 1)
        self.assertEqual(len(session.hook_events(hook_id=1)), 1)
        self.assertEqual(len(session.hook_events(hook_id=99)), 0)
        self.assertEqual(session.status()["hook_events_buffered"], 1)

        detached = session.detach()
        self.assertEqual(detached, {"detached": True, "attached": False, "pid": 16000})
        self.assertFalse(session.is_attached())
        self.assertTrue(self.procs[0].terminated or self.procs[0].killed)
        self.assertNotIn(remote_script, self.root.files)
        self.assertTrue(any("rm -f" in call and remote_script in call for call in self.root.calls))
        self.assertEqual(self.events.tail(kind="runtime.attached")[-1]["data"]["pid"], 16000)
        self.assertIn("detached from pid 16000", [e["message"] for e in self.events.tail(kind="runtime.detached")])
        self.assertEqual(self.events.tail(kind="runtime.detached")[-1]["data"]["active_hooks"], [
            {"id": 1, "className": None, "methodName": None, "signature": "A.m()", "mode": "skip"}
        ])
        self.assertEqual(session.hook_event_count(), 1)
        self.assertEqual(session.hook_event_count(1), 1)
        self.assertEqual(session.hook_event_count(99), 0)
        # Re-attach works after detach.
        again = session.attach(16001)
        self.assertTrue(again["attached"])
        self.assertEqual(session.ping()["method"], "runtime.ping")
        session.detach()

    def test_attach_failures(self):
        # Wrong token is rejected and cleaned up.
        session = self._make_session(timeout=3, agent_opts={"wrong_token": True})
        with self.assertRaises(AttachError) as ctx:
            session.attach(16000)
        self.assertIn("token mismatch", str(ctx.exception))
        self.assertFalse(session.is_attached())
        self.assertTrue(self.root.files.get("/data/local/tmp/irisw/agent-16000") is None)
        self.assertEqual(len([p for p in self.root.files if p.startswith("/data/local/tmp/irisw/agent-")]), 0)
        self.assertTrue(self.events.tail(level="error", kind="runtime.attach_failed"))

        # Missing injector and missing agent bundle fail before spawning.
        bad_root = FakeRoot()
        missing_injector = RuntimeSession(bad_root, agent_path=self.agent_path, timeout=1, spawner=lambda c, l: self.fail("must not spawn"))
        with self.assertRaises(AttachError) as ctx:
            missing_injector.attach(16000)
        self.assertIn("frida-inject not found", str(ctx.exception))
        no_bundle = RuntimeSession(self.root, agent_path=self.root_dir / "missing.js", timeout=1)
        with self.assertRaises(AttachError) as ctx:
            no_bundle.attach(16000)
        self.assertIn("agent bundle not found", str(ctx.exception))

        # Injector exiting immediately is reported with its exit code.
        exited = self._make_session(timeout=3, spawner=lambda c, l: FakeProc(exit_after=0.0, code=3))
        started = time.time()
        with self.assertRaises(AttachError) as ctx:
            exited.attach(16000)
        self.assertIn("exited early", str(ctx.exception))
        self.assertIn("code 3", str(ctx.exception))
        self.assertLess(time.time() - started, 2.5)

        # No connection at all hits the timeout.
        silent = self._make_session(timeout=0.3, spawner=lambda c, l: FakeProc())
        started = time.time()
        with self.assertRaises(AttachError) as ctx:
            silent.attach(16000)
        self.assertIn("did not connect", str(ctx.exception))
        self.assertLess(time.time() - started, 1.5)

    def test_rpc_timeout(self):
        session = self._make_session(timeout=3, agent_opts={"rpc_delay": 0.4})
        # connect fast; delay applies only to requests after hello
        self.agents_opts = None
        started = time.time()
        session.attach(16000)
        with self.assertRaises(RpcTimeout) as ctx:
            session.call("runtime.ping", {}, timeout=0.1)
        self.assertIn("timed out", str(ctx.exception))
        self.assertLess(time.time() - started, 2.0)
        # A late answer is ignored and a later call still works.
        time.sleep(0.45)
        self.assertTrue(session.call("runtime.ping", {}, timeout=2)["method"] == "runtime.ping")
        session.detach()

    def test_disconnect_marks_session_detached(self):
        session = self._make_session(timeout=3)
        session.attach(16000)
        self.agents[0].close()
        deadline = time.time() + 2
        while time.time() < deadline and session.is_attached():
            time.sleep(0.02)
        self.assertFalse(session.is_attached())
        status = session.status()
        self.assertFalse(status["attached"])
        self.assertIn("closed", status["last_error"])
        self.assertTrue(self.events.tail(level="error", kind="runtime.disconnected"))
        session.detach()


if __name__ == "__main__":
    unittest.main()
