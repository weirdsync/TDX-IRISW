import argparse
import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from tests.support import (
    PREFS_XML,
    REPO_ROOT,
    FakeRoot,
    FakeRuntime,
    build_sample_apk,
    make_media_tree,
    make_msgstore,
    make_wa,
)

from irisw import daemon
from irisw.config import REMOTE_INJECTOR, Paths
from irisw.dex import DexIndex
from irisw.monitoring import EventLog
from irisw.server import create_server
from irisw.service import IrisW


class DaemonStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.paths = Paths(self.dir / "home").ensure()

    def tearDown(self):
        self.tmp.cleanup()

    def test_state_file_roundtrip_and_permissions(self):
        state = {"pid": os.getpid(), "url": "http://127.0.0.1:1/", "token": "secret", "port": 1}
        daemon.write_state_file(self.paths.serve_state, state)
        mode = stat.S_IMODE(self.paths.serve_state.stat().st_mode)
        self.assertEqual(mode, 0o600)
        self.assertEqual(daemon.read_state_file(self.paths.serve_state), state)
        daemon.clear_state_file(self.paths.serve_state, pid=os.getpid() + 1)
        self.assertTrue(self.paths.serve_state.exists())
        daemon.clear_state_file(self.paths.serve_state, pid=os.getpid())
        self.assertFalse(self.paths.serve_state.exists())
        self.assertIsNone(daemon.read_state_file(self.paths.serve_state))

    def test_bad_state_file_is_ignored(self):
        self.paths.serve_state.write_text("{not json", encoding="utf-8")
        self.assertIsNone(daemon.read_state_file(self.paths.serve_state))
        self.assertIsNone(daemon.live_state(self.paths))
        status = daemon.status_payload(self.paths)
        self.assertFalse(status["running"])

    def test_dead_pid_is_not_live(self):
        daemon.write_state_file(self.paths.serve_state, {"pid": 99999999, "url": "http://127.0.0.1:1/", "token": "x"})
        self.assertIsNone(daemon.live_state(self.paths))
        status = daemon.status_payload(self.paths)
        self.assertFalse(status["running"])
        self.assertEqual(status["stale_pid"], 99999999)

    def test_request_and_live_state_against_running_server(self):
        root = FakeRoot()
        svc = IrisW(paths=self.paths, root=root, events=EventLog())
        server = create_server(svc, port=0, quiet=True)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        state = {
            "pid": os.getpid(),
            "host": "127.0.0.1",
            "port": port,
            "url": f"http://127.0.0.1:{port}/",
            "token": server.token,
        }
        daemon.write_state_file(self.paths.serve_state, state)
        try:
            self.assertEqual(daemon.live_state(self.paths)["token"], server.token)
            health = daemon.request(state, "GET", "/api/health")
            self.assertEqual(health["name"], "TDX-IRISW")
            payload = daemon.status_payload(self.paths, include_token=True)
            self.assertTrue(payload["running"])
            self.assertEqual(payload["token"], server.token)
            self.assertFalse(payload["runtime"]["attached"])
            with self.assertRaises(daemon.DaemonError) as ctx:
                daemon.request({**state, "token": "wrong"}, "GET", "/api/health")
            self.assertEqual(ctx.exception.code, "unauthorized")
            with self.assertRaises(daemon.DaemonError) as ctx:
                daemon.request({**state, "url": "http://127.0.0.1:1/"}, "GET", "/api/health", timeout=0.2)
            self.assertEqual(ctx.exception.code, "daemon_unreachable")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            svc.shutdown()

    def test_spawn_status_and_stop_daemon(self):
        args = argparse.Namespace(home=str(self.paths.home), package=None, user=None, media_root=None, apk=None, prefs=None)
        with mock.patch.dict(os.environ, {"PYTHONPATH": str(REPO_ROOT)}):
            state = daemon.spawn_daemon(self.paths, args, host="127.0.0.1", port=0, token="test-token", wait=15.0)
        try:
            self.assertEqual(state["token"], "test-token")
            self.assertGreater(state["port"], 0)
            self.assertTrue(daemon.live_state(self.paths))
            health = daemon.request(state, "GET", "/api/health")
            self.assertEqual(health["version"], "0.3.0")
        finally:
            stopped = daemon.stop_daemon(self.paths, wait=8.0)
        try:
            os.waitpid(state["pid"], 0)
        except (ChildProcessError, OSError):
            pass
        self.assertTrue(stopped["stopped"])
        self.assertFalse(self.paths.serve_state.exists())

    def test_spawn_failure_reports_log_tail(self):
        args = argparse.Namespace(home=str(self.paths.home), package=None, user=None, media_root=None, apk=None, prefs=None)

        class FailedProc:
            pid = 424242

            def poll(self):
                return 1

            def terminate(self):
                pass

        with mock.patch.object(daemon.subprocess, "Popen", return_value=FailedProc()):
            with self.assertRaises(daemon.DaemonError) as ctx:
                daemon.spawn_daemon(self.paths, args, port=0, wait=0.2)
        self.assertEqual(ctx.exception.code, "daemon_start_failed")


class FakeIndex:
    def __init__(self, real: DexIndex, provenance: dict):
        self.real = real
        self._provenance = provenance

    def inspect(self, name: str) -> dict:
        return self.real.inspect(name)

    def provenance(self) -> dict:
        return dict(self._provenance)


class BuildGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        source = self.dir / "source"
        source.mkdir()
        make_msgstore(source / "msgstore.db")
        make_wa(source / "wa.db")
        self.root = FakeRoot(
            copy_map={
                "/data/user/0/com.whatsapp/databases/msgstore.db": str(source / "msgstore.db"),
                "/data/user/0/com.whatsapp/databases/wa.db": str(source / "wa.db"),
            }
        )
        self.root.files[REMOTE_INJECTOR] = b"injector"
        self.apk = build_sample_apk(self.dir / "base.apk")
        self.prefs = self.dir / "prefs.xml"
        self.prefs.write_text(PREFS_XML, encoding="utf-8")
        self.media = make_media_tree(self.dir / "Media")
        self.paths = Paths(self.dir / "home").ensure()
        self.runtime = FakeRuntime()
        self.events = EventLog()
        self.service = IrisW(
            paths=self.paths,
            root=self.root,
            events=self.events,
            runtime_factory=lambda: self.runtime,
            media_root=str(self.media),
            prefs_local=str(self.prefs),
            apk_local=str(self.apk),
            builtin_scripts=REPO_ROOT / "scripts",
        )
        real = DexIndex(str(self.apk), cache_dir=str(self.paths.cache_for(self.service.target)))
        real.build()
        self.provenance = {
            "package": "com.whatsapp",
            "version_name": "2.26.49.97",
            "version_code": 264909700,
            "artifact_kind": "apk",
            "source": "device",
            "sha256": "a" * 64,
            "dex_files": ["classes.dex", "classes2.dex"],
        }
        self.service.dex_index = FakeIndex(real, self.provenance)
        self.service.dex_summary = {"class_count": 3, "dex_files": ["classes.dex", "classes2.dex"], "build_seconds": 0.0}
        self.pkg = {"package": "com.whatsapp", "version_name": "2.26.49.97", "version_code": 264909700, "code_path": "/data/app/x"}
        self.patch_file = self.paths.patches_file
        self.patch_file.write_text(
            '{"id":"p1","name":"Patch v1 (2.26.49.97)","units":[{"class":"com.example.Foo","method":"helper","params":["I"],"return":"Ljava/lang/String;","static":true}]}',
            encoding="utf-8",
        )
        self.service.patches.import_path(self.patch_file)
        self.log = self.dir / "tdx.log"
        self.log.write_text(
            "2026-12-12T04:28:33.859Z antiban body-var n=12 add=12\n",
            encoding="utf-8",
        )

    def tearDown(self):
        self.service.shutdown()
        self.tmp.cleanup()

    def _proc_stat(self, start_ticks: int) -> str:
        tail = ["S"] + ["0"] * 18 + [str(start_ticks)]
        return "16000 (com.whatsapp) " + " ".join(tail) + "\n"

    def test_gate_passes_when_build_patch_hooks_and_process_agree(self):
        mtime = 1700000010
        self.root.command_outputs = {
            "cat /proc/stat": "cpu 0 0 0 0 0 0 0 0 0 0\nbtime 1700000000\n",
            "cat /proc/16000/stat": self._proc_stat(2000),  # started at 1700000020
            f"stat -c %Y {self.patch_file}": f"{mtime}\n",
        }
        with mock.patch.object(self.service, "package_info", return_value=self.pkg):
            gate = self.service.build_gate(tdx_log_path=str(self.log), patches_file=str(self.patch_file))
        self.assertTrue(gate["ok"], gate)
        self.assertEqual(gate["attention"], [])
        checks = gate["checks"]
        self.assertEqual(checks["build_match"]["state"], "ok")
        self.assertEqual(checks["patch_resolvable"]["state"], "ok")
        self.assertEqual(checks["patch_resolvable"]["units"], 1)
        self.assertEqual(checks["hook_markers"]["state"], "ok")
        self.assertEqual(checks["hook_markers"]["build_hint"], "v1")
        self.assertEqual(checks["patch_loaded"]["state"], "ok")
        self.assertEqual(checks["patch_loaded"]["pid"], 16000)
        self.assertAlmostEqual(checks["patch_loaded"]["process_started_at"], 1700000020.0)

    def test_gate_flags_each_mismatch(self):
        # Build mismatch.
        self.pkg["version_name"] = "2.26.50.0"
        # Hook marker mismatch: rewrite the log with a v2 add spread.
        self.log.write_text("2026-12-12T04:28:33.859Z antiban body-var n=12 add=8\n", encoding="utf-8")
        # Stale process: started before patches.json was written.
        mtime = 1700000100
        self.root.command_outputs = {
            "cat /proc/stat": "btime 1700000000\n",
            "cat /proc/16000/stat": self._proc_stat(2000),  # 1700000020 < mtime
            f"stat -c %Y {self.patch_file}": f"{mtime}\n",
        }
        with mock.patch.object(self.service, "package_info", return_value=self.pkg):
            gate = self.service.build_gate(tdx_log_path=str(self.log), patches_file=str(self.patch_file))
        self.assertFalse(gate["ok"])
        self.assertEqual(set(gate["attention"]), {"build_match", "hook_markers", "patch_loaded"})
        self.assertEqual(gate["checks"]["build_match"]["state"], "mismatch")
        self.assertEqual(gate["checks"]["hook_markers"]["state"], "mismatch")
        self.assertEqual(gate["checks"]["patch_loaded"]["state"], "stale")

    def test_gate_unknown_checks_do_not_fail_the_gate(self):
        self.root.command_outputs = {
            "cat /proc/stat": "btime 1700000000\n",
            "cat /proc/16000/stat": self._proc_stat(2000),
            f"stat -c %Y {self.patch_file}": "not-a-number\n",
        }
        self.pkg["version_name"] = None
        with mock.patch.object(self.service, "package_info", return_value=self.pkg):
            gate = self.service.build_gate()
        self.assertTrue(gate["ok"], gate)
        self.assertIn("build_match", gate["unknown"])
        self.assertIn("hook_markers", gate["unknown"])
        self.assertIn("patch_loaded", gate["unknown"])

    def test_gate_reports_bad_patch_unit(self):
        bad = self.dir / "bad-patch.json"
        bad.write_text(
            '{"id":"bad","name":"Bad v1","units":[{"class":"com.example.Foo","method":"helper","params":["I"],"return":"Ljava/lang/String;","static":true},'
            '{"class":"com.example.Foo","method":"missing","params":[],"return":"V"}]}',
            encoding="utf-8",
        )
        self.service.patches.import_path(bad)
        self.root.command_outputs = {
            "cat /proc/stat": "btime 1700000000\n",
            "cat /proc/16000/stat": self._proc_stat(2000),
            f"stat -c %Y {self.patch_file}": "1700000000\n",
        }
        with mock.patch.object(self.service, "package_info", return_value=self.pkg):
            gate = self.service.build_gate(tdx_log_path=str(self.log), patches_file=str(self.patch_file))
        self.assertFalse(gate["ok"])
        check = gate["checks"]["patch_resolvable"]
        self.assertEqual(check["state"], "mismatch")
        self.assertEqual(check["unresolved"], 1)
        self.assertTrue(any(row["bad"] for row in check["patches"]))


if __name__ == "__main__":
    unittest.main()
