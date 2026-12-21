import io
import json
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from tests.support import build_sample_apk
from tests.test_server_service import ServerHarness

from irisw.cli import build_parser, main
from irisw.monitoring import EventLog
from irisw.reporting import ReportGenerator


PATCH_JSON = {
    "id": "sample-v1",
    "name": "Sample v1 (2.26.49.97)",
    "units": [
        {
            "class": "com.example.Foo",
            "method": "helper",
            "params": ["I"],
            "return": "Ljava/lang/String;",
            "static": True,
        }
    ],
}

TDX_LOG = (
    "2026-12-12T04:28:33.859Z antiban body-var n=12 add=12\n"
    "2026-12-12T04:28:34.000Z antiban crash-guard recovered=true\n"
)


class NewApiTests(ServerHarness):
    def test_patch_routes(self):
        patch_path = self.dir / "patch.json"
        patch_path.write_text(json.dumps(PATCH_JSON), encoding="utf-8")

        imported = self.ok("POST", "/api/patches/import", path=str(patch_path))
        self.assertEqual(imported["imported"], ["sample-v1"])
        again = self.ok("POST", "/api/patches/import", path=str(patch_path), replace=True)
        self.assertEqual(again["updated"], ["sample-v1"])

        listing = self.ok("GET", "/api/patches")
        self.assertEqual(len(listing["patches"]), 1)
        self.assertEqual(listing["patches"][0]["id"], "sample-v1")

        shown = self.ok("GET", "/api/patches/show", id="sample-v1")
        self.assertEqual(len(shown["units"]), 1)

        validated = self.ok("GET", "/api/patches/validate", id="sample-v1")
        self.assertTrue(validated["resolvable"])
        self.assertEqual(validated["patches"][0]["ok"], 1)
        self.assertEqual(validated["provenance"]["artifact_kind"], "apk")

        toggled = self.ok("POST", "/api/patches/unit", id="sample-v1", index=0, enabled=False)
        self.assertEqual(toggled["enabled_units"], 0)
        self.err("POST", "/api/patches/unit", 400, "patch_error", id="sample-v1", index=1, enabled=True)
        self.ok("POST", "/api/patches/unit", id="sample-v1", index=0, enabled=True)
        enabled = self.ok("POST", "/api/patches/enable", id="sample-v1")
        self.assertEqual(enabled["enabled_units"], 1)
        disabled = self.ok("POST", "/api/patches/disable", id="sample-v1")
        self.assertFalse(disabled["enabled"])

        exported = self.ok("POST", "/api/patches/export", id="sample-v1", output=str(self.dir / "out.json"))
        self.assertEqual(exported["id"], "sample-v1")
        payload = json.loads((self.dir / "out.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["units"][0]["method"], "helper")

        diff = self.ok("GET", "/api/patches/diff", left="sample-v1", right=str(patch_path))
        self.assertEqual(diff["summary"], {"added": 0, "removed": 0, "changed": 0})

        removed = self.ok("POST", "/api/patches/remove", id="sample-v1")
        self.assertTrue(removed["removed"])
        self.err("GET", "/api/patches/show", 400, "patch_error", id="sample-v1")
        self.err("POST", "/api/patches/import", 400, "patch_error", path=str(self.dir / "missing.json"))

    def test_tdxlog_routes(self):
        log_path = self.dir / "tdx.log"
        log_path.write_text(TDX_LOG, encoding="utf-8")
        status, payload = self.get("/api/tdxlog/summary")
        self.assertEqual(status, 200)
        self.assertFalse(payload["data"]["available"])

        imported = self.ok("POST", "/api/tdxlog/import", path=str(log_path), marker="body-var")
        self.assertEqual(imported["shown"], 1)
        self.assertEqual(imported["summary"]["build"]["hint"], "v1")

        summary = self.ok("GET", "/api/tdxlog/summary")
        self.assertTrue(summary["available"])
        self.assertEqual(summary["line_count"], 2)
        self.assertEqual(summary["summary"]["markers"]["crash-guard"], 1)

        csv_out = self.dir / "export.csv"
        exported = self.ok("POST", "/api/tdxlog/export", output=str(csv_out), format="csv")
        self.assertEqual(exported["format"], "csv")
        self.assertEqual(exported["entries"], 2)
        lines = csv_out.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(lines[0], "ts,marker,payload,text")
        self.assertEqual(len(lines), 3)

        self.err("POST", "/api/tdxlog/import", 404, "not_found", path=str(self.dir / "nope.log"))

    def test_doctor_gate_routes(self):
        gate = self.ok("GET", "/api/doctor/gate")
        for name in ("build_match", "patch_resolvable", "hook_markers", "patch_loaded"):
            self.assertIn(name, gate["checks"])
        self.assertIn("attention", gate)
        self.assertIsInstance(gate["ok"], bool)
        posted = self.ok("POST", "/api/doctor/gate", patches_file="/data/local/tmp/patches.json")
        self.assertIn("patch_loaded", posted["checks"])

    def test_logs_offset_pagination(self):
        for index in range(5):
            self.service.events.add("test.event", f"event {index}")
        first = self.ok("GET", "/api/logs", kind="test.event", limit=2, offset=0)
        second = self.ok("GET", "/api/logs", kind="test.event", limit=2, offset=2)
        third = self.ok("GET", "/api/logs", kind="test.event", limit=2, offset=4)
        # offset=0 returns the tail; offset>0 pages forward from the oldest event.
        self.assertEqual([e["message"] for e in first["events"]], ["event 3", "event 4"])
        self.assertEqual([e["message"] for e in second["events"]], ["event 2", "event 3"])
        self.assertEqual([e["message"] for e in third["events"]], ["event 4"])
        self.assertEqual(second["offset"], 2)
        self.assertEqual(third["limit"], 2)

    def test_heavy_endpoint_rate_limit(self):
        self.server.rate_limits["/api/doctor/gate"] = (1, 60.0)
        status, payload = self.get("/api/doctor/gate")
        self.assertEqual(status, 200)
        status, payload = self.get("/api/doctor/gate")
        self.assertEqual(status, 429)
        self.assertEqual(payload["error"]["code"], "rate_limited")
        # Unrelated read endpoints stay unlimited.
        status, payload = self.get("/api/health")
        self.assertEqual(status, 200)


class CliParserTests(unittest.TestCase):
    def test_new_subcommands_parse(self):
        parser = build_parser()
        args = parser.parse_args(["serve", "--daemon", "--port", "9000"])
        self.assertTrue(args.daemon)
        self.assertEqual(args.port, 9000)
        self.assertEqual(args.func.__name__, "cmd_serve")

        args = parser.parse_args(["serve", "--stop"])
        self.assertTrue(args.stop)
        args = parser.parse_args(["session", "attach", "--pid", "1234"])
        self.assertEqual(args.session_action, "attach")
        self.assertEqual(args.pid, 1234)
        self.assertEqual(parser.parse_args(["session", "stop"]).session_action, "stop")
        self.assertTrue(parser.parse_args(["session", "status", "--show-token"]).show_token)
        self.assertTrue(parser.parse_args(["runtime", "--local", "status"]).local)

        args = parser.parse_args(["doctor", "--gate", "--json", "--tdx-log", "/tmp/tdx.log", "--patches-file", "/tmp/p.json"])
        self.assertTrue(args.gate and args.json)
        self.assertEqual(args.tdx_log, "/tmp/tdx.log")
        self.assertEqual(args.patches_file, "/tmp/p.json")

        args = parser.parse_args(["patches", "unit-disable", "p1", "2"])
        self.assertEqual(args.patches_action, "unit-disable")
        self.assertEqual((args.id, args.index), ("p1", 2))
        self.assertEqual(parser.parse_args(["patches", "import", "x.json", "--replace"]).replace, True)

        args = parser.parse_args(["tdx-log", "import", "/tmp/tdx.log", "--marker", "body-var", "--out", "x.csv", "--format", "csv"])
        self.assertEqual(args.command, "tdx-log")
        self.assertEqual(args.tdxlog_action, "import")
        self.assertEqual(args.format, "csv")
        alias = parser.parse_args(["tdxlog", "export", "out.json", "--format", "csv"])
        self.assertEqual(alias.tdxlog_action, "export")

        args = parser.parse_args(["logs", "--offset", "20", "--limit", "5"])
        self.assertEqual((args.offset, args.limit), (20, 5))
        args = parser.parse_args(["report", "generate", "--html-out", "/tmp/r.html"])
        self.assertEqual(args.html_out, "/tmp/r.html")


class CliPatchAndTdxLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.home = self.dir / "home"
        self.apk = build_sample_apk(self.dir / "base.apk")
        self.patch = self.dir / "patch.json"
        self.patch.write_text(json.dumps(PATCH_JSON), encoding="utf-8")
        self.log = self.dir / "tdx.log"
        self.log.write_text(TDX_LOG, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["--home", str(self.home), "--apk", str(self.apk), *argv])
        return code, out.getvalue(), err.getvalue()

    def test_patches_import_validate_and_toggle(self):
        code, out, err = self.run_cli("patches", "import", str(self.patch))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["imported"], ["sample-v1"])

        code, out, err = self.run_cli("patches", "validate", "sample-v1")
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["resolvable"])

        code, out, err = self.run_cli("patches", "unit-disable", "sample-v1", "0")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["enabled_units"], 0)

        code, out, err = self.run_cli("patches", "list")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["patches"][0]["id"], "sample-v1")

    def test_tdxlog_import_summary_and_export(self):
        out_csv = self.dir / "out.csv"
        code, out, err = self.run_cli("tdx-log", "import", str(self.log), "--out", str(out_csv), "--format", "csv")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["line_count"], 2)
        self.assertEqual(data["exported"]["format"], "csv")
        self.assertTrue(out_csv.is_file())

        code, out, err = self.run_cli("tdxlog", "summary")
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["available"])

    def test_doctor_json_gate_exit_code(self):
        code, out, err = self.run_cli("doctor", "--json", "--gate")
        self.assertIn(code, (0, 1), err)
        data = json.loads(out)
        self.assertIn("gate", data)
        if code == 1:
            self.assertFalse(data["gate"]["ok"])
        else:
            self.assertTrue(data["gate"]["ok"])


class EventLogPersistenceTests(unittest.TestCase):
    def test_persist_reload_rotation_and_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "logs" / "events.jsonl"
            log = EventLog(path=path)
            for index in range(6):
                log.add("demo", f"m{index}")
            self.assertTrue(path.is_file())
            self.assertEqual(log.last_seq(), 6)

            # Offset pages forward from the oldest matching event.
            page = log.since(limit=2, offset=2)
            self.assertEqual([e["message"] for e in page], ["m2", "m3"])
            self.assertEqual([e["message"] for e in log.since(limit=2)], ["m4", "m5"])
            self.assertEqual([e["message"] for e in log.since(since=3, limit=2, offset=0)], ["m4", "m5"])

            reopened = EventLog(path=path)
            self.assertEqual(reopened.last_seq(), 6)
            self.assertEqual([e["message"] for e in reopened.tail(6)], [f"m{i}" for i in range(6)])

            # Crossing max_bytes rotates the old file and keeps appending.
            small = EventLog(max_bytes=1024)
            small._path = Path(tmp) / "rot.jsonl"
            small._size = 0
            for index in range(40):
                small.add("demo", "x" * 60, {"i": index})
            rotated = Path(tmp) / "rot.jsonl.1"
            self.assertTrue(rotated.is_file())
            remaining = [json.loads(line) for line in (Path(tmp) / "rot.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertLess(len(remaining), 40)
            self.assertEqual(remaining[-1]["data"]["i"], 39)
            self.assertGreater(len(rotated.read_text(encoding="utf-8")), 0)

            reopened.clear()
            self.assertFalse(path.exists())
            self.assertEqual(reopened.tail(), [])
            self.assertEqual(reopened.last_seq(), 6)


class ReportHtmlAndPruneTests(unittest.TestCase):
    def test_generate_html_and_prune_oldest(self):
        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "reports"
            generator = ReportGenerator(reports, max_reports=2)
            base = 1766150000.0
            with mock.patch("irisw.reporting.time.time", return_value=base):
                first = generator.generate({"tool": {"name": "TDX-IRISW", "version": "0.3.0"}, "device": {"model": "<Model>"}})
            self.assertTrue(Path(first["files"]["html"]).is_file())
            self.assertIn("<!doctype html>", first["html"])
            self.assertIn("&lt;Model&gt;", first["html"])
            self.assertIn("<table>", first["html"])

            loaded_html = generator.load(first["id"], "html")
            self.assertEqual(loaded_html["content"], first["html"])
            self.assertIn("html_path", generator.list()[0])
            self.assertGreater(generator.list()[0]["html_bytes"], 0)

            ids = [first["id"]]
            for offset in (1, 2):
                with mock.patch("irisw.reporting.time.time", return_value=base + offset):
                    generated = generator.generate({"tool": {"name": "TDX-IRISW", "version": "0.3.0"}})
                ids.append(generated["id"])
            listed = [item["id"] for item in generator.list()]
            self.assertEqual(len(listed), 2)
            self.assertEqual(sorted(listed), sorted(ids[1:]))
            for suffix in (".json", ".md", ".html"):
                self.assertFalse((reports / f"{ids[0]}{suffix}").exists())
                self.assertTrue((reports / f"{ids[-1]}{suffix}").exists())


if __name__ == "__main__":
    unittest.main()
