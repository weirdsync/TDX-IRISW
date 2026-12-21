import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from tests.support import REPO_ROOT

from irisw.monitoring import EventLog
from irisw.plugins import API_VERSION, PluginError, PluginManager
from irisw.reporting import ReportGenerator, fmt_bytes, render_markdown


def write_plugin(base: Path, plugin_id: str, manifest: dict | None, entry: str | None) -> Path:
    folder = base / plugin_id
    folder.mkdir(parents=True, exist_ok=True)
    if manifest is not None:
        (folder / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    if entry is not None:
        (folder / "main.py").write_text(entry, encoding="utf-8")
    return folder


class PluginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.plugins_dir = self.root / "plugins"
        self.events = EventLog()
        self.manager = PluginManager(self.plugins_dir, events=self.events)

    def tearDown(self):
        self.tmp.cleanup()

    def test_bundled_examples_register_report_sections(self):
        for name in ("runtime-notes", "snapshot-totals"):
            shutil.copytree(REPO_ROOT / "examples" / "plugins" / name, self.plugins_dir / name)
        listed = self.manager.discover()
        self.assertEqual([p["id"] for p in listed], ["runtime-notes", "snapshot-totals"])
        for item in listed:
            self.assertFalse(item["loaded"])
            self.assertIsNone(item["error"])
            self.assertEqual(item["api_version"], API_VERSION)

        loaded = self.manager.load("runtime-notes")
        self.assertTrue(loaded["loaded"])
        self.assertEqual(loaded["report_sections"], [{"id": "runtime-notes", "title": "Runtime notes (example plugin)"}])
        self.assertTrue(any("registered its report section" in line for line in loaded["logs"]))
        # loading twice is idempotent
        self.assertEqual(self.manager.load("runtime-notes")["report_sections"], loaded["report_sections"])
        self.assertEqual(len([s for s in self.manager.report_sections() if s.plugin == "runtime-notes"]), 1)

        self.manager.load("snapshot-totals")
        context = {
            "runtime": {"attached": True, "pid": 16000, "hook_events_buffered": 3, "hello": {"arch": "arm64", "processName": "com.whatsapp"}},
            "package": {"package": "com.whatsapp", "version_name": "2.26.49.97", "target_sdk": 36},
            "device": {"manufacturer": "TestVendor", "model": "TestModel", "android": "16", "sdk": 36},
            "database": {
                "msgstore": {"snapshot": {"size_bytes": 123}, "table_count": 7, "key_counts": {"message": 6}},
                "wa": {"error": "no snapshot"},
            },
        }
        sections = {s["id"]: s for s in self.manager.run_report_sections(context)}
        notes = sections["runtime-notes"]
        self.assertTrue(notes["ok"])
        self.assertIn("Runtime attached: yes (pid 16000, hook events buffered 3)", notes["lines"][0])
        self.assertIn("Agent arch: arm64; process: com.whatsapp", notes["lines"][1])
        self.assertIn("Package: com.whatsapp 2.26.49.97 (targetSdk 36)", notes["lines"][2])
        self.assertIn("Device: TestVendor TestModel Android 16 SDK 36", notes["lines"][3])
        totals = sections["snapshot-totals"]
        self.assertTrue(totals["ok"])
        self.assertEqual(totals["lines"][0], "msgstore: 123 bytes, 7 tables, read-only")
        self.assertEqual(totals["lines"][1], "  message: 6")
        self.assertEqual(totals["lines"][2], "wa: no snapshot")

        detached = self.manager.run_report_sections({"runtime": {"attached": False}})
        detached_notes = [s for s in detached if s["id"] == "runtime-notes"][0]
        self.assertIn("Runtime attached: no", detached_notes["lines"][0])
        self.assertIn("No database snapshots were present when the report was generated.", [s for s in detached if s["id"] == "snapshot-totals"][0]["lines"][0])

        unloaded = self.manager.unload("runtime-notes")
        self.assertFalse(unloaded["loaded"])
        self.assertEqual(unloaded["report_sections"], [])
        self.assertEqual(unloaded["logs"], [])
        self.assertEqual([s.plugin for s in self.manager.report_sections()], ["snapshot-totals"])
        self.assertEqual(self.events.tail(kind="plugin.loaded")[-1]["message"], "plugin snapshot-totals loaded")

    def test_discovery_errors_are_isolated_per_plugin(self):
        write_plugin(self.plugins_dir, "no-manifest", None, None)
        write_plugin(self.plugins_dir, "bad-version", {"api_version": 99, "entry": "main.py"}, "def register(api): pass\n")
        write_plugin(self.plugins_dir, "missing-entry", {"api_version": 1, "entry": "main.py"}, None)
        write_plugin(self.plugins_dir, "bad-entry-path", {"api_version": 1, "entry": "../x.py"}, "x")
        write_plugin(self.plugins_dir, "no-register", {"api_version": 1, "entry": "main.py"}, "VALUE = 1\n")
        write_plugin(self.plugins_dir, "load-crash", {"api_version": 1, "entry": "main.py"}, "def register(api):\n    raise RuntimeError('boom')\n")
        (self.plugins_dir / "_ignored").mkdir()
        (self.plugins_dir / ".hidden").mkdir()
        (self.plugins_dir / "stray.txt").write_text("x")
        (self.plugins_dir / "badjson").mkdir()
        (self.plugins_dir / "badjson" / "plugin.json").write_text("{oops")
        write_plugin(self.plugins_dir, "good", {"name": "Good", "version": "1.2.3", "api_version": 1, "entry": "main.py", "description": "ok"}, "def register(api):\n    api.register_report_section('s', 'S', lambda ctx: 'line')\n")

        listed = {p["id"]: p for p in self.manager.discover()}
        self.assertEqual(sorted(listed), ["bad-entry-path", "bad-version", "badjson", "good", "load-crash", "missing-entry", "no-manifest", "no-register"])
        self.assertIn("missing plugin.json", listed["no-manifest"]["error"])
        self.assertIn("unsupported api_version", listed["bad-version"]["error"])
        self.assertIn("entry file not found", listed["missing-entry"]["error"])
        self.assertIn("plain file name", listed["bad-entry-path"]["error"])
        self.assertIn("invalid plugin.json", listed["badjson"]["error"])
        self.assertIsNone(listed["no-register"]["error"])
        self.assertEqual(listed["good"]["name"], "Good")
        self.assertEqual(listed["good"]["version"], "1.2.3")

        for plugin_id in ("no-manifest", "bad-version", "missing-entry", "bad-entry-path", "badjson"):
            with self.assertRaises(PluginError):
                self.manager.load(plugin_id)
        with self.assertRaises(PluginError):
            self.manager.load("does-not-exist")
        with self.assertRaises(PluginError) as ctx:
            self.manager.load("no-register")
        self.assertIn("register(api)", str(ctx.exception))
        with self.assertRaises(PluginError) as ctx:
            self.manager.load("load-crash")
        self.assertIn("boom", str(ctx.exception))
        record = {p["id"]: p for p in self.manager.list()}["load-crash"]
        self.assertFalse(record["loaded"])
        self.assertIn("load failed: boom", record["error"])
        self.assertEqual(self.events.tail(level="error", kind="plugin.load_failed")[-1]["data"]["plugin"], "load-crash")

        self.assertTrue(self.manager.load("good")["loaded"])
        sections = self.manager.run_report_sections({})
        self.assertEqual(sections[0]["lines"], ["line"])
        self.assertTrue(sections[0]["ok"])

    def test_failing_section_and_duplicate_registration(self):
        write_plugin(
            self.plugins_dir,
            "flaky",
            {"api_version": 1, "entry": "main.py"},
            "def register(api):\n"
            "    api.register_report_section('ok', 'OK', lambda ctx: ['a', 2])\n"
            "    api.register_report_section('boom', 'Boom', lambda ctx: 1 / 0)\n"
            "    api.register_report_section('dict', 'Dict', lambda ctx: {'k': 1})\n",
        )
        write_plugin(
            self.plugins_dir,
            "dup",
            {"api_version": 1, "entry": "main.py"},
            "def register(api):\n"
            "    api.register_report_section('x', 'One', lambda ctx: 'a')\n"
            "    api.register_report_section('x', 'Two', lambda ctx: 'b')\n",
        )
        self.manager.discover()
        self.manager.load("flaky")
        sections = self.manager.run_report_sections({})
        by_id = {s["id"]: s for s in sections}
        self.assertEqual(by_id["ok"]["lines"], ["a", "2"])
        self.assertTrue(by_id["ok"]["ok"])
        self.assertFalse(by_id["boom"]["ok"])
        self.assertIn("ZeroDivisionError", by_id["boom"]["error"])
        self.assertEqual(by_id["dict"]["lines"], ['{"k": 1}'])
        with self.assertRaises(PluginError) as ctx:
            self.manager.load("dup")
        self.assertIn("already registered", str(ctx.exception))

    def test_discover_keeps_loaded_and_drops_removed(self):
        write_plugin(self.plugins_dir, "keep", {"api_version": 1, "entry": "main.py"}, "def register(api):\n    api.log('hi')\n")
        self.manager.discover()
        self.manager.load("keep")
        self.manager.discover()
        self.assertTrue(self.manager.list()[0]["loaded"])
        shutil.rmtree(self.plugins_dir / "keep")
        self.assertEqual(self.manager.discover(), [])
        self.assertEqual(self.manager.report_sections(), [])


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    SAMPLE = {
        "tool": {"name": "TDX-IRISW", "version": "0.3.0"},
        "generated_at": "2026-12-19T10:00:00Z",
        "device": {"root": True, "manufacturer": "TestVendor", "model": "TestModel", "android": "16", "sdk": "36", "kernel": "6.1", "root_manager": "KernelSU", "selinux": "Enforcing", "injector_present": "yes"},
        "package": {"package": "com.whatsapp", "version_name": "2.26.49.97", "version_code": 264909700, "min_sdk": 23, "target_sdk": 36, "uid": 10123},
        "runtime": {"attached": True, "pid": 16000, "uptime_seconds": 12.5, "hook_events_buffered": 2, "hello": {"arch": "arm64"}},
        "hooks": [{"id": 1, "signature": "A.m()", "mode": "observe", "calls": 3, "events": 3}],
        "discovery": {"class_count": 3, "dex_files": ["classes.dex", "classes2.dex"]},
        "database": {"msgstore": {"snapshot": {"size_bytes": 123}, "table_count": 7, "key_counts": {"message": 6}}, "wa": {"error": "no snapshot"}},
        "messaging": {"messages": {"total": 6, "sent": 2, "received": 4, "starred": 1, "first_message_at": "a", "last_message_at": "b"}, "chats": {"visible": 3, "archived": 1, "hidden": 1}, "media": {"items": 2}, "quoted_messages": 1, "message_types": [{"label": "text", "count": 3}]},
        "profile": {"prefs_available": True, "keys_present": {"self_lid": True, "cc": False}, "contacts": {"total": 3, "whatsapp_users": 3, "business": 1}, "activity": {"sent": 2, "received": 4}},
        "media": {"records": {"items": 2, "bytes": 14393}, "directories": {"available": True, "total_files": 3, "total_bytes": 300, "categories": [{"name": "Images"}]}},
        "compatibility": {"reference_build": {"package": "com.whatsapp", "version_name": "2.26.49.97", "android": "16"}, "observed_version": "2.26.49.97", "summary": {"present": 9, "absent": 1, "unknown": 3}, "anchors": [{"label": "Bundle", "target": "android.os.Bundle", "status": "verified", "presence": {"state": "present"}}]},
        "errors": [{"time": "2026-12-19T09:00:00Z", "kind": "api.error", "message": "boom"}],
    }

    def test_render_markdown_sections(self):
        sections = [
            {"plugin": "p", "id": "s", "title": "My Section", "ok": True, "lines": ["one", "two"], "error": None},
            {"plugin": "q", "id": "f", "title": "Broken", "ok": False, "lines": [], "error": "ValueError: nope"},
            {"plugin": "r", "id": "e", "title": "Empty", "ok": True, "lines": [], "error": None},
        ]
        text = render_markdown(self.SAMPLE, sections)
        self.assertTrue(text.startswith("# TDX-IRISW Report\n"))
        for needle in (
            "## Device", "TestVendor TestModel", "## Target package", "Version: 2.26.49.97 (code 264909700)",
            "State: attached to pid 16000 (arm64)", "A.m()", "Indexed 3 classes across 2 DEX files",
            "`msgstore`: 123 bytes, 7 tables, state=snapshot, freshness=unknown, age=n/a, read-only. message=6",
            "`wa`: no snapshot",
            "Messages: 6 (sent 2, received 4, starred 1)", "text=3", "Preferences readable: yes",
            "self_lid=yes", "Own activity: 2 sent, 4 received", "Database records: 2 items, 14.1 KB",
            "15.0 KB" if False else "Reference build: com.whatsapp 2.26.49.97 on Android 16",
            "Anchors: 9 present, 1 absent, 3 unknown", "### My Section (p)", "- one", "- two",
            "Section failed: ValueError: nope", "(empty section)", "`api.error`: boom",
        ):
            self.assertIn(needle, text)
        empty = render_markdown({})
        self.assertIn("Device facts were not collected.", empty)
        self.assertIn("Package facts unavailable.", empty)
        self.assertIn("State: detached", empty)
        self.assertIn("DEX index has not been built.", empty)
        self.assertIn("No snapshots collected.", empty)
        self.assertIn("No msgstore snapshot available.", empty)
        self.assertIn("Profile data unavailable.", empty)
        self.assertIn("Media data unavailable.", empty)
        self.assertIn("Compatibility evaluation has not been run.", empty)
        self.assertIn("No errors recorded in the event log.", empty)
        self.assertEqual(fmt_bytes(0), "0 B")
        self.assertEqual(fmt_bytes(1536), "1.5 KB")
        self.assertEqual(fmt_bytes("nope"), "n/a")

    def test_generate_list_load(self):
        reports_dir = self.root / "reports"
        plugins_dir = self.root / "plugins"
        shutil.copytree(REPO_ROOT / "examples" / "plugins" / "runtime-notes", plugins_dir / "runtime-notes")
        manager = PluginManager(plugins_dir)
        manager.discover()
        manager.load("runtime-notes")
        generator = ReportGenerator(reports_dir, plugin_manager=manager)
        self.assertEqual(generator.list(), [])
        with self.assertRaises(ValueError):
            generator.generate({}) if False else generator.load("nope")
        first = generator.generate(self.SAMPLE)
        self.assertRegex(first["id"], r"^report-\d{8}-\d{6}-\d{3}$")
        self.assertEqual(first["plugin_sections"][0]["plugin"], "runtime-notes")
        self.assertTrue(first["plugin_sections"][0]["ok"])
        self.assertTrue(Path(first["files"]["markdown"]).is_file())
        self.assertTrue(Path(first["files"]["json"]).is_file())
        self.assertIn("## Plugin sections", first["markdown"])
        document = json.loads(first["json"])
        self.assertEqual(document["id"], first["id"])
        self.assertEqual(document["plugin_sections"][0]["plugin"], "runtime-notes")
        self.assertEqual(document["data"]["runtime"]["pid"], 16000)

        second = generator.generate({"tool": {"name": "TDX-IRISW", "version": "0.3.0"}})
        time_ids = sorted([first["id"], second["id"]])
        listing = generator.list()
        self.assertEqual([item["id"] for item in listing], sorted([first["id"], second["id"]], reverse=True))
        for item in listing:
            self.assertIn("generated_at", item)
            self.assertGreater(item["json_bytes"], 0)
            self.assertGreater(item["markdown_bytes"], 0)

        loaded_json = generator.load(first["id"], "json")
        self.assertEqual(loaded_json["format"], "json")
        self.assertEqual(json.loads(loaded_json["content"])["id"], first["id"])
        loaded_md = generator.load(first["id"], "md")
        self.assertEqual(loaded_md["content"], first["markdown"])
        with self.assertRaises(ValueError):
            generator.load(first["id"], "txt")
        with self.assertRaises(ValueError):
            generator.load("../escape", "json")
        with self.assertRaises(FileNotFoundError):
            generator.load("report-20000101-000000-000", "json")

        # Corrupt reports are listed with an error, not raised.
        (reports_dir / "report-20000101-000000-001.json").write_text("{broken", encoding="utf-8")
        broken = [item for item in generator.list() if item["id"] == "report-20000101-000000-001"][0]
        self.assertIn("error", broken)
        (reports_dir / "unrelated.json").write_text("{}", encoding="utf-8")
        self.assertEqual(len(generator.list()), 3)

    def test_same_millisecond_reports_do_not_collide(self):
        reports_dir = self.root / "reports"
        generator = ReportGenerator(reports_dir)
        fixed = 1766150000.123
        base = datetime.fromtimestamp(fixed, tz=timezone.utc).strftime("%Y%m%d-%H%M%S-123")
        next_stamp = datetime.fromtimestamp(fixed + 0.001, tz=timezone.utc).strftime("%Y%m%d-%H%M%S-124")
        with mock.patch("irisw.reporting.time.time", return_value=fixed):
            first = generator.generate({})
            second = generator.generate({})
        self.assertEqual(first["id"], f"report-{base}")
        self.assertEqual(second["id"], f"report-{next_stamp}")
        self.assertEqual([item["id"] for item in generator.list()], [second["id"], first["id"]])

    def test_plugin_failure_inside_report_is_contained(self):
        reports_dir = self.root / "reports"
        plugins_dir = self.root / "plugins"
        write_plugin(plugins_dir, "boom", {"api_version": 1, "entry": "main.py"}, "def register(api):\n    api.register_report_section('s', 'S', lambda ctx: 1/0)\n")
        manager = PluginManager(plugins_dir)
        manager.discover()
        manager.load("boom")
        generator = ReportGenerator(reports_dir, plugin_manager=manager)
        result = generator.generate({})
        self.assertFalse(result["plugin_sections"][0]["ok"])
        self.assertIn("ZeroDivisionError", result["plugin_sections"][0]["error"])
        self.assertIn("Section failed: ZeroDivisionError", result["markdown"])


if __name__ == "__main__":
    unittest.main()
