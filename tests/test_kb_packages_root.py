import json
import shutil
import tempfile
import unittest
from pathlib import Path

from tests.support import (
    DUMPSYS_OUTPUT,
    PS_OUTPUT,
    REPO_ROOT,
    FakeRoot,
    make_msgstore,
    make_wa,
)

from irisw.config import MAX_EVENT_LOG, REMOTE_INJECTOR, Paths, VERSION, builtin_scripts_dir, knowledge_path
from irisw.kb import KnowledgeBase
from irisw.monitoring import EventLog, iso_time
from irisw.packages import (
    PackageInfo,
    WhatsAppManager,
    filter_package,
    parse_dumpsys_package,
    parse_pm_path,
    parse_ps,
)
from irisw.root import CommandResult, RootAccess, RootError, quote


class QuoteTests(unittest.TestCase):
    def test_quote_wraps_in_single_quotes(self):
        self.assertEqual(quote("/data/local/tmp/irisw"), "/data/local/tmp/irisw")
        self.assertEqual(quote("a b"), "'a b'")
        self.assertEqual(quote("it's"), "'it'\"'\"'s'")
        self.assertEqual(quote("$(rm -rf /)"), "'$(rm -rf /)'")


class EventLogTests(unittest.TestCase):
    def test_add_since_tail_stats_clear(self):
        log = EventLog(maxlen=5)
        first = log.add("a", "one")
        self.assertEqual(first["seq"], 1)
        self.assertEqual(first["level"], "info")
        log.error("b", "boom", {"k": 1})
        self.assertEqual(log.last_seq(), 2)
        self.assertEqual(len(log.since(0)), 2)
        self.assertEqual([e["kind"] for e in log.since(1)], ["b"])
        self.assertEqual(log.since(0, level="error")[0]["message"], "boom")
        self.assertEqual(log.since(0, kind="a")[0]["seq"], 1)
        self.assertEqual(log.tail(limit=1)[0]["seq"], 2)
        stats = log.stats()
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["errors"], 1)
        self.assertEqual(stats["by_kind"], {"a": 1, "b": 1})
        self.assertEqual(stats["last_seq"], 2)
        for i in range(10):
            log.add("n", str(i))
        self.assertEqual(len(log.tail(limit=100)), 5)
        self.assertEqual(log.tail(limit=100)[-1]["message"], "9")
        self.assertEqual(log.stats()["total"], 5)
        self.assertRegex(first["time"], r"^2026-|^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        log.clear()
        self.assertEqual(log.tail(), [])
        self.assertEqual(log.last_seq(), 12)  # sequence stays monotonic after clear
        self.assertRegex(iso_time(1700000000), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z$")

        bounded = EventLog(maxlen=MAX_EVENT_LOG)
        self.assertEqual(bounded._events.maxlen, MAX_EVENT_LOG)


class PackageParsingTests(unittest.TestCase):
    def test_parse_ps_and_filter(self):
        rows = parse_ps(PS_OUTPUT + "\ngarbage line\n")
        self.assertEqual([(r.pid, r.user, r.name) for r in rows], [
            (16000, "u0_a123", "com.whatsapp"),
            (16500, "u0_a123", "com.whatsapp:secondary"),
            (100, "system", "system_server"),
        ])
        procs = filter_package(rows)
        self.assertEqual([p["pid"] for p in procs], [16000, 16500])
        self.assertTrue(procs[0]["is_main"])
        self.assertEqual(procs[0]["role"], "main")
        self.assertEqual(procs[1]["role"], "secondary")
        self.assertFalse(procs[1]["is_main"])
        self.assertEqual(filter_package(rows, "com.other"), [])

    def test_parse_dumpsys_and_pm_path(self):
        info = parse_dumpsys_package(DUMPSYS_OUTPUT)
        self.assertEqual(info.package, "com.whatsapp")
        self.assertEqual(info.version_name, "2.26.49.97")
        self.assertEqual(info.version_code, 264909700)
        self.assertEqual(info.min_sdk, 23)
        self.assertEqual(info.target_sdk, 36)
        self.assertEqual(info.code_path, "/data/app/~~abc/com.whatsapp-xyz")
        self.assertEqual(info.uid, 10123)
        self.assertEqual(info.last_update, "2026-12-01 10:00:00")
        self.assertEqual(info.first_install, "2026-01-01 09:00:00")
        empty = parse_dumpsys_package("")
        self.assertIsNone(empty.version_name)
        self.assertEqual(PackageInfo("com.x").as_dict()["package"], "com.x")
        self.assertEqual(
            parse_pm_path("package:/data/app/base.apk\njunk\npackage:/data/app/split.apk\n"),
            ["/data/app/base.apk", "/data/app/split.apk"],
        )

    def test_manager_processes_apk_and_pick_target(self):
        root = FakeRoot()
        manager = WhatsAppManager(root)
        procs = manager.processes()
        self.assertEqual([p["pid"] for p in procs], [16000, 16500])
        self.assertEqual(manager.base_apk(), "/data/app/~~abc/com.whatsapp-xyz/base.apk")
        info = manager.package_info()
        self.assertEqual(info.version_name, "2.26.49.97")
        self.assertEqual(info.base_apk, "/data/app/~~abc/com.whatsapp-xyz/base.apk")
        self.assertEqual(manager.pick_target()["pid"], 16000)
        self.assertEqual(manager.pick_target(16500)["name"], "com.whatsapp:secondary")
        with self.assertRaises(RuntimeError):
            manager.pick_target(999)
        with self.assertRaises(RuntimeError):
            manager.pick_target(100)

        class EmptyRoot(FakeRoot):
            def run(self, command, timeout=None, input_bytes=None):
                if command.startswith("ps -A"):
                    return CommandResult(0, "  PID USER NAME\n  100 system system_server\n", "")
                return super().run(command, timeout, input_bytes)

        with self.assertRaises(RuntimeError):
            WhatsAppManager(EmptyRoot()).pick_target()


class RootAccessTests(unittest.TestCase):
    def test_runner_wrapping_and_errors(self):
        calls = []

        def runner(command, input_bytes, timeout):
            calls.append((command, input_bytes, timeout))
            if command == "id -u":
                return CommandResult(0, "0\n", "")
            if command == "cat /x":
                return CommandResult(0, "a" * 50, "")
            if command == "sha256sum /x":
                return CommandResult(0, "abc123  /x\n", "")
            if command == "test -e /yes":
                return CommandResult(0, "", "")
            if command == "test -e /no":
                return CommandResult(1, "", "")
            if command == "bad":
                return CommandResult(2, "", "no such thing\n")
            return CommandResult(0, "", "")

        root = RootAccess(runner=runner, timeout=7)
        self.assertTrue(root.available())
        self.assertEqual(root.read_text("/x", max_bytes=10), "a" * 10)
        self.assertEqual(root.sha256("/x"), "abc123")
        self.assertTrue(root.exists("/yes"))
        self.assertFalse(root.exists("/no"))
        self.assertIsNone(root.sha256("/missing"))
        result = root.run("bad")
        self.assertFalse(result.ok)
        with self.assertRaises(RootError) as ctx:
            root.run_checked("bad")
        self.assertIn("no such thing", str(ctx.exception))
        root.stage_bytes("/remote/f", b"payload", mode=0o755)
        self.assertEqual(calls[-1][1], b"payload")
        self.assertIn("chmod 755", calls[-1][0])
        root.unfreeze(16000)
        self.assertIn("cmd activity unfreeze --sticky 16000", calls[-1][0])

    def test_facts_from_script_output(self):
        root = RootAccess(runner=lambda c, i, t: CommandResult(0, "su_uid=0\nmanufacturer=TestVendor\nmodel=M\n", ""))
        facts = root.facts()
        self.assertTrue(facts["root"])
        self.assertEqual(facts["model"], "M")
        self.assertIsNone(facts["su_error"])
        denied = RootAccess(runner=lambda c, i, t: CommandResult(1, "", "su: denied"))
        facts = denied.facts()
        self.assertFalse(facts["root"])
        self.assertIn("denied", facts["su_error"])


class KnowledgeBaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.data = json.loads(knowledge_path().read_text(encoding="utf-8"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_bundled_knowledge_shape(self):
        kb = KnowledgeBase()
        self.assertEqual(kb.raw()["reference_build"]["version_name"], "2.26.49.97")
        self.assertGreaterEqual(len(kb.anchors), 10)
        self.assertEqual(len(kb.limits), 5)
        types = {a["type"] for a in kb.anchors}
        self.assertEqual(types, {"class", "table", "pref"})
        self.assertEqual(kb.anchors[0]["status"], "verified")
        for anchor in kb.anchors:
            self.assertIn(anchor["status"], ("verified", "observed", "candidate"))
            self.assertTrue(anchor["label"])
            self.assertTrue(anchor["target"])
        for limit in kb.limits:
            self.assertTrue(limit["title"])
            self.assertTrue(limit["detail"])
            self.assertTrue(limit["id"])

    def test_evaluate_with_no_probes_is_all_unknown(self):
        kb = KnowledgeBase()
        result = kb.evaluate(None, None, None, None)
        self.assertEqual(result["summary"], {"present": 0, "absent": 0, "unknown": len(kb.anchors)})
        self.assertIsNone(result["observed_version"])
        self.assertIsNone(result["version_matches_reference"])
        self.assertTrue(all(a["presence"]["state"] == "unknown" for a in result["anchors"]))

    def test_evaluate_with_probes(self):
        path = self.root / "kb.json"
        data = {
            "schema": 1,
            "updated": "2026-12-19",
            "reference_build": {"package": "com.whatsapp", "version_name": "2.26.49.97", "android": "16"},
            "anchors": [
                {"id": "c1", "type": "class", "target": "a.B", "label": "B", "status": "verified"},
                {"id": "c2", "type": "class", "target": "a.C", "label": "C", "status": "experimental"},
                {"id": "c3", "type": "class", "target": "a.D", "label": "D", "status": "verified"},
                {"id": "c4", "type": "class", "target": "a.E", "label": "E", "status": "verified"},
                {"id": "t1", "type": "table", "target": "msgstore.db:chat", "label": "chat", "status": "verified"},
                {"id": "t2", "type": "table", "target": "msgstore.db:gone", "label": "gone", "status": "verified"},
                {"id": "p1", "type": "pref", "target": "prefs.xml:self_lid", "label": "self", "status": "verified"},
                {"id": "p2", "type": "pref", "target": "prefs.xml:missing", "label": "missing", "status": "verified"},
            ],
            "limits": [{"title": "limit", "detail": "detail", "status": "unsupported"}],
        }
        path.write_text(json.dumps(data), encoding="utf-8")
        kb = KnowledgeBase(path)

        def class_lookup(name):
            if name == "a.B":
                return {"dex": True, "live": True}
            if name == "a.C":
                return {"dex": True}
            if name == "a.D":
                return {"dex": False}
            raise RuntimeError("probe broke")

        def table_lookup(db_name, table):
            if db_name == "msgstore.db":
                return table == "chat"
            return None

        def pref_lookup(file_name, key):
            if file_name != "prefs.xml":
                return False
            return key == "self_lid"

        result = kb.evaluate({"version_name": "2.26.49.97"}, class_lookup, table_lookup, pref_lookup)
        by_id = {a["id"]: a for a in result["anchors"]}
        self.assertEqual(by_id["c1"]["presence"]["state"], "present")
        self.assertEqual(by_id["c1"]["presence"]["sources"], {"dex": True, "live": True})
        self.assertEqual(by_id["c2"]["presence"]["state"], "present")
        self.assertEqual(by_id["c3"]["presence"]["state"], "absent")
        self.assertEqual(by_id["c4"]["presence"]["state"], "unknown")
        self.assertIn("probe broke", by_id["c4"]["presence"]["sources"]["error"])
        self.assertEqual(by_id["t1"]["presence"]["state"], "present")
        self.assertEqual(by_id["t2"]["presence"]["state"], "absent")
        self.assertEqual(by_id["p1"]["presence"]["state"], "present")
        self.assertEqual(by_id["p2"]["presence"]["state"], "absent")
        self.assertEqual(result["summary"], {"present": 4, "absent": 3, "unknown": 1})
        self.assertTrue(result["version_matches_reference"])
        self.assertEqual(result["observed_version"], "2.26.49.97")
        older = kb.evaluate({"version_name": "2.25.0.0"}, class_lookup, table_lookup, pref_lookup)
        self.assertFalse(older["version_matches_reference"])

    def test_bundled_kb_with_tables(self):
        self.tmp_db = self.root / "db"
        self.tmp_db.mkdir()
        make_msgstore(self.tmp_db / "msgstore.db")
        make_wa(self.tmp_db / "wa.db")

        kb = KnowledgeBase()
        tables = {
            ("msgstore.db", "chat"), ("msgstore.db", "jid"), ("msgstore.db", "message"),
            ("msgstore.db", "message_media"), ("msgstore.db", "message_quoted"),
            ("wa.db", "wa_contacts"),
        }
        result = kb.evaluate(
            {"version_name": "2.26.49.97"},
            lambda name: {"dex": name in ("android.os.Bundle", "com.whatsapp.jobqueue.job.SendE2EMessageJob")},
            lambda db, table: (db, table) in tables,
            lambda f, key: key == "self_lid",
        )
        by_id = {a["id"]: a for a in result["anchors"]}
        self.assertEqual(by_id["framework.bundle"]["presence"]["state"], "present")
        self.assertEqual(by_id["wa.send-e2e-message-job"]["presence"]["state"], "present")
        self.assertEqual(by_id["framework.activity-thread"]["presence"]["state"], "absent")
        self.assertEqual(by_id["db.msgstore.message_types"]["presence"]["state"], "absent")
        self.assertEqual(by_id["db.wa.contacts"]["presence"]["state"], "present")
        self.assertEqual(by_id["prefs.self-identity"]["presence"]["state"], "present")
        self.assertEqual(result["summary"]["present"], 9)
        self.assertEqual(result["summary"]["absent"], 4)
        self.assertEqual(len(result["limits"]), 5)


class ConfigTests(unittest.TestCase):
    def test_paths_and_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = Paths(Path(tmp) / "home").ensure()
            for field in ("home", "cache", "snapshots", "reports", "scripts", "plugins"):
                self.assertTrue(Path(paths.as_dict()[field]).is_dir(), field)
            self.assertTrue(paths.logs.is_dir())
            self.assertTrue(paths.as_dict()["home"].endswith("home"))
        self.assertEqual(VERSION, "0.3.0")
        self.assertTrue(knowledge_path().is_file())
        self.assertTrue(REMOTE_INJECTOR.startswith("/data/local/tmp/"))
        builtin = builtin_scripts_dir()
        self.assertIsNotNone(builtin)
        self.assertTrue((builtin / "runtime-selftest.json").is_file())
        self.assertEqual(len(list((REPO_ROOT / "examples" / "scripts").glob("*.json"))), 2)


if __name__ == "__main__":
    unittest.main()
