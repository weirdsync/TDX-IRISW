import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from tests.support import (
    CLONE_DUMPSYS_OUTPUT,
    CLONE_PM_PATH_10,
    CLONE_PS_OUTPUT,
    DUMPSYS_USER_OUTPUT,
    PM_LIST_U_OUTPUT,
    PM_USERS_OUTPUT,
    PREFS_XML,
    FakeRoot,
    FakeRuntime,
    make_msgstore,
    make_wa,
)

from irisw.cli import build_parser, main
from irisw.config import Paths
from irisw.features import DatabaseManager, MediaInspector, ProfileInspector
from irisw.monitoring import EventLog
from irisw.packages import (
    WhatsAppManager,
    parse_dumpsys_package,
    parse_dumpsys_users,
    parse_pm_list_u,
    parse_pm_users,
)
from irisw.service import IrisW
from irisw.target import Target


def clone_root(copy_map=None, probe_output=None):
    root = FakeRoot(
        copy_map=copy_map,
        ps_output=CLONE_PS_OUTPUT,
        dumpsys_output=CLONE_DUMPSYS_OUTPUT,
        pm_list_u_output=PM_LIST_U_OUTPUT,
        dumpsys_user_output=DUMPSYS_USER_OUTPUT,
        pm_users_output=PM_USERS_OUTPUT,
        probe_output=probe_output,
        pm_paths={0: "package:/data/app/~~zero/com.whatsapp/base.apk\n", 10: CLONE_PM_PATH_10},
    )
    root.files["/data/user/10/com.whatsapp/shared_prefs/com.whatsapp_preferences_light.xml"] = PREFS_XML.encode("utf-8")
    return root


class TargetModelTests(unittest.TestCase):
    def test_default_and_clone_paths(self):
        default = Target()
        self.assertEqual(default.package, "com.whatsapp")
        self.assertEqual(default.user_id, 0)
        self.assertEqual(default.key, "com.whatsapp@0")
        self.assertEqual(default.dir_name, "com.whatsapp.user0")
        self.assertTrue(default.is_default)
        self.assertEqual(default.data_dir, "/data/user/0/com.whatsapp")
        self.assertEqual(default.db_dir, "/data/user/0/com.whatsapp/databases")
        self.assertEqual(default.prefs_remote, "/data/user/0/com.whatsapp/shared_prefs/com.whatsapp_preferences_light.xml")
        self.assertEqual(default.avatars_remote, "/data/user/0/com.whatsapp/files/Avatars")
        self.assertEqual(default.media_root, "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media")

        clone = Target("com.whatsapp", 10)
        self.assertEqual(clone.key, "com.whatsapp@10")
        self.assertEqual(clone.dir_name, "com.whatsapp.user10")
        self.assertFalse(clone.is_default)
        self.assertEqual(clone.data_dir, "/data/user/10/com.whatsapp")
        self.assertEqual(clone.media_root, "/storage/emulated/10/Android/media/com.whatsapp/WhatsApp/Media")
        payload = clone.as_dict()
        self.assertEqual(payload["user_id"], 10)
        self.assertEqual(payload["db_dir"], "/data/user/10/com.whatsapp/databases")

        variant = Target("com.variant.wa", 10)
        self.assertEqual(variant.media_root, "/storage/emulated/10/Android/media/com.variant.wa/WhatsApp/Media")
        self.assertEqual(variant.prefs_remote, "/data/user/10/com.variant.wa/shared_prefs/com.whatsapp_preferences_light.xml")

    def test_validation(self):
        for bad in ("", "whatsapp", "com..x", "-bad.pkg", "com.whatsapp;rm -rf /"):
            with self.assertRaises(ValueError):
                Target(bad, 0)
        for bad_user in (-1, 1000, "x"):
            with self.assertRaises(ValueError):
                Target("com.whatsapp", bad_user)
        self.assertEqual(Target("com.whatsapp", "10").user_id, 10)

    def test_paths_per_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = Paths(tmp).ensure()
            default = Target()
            clone = Target("com.whatsapp", 10)
            self.assertEqual(paths.snapshots_for(default), paths.snapshots)
            self.assertEqual(paths.cache_for(default), paths.cache)
            self.assertEqual(paths.snapshots_for(clone), paths.snapshots / "targets" / "com.whatsapp.user10")
            self.assertEqual(paths.cache_for(clone), paths.cache / "targets" / "com.whatsapp.user10")


class TargetParsingTests(unittest.TestCase):
    def test_parse_pm_list_and_users(self):
        entries = parse_pm_list_u(PM_LIST_U_OUTPUT)
        self.assertIn({"package": "com.whatsapp", "user_id": 0, "uid": 10123, "app_id": 10123}, entries)
        self.assertIn({"package": "com.whatsapp", "user_id": 10, "uid": 1010123, "app_id": 10123}, entries)
        self.assertEqual(len([e for e in entries if e["package"] == "com.whatsapp"]), 2)

        pm = parse_pm_users(PM_USERS_OUTPUT)
        self.assertEqual([(u["user_id"], u["running"]) for u in pm], [(0, True), (10, True)])
        self.assertFalse(any("name" in u or "Profile" in str(u) for u in pm))

        users = parse_dumpsys_users(DUMPSYS_USER_OUTPUT)
        self.assertEqual(len(users), 2)
        clone = next(u for u in users if u["user_id"] == 10)
        self.assertEqual(clone["user_type"], "CLONE")
        self.assertFalse(clone["is_primary"])
        self.assertEqual(clone["parent_id"], 0)
        self.assertEqual(clone["state"], "RUNNING_UNLOCKED")

    def test_parse_dumpsys_per_user(self):
        clone = parse_dumpsys_package(CLONE_DUMPSYS_OUTPUT, "com.whatsapp", 10)
        self.assertEqual(clone.user_id, 10)
        self.assertEqual(clone.uid, 1010123)
        self.assertEqual(clone.app_id, 10123)
        self.assertTrue(clone.installed)
        self.assertEqual(clone.data_dir, "/data/user/10/com.whatsapp")
        self.assertEqual(clone.version_name, "2.26.49.97")

        default = parse_dumpsys_package(CLONE_DUMPSYS_OUTPUT, "com.whatsapp", 0)
        self.assertEqual(default.uid, 10123)
        self.assertEqual(default.data_dir, "/data/user/0/com.whatsapp")

        missing = parse_dumpsys_package(CLONE_DUMPSYS_OUTPUT, "com.whatsapp", 11)
        self.assertFalse(missing.installed)
        self.assertIsNone(missing.data_dir)


class TargetManagerTests(unittest.TestCase):
    def test_clone_process_package_and_apk(self):
        root = clone_root()
        manager = WhatsAppManager(root, target=Target("com.whatsapp", 10))
        procs = manager.processes()
        self.assertEqual([p["pid"] for p in procs], [21000, 21500])
        self.assertTrue(all(p["user_id"] == 10 for p in procs))
        self.assertEqual(manager.pick_target()["pid"], 21000)
        self.assertEqual(manager.pick_target(21500)["name"], "com.whatsapp:secondary")
        with self.assertRaises(RuntimeError):
            manager.pick_target(16000)

        info = manager.package_info()
        self.assertEqual(info.user_id, 10)
        self.assertEqual(info.uid, 1010123)
        self.assertTrue(info.installed)
        self.assertEqual(info.data_dir, "/data/user/10/com.whatsapp")
        self.assertEqual(info.base_apk, CLONE_PM_PATH_10.splitlines()[0].split(":", 1)[1])
        self.assertIn("pm path --user 10 com.whatsapp", root.calls)

    def test_discover_targets_marks_clone(self):
        root = clone_root()
        manager = WhatsAppManager(root)
        targets = manager.discover_targets()
        self.assertEqual([(t["package"], t["user_id"]) for t in targets], [("com.whatsapp", 0), ("com.whatsapp", 10)])
        default = targets[0]
        clone = targets[1]
        self.assertFalse(default["clone"])
        self.assertTrue(default["running"])
        self.assertEqual(default["main_pid"], 16000)
        self.assertTrue(clone["clone"])
        self.assertEqual(clone["uid"], 1010123)
        self.assertEqual(clone["user_type"], "CLONE")
        self.assertEqual(clone["user_state"], "RUNNING_UNLOCKED")
        self.assertEqual(clone["main_pid"], 21000)
        self.assertEqual(clone["data_dir"], "/data/user/10/com.whatsapp")
        self.assertIn("clone", clone["label"])

    def test_discover_probes_non_named_packages(self):
        root = clone_root(probe_output="org.example.mirror:0\n")
        targets = WhatsAppManager(root).discover_targets()
        keys = [t["key"] for t in targets]
        self.assertIn("org.example.mirror@0", keys)
        self.assertIn("for spec in", " ".join(root.calls))


class TargetServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        source = self.dir / "source"
        source.mkdir()
        make_msgstore(source / "msgstore.db")
        make_wa(source / "wa.db")
        self.root = clone_root(
            copy_map={
                "/data/user/0/com.whatsapp/databases/msgstore.db": str(source / "msgstore.db"),
                "/data/user/0/com.whatsapp/databases/wa.db": str(source / "wa.db"),
                "/data/user/10/com.whatsapp/databases/msgstore.db": str(source / "msgstore.db"),
                "/data/user/10/com.whatsapp/databases/wa.db": str(source / "wa.db"),
            }
        )
        self.paths = Paths(self.dir / "home").ensure()
        self.runtime = FakeRuntime()
        self.service = IrisW(
            paths=self.paths,
            root=self.root,
            events=EventLog(),
            runtime_factory=lambda: self.runtime,
        )

    def tearDown(self):
        self.service.shutdown()
        self.tmp.cleanup()

    def test_targets_list_and_switch(self):
        listed = self.service.targets_list()
        self.assertEqual(listed["current"]["key"], "com.whatsapp@0")
        self.assertTrue(listed["current"]["is_default"])
        keys = [t["key"] for t in listed["targets"]]
        self.assertEqual(keys, ["com.whatsapp@0", "com.whatsapp@10"])
        self.assertTrue(next(t for t in listed["targets"] if t["key"] == "com.whatsapp@0")["current"])
        self.assertFalse(next(t for t in listed["targets"] if t["key"] == "com.whatsapp@10")["current"])

        switched = self.service.set_target("com.whatsapp", 10)
        self.assertEqual(switched["key"], "com.whatsapp@10")
        self.assertEqual(self.service.db.source_dir, "/data/user/10/com.whatsapp/databases")
        self.assertEqual(self.service.db.data_dir, self.paths.snapshots / "targets" / "com.whatsapp.user10")
        self.assertEqual(self.service.media.media_root, Path("/storage/emulated/10/Android/media/com.whatsapp/WhatsApp/Media"))
        self.assertEqual(self.service.profile.prefs_remote, "/data/user/10/com.whatsapp/shared_prefs/com.whatsapp_preferences_light.xml")
        self.assertEqual(self.service.profile.avatars_remote, "/data/user/10/com.whatsapp/files/Avatars")
        own = self.service.profile_own()
        self.assertIsNone(own["prefs_error"])
        self.assertEqual(own["prefs_source"], "root:/data/user/10/com.whatsapp/shared_prefs/com.whatsapp_preferences_light.xml")

        refreshed = self.service.db_refresh()
        self.assertTrue(refreshed["databases"]["msgstore"]["ok"])
        self.assertEqual(
            self.service.db.snapshot_info("msgstore")["source"],
            "root:/data/user/10/com.whatsapp/databases/msgstore.db",
        )
        self.assertFalse(self.paths.snapshots.joinpath("msgstore.db").exists())

        overview = self.service.overview()
        self.assertEqual(overview["target"]["key"], "com.whatsapp@10")
        report = self.service.report_data()
        self.assertEqual(report["target"]["user_id"], 10)
        md = self.service.reports.generate(report)["markdown"]
        self.assertIn("## Target instance", md)
        self.assertIn("Android user: 10", md)
        self.assertIn("/data/user/10/com.whatsapp", md)

        # Switching back keeps the clone snapshot separate and restores default paths.
        self.service.set_target("com.whatsapp", 0)
        self.assertEqual(self.service.target, Target())
        self.assertFalse(self.service.db.snapshot_exists("msgstore"))
        self.assertTrue((self.paths.snapshots / "targets" / "com.whatsapp.user10" / "msgstore.db").exists())
        self.assertIn("target.changed", [e["kind"] for e in self.service.events.tail(20)])

        with self.assertRaises(ValueError):
            self.service.set_target("com.whatsapp", 1000)

    def test_switch_detaches_runtime_and_targets_attach(self):
        attached = self.service.attach()
        self.assertEqual(attached["pid"], 16000)
        self.assertTrue(self.runtime.is_attached())
        self.service.set_target("com.whatsapp", 10)
        self.assertFalse(self.runtime.is_attached())
        self.assertEqual(self.service.overview()["target"]["user_id"], 10)

        attached = self.service.attach()
        self.assertEqual(attached["pid"], 21000)
        self.assertEqual(attached["target"]["user_id"], 10)
        loaded = self.service.classes_loaded(prefix="", limit=5)
        self.assertEqual(loaded["prefix"], "com.whatsapp")

    def test_feature_inspection_follows_target_paths(self):
        profile = ProfileInspector(
            self.service.db,
            self.service.contacts,
            root=self.root,
            prefs_remote=Target("com.whatsapp", 10).prefs_remote,
            avatars_remote=Target("com.whatsapp", 10).avatars_remote,
        )
        own = profile.own_profile()
        self.assertIn("/data/user/10/com.whatsapp", own["prefs_source"])
        media = MediaInspector(self.service.db, media_root=Target("com.whatsapp", 10).media_root)
        self.assertIn("/storage/emulated/10/", media.summary()["media_root"])


class TargetCliAndApiTests(unittest.TestCase):
    def test_parser_and_bad_user(self):
        parser = build_parser()
        args = parser.parse_args(["--package", "com.whatsapp", "--user", "10", "targets"])
        self.assertEqual(args.package, "com.whatsapp")
        self.assertEqual(args.user, 10)
        self.assertEqual(args.command, "targets")
        defaults = parser.parse_args(["targets"])
        self.assertIsNone(defaults.package)
        self.assertIsNone(defaults.user)
        self.assertIsNone(defaults.media_root)

        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["--home", tmp, "--user", "1000", "targets"])
            self.assertEqual(code, 2)
            self.assertIn("out of range", err.getvalue())

    def test_target_http_routes(self):
        from irisw.server import create_server

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = clone_root()
            paths = Paths(base / "home").ensure()
            runtime = FakeRuntime()
            service = IrisW(paths=paths, root=root, events=EventLog(), runtime_factory=lambda: runtime)
            server = create_server(service, port=0, quiet=True)
            import threading

            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            port = server.server_address[1]

            def call(method, path, body=None):
                import http.client

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                data = json.dumps(body).encode("utf-8") if body is not None else None
                headers = {"Content-Type": "application/json"} if body is not None else {}
                headers["X-IRISW-Token"] = server.token
                conn.request(method, path, body=data, headers=headers)
                response = conn.getresponse()
                payload = json.loads(response.read())
                conn.close()
                return response.status, payload

            try:
                status, payload = call("GET", "/api/targets")
                self.assertEqual(status, 200)
                self.assertEqual(payload["data"]["current"]["key"], "com.whatsapp@0")
                self.assertEqual([t["key"] for t in payload["data"]["targets"]], ["com.whatsapp@0", "com.whatsapp@10"])

                status, payload = call("GET", "/api/target")
                self.assertEqual(payload["data"]["user_id"], 0)

                status, payload = call("POST", "/api/target/select", {"key": "com.whatsapp@10"})
                self.assertEqual(status, 200, payload)
                self.assertEqual(payload["data"]["key"], "com.whatsapp@10")

                status, payload = call("GET", "/api/package")
                self.assertEqual(status, 200)
                self.assertEqual(payload["data"]["target"]["key"], "com.whatsapp@10")
                self.assertEqual(payload["data"]["info"]["uid"], 1010123)
                self.assertEqual([p["pid"] for p in payload["data"]["processes"]], [21000, 21500])

                status, payload = call("POST", "/api/target/select", {"package": "com.whatsapp", "user": 0})
                self.assertEqual(status, 200, payload)
                self.assertEqual(payload["data"]["key"], "com.whatsapp@0")

                status, payload = call("POST", "/api/target/select", {"key": "com.whatsapp@nope"})
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"]["code"], "bad_request")
                status, payload = call("POST", "/api/target/select", {})
                self.assertEqual(status, 400)
                self.assertEqual(payload["error"]["code"], "bad_request")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)
                service.shutdown()


if __name__ == "__main__":
    unittest.main()
