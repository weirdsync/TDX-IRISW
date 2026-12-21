import json
import shutil
import sqlite3
import tempfile
import os
import threading
import unittest
from unittest import mock
from pathlib import Path
from urllib.parse import urlencode

from tests.support import (
    PREFS_XML,
    REPO_ROOT,
    FakeRoot,
    FakeRuntime,
    build_sample_apk,
    http_request,
    make_media_tree,
    make_msgstore,
    make_wa,
)

from irisw.config import REMOTE_INJECTOR, Paths
from irisw.monitoring import EventLog
from irisw.server import ROUTES, classify_error, create_server
from irisw.service import IrisW

_DEFAULT_TOKEN = object()


class ServerHarness(unittest.TestCase):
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
        self.root.files[REMOTE_INJECTOR] = b"not-the-real-injector"
        self.apk = build_sample_apk(self.dir / "base.apk")
        self.prefs = self.dir / "prefs.xml"
        self.prefs.write_text(PREFS_XML, encoding="utf-8")
        self.media = make_media_tree(self.dir / "Media")
        self.paths = Paths(self.dir / "home").ensure()
        shutil.copytree(REPO_ROOT / "examples" / "plugins", self.paths.plugins, dirs_exist_ok=True)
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
        self.server = create_server(self.service, port=0, quiet=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.service.shutdown()
        self.tmp.cleanup()

    # -- HTTP helpers ------------------------------------------------------

    def raw(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None, token=_DEFAULT_TOKEN):
        # Every harness request authenticates with the server token unless a
        # test passes token=None (unauthenticated) or a different string.
        if token is _DEFAULT_TOKEN:
            token = self.server.token
        return http_request(self.port, method, path, token=token, body=body, headers=headers)

    def get(self, url: str, **params):
        if params:
            url = f"{url}?{urlencode(params)}"
        status, payload, headers = self.raw("GET", url)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8", payload[:200])
        return status, json.loads(payload)

    def post(self, url: str, body: dict | None = None):
        data = json.dumps(body if body is not None else {}).encode("utf-8")
        status, payload, headers = self.raw("POST", url, data, {"Content-Type": "application/json"})
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8", payload[:200])
        return status, json.loads(payload)

    def ok(self, verb: str, url: str, **params):
        status, payload = self.get(url, **params) if verb == "GET" else self.post(url, params)
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["ok"], payload)
        return payload["data"]

    def err(self, verb: str, url: str, status: int, code: str, **params):
        if verb == "GET":
            got, payload = self.get(url, **params)
        else:
            got, payload = self.post(url, params)
        self.assertEqual(got, status, payload)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["code"], code)
        return payload["error"]["message"]


class ApiTests(ServerHarness):
    def test_health_overview_device_package(self):
        health = self.ok("GET", "/api/health")
        self.assertEqual(health["name"], "TDX-IRISW")
        self.assertEqual(health["version"], "0.3.0")
        self.assertIn("time", health)

        overview = self.ok("GET", "/api/overview")
        self.assertEqual(overview["tool"]["name"], "TDX-IRISW")
        self.assertFalse(overview["runtime"]["attached"])
        self.assertNotIn("token", overview["runtime"]["hello"])
        self.assertEqual(overview["knowledge"]["reference_build"]["version_name"], "2.26.49.97")
        self.assertGreaterEqual(overview["scripts"]["total"], 7)
        self.assertEqual(overview["plugins"], {"total": 2, "loaded": 0})
        self.assertFalse(overview["snapshots"]["msgstore"]["exists"])
        self.assertIsNone(overview["dex"])

        device = self.ok("GET", "/api/device")
        self.assertTrue(device["root"])
        self.assertEqual(device["model"], "TestModel")
        self.assertEqual(device["android"], "16")

        package = self.ok("GET", "/api/package")
        self.assertEqual(package["info"]["version_name"], "2.26.49.97")
        self.assertEqual(package["info"]["version_code"], 264909700)
        self.assertEqual(package["info"]["base_apk"], "/data/app/~~abc/com.whatsapp-xyz/base.apk")
        self.assertEqual([p["pid"] for p in package["processes"]], [16000, 16500])

    def test_static_dashboard_and_security_headers(self):
        status, body, headers = self.raw("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn("script-src 'self'", headers["content-security-policy"])
        self.assertNotIn("unsafe-eval", headers["content-security-policy"])
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        self.assertEqual(headers["cache-control"], "no-store")
        html = body.decode("utf-8")
        self.assertIn("TDX", html)
        self.assertNotIn("<script>", html)
        self.assertIn(f'<meta name="irisw-token" content="{self.server.token}">', html)

        for asset in ("styles.css", "core.js", "views-runtime.js", "views-data.js", "views-tools.js", "app.js"):
            status, body, headers = self.raw("GET", "/" + asset)
            self.assertEqual(status, 200, asset)
            self.assertGreater(len(body), 500, asset)
            if asset.endswith(".js"):
                self.assertEqual(headers["content-type"], "text/javascript; charset=utf-8")
            else:
                self.assertEqual(headers["content-type"], "text/css; charset=utf-8")
            self.assertIn("content-security-policy", headers)

        status, body, headers = self.raw("HEAD", "/app.js")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers["content-length"]), 100)

        status, payload, headers = self.raw("GET", "/missing.html")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(payload)["error"]["code"], "not_found")
        for escape in ("/../README.md", "/%2e%2e/README.md", "/..%2f..%2fetc/passwd"):
            status, payload, headers = self.raw("GET", escape)
            self.assertEqual(status, 404, escape)
            self.assertEqual(json.loads(payload)["error"]["code"], "not_found")
        status, payload, headers = self.raw("POST", "/index.html", b"{}")
        self.assertEqual(status, 405)
        self.assertEqual(json.loads(payload)["error"]["code"], "method_not_allowed")

    def test_envelope_and_routing_errors(self):
        status, payload = self.get("/api/nope")
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"]["code"], "not_found")
        self.err("POST", "/api/health", 405, "method_not_allowed")
        self.err("GET", "/api/runtime/attach", 405, "method_not_allowed")
        status, payload, _ = self.raw("PUT", "/api/health", b"{}")
        self.assertEqual(status, 405)
        status, payload, _ = self.raw("DELETE", "/api/health")
        self.assertEqual(status, 405)

        status, payload, headers = self.raw("POST", "/api/db/refresh", b"{not json", {"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(payload)["error"]["code"], "bad_request")
        status, payload, headers = self.raw("POST", "/api/db/refresh", b"[1, 2]", {"Content-Type": "application/json"})
        self.assertEqual(status, 400)
        status, payload, headers = self.raw(
            "POST", "/api/db/refresh", b"{}", {"Content-Type": "application/json", "Content-Length": "999999999"}
        )
        self.assertEqual(status, 413)
        self.assertEqual(json.loads(payload)["error"]["code"], "payload_too_large")
        # An empty body is treated as an empty parameter object.
        status, payload, headers = self.raw("POST", "/api/runtime/detach", b"")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(payload)["data"]["detached"], False)

        self.err("POST", "/api/db/refresh", 400, "database_error", database="nope")
        self.err("GET", "/api/db/tables", 400, "bad_request")
        self.err("GET", "/api/hooks/history", 400, "bad_request", hookId="abc")
        self.err("GET", "/api/messaging/chats", 400, "bad_request", limit="many")
        self.err("POST", "/api/setup/injector", 503, "root_error")

    def test_route_table_methods(self):
        for method, path in ROUTES:
            self.assertIn(method, ("GET", "POST"))
            self.assertTrue(path.startswith("/api/"))
        self.assertEqual(len(ROUTES), len({key for key in ROUTES}))

    def test_static_calls_trace_sink_and_export_routes(self):
        self.ok("POST", "/api/dex/build")
        calls = self.ok("POST", "/api/classes/calls", className="com.example.Foo", method="greet", signature="greet(java.lang.String,int)java.lang.String")
        self.assertEqual(calls["method"]["dex"], "classes.dex")
        self.assertEqual(calls["provenance"]["source"], "local")
        traced = self.ok("POST", "/api/classes/trace", className="com.example.Foo", method="greet", signature="greet(java.lang.String,int)java.lang.String")
        self.assertIn("may dispatch to an override", " ".join(traced["boundaries"]))
        sinks = self.ok("POST", "/api/classes/sinks", prefix="com.example")
        self.assertEqual(sinks["assessment"], "candidate-only")
        self.assertEqual(sinks["reachability"], "not-computed")
        exported = self.ok("POST", "/api/classes/export", path=str(self.dir / "index.jsonl"), prefix="com.example")
        self.assertEqual(exported["classes"], 2)
        self.assertTrue((self.dir / "index.jsonl").is_file())

    def test_hook_crash_requires_confirmation_and_strings_redact_by_default(self):
        self.ok("POST", "/api/runtime/attach")
        self.err("POST", "/api/hooks/add", 400, "bad_request", className="android.os.Bundle", methodName="putString", mode="crash", argumentTypes=["java.lang.String", "java.lang.String"])
        hook = self.ok("POST", "/api/hooks/add", className="android.os.Bundle", methodName="putString", mode="crash", confirmCrash=True, argumentTypes=["java.lang.String", "java.lang.String"])
        self.assertEqual(hook["hook"]["mode"], "crash")

    def test_message_report_is_redacted_by_default(self):
        self.ok("POST", "/api/db/refresh")
        report = self.ok("GET", "/api/messaging/message-report", id=102)
        self.assertEqual(report["text"], {"redacted": True, "length": 23})
        self.assertEqual(report["state"], "snapshot")
        raw = self.ok("GET", "/api/messaging/message-report", key_id="msg-102", include_text="true")
        self.assertEqual(raw["text"], "reply with 100% _match_")

    def test_local_logcat_import_redacts_and_filters(self):
        log = self.dir / "logcat.txt"
        log.write_text("12-01 10:00:00.000 16000 16001 I com.whatsapp: ready\n12-01 10:00:01.000 17000 17001 E other: no\n", encoding="utf-8")
        result = self.service.logcat_import(str(log), pid=16000)
        self.assertEqual(result["matching_lines"], 1)
        self.assertNotIn("path", result)
        self.assertTrue(result["lines"][0]["redacted"])
        self.assertNotIn("com.whatsapp: ready", str(result))
        raw = self.service.logcat_import(str(log), pid=16000, include_lines=True)
        self.assertIn("com.whatsapp: ready", raw["lines"][0]["line"])


    def test_dex_backed_routes_report_missing_index(self):
        with mock.patch.object(self.service, "ensure_dex", return_value={}):
            self.assertIsNone(self.service.dex_index)
            self.err("POST", "/api/classes/calls", 409, "dex_not_built", className="A", method="m")
            self.err("POST", "/api/classes/trace", 409, "dex_not_built", className="A", method="m")
            self.err("POST", "/api/classes/sinks", 409, "dex_not_built")


class DataApiTests(ServerHarness):
    def test_database_endpoints_and_read_only_rejection(self):
        overview = self.ok("GET", "/api/db/overview")
        self.assertFalse(overview["msgstore"]["exists"])
        self.assertFalse(overview["wa"]["exists"])

        refreshed = self.ok("POST", "/api/db/refresh")
        self.assertTrue(refreshed["databases"]["msgstore"]["ok"])
        self.assertTrue(refreshed["databases"]["wa"]["ok"])
        self.assertEqual(refreshed["databases"]["msgstore"]["filename"], "msgstore.db")

        overview = self.ok("GET", "/api/db/overview")
        self.assertTrue(overview["msgstore"]["exists"])
        self.assertEqual(overview["msgstore"]["stats"]["key_counts"]["message"], 6)
        self.assertEqual(overview["wa"]["stats"]["key_counts"]["wa_contacts"], 3)

        tables = self.ok("GET", "/api/db/tables", database="msgstore")["tables"]
        self.assertIn("message_media", [t["name"] for t in tables])
        schema = self.ok("GET", "/api/db/schema", database="msgstore", table="message")
        self.assertEqual(schema["table"], "message")
        self.assertIn("text_data", [c["name"] for c in schema["columns"]])
        self.err("GET", "/api/db/schema", 400, "query_rejected", database="msgstore", table="nope")

        page = self.ok(
            "POST", "/api/db/page", database="msgstore", table="message", limit=2, offset=0, order_by="_id", descending=True
        )
        self.assertEqual(page["total"], 6)
        self.assertEqual([row["_id"] for row in page["rows"]], [301, 202])
        self.assertTrue(page["has_more"])

        query = self.ok(
            "POST", "/api/db/query", database="msgstore", sql="SELECT COUNT(*) AS n FROM message", limit=10
        )
        self.assertEqual(query["rows"], [[6]])
        self.assertEqual(query["columns"], ["n"])

        message = self.err("POST", "/api/db/query", 400, "query_rejected", database="msgstore", sql="DELETE FROM message")
        self.assertIn("rejected", message.lower())
        self.err("POST", "/api/db/query", 400, "bad_request", database="msgstore", sql="   ")
        self.assertEqual(self.ok("POST", "/api/db/query", database="msgstore", sql="SELECT COUNT(*) FROM message")["rows"], [[6]])

        stats = self.ok("GET", "/api/db/stats", database="wa")
        self.assertEqual(stats["key_counts"]["wa_contacts"], 3)

        refreshed_one = self.ok("POST", "/api/db/refresh", database="wa")
        self.assertEqual(list(refreshed_one["databases"]), ["wa"])
        self.assertTrue(refreshed_one["databases"]["wa"]["ok"])

        logs = self.ok("GET", "/api/logs", kind="db.refreshed")
        self.assertGreaterEqual(len(logs["events"]), 1)
        self.assertEqual(logs["events"][-1]["data"]["database"], "wa")

    def test_messaging_profile_and_media_endpoints(self):
        self.ok("POST", "/api/db/refresh")

        summary = self.ok("GET", "/api/messaging/summary")
        self.assertEqual(summary["messages"]["total"], 6)
        self.assertEqual(summary["chats"]["visible"], 3)
        self.assertEqual(summary["chats"]["hidden"], 1)

        chats = self.ok("GET", "/api/messaging/chats")
        self.assertEqual(chats["total"], 3)
        self.assertEqual(chats["chats"][0]["name"], "Alice")
        hidden = self.ok("GET", "/api/messaging/chats", kind="hidden")
        self.assertEqual(hidden["total"], 1)
        searched = self.ok("GET", "/api/messaging/chats", q="project")
        self.assertEqual(searched["total"], 1)

        messages = self.ok("GET", "/api/messaging/messages", chat_id=10, order="oldest")
        self.assertEqual([m["id"] for m in messages["messages"]], [101, 102, 103])
        self.assertEqual(messages["messages"][1]["text"], {"redacted": True, "length": 23})
        full_messages = self.ok("GET", "/api/messaging/messages", chat_id=10, include_text="true")
        self.assertEqual(full_messages["messages"][1]["text"], "reply with 100% _match_")
        starred = self.ok("GET", "/api/messaging/messages", starred="true")
        self.assertEqual([m["id"] for m in starred["messages"]], [102])
        by_query = self.ok("GET", "/api/messaging/messages", q="100%")
        self.assertEqual([m["id"] for m in by_query["messages"]], [102])
        detail = self.ok("GET", "/api/messaging/message", id=102, include_text="true")
        self.assertEqual(detail["quoted"]["text"], "hello from me")
        self.err("GET", "/api/messaging/message", 404, "not_found", id=99999)
        self.err("GET", "/api/messaging/message", 400, "bad_request")
        calls = self.ok("GET", "/api/messaging/calls")
        self.assertEqual(calls["total"], 1)

        own = self.ok("GET", "/api/profile/own")
        self.assertEqual(own["account"]["country_code"], 1)
        self.assertEqual(own["account"]["self_user_name"], "Tester")
        self.assertIn("Tester", own["account_xml"])
        self.assertEqual(own["contacts"]["total"], 3)
        self.assertIsNone(own["prefs_error"])

        contact = self.ok("GET", "/api/profile/contact", jid="15550000001@s.whatsapp.net")
        self.assertEqual(contact["wa_contact"]["display_name"], "Alice")
        self.assertEqual(contact["kind"], "direct")
        group = self.ok("GET", "/api/profile/contact", jid="120363000001@g.us")
        self.assertEqual(group["description"], "Group about things")
        self.err("GET", "/api/profile/contact", 400, "bad_request")
        contacts = self.ok("GET", "/api/profile/contacts", q="alice")
        self.assertEqual(contacts["count"], 1)
        self.assertEqual(contacts["contacts"][0]["name"], "Alice")

        media_summary = self.ok("GET", "/api/media/summary")
        self.assertEqual(media_summary["records"]["items"], 2)
        self.assertTrue(media_summary["directories"]["available"])
        dirs = self.ok("GET", "/api/media/directories")
        self.assertEqual(dirs["total_files"], 3)
        files = self.ok("GET", "/api/media/files", category="WhatsApp Images", sort="size")
        self.assertEqual([f["name"] for f in files["files"]], ["IMG-0001.jpg", "photo.png"])
        hexed = self.ok("GET", "/api/media/hex", category="WhatsApp Images", path="IMG-0001.jpg", length=16)
        self.assertEqual(hexed["length"], 16)
        self.assertEqual(hexed["lines"][0]["hex"], "ff d8 ff e0 00 01 02 03 04 05 06 07 08 09 0a 0b")
        self.err("GET", "/api/media/hex", 400, "bad_request", category="WhatsApp Images", path="../x.jpg")
        self.err("GET", "/api/media/hex", 404, "not_found", category="WhatsApp Images", path="missing.jpg")
        records = self.ok("GET", "/api/media/records", mime="jpeg")
        self.assertEqual(records["total"], 1)
        self.assertEqual(records["records"][0]["media_name"], "IMG-1.jpg")

    def test_snapshot_missing_is_conflict(self):
        paths = Paths(self.dir / "home2").ensure()
        service = IrisW(
            paths=paths,
            root=self.root,
            events=EventLog(),
            runtime_factory=lambda: FakeRuntime(),
            media_root=str(self.media),
            prefs_local=str(self.prefs),
            apk_local=str(self.apk),
            builtin_scripts=REPO_ROOT / "scripts",
        )
        server = create_server(service, port=0, quiet=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            status, raw, _ = http_request(port, "GET", "/api/db/tables?database=msgstore", token=server.token)
            payload = json.loads(raw)
            self.assertEqual(status, 409)
            self.assertEqual(payload["error"]["code"], "snapshot_missing")

            status, raw, _ = http_request(port, "GET", "/api/messaging/summary", token=server.token)
            payload = json.loads(raw)
            self.assertEqual(status, 400)
            self.assertEqual(payload["error"]["code"], "database_error")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            service.shutdown()


class RuntimeAndToolApiTests(ServerHarness):
    def test_runtime_hooks_and_class_discovery_flow(self):
        status = self.ok("GET", "/api/runtime/status")
        self.assertFalse(status["attached"])
        self.err("POST", "/api/runtime/ping", 409, "not_attached")
        self.err("POST", "/api/runtime/selftest", 409, "not_attached")
        self.err("POST", "/api/classes/exists", 409, "not_attached", name="android.os.Bundle")
        self.err("GET", "/api/hooks/list", 409, "not_attached")
        status, payload = self.get("/api/objects/list")
        self.assertEqual(status, 409)

        attached = self.ok("POST", "/api/runtime/attach")
        self.assertTrue(attached["attached"])
        self.assertEqual(attached["pid"], 16000)
        self.assertEqual(attached["target"]["name"], "com.whatsapp")
        self.assertEqual(attached["target"]["role"], "main")
        self.err("POST", "/api/runtime/attach", 502, "attach_failed")
        status = self.ok("GET", "/api/runtime/status")
        self.assertTrue(status["attached"])
        self.assertNotIn("token", status["hello"])

        self.assertTrue(self.ok("POST", "/api/runtime/ping")["pong"])
        self.assertEqual(self.ok("GET", "/api/runtime/info")["processName"], "com.whatsapp")
        self.assertEqual(self.ok("POST", "/api/runtime/selftest")["readBack"], "ok-1")
        stack = self.ok("POST", "/api/runtime/java-stack", limit=5)
        self.assertIn("stack", stack)
        called = self.ok("POST", "/api/runtime/call", method="classes.exists", params={"name": "android.os.Bundle"})
        self.assertEqual(called, {"exists": True, "name": "android.os.Bundle"})
        invoked = self.ok("POST", "/api/runtime/call", method="java.invoke", params={
            "className": "X.Sample", "kind": "static", "method": "add",
            "argumentTypes": ["int", "int"], "args": [2, 3],
        })
        self.assertEqual(invoked["method"], "java.invoke")
        self.assertEqual(invoked["params"]["argumentTypes"], ["int", "int"])
        self.assertEqual(invoked["params"]["args"], [2, 3])
        self.err("POST", "/api/runtime/call", 400, "bad_request", method="runtime.shutdown")
        self.err("POST", "/api/runtime/call", 400, "bad_request")
        self.err("POST", "/api/runtime/call", 400, "bad_request", method="runtime.ping", timeout="not-a-number")

        dex = self.ok("POST", "/api/dex/build")
        self.assertTrue(dex["indexed"])
        self.assertEqual(dex["summary"]["class_count"], 3)
        self.assertEqual(self.ok("GET", "/api/dex/status")["summary"]["class_count"], 3)
        found = self.ok("GET", "/api/classes/search", q="Foo")
        self.assertEqual(found["results"][0]["name"], "com.example.Foo")
        self.err("GET", "/api/classes/search", 400, "bad_request", q="Foo", limit="x")
        self.err("POST", "/api/classes/inspect", 400, "bad_request")
        self.err("POST", "/api/classes/inspect", 400, "bad_request", name="x", source="bogus")
        inspected = self.ok("POST", "/api/classes/inspect", name="com.example.Foo", source="auto")
        self.assertEqual(inspected["status"], "ok")
        self.assertIn("dex", inspected["sources"])
        self.assertNotIn("live", inspected["sources"])
        live_only = self.ok("POST", "/api/classes/inspect", name="android.os.Bundle", source="auto")
        self.assertIn("live", live_only["sources"])
        self.assertIn("dex", live_only["errors"])
        self.assertEqual(live_only["sources"]["live"]["name"], "android.os.Bundle")
        self.err("POST", "/api/classes/inspect", 404, "not_found", name="no.such.Class", source="live")
        both = self.ok("POST", "/api/classes/inspect", name="com.example.Foo", source="both")
        self.assertEqual(both["sources"]["live"]["methodNamesHint"], ["<init>", "helper", "run", "greet"])
        self.err("POST", "/api/classes/inspect", 400, "bad_request", name="x", source="nope")

        self.assertEqual(self.ok("POST", "/api/classes/exists", name="android.os.Bundle")["name"], "android.os.Bundle")
        loaded = self.ok("POST", "/api/classes/loaded", prefix="com.whatsapp", limit=5)
        self.assertEqual(loaded["count"], 1)
        self.assertEqual(loaded["prefix"], "com.whatsapp")
        self.assertEqual(loaded["count"], 1)

        hook = self.ok(
            "POST",
            "/api/hooks/add",
            className="android.os.Bundle",
            methodName="putString",
            mode="observe",
            argumentTypes=["java.lang.String", "java.lang.String"],
            captureStack="true",
            maxHits=5,
        )
        hook_id = hook["hook"]["id"]
        self.assertEqual(hook["hook"]["mode"], "observe")
        self.assertTrue(hook["hook"]["captureStack"])
        self.assertEqual(hook["hook"]["maxHits"], 5)
        self.assertEqual(len(self.ok("GET", "/api/hooks/list")["hooks"]), 1)
        self.ok("POST", "/api/runtime/selftest")
        history = self.ok("GET", "/api/hooks/history", hookId=hook_id)
        self.assertEqual(len(history["events"]), 1)
        self.assertEqual(history["events"][0]["hookId"], hook_id)
        events = self.ok("GET", "/api/hooks/events", hookId=hook_id)
        self.assertEqual(events["total"], 1)
        self.assertTrue(events["attached"])
        status = self.ok("GET", "/api/hooks/status")
        self.assertEqual(status["active"], 1)
        self.assertEqual(self.ok("POST", "/api/hooks/remove", hookId=hook_id), {"removed": True, "id": hook_id})
        self.err("POST", "/api/hooks/remove", 502, "rpc_error", hookId=hook_id)
        self.err("POST", "/api/hooks/remove", 400, "bad_request")
        self.err("POST", "/api/hooks/add", 400, "bad_request", methodName="m")
        self.err("POST", "/api/hooks/add", 400, "bad_request", className="A")
        self.assertEqual(self.ok("POST", "/api/hooks/clear"), {"removed": 0, "ids": []})

        self.assertEqual(self.ok("GET", "/api/objects/list")["count"], 0)
        self.assertEqual(self.ok("POST", "/api/objects/clear"), {"cleared": 0})
        self.err("POST", "/api/objects/inspect", 500, "internal_error", id=1)

        logs = self.ok("GET", "/api/logs", kind="hook.added")
        self.assertEqual(logs["events"][-1]["data"]["mode"], "observe")
        self.assertEqual(logs["events"][-1]["data"]["hook_id"], hook_id)
        filtered = self.ok("GET", "/api/logs", level="error", limit=50)
        self.assertTrue(all(e["level"] == "error" for e in filtered["events"]))

        detached = self.ok("POST", "/api/runtime/detach")
        self.assertTrue(detached["detached"])
        self.assertFalse(self.ok("GET", "/api/runtime/status")["attached"])

    def test_compat_scripts_plugins_reports(self):
        compat = self.ok("GET", "/api/compat")
        self.assertEqual(compat["observed_version"], "2.26.49.97")
        self.assertTrue(compat["version_matches_reference"])
        self.assertEqual(compat["summary"]["unknown"], 7)
        self.assertEqual(compat["summary"]["present"], 2)
        self.assertEqual(compat["summary"]["absent"], 4)
        self.assertEqual(len(compat["anchors"]), 13)
        by_id = {a["id"]: a for a in compat["anchors"]}
        self.assertEqual(by_id["framework.bundle"]["presence"]["state"], "absent")  # DEX not built yet

        self.ok("POST", "/api/dex/build", force="true")
        live = self.ok("POST", "/api/compat/evaluate", live="true")
        by_id = {a["id"]: a for a in live["anchors"]}
        self.assertEqual(by_id["wa.send-e2e-message-job"]["presence"]["state"], "present")
        self.assertEqual(by_id["framework.bundle"]["presence"]["state"], "absent")
        self.assertEqual(live["summary"]["unknown"], 7)  # no database snapshot refreshed yet

        self.ok("POST", "/api/runtime/attach")
        self.ok("POST", "/api/db/refresh")
        live = self.ok("GET", "/api/compat", live="true")
        by_id = {a["id"]: a for a in live["anchors"]}
        self.assertEqual(by_id["framework.bundle"]["presence"]["sources"], {"dex": False, "live": True})
        self.assertEqual(by_id["framework.bundle"]["presence"]["state"], "present")
        self.assertEqual(by_id["db.msgstore.chat"]["presence"]["state"], "present")
        self.assertEqual(by_id["db.msgstore.message_types"]["presence"]["state"], "absent")
        self.assertEqual(by_id["prefs.self-identity"]["presence"]["state"], "present")
        self.assertEqual(live["summary"]["present"], 9)
        self.assertEqual(live["summary"]["absent"], 4)
        self.assertEqual(live["summary"]["unknown"], 0)

        scripts = self.ok("GET", "/api/scripts")["scripts"]
        ids = {item["id"] for item in scripts}
        self.assertTrue({"runtime-selftest", "hook-observe-demo", "hook-skip-demo", "crash-repro-demo", "db-message-counts", "compat-summary"} <= ids)

        selftest = self.ok("POST", "/api/scripts/run", id="runtime-selftest")
        self.assertTrue(selftest["ok"], selftest)
        self.assertEqual(selftest["report"]["bundleRoundTrip"], "ok-1")
        self.assertEqual(selftest["report"]["processName"], "com.whatsapp")

        observe = self.ok("POST", "/api/scripts/run", id="hook-observe-demo")
        self.assertTrue(observe["ok"], observe)
        self.assertEqual(observe["hooks_removed"], [observe["report"]["hookId"]])
        self.assertGreaterEqual(len(observe["report"]["capturedEvents"]), 1)
        self.assertEqual(self.ok("GET", "/api/hooks/list")["hooks"], [])

        skip = self.ok("POST", "/api/scripts/run", id="hook-skip-demo")
        self.assertTrue(skip["ok"], skip)
        self.assertIsNone(skip["report"]["readBackWhileSkipped"])
        self.assertEqual(skip["report"]["readBackAfterRemove"], "ok-1")
        self.assertEqual(self.ok("GET", "/api/hooks/list")["hooks"], [])

        crash = self.ok("POST", "/api/scripts/run", id="crash-repro-demo")
        self.assertTrue(crash["ok"], crash)
        self.assertIn("IRISW crash reproduction demo", crash["report"]["crashError"])
        self.assertEqual(crash["report"]["readBackAfterRemove"], "ok-1")
        self.assertEqual(crash["steps"][1]["result"]["expected"], True)
        self.assertEqual(self.ok("GET", "/api/hooks/list")["hooks"], [])

        counts = self.ok("POST", "/api/scripts/run", id="db-message-counts")
        self.assertTrue(counts["ok"], counts)
        self.assertEqual(counts["report"]["messages"], 6)
        self.assertEqual(counts["report"]["visibleChats"], 3)

        compat_script = self.ok("POST", "/api/scripts/run", id="compat-summary")
        self.assertTrue(compat_script["ok"], compat_script)
        self.assertEqual(compat_script["report"]["referenceVersion"], "2.26.49.97")

        self.ok(
            "POST",
            "/api/scripts/save",
            id="my-check",
            script={
                "name": "My check",
                "steps": [
                    {"op": "runtime.call", "method": "runtime.ping", "as": "p"},
                    {"op": "report", "key": "pong", "value": "{{p.pong}}"},
                ],
            },
        )
        saved = self.ok("GET", "/api/scripts/get", id="my-check")
        self.assertEqual(saved["source"], "user")
        ran = self.ok("POST", "/api/scripts/run", id="my-check")
        self.assertTrue(ran["ok"])
        self.assertEqual(ran["report"]["pong"], True)
        inline = self.ok("POST", "/api/scripts/run", script={"steps": [{"op": "device.facts", "as": "d"}, {"op": "report", "key": "model", "value": "{{d.model}}"}]})
        self.assertEqual(inline["report"]["model"], "TestModel")
        self.err("POST", "/api/scripts/run", 400, "bad_request")
        self.err("POST", "/api/scripts/run", 400, "script_error", id="does-not-exist")
        self.err("POST", "/api/scripts/save", 400, "script_error", id="../escape", script={"steps": [{"op": "runtime.ping"}]})
        self.err("GET", "/api/scripts/get", 400, "bad_request")
        self.ok("POST", "/api/scripts/delete", id="my-check")
        self.err("POST", "/api/scripts/delete", 400, "script_error", id="my-check")

        listed = self.ok("GET", "/api/plugins")["plugins"]
        self.assertEqual([p["id"] for p in listed], ["runtime-notes", "snapshot-totals"])
        self.err("POST", "/api/plugins/load", 400, "plugin_error", id="nope")
        self.err("POST", "/api/plugins/load", 400, "bad_request")
        notes = self.ok("POST", "/api/plugins/load", id="runtime-notes")
        self.assertTrue(notes["loaded"])
        self.ok("POST", "/api/plugins/load", id="snapshot-totals")
        overview = self.ok("GET", "/api/overview")
        self.assertEqual(overview["plugins"], {"total": 2, "loaded": 2})

        report = self.ok("POST", "/api/reports/generate")
        self.assertTrue(report["id"].startswith("report-"))
        self.assertEqual([s["id"] for s in report["plugin_sections"]], ["runtime-notes", "snapshot-totals"])
        self.assertTrue(all(s["ok"] for s in report["plugin_sections"]))
        snapshot_lines = [s for s in report["plugin_sections"] if s["id"] == "snapshot-totals"][0]["lines"]
        self.assertTrue(any("msgstore:" in line for line in snapshot_lines))
        document = json.loads(report["json"])
        self.assertEqual(document["data"]["tool"]["version"], "0.3.0")
        self.assertEqual(document["data"]["package"]["version_name"], "2.26.49.97")
        self.assertNotIn("token", json.dumps(document))
        self.assertEqual(document["data"]["profile"]["keys_present"]["self_lid"], True)
        self.assertNotIn("100001@lid", report["json"])
        self.assertNotIn("Tester", report["json"])
        self.assertEqual(document["data"]["compatibility"]["observed_version"], "2.26.49.97")
        self.assertIn("## Plugin sections", report["markdown"])
        self.assertNotIn("token", report["markdown"])
        self.assertIn("Reference build: com.whatsapp 2.26.49.97", report["markdown"])

        reports = self.ok("GET", "/api/reports")["reports"]
        self.assertEqual([r["id"] for r in reports], [report["id"]])
        markdown = self.ok("GET", "/api/reports/get", id=report["id"], format="md")
        self.assertEqual(markdown["content"], report["markdown"])
        as_json = self.ok("GET", "/api/reports/get", id=report["id"])
        self.assertEqual(json.loads(as_json["content"])["id"], report["id"])
        self.err("GET", "/api/reports/get", 400, "bad_request", id=report["id"], format="txt")
        self.err("GET", "/api/reports/get", 404, "not_found", id="report-20000101-000000-000")
        self.err("GET", "/api/reports/get", 400, "bad_request")

        self.ok("POST", "/api/plugins/unload", id="runtime-notes")
        self.assertEqual(self.ok("GET", "/api/overview")["plugins"], {"total": 2, "loaded": 1})

        cleared = self.ok("POST", "/api/logs/clear")
        self.assertTrue(cleared["cleared"])
        tail = self.ok("GET", "/api/logs")
        self.assertEqual([e["kind"] for e in tail["events"]], ["logs.cleared"])


class AuthHardeningTests(ServerHarness):
    def test_api_requires_token(self):
        status, payload, _ = self.raw("GET", "/api/health", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(payload)["error"]["code"], "unauthorized")
        status, payload, _ = self.raw("GET", "/api/health", token="wrong-token")
        self.assertEqual(status, 401)
        status, payload, _ = self.raw(
            "POST", "/api/runtime/detach", b"{}", {"Content-Type": "application/json"}, token=None
        )
        self.assertEqual(status, 401)
        status, payload, _ = self.raw("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(payload)["ok"])
        # The dashboard itself is readable without the token so the meta tag can deliver it.
        status, body, _ = self.raw("GET", "/", token=None)
        self.assertEqual(status, 200)
        self.assertIn(f'<meta name="irisw-token" content="{self.server.token}">', body.decode("utf-8"))

    def test_cross_origin_post_is_rejected(self):
        status, payload, _ = self.raw(
            "POST", "/api/runtime/detach", b"{}", {"Content-Type": "application/json", "Origin": "http://evil.example"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(payload)["error"]["code"], "forbidden_origin")
        status, payload, _ = self.raw(
            "POST", "/api/runtime/detach", b"{}",
            {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{self.port + 1}"},
        )
        self.assertEqual(status, 403)
        for origin in (f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"):
            with self.subTest(origin=origin):
                status, payload, _ = self.raw(
                    "POST", "/api/runtime/detach", b"{}", {"Content-Type": "application/json", "Origin": origin}
                )
                self.assertEqual(status, 200, payload)

    def test_post_body_requires_json_content_type(self):
        status, payload, _ = self.raw("POST", "/api/runtime/detach", b"{}", {"Content-Type": "text/plain"})
        self.assertEqual(status, 415)
        self.assertEqual(json.loads(payload)["error"]["code"], "unsupported_media_type")
        status, payload, _ = self.raw("POST", "/api/runtime/detach", b"{}")
        self.assertEqual(status, 415)
        status, payload, _ = self.raw(
            "POST", "/api/runtime/detach", b"{}", {"Content-Type": "application/json; charset=utf-8"}
        )
        self.assertEqual(status, 200, payload)
        status, _, _ = self.raw("GET", "/api/health", headers={"Content-Type": "text/plain"})
        self.assertEqual(status, 200)

    def test_fixed_token_from_option_and_env(self):
        self.assertGreaterEqual(len(self.server.token), 32)
        with mock.patch.dict(os.environ, {"IRISW_TOKEN": "env-token-value"}, clear=False):
            from irisw.server import TOKEN_ENV, create_server

            env_server = create_server(self.service, port=0, quiet=True)
            try:
                self.assertEqual(env_server.token, "env-token-value")
            finally:
                env_server.server_close()
            fixed_server = create_server(self.service, port=0, quiet=True, token="cli-token-value")
            self.assertEqual(fixed_server.token, "cli-token-value")
            self.assertNotEqual(fixed_server.token, os.environ[TOKEN_ENV])
            fixed_server.server_close()


class ClassifyErrorTests(unittest.TestCase):
    def test_classification_table(self):
        from irisw.errors import DexNotBuilt, NotFound
        from irisw.features import DatabaseError, QueryRejected, SnapshotMissing
        from irisw.plugins import PluginError
        from irisw.root import RootError
        from irisw.runtime import AttachError, NotAttached, RpcError, RpcTimeout
        from irisw.scriptlib import ScriptError

        cases = [
            (SnapshotMissing("x"), 409, "snapshot_missing"),
            (NotAttached("x"), 409, "not_attached"),
            (AttachError("x"), 502, "attach_failed"),
            (RpcTimeout("x"), 504, "rpc_timeout"),
            (RpcError("x"), 502, "rpc_error"),
            (QueryRejected("x"), 400, "query_rejected"),
            (DatabaseError("x"), 400, "database_error"),
            (RootError("x"), 503, "root_error"),
            (PluginError("x"), 400, "plugin_error"),
            (ScriptError("x"), 400, "script_error"),
            (TimeoutError("x"), 504, "timeout"),
            (FileNotFoundError("x"), 404, "not_found"),
            (NotFound("n"), 404, "not_found"),
            (DexNotBuilt("d"), 409, "dex_not_built"),
            (KeyError("k"), 500, "internal_error"),
            (LookupError("l"), 500, "internal_error"),
            (PermissionError("x"), 403, "permission_denied"),
            (ValueError("x"), 400, "bad_request"),
            (ZeroDivisionError("x"), 500, "internal_error"),
        ]
        for exc, status, code in cases:
            with self.subTest(exc=type(exc).__name__):
                got_status, got_code, message = classify_error(exc)
                self.assertEqual((got_status, got_code), (status, code))
                self.assertTrue(message)


if __name__ == "__main__":
    unittest.main()
