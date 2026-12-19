import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from tests.support import (
    PREFS_XML,
    FakeRoot,
    make_media_tree,
    make_msgstore,
    make_wa,
)

from irisw.features import (
    ContactBook,
    DatabaseError,
    DatabaseManager,
    MediaInspector,
    MessagingInspector,
    ProfileInspector,
    QueryRejected,
    SnapshotMissing,
)
from irisw.features.database import json_safe, like_pattern, quote_identifier
from irisw.features.media import file_kind
from irisw.features.messaging import ms_to_iso, preview, type_label
from irisw.features.profile import format_fallback_jid, normalize_jid, parse_prefs_xml


class DatabaseManagerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root_dir = Path(self.tmp.name)
        self.source = self.root_dir / "source"
        self.source.mkdir()
        make_msgstore(self.source / "msgstore.db")
        make_wa(self.source / "wa.db")
        (self.source / "wa.db-wal").write_bytes(b"wal-bytes")
        self.data_dir = self.root_dir / "snapshots"
        self.db = DatabaseManager(self.data_dir, root=None, source_dir=str(self.source))
        self.db.refresh("msgstore")
        self.db.refresh("wa")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_refresh_copies_main_and_wal(self):
        info = self.db.snapshot_info("msgstore")
        self.assertTrue(info["exists"])
        self.assertEqual(info["filename"], "msgstore.db")
        self.assertEqual(info["source"], f"file:{self.source}/msgstore.db")
        self.assertGreater(info["size_bytes"], 0)
        self.assertTrue((self.data_dir / "wa.db-wal").exists())
        self.assertEqual(self.db.key_for("msgstore.db"), "msgstore")
        with self.assertRaises(DatabaseError):
            self.db.key_for("other")

    def test_unknown_or_missing_snapshot(self):
        with self.assertRaises(DatabaseError):
            self.db.refresh("nope")
        fresh = DatabaseManager(self.root_dir / "empty", root=None, source_dir=str(self.root_dir / "missing"))
        with self.assertRaises(SnapshotMissing):
            fresh.refresh("msgstore")
        with self.assertRaises(SnapshotMissing):
            fresh.tables("msgstore")
        self.assertFalse(fresh.snapshot_exists("msgstore"))
        self.assertIsNone(fresh.has_table("msgstore", "chat"))

    def test_read_only_guard_rejects_every_write(self):
        before = hashlib.sha256((self.data_dir / "wa.db").read_bytes()).hexdigest()
        statements = [
            "DELETE FROM wa_contacts",
            "UPDATE wa_contacts SET wa_name = 'x'",
            "INSERT INTO wa_contacts (jid) VALUES ('x')",
            "DROP TABLE wa_contacts",
            "CREATE TABLE evil (id INTEGER)",
            "ALTER TABLE wa_contacts ADD COLUMN evil TEXT",
            "ATTACH DATABASE '/tmp/evil.db' AS evil",
            "PRAGMA writable_schema = ON",
            "PRAGMA journal_mode = WAL",
            "VACUUM",
            "BEGIN IMMEDIATE",
        ]
        for sql in statements:
            with self.subTest(sql=sql):
                with self.assertRaises(QueryRejected):
                    self.db.query("wa", sql)
        after = hashlib.sha256((self.data_dir / "wa.db").read_bytes()).hexdigest()
        self.assertEqual(before, after)
        rows = self.db.query("wa", "SELECT COUNT(*) AS n FROM wa_contacts")["rows"]
        self.assertEqual(rows, [[3]])

    def test_query_shapes_and_limits(self):
        result = self.db.query("msgstore", "SELECT _id, text_data FROM message ORDER BY _id;")
        self.assertEqual(result["columns"], ["_id", "text_data"])
        self.assertEqual(result["row_count"], 6)
        self.assertFalse(result["truncated"])
        limited = self.db.query("msgstore", "SELECT _id FROM message ORDER BY _id", limit=2)
        self.assertEqual(len(limited["rows"]), 2)
        self.assertTrue(limited["truncated"])
        self.assertEqual(limited["limit"], 2)
        pragma = self.db.query("msgstore", "PRAGMA table_info(message)")
        self.assertEqual([row[1] for row in pragma["rows"]][:3], ["_id", "chat_row_id", "from_me"])
        with self.assertRaises(QueryRejected):
            self.db.query("msgstore", "   ")
        with self.assertRaises(QueryRejected):
            self.db.query("msgstore", "SELECT * FROM no_such_table")
        with self.assertRaises(QueryRejected):
            self.db.query("msgstore", "SELEC broken")

    def test_tables_schema_and_pages(self):
        tables = [t["name"] for t in self.db.tables("msgstore")]
        self.assertIn("message", tables)
        self.assertIn("chat", tables)
        self.assertTrue(self.db.has_table("msgstore", "message_media"))
        self.assertFalse(self.db.has_table("msgstore", "nope"))
        schema = self.db.schema("msgstore", "message")
        columns = {c["name"]: c for c in schema["columns"]}
        self.assertTrue(columns["_id"]["pk"])
        self.assertEqual(columns["text_data"]["type"], "TEXT")
        with self.assertRaises(QueryRejected):
            self.db.schema("msgstore", "no_such_table")

        page = self.db.table_page("msgstore", "message", limit=2, offset=1, order_by="_id", descending=True)
        self.assertEqual(page["total"], 6)
        self.assertEqual([row["_id"] for row in page["rows"]], [202, 201])
        self.assertTrue(page["has_more"])
        with self.assertRaises(QueryRejected):
            self.db.table_page("msgstore", "message", order_by="nope")
        with self.assertRaises(QueryRejected):
            self.db.table_page("msgstore", "no_such_table")

    def test_stats_and_bytes_serialisation(self):
        stats = self.db.stats("msgstore")
        self.assertEqual(stats["table_count"], 7)
        self.assertEqual(stats["key_counts"]["message"], 6)
        self.assertEqual(stats["key_counts"]["chat"], 4)
        self.assertEqual(stats["key_counts"]["message_media"], 2)
        conn = sqlite3.connect(str(self.source / "wa.db"))
        # bytes appear hex-encoded only as a preview
        self.assertEqual(json_safe(b"\x01\x02\x03"), "0x010203")
        self.assertEqual(json_safe(b"\x00" * 30), "0x" + "00" * 24 + "...")
        self.assertEqual(json_safe(None), None)
        self.assertEqual(quote_identifier('we"ird'), '"we""ird"')
        self.assertEqual(like_pattern("50%_x"), "%50\\%\\_x%")
        conn.close()


class FeatureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.snap = self.dir / "snapshots"
        self.snap.mkdir()
        make_msgstore(self.snap / "msgstore.db")
        make_wa(self.snap / "wa.db")
        self.root = FakeRoot(
            copy_map={
                "/data/user/0/com.whatsapp/databases/msgstore.db": str(self.snap / "msgstore.db"),
                "/data/user/0/com.whatsapp/databases/wa.db": str(self.snap / "wa.db"),
            }
        )
        self.db = DatabaseManager(self.dir / "work", root=self.root)
        self.db.refresh("msgstore")
        self.db.refresh("wa")
        self.contacts = ContactBook(self.db)
        self.messaging = MessagingInspector(self.db, self.contacts)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    # -- helpers -----------------------------------------------------------

    def test_pure_helpers(self):
        self.assertEqual(normalize_jid("155:12@s.whatsapp.net"), "155@s.whatsapp.net")
        self.assertEqual(normalize_jid(None), "")
        self.assertEqual(format_fallback_jid("15550000123@s.whatsapp.net"), "+15550000123")
        self.assertEqual(format_fallback_jid("123456789@g.us"), "Group 456789")
        self.assertEqual(format_fallback_jid("100001@lid"), "LID 100001")
        self.assertEqual(type_label(0), "text")
        self.assertEqual(type_label(20), "sticker")
        self.assertEqual(type_label(5), "type 5")
        self.assertEqual(type_label(None), "type None")
        self.assertEqual(ms_to_iso(1700000000000), "2023-11-14T22:13:20Z")
        self.assertIsNone(ms_to_iso(None))
        self.assertEqual(preview("a" * 200, 10), "aaaaaaaaaa...")
        self.assertEqual(preview("line1\nline2"), "line1 line2")
        self.assertEqual(file_kind(".JPG"), "image")
        self.assertEqual(file_kind(".opus"), "audio")
        self.assertEqual(file_kind(".pdf"), "document")
        self.assertEqual(file_kind(".bin"), "other")

    def test_refresh_through_root_and_contacts(self):
        self.assertEqual(self.db.snapshot_info("msgstore")["source"], "root:/data/user/0/com.whatsapp/databases/msgstore.db")
        self.assertTrue(self.db.snapshot_info("wa")["exists"])
        # -wal does not exist in the fake root, so the command removes local leftovers.
        self.assertTrue(any("rm -f" in call for call in self.root.calls))

        contacts = self.contacts.search()
        self.assertEqual(len(contacts), 3)
        alice = self.contacts.lookup("15550000001:4@s.whatsapp.net")
        self.assertTrue(alice["found"])
        self.assertEqual(alice["name"], "Alice")
        self.assertTrue(alice["is_business"] is False)
        bob = self.contacts.lookup("15550000002@s.whatsapp.net")
        self.assertEqual(bob["name"], "Bob Business")
        self.assertEqual(bob["verified_name"], "Bob Official")
        self.assertTrue(bob["is_business"])
        carol = self.contacts.lookup("15550000003@s.whatsapp.net")
        self.assertEqual(carol["name"], "Carol")
        stranger = self.contacts.lookup("15559999999@s.whatsapp.net")
        self.assertFalse(stranger["found"])
        self.assertEqual(stranger["name"], "+15559999999")
        self.assertEqual(len(self.contacts.search("alice")), 1)
        self.assertEqual(len(self.contacts.search("15550000002")), 1)
        self.assertEqual(len(self.contacts.search("business")), 1)
        self.assertEqual(len(self.contacts.search("", only_whatsapp=True)), 3)
        summary = self.contacts.summary()
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["named"], 3)
        self.assertEqual(summary["whatsapp_users"], 3)

    def test_messaging_summary_chats_and_messages(self):
        summary = self.messaging.summary()
        self.assertEqual(summary["messages"]["total"], 6)
        self.assertEqual(summary["messages"]["sent"], 2)
        self.assertEqual(summary["messages"]["received"], 4)
        self.assertEqual(summary["messages"]["starred"], 1)
        self.assertEqual(summary["chats"], {
            "total": 4, "visible": 3, "archived": 1, "hidden": 1,
            "visible_by_server": {"s.whatsapp.net": 2, "g.us": 1},
        })
        self.assertEqual(summary["media"], {"items": 2, "bytes": 14393})
        self.assertEqual(summary["quoted_messages"], 1)
        self.assertEqual(summary["call_log_rows"], 1)
        labels = {item["value"]: item for item in summary["message_types"]}
        self.assertEqual(labels[5]["label"], "type 5")
        self.assertEqual(labels[0]["count"], 3)

        visible = self.messaging.chats()
        self.assertEqual(visible["total"], 3)
        names = [c["name"] for c in visible["chats"]]
        self.assertEqual(names, ["Alice", "Bob Business", "Project Group"])
        alice_chat = visible["chats"][0]
        self.assertEqual(alice_chat["kind"], "direct")
        self.assertEqual(alice_chat["message_count"], 3)
        self.assertEqual(alice_chat["unread_count"], 1)
        self.assertEqual(alice_chat["last_message_id"], 102)
        self.assertEqual(alice_chat["last_preview"], "reply with 100% _match_")
        self.assertTrue(alice_chat["is_contact"])
        group = self.messaging.chats(kind="archived")["chats"][0]
        self.assertEqual(group["name"], "Project Group")
        self.assertEqual(group["kind"], "group")
        self.assertEqual(group["last_type_label"], "sticker")
        hidden = self.messaging.chats(kind="hidden")
        self.assertEqual(hidden["total"], 1)
        self.assertEqual(hidden["chats"][0]["kind"], "direct")
        self.assertEqual(self.messaging.chats(kind="groups")["total"], 1)
        self.assertEqual(self.messaging.chats(kind="direct")["total"], 2)
        self.assertEqual(self.messaging.chats(kind="all")["total"], 4)
        self.assertEqual(self.messaging.chats(kind="bogus")["kind"], "visible")
        found = self.messaging.chats(query="alice")
        self.assertEqual([c["chat_id"] for c in found["chats"]], [10])
        by_name = self.messaging.chats(sort="name")["chats"]
        self.assertEqual([c["chat_id"] for c in by_name], [10, 13, 11])

        messages = self.messaging.messages(chat_id=10)
        self.assertEqual(messages["total"], 3)
        self.assertEqual([m["id"] for m in messages["messages"]], [103, 102, 101])
        self.assertEqual(messages["messages"][0]["type_label"], "image")
        self.assertTrue(messages["messages"][0]["has_media"])
        self.assertEqual(messages["messages"][0]["media_mime"], "image/jpeg")
        oldest = self.messaging.messages(chat_id=10, order="oldest")["messages"]
        self.assertEqual([m["id"] for m in oldest], [101, 102, 103])
        # LIKE wildcards in the query are escaped.
        wild = self.messaging.messages(query="100% _match_")
        self.assertEqual([m["id"] for m in wild["messages"]], [102])
        self.assertEqual(self.messaging.messages(query="%")["total"], 1)
        typed = self.messaging.messages(message_type=5)
        self.assertEqual([m["id"] for m in typed["messages"]], [301])
        self.assertEqual(typed["messages"][0]["type_label"], "type 5")
        self.assertEqual(self.messaging.messages(from_me=True)["total"], 2)
        self.assertEqual([m["id"] for m in self.messaging.messages(starred=True)["messages"]], [102])
        self.assertEqual(self.messaging.messages(limit=1)["messages"][0]["id"], 103)

        detail = self.messaging.message(102)
        self.assertEqual(detail["text"], "reply with 100% _match_")
        self.assertEqual(detail["quoted"]["text"], "hello from me")
        self.assertIsNone(detail["media"])
        detail_media = self.messaging.message(103)
        self.assertEqual(detail_media["media"]["media_name"], "IMG-1.jpg")
        self.assertEqual(self.messaging.message(101)["quoted"], None)
        with self.assertRaises(LookupError):
            self.messaging.message(9999)

        calls = self.messaging.calls()
        self.assertTrue(calls["available"])
        self.assertEqual(calls["total"], 1)
        self.assertEqual(calls["calls"][0]["name"], "Alice")
        self.assertTrue(calls["calls"][0]["video_call"])
        self.assertEqual(calls["calls"][0]["duration_seconds"], 42)

    def test_messaging_missing_snapshot(self):
        empty = DatabaseManager(self.dir / "empty", root=None, source_dir=str(self.dir / "missing"))
        inspector = MessagingInspector(empty, ContactBook(empty))
        with self.assertRaises(DatabaseError):
            inspector.summary()
        with self.assertRaises(DatabaseError):
            inspector.chats()

    def test_profile_prefs_and_cards(self):
        self.assertEqual(parse_prefs_xml(PREFS_XML)["cc"], 1)
        self.assertTrue(parse_prefs_xml(PREFS_XML)["some_flag"])
        self.assertEqual(parse_prefs_xml(""), {})

        prefs = self.dir / "prefs.xml"
        prefs.write_text(PREFS_XML, encoding="utf-8")
        profile = ProfileInspector(self.db, self.contacts, root=None, prefs_local=str(prefs))
        own = profile.own_profile()
        self.assertEqual(own["prefs_key_count"], 7)
        self.assertEqual(own["account"]["self_lid"], "100001@lid")
        self.assertEqual(own["account"]["self_user_name"], "Tester")
        self.assertEqual(own["account"]["country_code"], 1)
        self.assertEqual(own["account"]["status_text"], "testing")
        self.assertEqual(own["account"]["about_text"], "about text")
        self.assertIn("self_lid", own["account_xml"])
        self.assertIn("Tester", own["account_xml"])
        self.assertNotIn("some_flag", own["account_xml"])
        self.assertEqual(own["contacts"]["total"], 3)
        self.assertEqual(own["activity"]["sent"], 2)
        self.assertEqual(own["activity"]["received"], 4)
        self.assertEqual(own["activity"]["visible_chats"], 3)
        self.assertIn("contact_book", own)

        alice = profile.contact_jid("15550000001@s.whatsapp.net")
        self.assertEqual(alice["kind"], "direct")
        self.assertEqual(alice["wa_contact"]["display_name"], "Alice")
        self.assertEqual(alice["chat"]["chat_id"], 10)
        self.assertEqual(alice["message_stats"]["messages"], 3)
        self.assertEqual(alice["message_stats"]["sent"], 1)

        group = profile.contact_jid("120363000001@g.us")
        self.assertEqual(group["kind"], "group")
        self.assertEqual(group["group"]["subject"], "Project Group")
        self.assertEqual(group["description"], "Group about things")
        self.assertEqual(group["message_stats"]["messages"], 2)
        self.assertIsNone(group["group_members"])

        unknown = profile.contact_jid("1559999999@s.whatsapp.net")
        self.assertIsNone(unknown["wa_contact"])
        self.assertIsNone(unknown["chat"])
        self.assertFalse(unknown["identity"]["found"])
        with self.assertRaises(ValueError):
            profile.contact_jid("  ")

    def test_profile_reads_prefs_through_root(self):
        remote = ProfileInspector.PREF_REMOTE
        self.root.files[remote] = PREFS_XML.encode("utf-8")
        # Use a root-only copy of the profile so the local file branch is not taken.
        profile = ProfileInspector(self.db, self.contacts, root=self.root)
        own = profile.own_profile()
        self.assertEqual(own["prefs_source"], f"root:{remote}")
        self.assertEqual(own["account"]["self_user_name"], "Tester")
        self.assertIsNone(own["prefs_error"])
        self.assertIsNone(own["avatars_dir_count"])

    def test_profile_bad_xml_reports_error(self):
        prefs = self.dir / "bad.xml"
        prefs.write_text("<map><string name='x'>broken", encoding="utf-8")
        profile = ProfileInspector(self.db, self.contacts, root=None, prefs_local=str(prefs))
        own = profile.own_profile()
        self.assertIn("cannot parse preferences XML", own["prefs_error"])
        self.assertIsNone(own["account_xml"])
        self.assertIsNone(own["account"]["self_lid"])

    def test_media_files_hex_and_records(self):
        media_root = make_media_tree(self.dir / "Media")
        media = MediaInspector(self.db, contacts=self.contacts, media_root=str(media_root))
        dirs = media.directories()
        self.assertTrue(dirs["available"])
        self.assertEqual([d["name"] for d in dirs["directories"]], ["WhatsApp Audio", "WhatsApp Images"])
        self.assertEqual(dirs["total_files"], 3)
        self.assertEqual(dirs["directories"][1]["kinds"], {"image": 2})

        files = media.files("WhatsApp Images")
        self.assertEqual(files["total"], 2)
        self.assertEqual([f["name"] for f in files["files"]], ["IMG-0001.jpg", "photo.png"])
        self.assertEqual(files["files"][0]["kind"], "image")
        by_size = media.files("WhatsApp Images", sort="size")["files"]
        self.assertEqual(by_size[0]["name"], "IMG-0001.jpg")
        self.assertEqual(media.files("WhatsApp Images", query="png")["total"], 1)
        with self.assertRaises(ValueError):
            media.files("Not A Category")

        hexed = media.hex_preview("WhatsApp Images", "IMG-0001.jpg", offset=0, length=16)
        self.assertEqual(hexed["length"], 16)
        self.assertFalse(hexed["eof"])
        self.assertEqual(hexed["lines"][0]["hex"], "ff d8 ff e0 00 01 02 03 04 05 06 07 08 09 0a 0b")
        self.assertEqual(hexed["lines"][0]["ascii"], "...." + "." * 12)
        tail = media.hex_preview("WhatsApp Images", "IMG-0001.jpg", offset=60, length=64)
        self.assertTrue(tail["eof"])
        self.assertEqual(tail["length"], 10)
        with self.assertRaises(ValueError):
            media.hex_preview("WhatsApp Images", "../WhatsApp Audio/AUD-0001.opus")
        with self.assertRaises(ValueError):
            media.hex_preview("WhatsApp Images", "/etc/passwd")
        with self.assertRaises(FileNotFoundError):
            media.hex_preview("WhatsApp Images", "missing.jpg")
        with self.assertRaises(ValueError):
            media.hex_preview("Nope", "x")

        records = media.records()
        self.assertEqual(records["total"], 2)
        self.assertEqual(records["records"][0]["media_name"], "IMG-1.jpg")
        self.assertEqual(records["records"][0]["chat_name"], "Alice")
        self.assertEqual(records["records"][1]["chat_name"], "Project Group")
        self.assertEqual(media.records(query="IMG-1")["total"], 1)
        self.assertEqual(media.records(mime="webp")["total"], 1)
        self.assertIsNone(media.records(mime="webp")["records"][0]["on_disk"])
        self.assertEqual(media.records(mime="jpeg")["records"][0]["on_disk"], False)

        summary = media.summary()
        self.assertEqual(summary["records"]["items"], 2)
        self.assertEqual(summary["records"]["bytes"], 14393)
        self.assertTrue(summary["directories"]["available"])
        self.assertEqual(summary["directories"]["total_files"], 3)

    def test_media_missing_root(self):
        media = MediaInspector(self.db, contacts=self.contacts, media_root=str(self.dir / "nope"))
        dirs = media.directories()
        self.assertFalse(dirs["available"])
        self.assertIn("not readable", dirs["error"])
        summary = media.summary()
        self.assertFalse(summary["directories"]["available"])
        with self.assertRaises(FileNotFoundError):
            media.files("WhatsApp Images")


if __name__ == "__main__":
    unittest.main()
