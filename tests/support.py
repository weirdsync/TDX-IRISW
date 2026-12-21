"""Shared fixtures for the TDX-IRISW test suite (stdlib only)."""

from __future__ import annotations

import http.client
import re
import sqlite3
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from irisw.root import CommandResult, RootError  # noqa: E402

API_TOKEN_HEADER = "X-IRISW-Token"


def http_request(
    port: int,
    method: str,
    path: str,
    token: str | None = None,
    body: bytes | None = None,
    headers: dict | None = None,
    timeout: float = 15.0,
):
    """Minimal HTTP/1.1 client for the local API; attaches the token header when given."""
    merged = dict(headers or {})
    if token is not None:
        merged.setdefault(API_TOKEN_HEADER, token)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=merged)
        response = conn.getresponse()
        payload = response.read()
        out_headers = {k.lower(): v for k, v in response.getheaders()}
        return response.status, payload, out_headers
    finally:
        conn.close()


# -- synthetic DEX ---------------------------------------------------------

ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010


def uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


class DexBuilder:
    """Builds a minimal but structurally valid DEX holding a few classes."""

    NO_INDEX = 0xFFFFFFFF

    def __init__(self):
        self.strings: list[str] = []
        self.types: list[str] = []
        self.protos: list[tuple[int, int, list[int]]] = []
        self.fields: list[tuple[int, int, int]] = []
        self.methods: list[tuple[int, int, int]] = []
        self.classes: list[dict] = []
        self.code_items: list[tuple[int, bytes, int, int, int]] = []

    def _string(self, value: str) -> int:
        if value not in self.strings:
            self.strings.append(value)
        return self.strings.index(value)

    def _type(self, descriptor: str) -> int:
        self._string(descriptor)
        if descriptor not in self.types:
            self.types.append(descriptor)
        return self.types.index(descriptor)

    def _proto(self, return_desc: str, params: list[str]) -> int:
        ret = self._type(return_desc)
        param_idx = [self._type(p) for p in params]
        shorty = "".join(self._shorty(return_desc) + "".join(self._shorty(p) for p in params))
        key = (self._string(shorty), ret, param_idx)
        if key not in self.protos:
            self.protos.append(key)
        return self.protos.index(key)

    @staticmethod
    def _shorty(desc: str) -> str:
        base = desc.lstrip("[")
        return base[1] if base.startswith("L") else base

    def add_class(
        self,
        descriptor: str,
        superclass: str | None = "Ljava/lang/Object;",
        interfaces: list[str] | None = None,
        source_file: str | None = None,
        access: int = ACC_PUBLIC,
        static_fields: list[tuple[str, str, int]] | None = None,
        instance_fields: list[tuple[str, str, int]] | None = None,
        direct_methods: list[tuple[str, str, list[str], int]] | None = None,
        virtual_methods: list[tuple[str, str, list[str], int]] | None = None,
        method_code: dict[str, bytes] | None = None,
    ) -> None:
        cls_idx = self._type(descriptor)
        sup_idx = self._type(superclass) if superclass else self.NO_INDEX
        iface_idx = [self._type(item) for item in (interfaces or [])]
        source_idx = self._string(source_file) if source_file else self.NO_INDEX

        def field_ref(name: str, type_desc: str) -> int:
            entry = (cls_idx, self._type(type_desc), self._string(name))
            if entry not in self.fields:
                self.fields.append(entry)
            return self.fields.index(entry)

        def method_ref(name: str, ret: str, params: list[str]) -> int:
            entry = (cls_idx, self._proto(ret, params), self._string(name))
            if entry not in self.methods:
                self.methods.append(entry)
            return self.methods.index(entry)

        sf = [(field_ref(n, t), acc) for n, t, acc in (static_fields or [])]
        inf = [(field_ref(n, t), acc) for n, t, acc in (instance_fields or [])]
        dm = [(method_ref(n, r, p), acc) for n, r, p, acc in (direct_methods or [])]
        vm = [(method_ref(n, r, p), acc) for n, r, p, acc in (virtual_methods or [])]
        self.classes.append(
            {
                "class_idx": cls_idx,
                "access": access,
                "superclass_idx": sup_idx,
                "interfaces": iface_idx,
                "source_idx": source_idx,
                "static_fields": sf,
                "instance_fields": inf,
                "direct_methods": dm,
                "virtual_methods": vm,
                "method_code": dict(method_code or {}),
            }
        )

    def _sort_tables(self) -> None:
        # DEX requires sorted type lists per class and monotonic field/method ids.
        # Parsing only needs consistent indices, so rebuild in insertion order.
        pass

    def build(self) -> bytes:
        strings = self.strings
        types = self.types
        # DEX IDs are globally sorted by owner, then name, then type/proto.
        field_order = sorted(range(len(self.fields)), key=lambda i: (self.fields[i][0], self.fields[i][2], self.fields[i][1]))
        field_remap = {old: new for new, old in enumerate(field_order)}
        method_order = sorted(range(len(self.methods)), key=lambda i: (self.methods[i][0], self.methods[i][2]))
        method_remap = {old: new for new, old in enumerate(method_order)}
        fields = [self.fields[i] for i in field_order]
        methods = [self.methods[i] for i in method_order]
        data_off = (
            0x70 + 4 * len(strings) + 4 * len(types) + 12 * len(self.protos)
            + 8 * len(fields) + 8 * len(methods) + 32 * len(self.classes)
        )

        # Clear section: string data first, then type lists, then class data.
        data = bytearray()

        def align4() -> None:
            while len(data) % 4:
                data.append(0)

        string_offsets: list[int] = []
        for text in strings:
            string_offsets.append(len(data))
            encoded = text.encode("utf-8")
            data.extend(uleb128(len(text)))
            data.extend(encoded)
            data.append(0)

        type_lists: dict[tuple[int, ...], int] = {}

        def type_list(indices: list[int]) -> int:
            if not indices:
                return 0
            key = tuple(indices)
            if key in type_lists:
                return type_lists[key]
            align4()
            off = len(data)
            data.extend(struct.pack("<I", len(indices)))
            for idx in indices:
                data.extend(struct.pack("<H", idx))
            type_lists[key] = off
            return off

        proto_param_offsets = [type_list(p[2]) for p in self.protos]

        interface_offsets = [type_list(cls["interfaces"]) for cls in self.classes]

        string_ids_off = 0x70
        type_ids_off = string_ids_off + 4 * len(strings)
        proto_ids_off = type_ids_off + 4 * len(types)
        field_ids_off = proto_ids_off + 12 * len(self.protos)
        method_ids_off = field_ids_off + 8 * len(fields)
        class_defs_off = method_ids_off + 8 * len(methods)
        data_off = class_defs_off + 32 * len(self.classes)

        # code_item offsets are absolute DEX offsets and must point to aligned
        # structures outside class_data_item. Emit code before class data.
        code_offsets: list[dict[str, int]] = []
        for cls in self.classes:
            by_name: dict[str, int] = {}
            for old_idx, _access in cls["direct_methods"] + cls["virtual_methods"]:
                name = strings[self.methods[old_idx][2]]
                code = cls["method_code"].get(name, b"")
                if code:
                    align4()
                    by_name[name] = data_off + len(data)
                    data.extend(code)
            code_offsets.append(by_name)

        # class_data_item follows code items and encodes sorted method IDs.
        class_data_offsets = []
        for class_number, cls in enumerate(self.classes):
            off = len(data)
            sf = [(field_remap[i], acc) for i, acc in cls["static_fields"]]
            inf = [(field_remap[i], acc) for i, acc in cls["instance_fields"]]
            dm = sorted((method_remap[i], i, acc) for i, acc in cls["direct_methods"])
            vm = sorted((method_remap[i], i, acc) for i, acc in cls["virtual_methods"])
            data.extend(uleb128(len(sf)) + uleb128(len(inf)) + uleb128(len(dm)) + uleb128(len(vm)))
            for group in (sf, inf):
                prev = 0
                for idx, acc in group:
                    data.extend(uleb128(idx - prev) + uleb128(acc))
                    prev = idx
            for group in (dm, vm):
                prev = 0
                for method_idx, old_method_idx, acc in group:
                    method_name = strings[self.methods[old_method_idx][2]]
                    code_off = code_offsets[class_number].get(method_name, 0)
                    data.extend(uleb128(method_idx - prev) + uleb128(acc) + uleb128(code_off))
                    prev = method_idx
            class_data_offsets.append(off)
        align4()

        body = bytearray()
        for off in string_offsets:
            body.extend(struct.pack("<I", data_off + off))
        for desc in types:
            body.extend(struct.pack("<I", strings.index(desc)))
        for (shorty_idx, ret_idx, _params), params_off in zip(self.protos, proto_param_offsets):
            body.extend(struct.pack("<III", shorty_idx, ret_idx, data_off + params_off if params_off else 0))
        for cls_idx, type_idx, name_idx in fields:
            body.extend(struct.pack("<HHI", cls_idx, type_idx, name_idx))
        for cls_idx, proto_idx, name_idx in methods:
            body.extend(struct.pack("<HHI", cls_idx, proto_idx, name_idx))
        for index, cls in enumerate(self.classes):
            body.extend(
                struct.pack(
                    "<8I",
                    cls["class_idx"],
                    cls["access"],
                    cls["superclass_idx"],
                    data_off + interface_offsets[index] if cls["interfaces"] else 0,
                    cls["source_idx"],
                    0,
                    data_off + class_data_offsets[index],
                    0,
                )
            )
        body.extend(data)

        total = data_off + len(data)
        header = bytearray(0x70)
        header[0:8] = b"dex\n035\x00"
        struct.pack_into("<I", header, 32, total)
        struct.pack_into("<I", header, 36, 0x70)
        struct.pack_into("<I", header, 40, 0x12345678)
        struct.pack_into("<I", header, 52, 0)
        struct.pack_into("<I", header, 56, len(strings))
        struct.pack_into("<I", header, 60, string_ids_off)
        struct.pack_into("<I", header, 64, len(types))
        struct.pack_into("<I", header, 68, type_ids_off)
        struct.pack_into("<I", header, 72, len(self.protos))
        struct.pack_into("<I", header, 76, proto_ids_off)
        struct.pack_into("<I", header, 80, len(fields))
        struct.pack_into("<I", header, 84, field_ids_off)
        struct.pack_into("<I", header, 88, len(methods))
        struct.pack_into("<I", header, 92, method_ids_off)
        struct.pack_into("<I", header, 96, len(self.classes))
        struct.pack_into("<I", header, 100, class_defs_off)
        struct.pack_into("<I", header, 104, len(data))
        struct.pack_into("<I", header, 108, data_off)
        return bytes(header + body)


def build_sample_dex() -> bytes:
    b = DexBuilder()
    b.add_class(
        "Lcom/example/Foo;",
        superclass="Ljava/lang/Object;",
        interfaces=["Ljava/lang/Runnable;"],
        source_file="Foo.java",
        static_fields=[("count", "I", ACC_PUBLIC | ACC_STATIC)],
        instance_fields=[("name", "Ljava/lang/String;", ACC_PRIVATE)],
        direct_methods=[
            ("<init>", "V", [], ACC_PUBLIC),
            ("helper", "Ljava/lang/String;", ["I"], ACC_PUBLIC | ACC_STATIC),
        ],
        virtual_methods=[
            ("run", "V", [], ACC_PUBLIC),
            ("greet", "Ljava/lang/String;", ["Ljava/lang/String;", "I"], ACC_PUBLIC),
        ],
        method_code={
            "<init>": struct.pack("<4HII", 1, 1, 0, 0, 0, 1) + struct.pack("<H", 0x000E),
            "helper": struct.pack("<4HII", 1, 1, 0, 0, 0, 1) + struct.pack("<H", 0x0011),
            "run": struct.pack("<4HII", 1, 1, 0, 0, 0, 1) + struct.pack("<H", 0x000E),
            # invoke-static {v2}, helper; move-result-object v0; return-object v0;
            # handler: move-exception v0; return-object v0
            "greet": (
                struct.pack("<4HII", 3, 3, 1, 1, 0, 7)
                + struct.pack("<7H", 0x1071, 1, 0x0002, 0x000C, 0x000F, 0x000D, 0x000F)
                + b"\x00\x00"
                + struct.pack("<IHH", 0, 3, 1)
                + bytes((1, 0, 5))
            ),
        },
    )
    b.add_class("Lcom/example/widget/Bar;", source_file="Bar.java")
    return b.build()


def build_sample_apk(path: Path, extra_dex: bool = True) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("classes.dex", build_sample_dex())
        if extra_dex:
            second = DexBuilder()
            second.add_class(
                "Lcom/whatsapp/jobqueue/job/SendE2EMessageJob;",
                superclass="Ljava/lang/Object;",
                source_file="SendE2EMessageJob.java",
                direct_methods=[("send", "V", [], ACC_PUBLIC)],
            )
            archive.writestr("classes2.dex", second.build())
        archive.writestr("AndroidManifest.xml", b"\x00not-a-real-manifest")
    return path


def build_trace_sample_apk(path: Path) -> Path:
    """Build two DEX files with a concrete invoke edge from Caller to Target."""
    path.parent.mkdir(parents=True, exist_ok=True)
    caller = DexBuilder()
    caller.add_class(
        "Lcom/example/Caller;",
        direct_methods=[("callTarget", "V", [], ACC_PUBLIC | ACC_STATIC)],
        method_code={
            "callTarget": struct.pack("<4HII", 0, 0, 0, 0, 0, 4)
            + struct.pack("<4H", 0x0071, 1, 0, 0x000E),
        },
    )
    target_class = caller._type("Lcom/example/Target;")
    target_proto = caller._proto("V", [])
    target_name = caller._string("work")
    caller.methods.append((target_class, target_proto, target_name))

    target = DexBuilder()
    target.add_class(
        "Lcom/example/Target;",
        direct_methods=[("work", "V", [], ACC_PUBLIC | ACC_STATIC)],
        method_code={"work": struct.pack("<4HII", 0, 0, 0, 0, 0, 1) + struct.pack("<H", 0x000E)},
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("classes.dex", caller.build())
        archive.writestr("classes2.dex", target.build())
    return path


# -- SQLite fixtures -------------------------------------------------------

MSGSTORE_SCHEMA = """
CREATE TABLE jid (
    _id INTEGER PRIMARY KEY,
    user TEXT,
    server TEXT,
    agent INTEGER,
    device INTEGER,
    type INTEGER,
    raw_string TEXT
);
CREATE TABLE chat (
    _id INTEGER PRIMARY KEY,
    jid_row_id INTEGER,
    subject TEXT,
    hidden INTEGER DEFAULT 0,
    archived INTEGER DEFAULT 0,
    sort_timestamp INTEGER,
    unseen_message_count INTEGER DEFAULT 0,
    is_contact INTEGER DEFAULT 0,
    display_message_row_id INTEGER
);
CREATE TABLE message (
    _id INTEGER PRIMARY KEY,
    chat_row_id INTEGER,
    key_id TEXT,
    from_me INTEGER DEFAULT 0,
    status INTEGER,
    timestamp INTEGER,
    message_type INTEGER,
    text_data TEXT,
    starred INTEGER DEFAULT 0,
    sender_jid_row_id INTEGER
);
CREATE TABLE message_media (
    _id INTEGER PRIMARY KEY,
    message_row_id INTEGER,
    chat_row_id INTEGER,
    mime_type TEXT,
    file_size INTEGER,
    width INTEGER,
    height INTEGER,
    media_name TEXT,
    media_caption TEXT,
    media_duration INTEGER,
    file_path TEXT
);
CREATE TABLE message_quoted (
    _id INTEGER PRIMARY KEY,
    message_row_id INTEGER,
    sender_jid_row_id INTEGER,
    from_me INTEGER DEFAULT 0,
    timestamp INTEGER,
    message_type INTEGER,
    text_data TEXT
);
CREATE TABLE call_log (
    _id INTEGER PRIMARY KEY,
    jid_row_id INTEGER,
    timestamp INTEGER,
    from_me INTEGER DEFAULT 0,
    video_call INTEGER DEFAULT 0,
    duration INTEGER,
    call_result INTEGER
);
CREATE TABLE props (
    _id INTEGER PRIMARY KEY,
    key TEXT,
    value TEXT
);
"""

WA_SCHEMA = """
CREATE TABLE wa_contacts (
    _id INTEGER PRIMARY KEY,
    jid TEXT,
    wa_name TEXT,
    display_name TEXT,
    given_name TEXT,
    family_name TEXT,
    nickname TEXT,
    number TEXT,
    status TEXT,
    status_timestamp INTEGER,
    photo_ts INTEGER,
    thumb_ts INTEGER,
    photo_id_timestamp INTEGER,
    is_whatsapp_user INTEGER,
    is_business_synced INTEGER,
    is_contact_synced INTEGER,
    is_starred INTEGER,
    is_spam_reported INTEGER
);
CREATE TABLE wa_vnames (
    _id INTEGER PRIMARY KEY,
    jid TEXT,
    verified_name TEXT
);
CREATE TABLE wa_group_descriptions (
    _id INTEGER PRIMARY KEY,
    jid TEXT,
    description TEXT,
    description_time INTEGER
);
"""


def make_msgstore(path: Path) -> Path:
    conn = sqlite3.connect(str(path))
    conn.executescript(MSGSTORE_SCHEMA)
    conn.executemany(
        "INSERT INTO jid (_id, user, server, agent, device, type, raw_string) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (1, "15550000001", "s.whatsapp.net", 0, 0, 0, "15550000001@s.whatsapp.net"),
            (2, "120363000001", "g.us", 0, 0, 0, "120363000001@g.us"),
            (3, "100001", "lid", 0, 0, 0, "100001@lid"),
            (4, "15550000002", "s.whatsapp.net", 0, 0, 0, "15550000002@s.whatsapp.net"),
        ],
    )
    conn.executemany(
        "INSERT INTO chat (_id, jid_row_id, subject, hidden, archived, sort_timestamp, unseen_message_count, is_contact, display_message_row_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (10, 1, None, 0, 0, 1700000000000, 1, 1, 102),
            (11, 2, "Project Group", 0, 1, 1690000000000, 0, 0, 202),
            (12, 3, None, 1, 0, 1680000000000, 0, 0, None),
            (13, 4, None, 0, 0, 1695000000000, 0, 0, 302),
        ],
    )
    conn.executemany(
        "INSERT INTO message (_id, chat_row_id, key_id, from_me, status, timestamp, message_type, text_data, starred, sender_jid_row_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (101, 10, "msg-101", 1, 13, 1700000000000, 0, "hello from me", 0, None),
            (102, 10, "msg-102", 0, 0, 1700000005000, 0, "reply with 100% _match_", 1, 1),
            (103, 10, "msg-103", 0, 0, 1700000010000, 1, None, 0, 1),
            (201, 11, "msg-201", 0, 0, 1690000000000, 0, "group message", 0, 1),
            (202, 11, "msg-202", 0, 0, 1690000005000, 20, None, 0, 1),
            (301, 13, "msg-301", 1, 13, 1695000000000, 5, "unlabelled type", 0, None),
        ],
    )
    conn.execute(
        "INSERT INTO message_media (_id, message_row_id, chat_row_id, mime_type, file_size, width, height, media_name, media_caption, media_duration, file_path) "
        "VALUES (1, 103, 10, 'image/jpeg', 12345, 640, 480, 'IMG-1.jpg', 'a caption', NULL, '/sdcard/WhatsApp/Media/WhatsApp Images/IMG-1.jpg')"
    )
    conn.execute(
        "INSERT INTO message_media (_id, message_row_id, chat_row_id, mime_type, file_size, width, height, media_name, media_caption, media_duration, file_path) "
        "VALUES (2, 202, 11, 'image/webp', 2048, 512, 512, 'STICKER.webp', NULL, NULL, NULL)"
    )
    conn.execute(
        "INSERT INTO message_quoted (_id, message_row_id, sender_jid_row_id, from_me, timestamp, message_type, text_data) "
        "VALUES (1, 102, NULL, 1, 1700000000000, 0, 'hello from me')"
    )
    conn.execute(
        "INSERT INTO call_log (_id, jid_row_id, timestamp, from_me, video_call, duration, call_result) "
        "VALUES (1, 1, 1700000020000, 0, 1, 42, 0)"
    )
    conn.execute("INSERT INTO props (_id, key, value) VALUES (1, 'fts_version', '1')")
    conn.commit()
    conn.close()
    return path


def make_wa(path: Path) -> Path:
    conn = sqlite3.connect(str(path))
    conn.executescript(WA_SCHEMA)
    conn.executemany(
        "INSERT INTO wa_contacts (_id, jid, wa_name, display_name, given_name, family_name, nickname, number, status, "
        "status_timestamp, photo_ts, thumb_ts, photo_id_timestamp, is_whatsapp_user, is_business_synced, is_contact_synced, is_starred, is_spam_reported) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (1, "15550000001@s.whatsapp.net", "Alice WA", "Alice", "Alice", "A", None, "15550000001", "busy", 1, 2, 3, 4, 1, 0, 1, 1, 0),
            (2, "15550000002@s.whatsapp.net", "Bob Business", None, None, None, "Bobby", "15550000002", None, 0, 0, 0, 0, 1, 1, 0, 0, 0),
            (3, "15550000003@s.whatsapp.net", None, "Carol", None, None, None, "15550000003", "hi", 0, 0, 0, 0, 1, 0, 1, 0, 0),
        ],
    )
    conn.execute("INSERT INTO wa_vnames (_id, jid, verified_name) VALUES (1, '15550000002@s.whatsapp.net', 'Bob Official')")
    conn.execute("INSERT INTO wa_group_descriptions (_id, jid, description, description_time) VALUES (1, '120363000001@g.us', 'Group about things', 5)")
    conn.commit()
    conn.close()
    return path


PREFS_XML = """<?xml version='1.0' encoding='utf-8' standalone='yes' ?>
<map>
    <string name="self_lid">100001@lid</string>
    <string name="self_user_name">Tester</string>
    <int name="cc" value="1" />
    <string name="my_current_status">testing</string>
    <string name="my_current_evolved_about_text">about text</string>
    <string name="registration_jid">15550000001@s.whatsapp.net</string>
    <boolean name="some_flag" value="true" />
</map>
"""


def make_media_tree(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "WhatsApp Images").mkdir(exist_ok=True)
    (root / "WhatsApp Audio").mkdir(exist_ok=True)
    (root / "WhatsApp Images" / "IMG-0001.jpg").write_bytes(b"\xff\xd8\xff\xe0" + bytes(range(64)) + b"\xff\xd9")
    (root / "WhatsApp Images" / "photo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 40)
    (root / "WhatsApp Audio" / "AUD-0001.opus").write_bytes(b"OggS\x00" + bytes(range(32)))
    (root / "README.txt").write_text("not a category", encoding="utf-8")
    return root


def make_apk_dummy(path: Path) -> Path:
    return build_sample_apk(path)


# -- fake root -------------------------------------------------------------

FACTS_OUTPUT = """su_uid=0
context=u:r:su:s0
manufacturer=TestVendor
model=TestModel
android=16
sdk=36
kernel=6.1.166-test
fingerprint=test/fingerprint
selinux=Enforcing
root_manager=KernelSU
injector_present=yes
"""

DUMPSYS_OUTPUT = """Packages:
  Package [com.whatsapp] (abc):
    userId=10123
    versionCode=264909700 minSdk=23 targetSdk=36
    versionName=2.26.49.97
    codePath=/data/app/~~abc/com.whatsapp-xyz
    lastUpdateTime=2026-12-01 10:00:00
    firstInstallTime=2026-01-01 09:00:00
"""

PS_OUTPUT = """  PID USER           NAME
16000 u0_a123        com.whatsapp
16500 u0_a123        com.whatsapp:secondary
  100 system         system_server
"""

CLONE_PS_OUTPUT = """  PID USER           NAME
21000 u10_a123       com.whatsapp
16000 u0_a123        com.whatsapp
21500 u10_a123       com.whatsapp:secondary
  100 system         system_server
"""

CLONE_BASE_APK = "/data/app/~~clone/com.whatsapp-clone/base.apk"

CLONE_PM_PATH_10 = f"package:{CLONE_BASE_APK}\npackage:/data/app/~~clone/com.whatsapp-clone/split_config.arm64_v8a.apk\n"

CLONE_DUMPSYS_OUTPUT = """Packages:
  Package [com.whatsapp] (abc):
    appId=10123
    userId=10123
    versionCode=264909700 minSdk=23 targetSdk=36
    versionName=2.26.49.97
    codePath=/data/app/~~clone/com.whatsapp-clone
    lastUpdateTime=2026-12-01 10:00:00
    firstInstallTime=2026-01-01 09:00:00
    User 0: ceDataInode=1 installed=true hidden=false suspended=false
      dataDir=/data/user/0/com.whatsapp
    User 10: ceDataInode=2 installed=true hidden=false suspended=false
      dataDir=/data/user/10/com.whatsapp
    User 10:
      runtime permissions:
        android.permission.READ_CONTACTS: granted=true
"""

PM_LIST_U_OUTPUT = """package:com.whatsapp uid:10123,1010123
package:com.other.app uid:10440
package:org.example.mirror uid:10439
package:com.android.systemui uid:1000
"""

DUMPSYS_USER_OUTPUT = """Users:
  UserInfo{0:Primary:13} serialNo=0 isPrimary=true
    Type: android.os.usertype.full.SYSTEM
    State: RUNNING_UNLOCKED
  UserInfo{10:Profile:1010} serialNo=11 isPrimary=false parentId=0
    Type: android.os.usertype.profile.CLONE
    State: RUNNING_UNLOCKED
"""

PM_USERS_OUTPUT = """Users:
  UserInfo{0:Primary:13} running
  UserInfo{10:Profile:1010} running
"""


class FakeRoot:
    """In-memory stand-in for RootAccess with optional real local copies."""

    def __init__(
        self,
        copy_map: dict[str, str] | None = None,
        available: bool = True,
        ps_output: str | None = None,
        dumpsys_output: str | None = None,
        pm_list_u_output: str | None = None,
        dumpsys_user_output: str | None = None,
        pm_users_output: str | None = None,
        probe_output: str | None = None,
        pm_paths: dict[int, str] | None = None,
        command_outputs: dict[str, Any] | None = None,
    ):
        self.calls: list[str] = []
        self.available_root = available
        self.copy_map = dict(copy_map or {})
        self.files: dict[str, bytes] = {}
        self.command_outputs: dict[str, Any] = dict(command_outputs or {})
        self.remote_dir = "/data/local/tmp/irisw"
        self.ps_output = PS_OUTPUT if ps_output is None else ps_output
        self.dumpsys_output = DUMPSYS_OUTPUT if dumpsys_output is None else dumpsys_output
        self.pm_list_u_output = pm_list_u_output
        self.dumpsys_user_output = dumpsys_user_output
        self.pm_users_output = pm_users_output
        self.probe_output = probe_output
        self.pm_paths = dict(pm_paths or {})

    def run(self, command: str, timeout=None, input_bytes: bytes | None = None) -> CommandResult:
        self.calls.append(command)
        if not self.available_root:
            return CommandResult(1, "", "permission denied")
        if command in self.command_outputs:
            output = self.command_outputs[command]
            if isinstance(output, CommandResult):
                return output
            return CommandResult(0, str(output), "")
        if command == "id -u":
            return CommandResult(0, "0\n", "")
        if command.startswith("ps -A"):
            return CommandResult(0, self.ps_output, "")
        if command.startswith("pm list packages -U"):
            if self.pm_list_u_output is None:
                return CommandResult(1, "", "unsupported")
            return CommandResult(0, self.pm_list_u_output, "")
        if command.startswith("pm list users"):
            if self.pm_users_output is None:
                return CommandResult(1, "", "unsupported")
            return CommandResult(0, self.pm_users_output, "")
        if command.startswith("dumpsys user"):
            if self.dumpsys_user_output is None:
                return CommandResult(1, "", "unsupported")
            return CommandResult(0, self.dumpsys_user_output, "")
        if command.startswith("dumpsys package"):
            return CommandResult(0, self.dumpsys_output, "")
        if command.startswith("pm path"):
            if self.pm_paths:
                match = re.search(r"--user (\d+)", command)
                user_id = int(match.group(1)) if match else 0
                output = self.pm_paths.get(user_id)
                if output is None:
                    return CommandResult(1, "", "unknown package or user")
                return CommandResult(0, output, "")
            return CommandResult(0, "package:/data/app/~~abc/com.whatsapp-xyz/base.apk\n", "")
        if self.probe_output is not None and command.startswith("for spec in "):
            return CommandResult(0, self.probe_output, "")
        if command.startswith("test -e "):
            path = command[len("test -e ") :].strip().strip("'")
            return CommandResult(0 if path in self.files or path in self.copy_map else 1, "", "")
        if command.startswith("rm -f "):
            target = command[len("rm -f ") :].strip().strip("'")
            self.files.pop(target, None)
            return CommandResult(0, "", "")
        if command.startswith("cat > "):
            return CommandResult(0, "", "")
        return CommandResult(0, "", "")

    def run_checked(self, command: str, timeout=None, input_bytes: bytes | None = None) -> CommandResult:
        result = self.run(command, timeout=timeout, input_bytes=input_bytes)
        if not result.ok:
            raise RootError(f"root command failed ({result.returncode}): {result.stderr}")
        return result

    def read_text(self, path: str, max_bytes: int = 512 * 1024) -> str:
        return self.files.get(path, b"")[:max_bytes].decode("utf-8", "replace")

    def exists(self, path: str) -> bool:
        return path in self.files or path in self.copy_map

    def sha256(self, path: str) -> str | None:
        import hashlib

        if path not in self.files:
            return None
        return hashlib.sha256(self.files[path]).hexdigest()

    def ensure_remote_dir(self, path: str = "/data/local/tmp/irisw") -> None:
        return None

    def stage_bytes(self, remote_path: str, data: bytes, mode: int = 0o644) -> None:
        self.files[remote_path] = bytes(data)

    def unfreeze(self, target) -> None:
        return None

    def copy_to_workdir(self, src: str, dest: str, mode: int = 0o600) -> None:
        local = self.copy_map.get(src, src)
        dest_path = Path(dest)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(Path(local).read_bytes())

    def facts(self) -> dict:
        facts = {}
        for line in FACTS_OUTPUT.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                facts[key] = value
        facts["root"] = self.available_root
        facts["su_error"] = None
        return facts

    def download_bytes(self, url: str, timeout: int = 120) -> bytes:
        raise RootError("download disabled in tests")


# -- fake runtime ----------------------------------------------------------

class FakeRuntime:
    """In-memory runtime session covering the methods IrisW calls."""

    def __init__(self, attached: bool = False, fail_message: str | None = None):
        self.attached = attached
        self.pid: int | None = 16000 if attached else None
        self.fail_message = fail_message
        self.hooks: dict[int, dict] = {}
        self._next_hook = 1
        self.events: list[dict] = []
        self.calls_made: list[tuple[str, dict]] = []
        self.hello = {"arch": "arm64", "pid": 4321, "processName": "com.whatsapp", "token": "secret-token"}

    def is_attached(self) -> bool:
        return self.attached

    def attach(self, pid: int) -> dict:
        if self.fail_message:
            raise RuntimeError(self.fail_message)
        self.attached = True
        self.pid = int(pid)
        return self.status()

    def detach(self) -> dict:
        was = self.attached
        self.attached = False
        self.pid = None
        return {"detached": was, "attached": False, "pid": None}

    def status(self) -> dict:
        return {
            "attached": self.attached,
            "pid": self.pid,
            "port": 5555,
            "host": "127.0.0.1",
            "started_at": 1700000000.0 if self.attached else None,
            "uptime_seconds": 12.5 if self.attached else None,
            "hello": {k: v for k, v in self.hello.items() if k != "token"} if self.attached else {},
            "injector_alive": self.attached,
            "agent_bundle": "/tmp/irisw-agent.js",
            "agent_bundle_sha256": "0" * 64,
            "remote_script": "/data/local/tmp/irisw/agent-16000-5555.js" if self.attached else None,
            "log_path": None,
            "last_error": None,
            "hook_events_buffered": len(self.events),
        }

    def _require(self):
        if not self.attached:
            from irisw.runtime import NotAttached

            raise NotAttached("runtime is not attached")

    def call(self, method: str, params: dict | None = None, timeout: float = 25.0):
        self.calls_made.append((method, dict(params or {})))
        if self.fail_message:
            raise RuntimeError(self.fail_message)
        self._require()
        if method == "runtime.ping":
            return {"pong": True, "time": 1700000000123}
        if method == "runtime.info":
            return {"processName": "com.whatsapp", "pid": 16000}
        if method == "selftest.bundle":
            active = [h for h in self.hooks.values() if h.get("className") == "android.os.Bundle" and h.get("methodName") == "putString"]
            for hook in active:
                if hook.get("mode") == "crash":
                    raise RuntimeError(hook.get("crashMessage") or "crash hook hit")
                if hook.get("mode") == "skip":
                    self.events.append({"hookId": hook["id"], "signature": hook["signature"], "seq": len(self.events) + 1})
                    return {"key": "irisw.selftest", "stored": None, "readBack": None, "size": 0}
            for hook in active:
                self.events.append({"hookId": hook["id"], "signature": hook["signature"], "seq": len(self.events) + 1})
            return {"key": "irisw.selftest", "stored": "ok-1", "readBack": "ok-1", "size": 1}
        if method == "hooks.history":
            return self.hooks_history(hook_id=params.get("hookId"), limit=int(params.get("limit", 100)))
        if method == "hooks.status":
            return self.hooks_status()
        if method == "runtime.javaStack":
            return {"stack": ["android.util.Log.i(Log.java:1)"]}
        if method == "classes.exists":
            return {"exists": params.get("name") == "android.os.Bundle", "name": params.get("name")}
        return {"method": method, "params": params or {}}

    def ping(self):
        return self.call("runtime.ping")

    def info(self):
        return self.call("runtime.info")

    def selftest_bundle(self):
        return self.call("selftest.bundle")

    def java_stack(self, limit: int = 24):
        return self.call("runtime.javaStack", {"limit": limit})

    def hooks_list(self) -> dict:
        self._require()
        return {"hooks": list(self.hooks.values())}

    def hooks_add(self, **params) -> dict:
        self._require()
        if self.fail_message:
            raise RuntimeError(self.fail_message)
        hid = self._next_hook
        self._next_hook += 1
        hook = {
            "id": hid,
            "className": params.get("className"),
            "methodName": params.get("methodName"),
            "argumentTypes": params.get("argumentTypes") or [],
            "returnType": params.get("returnType") or "void",
            "signature": f"{params.get('className')}.{params.get('methodName')}(...)",
            "mode": params.get("mode") or "observe",
            "crashMessage": params.get("crashMessage"),
            "captureStack": bool(params.get("captureStack")),
            "javaStack": bool(params.get("javaStack")),
            "captureThis": bool(params.get("captureThis")),
            "captureArgs": bool(params.get("captureArgs")),
            "maxHits": params.get("maxHits", 50),
            "calls": 0,
            "events": 0,
            "createdAt": 1700000000.0,
            "active": True,
        }
        self.hooks[hid] = hook
        return {"hook": hook}

    def hooks_remove(self, hook_id: int) -> dict:
        self._require()
        if hook_id not in self.hooks:
            from irisw.runtime import RpcError

            raise RpcError(f"unknown hook: {hook_id}")
        self.hooks.pop(hook_id)
        return {"removed": True, "id": hook_id}

    def hooks_clear(self) -> dict:
        self._require()
        ids = list(self.hooks)
        self.hooks.clear()
        return {"removed": len(ids), "ids": ids}

    def hooks_history(self, hook_id: int | None = None, limit: int = 100) -> dict:
        self._require()
        events = [e for e in self.events if hook_id is None or e.get("hookId") == hook_id]
        return {"events": events[-limit:], "total": len(events), "hookId": hook_id}

    def hooks_status(self) -> dict:
        self._require()
        return {"active": len(self.hooks), "hooks": list(self.hooks.values()), "buffered_events": len(self.events)}

    def hook_events(self, hook_id: int | None = None, limit: int = 100) -> list[dict]:
        events = [e for e in self.events if hook_id is None or e.get("hookId") == hook_id]
        return events[-limit:]

    def hook_event_count(self, hook_id: int | None = None) -> int:
        return sum(1 for e in self.events if hook_id is None or e.get("hookId") == hook_id)

    def objects_list(self) -> dict:
        self._require()
        return {"captures": [], "count": 0, "experimental": False}

    def objects_inspect(self, capture_id: int, max_fields: int = 30) -> dict:
        self._require()
        raise RuntimeError("object field inspection is disabled; set IRISW_EXPERIMENTAL_OBJECT_FIELDS=1 and re-attach")

    def objects_clear(self) -> dict:
        self._require()
        return {"cleared": 0}

    def classes_inspect(self, name: str, method_names=None) -> dict:
        self._require()
        if name not in ("android.os.Bundle", "com.example.Foo"):
            raise RuntimeError(f"class not found: {name}")
        return {
            "name": name,
            "source": "live",
            "methodSource": "seed",
            "methodCount": 2,
            "methods": [{"name": "putString", "overloads": 1}],
            "skipped": [],
            "possiblyExperimental": True,
            "possiblyIncomplete": False,
            "note": "live",
            "methodNamesHint": method_names,
        }

    def classes_loaded(self, prefix: str = "com.whatsapp", limit: int = 1000) -> dict:
        self._require()
        return {"loaded": ["com.whatsapp.Main"], "count": 1, "scanned": 100, "prefix": prefix, "truncated": False}

    def classes_exists(self, name: str) -> dict:
        self._require()
        return {"exists": name == "android.os.Bundle", "name": name}
