"""Messaging inspection over read-only msgstore snapshots."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from ..errors import NotFound
from .database import DatabaseError, DatabaseManager, json_safe, like_pattern
from .profile import ContactBook, format_fallback_jid, jid_server

# Only labels corroborated by the reference build are mapped. Any other value is
# reported as its raw integer so the dashboard never invents a meaning.
MESSAGE_TYPE_LABELS = {
    0: "text",
    1: "image",
    2: "audio",
    3: "video",
    20: "sticker",
}


def type_label(value: Any) -> str:
    try:
        code = int(value)
    except (TypeError, ValueError):
        return f"type {value}"
    return MESSAGE_TYPE_LABELS.get(code, f"type {code}")


def ms_to_iso(value: Any) -> Optional[str]:
    if value is None:
        return None
    try:
        seconds = float(value) / 1000.0
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def preview(text: Any, limit: int = 140) -> Optional[str]:
    if text is None:
        return None
    value = str(text).replace("\r", " ").replace("\n", " ").strip()
    if len(value) > limit:
        return value[:limit].rstrip() + "..."
    return value


def chat_kind(jid: Optional[str]) -> str:
    server = jid_server(jid)
    return {
        "g.us": "group",
        "broadcast": "broadcast",
        "newsletter": "channel",
    }.get(server, "direct")


class MessagingInspector:
    def __init__(self, db: DatabaseManager, contacts: ContactBook):
        self.db = db
        self.contacts = contacts

    # -- helpers -----------------------------------------------------------

    def _require(self, name: str = "msgstore") -> None:
        if not self.db.snapshot_exists(name):
            self.db.key_for(name)
            raise DatabaseError(
                f"no {name} snapshot; refresh snapshots first (irisw db refresh or POST /api/db/refresh)"
            )

    def _table_set(self) -> set[str]:
        return {item["name"] for item in self.db.tables("msgstore")}

    def _table_columns(self, table: str) -> list[str]:
        try:
            return [item["name"] for item in self.db.schema("msgstore", table)["columns"]]
        except DatabaseError:
            return []

    def _child_rows(self, table: str, fk: str, message_id: int, include_text: bool = False, limit: int = 20) -> dict:
        tables = self._table_set()
        if table not in tables:
            return {"available": False, "count": 0, "rows": []}
        columns = self._table_columns(table)
        if fk not in columns:
            return {"available": False, "count": 0, "rows": []}
        rows = self.db.fetchall(
            "msgstore",
            f'SELECT * FROM "{table}" WHERE "{fk}" = ? LIMIT ?',
            (int(message_id), int(limit)),
        )
        safe: list[dict] = []
        for row in rows:
            cleaned: dict[str, Any] = {}
            for name, value in row.items():
                if isinstance(value, (bytes, bytearray, memoryview)):
                    raw = bytes(value)
                    cleaned[name] = {"bytes": len(raw), "hex_head": raw[:16].hex()}
                elif name in ("text_data", "caption", "text", "value", "element_content", "display_name") and not include_text:
                    cleaned[name] = {"redacted": True, "length": len(value) if isinstance(value, str) else 0}
                else:
                    cleaned[name] = json_safe(value)
            safe.append(cleaned)
        return {"available": True, "count": len(safe), "rows": safe}

    def _children(self, message_id: int, include_text: bool = False) -> dict:
        tables = self._table_set()
        columns_cache: dict[str, list[str]] = {}

        def cols(table: str) -> list[str]:
            if table not in columns_cache:
                columns_cache[table] = self._table_columns(table) if table in tables else []
            return columns_cache[table]

        def child(table: str, fk: str, label: str, limit: int = 20) -> tuple[str, dict]:
            if table not in tables or fk not in cols(table):
                return label, {"available": False, "count": 0, "rows": []}
            return label, self._child_rows(table, fk, message_id, include_text=include_text, limit=limit)

        children: dict[str, dict] = {}
        for key, value in (
            child("message_media", "message_row_id", "media", limit=5),
            child("message_quoted", "message_row_id", "quoted", limit=5),
            child("message_ui_elements", "message_row_id", "ui_elements"),
            child("message_add_on", "parent_message_row_id", "addons"),
            child("message_mentions", "message_row_id", "mentions"),
            child("receipt_user", "message_row_id", "receipt_user"),
            child("receipt_device", "message_row_id", "receipt_device"),
        ):
            children[key] = value
        if "message_thumbnail" in tables and "message_row_id" in cols("message_thumbnail") and "thumbnail" in cols("message_thumbnail"):
            row = self.db.fetchone(
                "msgstore",
                "SELECT LENGTH(thumbnail) AS size_bytes FROM message_thumbnail WHERE message_row_id = ? LIMIT 1",
                (int(message_id),),
            )
            children["thumbnail"] = (
                {"available": True, "present": row is not None, "size_bytes": (row or {}).get("size_bytes") or 0}
                if row is not None
                else {"available": True, "present": False, "size_bytes": 0}
            )
        else:
            children["thumbnail"] = {"available": False, "present": False, "size_bytes": 0}
        return children

    def _chat_name(self, subject: Optional[str], jid: Optional[str], server: Optional[str] = None) -> str:
        kind = chat_kind(jid)
        if kind == "group" and subject:
            return str(subject)
        if kind == "broadcast":
            return subject or "Broadcast list"
        if kind == "channel":
            return subject or format_fallback_jid(jid)
        if jid:
            return self.contacts.lookup(jid).get("name") or format_fallback_jid(jid)
        return subject or "unknown chat"

    def _message_out(self, row: dict, include_text: bool = False) -> dict:
        chat_jid = row.get("chat_jid")
        chat_name = self._chat_name(row.get("subject"), chat_jid, row.get("chat_server"))
        text = row.get("text_data")
        sender_jid = row.get("sender_jid")
        sender_name = self.contacts.lookup(sender_jid).get("name") if sender_jid else None
        if row.get("from_me") and not sender_jid:
            sender_name = sender_name or "me"
        return {
            "id": row.get("id", row.get("_id")),
            "chat_id": row.get("chat_id", row.get("chat_row_id")),
            "chat_jid": chat_jid,
            "chat_name": chat_name,
            "chat_kind": chat_kind(chat_jid),
            "from_me": bool(row.get("from_me")),
            "timestamp_ms": row.get("timestamp"),
            "time": ms_to_iso(row.get("timestamp")),
            "message_type": row.get("message_type"),
            "type_label": type_label(row.get("message_type")),
            "text": preview(text, 200) if include_text else {
                "redacted": True,
                "length": len(text) if isinstance(text, str) else 0,
            },
            "text_length": len(text) if isinstance(text, str) else 0,
            "starred": bool(row.get("starred")),
            "status": row.get("status"),
            "sender_jid": sender_jid,
            "sender_name": sender_name,
            "has_media": bool(row.get("has_media")),
            "media_mime": row.get("media_mime"),
        }

    # -- summaries ---------------------------------------------------------

    def summary(self) -> dict:
        self._require("msgstore")
        messages = self.db.fetchone(
            "msgstore",
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(CASE WHEN from_me = 1 THEN 1 ELSE 0 END), 0) AS sent, "
            "COALESCE(SUM(CASE WHEN from_me = 0 THEN 1 ELSE 0 END), 0) AS received, "
            "COALESCE(SUM(CASE WHEN starred = 1 THEN 1 ELSE 0 END), 0) AS starred, "
            "MIN(timestamp) AS first_timestamp, MAX(timestamp) AS last_timestamp FROM message",
        ) or {}
        chats = self.db.fetchone(
            "msgstore",
            "SELECT COUNT(*) AS total, "
            "COALESCE(SUM(CASE WHEN hidden = 0 THEN 1 ELSE 0 END), 0) AS visible, "
            "COALESCE(SUM(CASE WHEN hidden = 0 AND archived = 1 THEN 1 ELSE 0 END), 0) AS archived, "
            "COALESCE(SUM(CASE WHEN hidden = 1 THEN 1 ELSE 0 END), 0) AS hidden FROM chat",
        ) or {}
        media = self.db.fetchone(
            "msgstore",
            "SELECT COUNT(*) AS items, COALESCE(SUM(file_size), 0) AS bytes FROM message_media",
        ) or {}
        quoted = self.db.scalar("msgstore", "SELECT COUNT(*) FROM message_quoted")
        calls = None
        if self.db.has_table("msgstore", "call_log"):
            calls = self.db.scalar("msgstore", "SELECT COUNT(*) FROM call_log")
        type_rows = self.db.fetchall(
            "msgstore",
            "SELECT message_type, COUNT(*) AS count FROM message GROUP BY message_type ORDER BY count DESC, message_type LIMIT 16",
        )
        server_rows = self.db.fetchall(
            "msgstore",
            "SELECT COALESCE(j.server, 'unknown') AS server, COUNT(*) AS count FROM chat c "
            "LEFT JOIN jid j ON j._id = c.jid_row_id WHERE c.hidden = 0 GROUP BY server ORDER BY count DESC",
        )
        tables = self._table_set()
        child_tables: dict[str, dict] = {}
        for table, fk in (
            ("message_add_on", "parent_message_row_id"),
            ("message_quoted", "message_row_id"),
            ("message_mentions", "message_row_id"),
            ("message_thumbnail", "message_row_id"),
            ("receipt_user", "message_row_id"),
            ("receipt_device", "message_row_id"),
            ("message_ui_elements", "message_row_id"),
        ):
            if table not in tables:
                child_tables[table] = {"available": False, "count": None}
                continue
            child_tables[table] = {
                "available": True,
                "count": self.db.scalar("msgstore", f'SELECT COUNT(*) FROM "{table}"'),
            }
        addons_by_type: list[dict] = []
        if "message_add_on" in tables and "message_add_on_type" in self._table_columns("message_add_on"):
            addon_rows = self.db.fetchall(
                "msgstore",
                "SELECT message_add_on_type AS addon_type, COUNT(*) AS count FROM message_add_on "
                "GROUP BY message_add_on_type ORDER BY count DESC, message_add_on_type LIMIT 16",
            )
            addons_by_type = [
                {"addon_type": row.get("addon_type"), "count": row.get("count")}
                for row in addon_rows
            ]
        return {
            "database": "msgstore",
            "snapshot": self.db.snapshot_info("msgstore"),
            "state": "snapshot",
            "freshness": self.db.freshness("msgstore"),
            "messages": {
                "total": messages.get("total", 0),
                "sent": messages.get("sent", 0),
                "received": messages.get("received", 0),
                "starred": messages.get("starred", 0),
                "first_timestamp": messages.get("first_timestamp"),
                "first_message_at": ms_to_iso(messages.get("first_timestamp")),
                "last_timestamp": messages.get("last_timestamp"),
                "last_message_at": ms_to_iso(messages.get("last_timestamp")),
            },
            "chats": {
                "total": chats.get("total", 0),
                "visible": chats.get("visible", 0),
                "archived": chats.get("archived", 0),
                "hidden": chats.get("hidden", 0),
                "visible_by_server": {row["server"]: row["count"] for row in server_rows},
            },
            "media": {"items": media.get("items", 0), "bytes": media.get("bytes", 0)},
            "quoted_messages": quoted,
            "call_log_rows": calls,
            "child_tables": child_tables,
            "addons_by_type": addons_by_type,
            "message_types": [
                {"value": row["message_type"], "label": type_label(row["message_type"]), "count": row["count"]}
                for row in type_rows
            ],
        }

    # -- chats -------------------------------------------------------------

    def chats(
        self,
        query: str = "",
        kind: str = "visible",
        sort: str = "recent",
        limit: int = 50,
        offset: int = 0,
    ) -> dict:
        self._require("msgstore")
        kind = kind if kind in {"visible", "archived", "unarchived", "hidden", "groups", "direct", "all"} else "visible"
        sort = sort if sort in {"recent", "messages", "name", "unread"} else "recent"
        limit = max(1, min(500, int(limit)))
        offset = max(0, int(offset))
        where = []
        if kind == "visible":
            where.append("c.hidden = 0")
        elif kind == "archived":
            where.append("c.hidden = 0 AND c.archived = 1")
        elif kind == "unarchived":
            where.append("c.hidden = 0 AND COALESCE(c.archived, 0) = 0")
        elif kind == "hidden":
            where.append("c.hidden = 1")
        elif kind == "groups":
            where.append("c.hidden = 0 AND j.server = 'g.us'")
        elif kind == "direct":
            where.append("c.hidden = 0 AND COALESCE(j.server, '') != 'g.us'")
        sql = (
            "SELECT c._id AS chat_id, c.subject, c.hidden, c.archived, c.sort_timestamp, "
            "c.unseen_message_count, c.is_contact, j.raw_string AS jid, j.user AS jid_user, "
            "j.server AS jid_server, "
            "(SELECT COUNT(*) FROM message m WHERE m.chat_row_id = c._id) AS message_count, "
            "dm._id AS last_message_id, dm.from_me AS last_from_me, dm.timestamp AS last_timestamp, "
            "dm.message_type AS last_message_type "
            "FROM chat c LEFT JOIN jid j ON j._id = c.jid_row_id "
            "LEFT JOIN message dm ON dm._id = c.display_message_row_id"
        )
        if where:
            sql += " WHERE " + " AND ".join(where)
        rows = self.db.fetchall("msgstore", sql)

        tokens = [t for t in (query or "").lower().split() if t]
        items: list[dict] = []
        for row in rows:
            jid = row.get("jid")
            server = row.get("jid_server") or jid_server(jid)
            kind_label = chat_kind(jid) if jid else ("group" if row.get("subject") else "unknown")
            if kind_label == "group" and row.get("subject"):
                name = str(row["subject"])
                source = "subject"
            elif kind_label in ("broadcast", "channel"):
                name = row.get("subject") or format_fallback_jid(jid)
                source = "subject" if row.get("subject") else "fallback"
            elif jid:
                identity = self.contacts.lookup(jid)
                if identity.get("found") and identity.get("name"):
                    name, source = identity["name"], "contact"
                else:
                    name, source = format_fallback_jid(jid), "fallback"
            else:
                name, source = row.get("subject") or f"Chat {row['chat_id']}", "subject"
            if tokens:
                haystack = f"{name} {jid or ''} {row.get('subject') or ''}".lower()
                if not all(tok in haystack for tok in tokens):
                    continue
            last_type = row.get("last_message_type")
            if last_type is not None:
                last_preview = f"[{type_label(last_type)}]"
            else:
                last_preview = None
            items.append(
                {
                    "chat_id": row["chat_id"],
                    "jid": jid,
                    "name": name,
                    "name_source": source,
                    "subject": row.get("subject"),
                    "kind": kind_label,
                    "server": server,
                    "hidden": bool(row.get("hidden")),
                    "archived": bool(row.get("archived")),
                    "is_contact": bool(row.get("is_contact")),
                    "unread_count": row.get("unseen_message_count") or 0,
                    "message_count": row.get("message_count") or 0,
                    "sort_timestamp": row.get("sort_timestamp"),
                    "sort_at": ms_to_iso(row.get("sort_timestamp")),
                    "last_message_id": row.get("last_message_id"),
                    "last_from_me": None if row.get("last_from_me") is None else bool(row.get("last_from_me")),
                    "last_timestamp": row.get("last_timestamp"),
                    "last_message_at": ms_to_iso(row.get("last_timestamp")),
                    "last_message_type": last_type,
                    "last_type_label": None if last_type is None else type_label(last_type),
                    "last_preview": last_preview,
                }
            )
        if sort == "messages":
            items.sort(key=lambda item: (-item["message_count"], -(item["last_timestamp"] or 0)))
        elif sort == "name":
            items.sort(key=lambda item: (item["name"].lower(), item["chat_id"]))
        elif sort == "unread":
            items.sort(key=lambda item: (-item["unread_count"], -(item["last_timestamp"] or item["sort_timestamp"] or 0)))
        else:
            items.sort(key=lambda item: (-(item["last_timestamp"] or item["sort_timestamp"] or 0), -item["chat_id"]))
        total = len(items)
        return {
            "chats": items[offset : offset + limit],
            "total": total,
            "matched": total,
            "limit": limit,
            "offset": offset,
            "kind": kind,
            "sort": sort,
            "query": query,
            "state": "snapshot",
            "freshness": self.db.freshness("msgstore"),
        }

    # -- messages ----------------------------------------------------------

    def messages(
        self,
        chat_id: Optional[int] = None,
        query: str = "",
        limit: int = 50,
        offset: int = 0,
        order: str = "newest",
        message_type: Optional[int] = None,
        from_me: Optional[bool] = None,
        starred: Optional[bool] = None,
        include_text: bool = False,
    ) -> dict:
        self._require("msgstore")
        limit = max(1, min(200, int(limit)))
        offset = max(0, int(offset))
        where = []
        params: list[Any] = []
        if chat_id is not None:
            where.append("m.chat_row_id = ?")
            params.append(int(chat_id))
        if query:
            where.append("m.text_data LIKE ? ESCAPE '\\'")
            params.append(like_pattern(query))
        if message_type is not None:
            where.append("m.message_type = ?")
            params.append(int(message_type))
        if from_me is not None:
            where.append("m.from_me = ?")
            params.append(1 if from_me else 0)
        if starred is not None:
            where.append("m.starred = ?")
            params.append(1 if starred else 0)
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        from_sql = (
            "FROM message m JOIN chat c ON c._id = m.chat_row_id "
            "LEFT JOIN jid j ON j._id = c.jid_row_id "
            "LEFT JOIN jid sj ON sj._id = m.sender_jid_row_id"
        )
        tables = self._table_set()
        message_cols = set(self._table_columns("message"))
        addon_cols = self._table_columns("message_add_on") if "message_add_on" in tables else []
        addon_expr = (
            "(SELECT a.message_add_on_type FROM message_add_on a "
            "WHERE a.parent_message_row_id = m._id LIMIT 1) AS addon_type"
            if "parent_message_row_id" in addon_cols and "message_add_on_type" in addon_cols
            else "NULL AS addon_type"
        )
        quoted_expr = "NULL AS quoted_id"
        if "message_quoted" in tables and "key_id" in message_cols and "key_id" in self._table_columns("message_quoted"):
            quoted_expr = (
                "(SELECT p._id FROM message_quoted q JOIN message p ON p.key_id = q.key_id "
                "WHERE q.message_row_id = m._id LIMIT 1) AS quoted_id"
            )
        direction = "ASC" if order == "oldest" else "DESC"
        total = self.db.scalar("msgstore", "SELECT COUNT(*) " + from_sql + where_sql, tuple(params))
        rows = self.db.fetchall(
            "msgstore",
            "SELECT m._id AS id, m.chat_row_id AS chat_id, m.from_me, m.status, m.timestamp, m.message_type, "
            "m.text_data, m.starred, c.subject, c.hidden AS chat_hidden, j.raw_string AS chat_jid, "
            "j.server AS chat_server, sj.raw_string AS sender_jid, "
            f"{addon_expr}, {quoted_expr}, "
            "EXISTS(SELECT 1 FROM message_media mm WHERE mm.message_row_id = m._id) AS has_media, "
            "(SELECT mm2.mime_type FROM message_media mm2 WHERE mm2.message_row_id = m._id LIMIT 1) AS media_mime "
            + from_sql
            + where_sql
            + f" ORDER BY m.timestamp {direction}, m._id {direction} LIMIT ? OFFSET ?",
            tuple(params) + (limit, offset),
        )
        messages = []
        for row in rows:
            item = self._message_out(row, include_text=include_text)
            item["addon_type"] = row.get("addon_type")
            item["quoted_id"] = row.get("quoted_id")
            messages.append(item)
        return {
            "messages": messages,
            "total": total or 0,
            "limit": limit,
            "offset": offset,
            "order": "oldest" if order == "oldest" else "newest",
            "chat_id": chat_id,
            "query": query,
            "state": "snapshot",
            "freshness": self.db.freshness("msgstore"),
        }

    def message(self, message_id: int, include_text: bool = False) -> dict:
        self._require("msgstore")
        row = self.db.fetchone(
            "msgstore",
            "SELECT m.*, j.raw_string AS chat_jid, j.server AS chat_server, sj.raw_string AS sender_jid "
            "FROM message m JOIN chat c ON c._id = m.chat_row_id "
            "LEFT JOIN jid j ON j._id = c.jid_row_id "
            "LEFT JOIN jid sj ON sj._id = m.sender_jid_row_id WHERE m._id = ?",
            (int(message_id),),
        )
        if row is None:
            raise NotFound(f"message {message_id} not found")
        out = self._message_out({**row, "id": row.get("_id"), "chat_id": row.get("chat_row_id")})
        out["text"] = row.get("text_data") if include_text else {
            "redacted": True,
            "length": len(row.get("text_data")) if isinstance(row.get("text_data"), str) else 0,
        }
        out["fields"] = {key: json_safe(value) for key, value in row.items() if key != "text_data"}
        quoted = self.db.fetchone(
            "msgstore",
            "SELECT q.*, j.raw_string AS sender_jid FROM message_quoted q "
            "LEFT JOIN jid j ON j._id = q.sender_jid_row_id WHERE q.message_row_id = ? LIMIT 1",
            (int(message_id),),
        )
        if quoted:
            sender = quoted.get("sender_jid")
            quoted_out = {
                "sender_jid": sender,
                "sender_name": self.contacts.lookup(sender).get("name") if sender else None,
                "from_me": bool(quoted.get("from_me")),
                "timestamp_ms": quoted.get("timestamp"),
                "time": ms_to_iso(quoted.get("timestamp")),
                "message_type": quoted.get("message_type"),
                "type_label": type_label(quoted.get("message_type")),
                "text": quoted.get("text_data") if include_text else {
                    "redacted": True,
                    "length": len(quoted.get("text_data")) if isinstance(quoted.get("text_data"), str) else 0,
                },
            }
            out["quoted"] = quoted_out
        else:
            out["quoted"] = None
        media = self.db.fetchone(
            "msgstore",
            "SELECT * FROM message_media WHERE message_row_id = ? LIMIT 1",
            (int(message_id),),
        )
        out["media"] = {key: json_safe(value) for key, value in media.items()} if media else None
        children = self._children(int(message_id), include_text=include_text)
        out["addons"] = children["addons"]
        out["mentions"] = children["mentions"]
        out["thumbnail"] = children["thumbnail"]
        out["receipts"] = {"user": children["receipt_user"], "device": children["receipt_device"]}
        out["addon_type"] = (children["addons"]["rows"][0].get("message_add_on_type") if children["addons"]["rows"] else None)
        out["quoted_id"] = None
        if (
            self.db.has_table("msgstore", "message_quoted")
            and "key_id" in self._table_columns("message_quoted")
            and "key_id" in out.get("fields", {})
        ):
            key_id = out["fields"].get("key_id")
            if key_id:
                parent = self.db.fetchone(
                    "msgstore",
                    "SELECT p._id FROM message_quoted q JOIN message p ON p.key_id = q.key_id "
                    "WHERE q.message_row_id = ? LIMIT 1",
                    (int(message_id),),
                )
                if parent:
                    out["quoted_id"] = parent.get("_id")
        out["state"] = "snapshot"
        out["freshness"] = self.db.freshness("msgstore")
        return out

    def message_report(self, message_id: Optional[int] = None, key_id: Optional[str] = None, include_text: bool = False) -> dict:
        """Correlate a stored message with available child tables, redacting text by default."""
        self._require("msgstore")
        if (message_id is None) == (key_id is None):
            raise ValueError("provide exactly one of message_id or key_id")
        if message_id is not None:
            where = "m._id = ?"
            value: Any = int(message_id)
        else:
            columns = {item["name"] for item in self.db.schema("msgstore", "message")["columns"]}
            if "key_id" not in columns:
                raise DatabaseError("message table has no key_id column in this build")
            where = 'm."key_id" = ?'
            value = str(key_id)
        row = self.db.fetchone(
            "msgstore",
            "SELECT m._id, m.chat_row_id, m.from_me, m.timestamp, m.status, m.message_type, "
            "m.key_id, m.text_data, c.hidden AS chat_hidden, j.raw_string AS chat_jid "
            "FROM message m LEFT JOIN chat c ON c._id = m.chat_row_id "
            "LEFT JOIN jid j ON j._id = c.jid_row_id WHERE " + where + " LIMIT 1",
            (value,),
        )
        if row is None:
            raise NotFound("message not found")
        mid = int(row["_id"])
        children = self._children(mid, include_text=include_text)
        anatomy = {
            "child_tables": {
                name: {
                    "available": bool(block.get("available")),
                    "count": block.get("count", 0),
                }
                for name, block in children.items()
            },
            "addon_type": (children["addons"]["rows"][0].get("message_add_on_type") if children["addons"]["rows"] else None),
            "quoted_id": None,
            "mention_count": children["mentions"].get("count", 0),
            "receipt_user_count": children["receipt_user"].get("count", 0),
            "receipt_device_count": children["receipt_device"].get("count", 0),
            "has_thumbnail": bool(children["thumbnail"].get("present")),
        }
        if (
            children["quoted"]["rows"]
            and "key_id" in children["quoted"]["rows"][0]
            and "key_id" in self._table_columns("message")
        ):
            quoted_key = children["quoted"]["rows"][0].get("key_id")
            if quoted_key:
                parent = self.db.fetchone("msgstore", "SELECT _id FROM message WHERE key_id = ? LIMIT 1", (quoted_key,))
                if parent:
                    anatomy["quoted_id"] = parent.get("_id")
        text = row.get("text_data")
        metadata = {key: json_safe(item) for key, item in row.items() if key != "text_data"}
        metadata.update({
            "time": ms_to_iso(row.get("timestamp")),
            "type_label": type_label(row.get("message_type")),
            "chat_kind": chat_kind(row.get("chat_jid")),
            "chat_hidden": bool(row.get("chat_hidden")) if row.get("chat_hidden") is not None else None,
        })
        report = {
            "message": metadata,
            "text": text if include_text else {"redacted": True, "length": len(text) if isinstance(text, str) else 0},
            "anatomy": anatomy,
            "children": children,
            "state": "snapshot",
            "freshness": self.db.freshness("msgstore"),
            "text_included": bool(include_text),
        }
        if key_id:
            report["lookup"] = {"kind": "key_id", "present": True}
        return report

    def calls(self, limit: int = 50) -> dict:
        self._require("msgstore")
        if not self.db.has_table("msgstore", "call_log"):
            return {"calls": [], "total": 0, "available": False}
        limit = max(1, min(200, int(limit)))
        rows = self.db.fetchall(
            "msgstore",
            "SELECT c._id AS id, c.timestamp, c.from_me, c.video_call, c.duration, c.call_result, "
            "j.raw_string AS jid FROM call_log c LEFT JOIN jid j ON j._id = c.jid_row_id "
            "ORDER BY c.timestamp DESC, c._id DESC LIMIT ?",
            (limit,),
        )
        total = self.db.scalar("msgstore", "SELECT COUNT(*) FROM call_log")
        calls = []
        for row in rows:
            jid = row.get("jid")
            name = self._chat_name(None, jid) if jid else None
            calls.append(
                {
                    "id": row["id"],
                    "jid": jid,
                    "name": name,
                    "from_me": bool(row.get("from_me")),
                    "timestamp_ms": row.get("timestamp"),
                    "time": ms_to_iso(row.get("timestamp")),
                    "video_call": bool(row.get("video_call")),
                    "duration_seconds": row.get("duration"),
                    "call_result": row.get("call_result"),
                }
            )
        return {"calls": calls, "total": total or 0, "available": True, "limit": limit}
