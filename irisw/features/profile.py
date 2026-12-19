"""Local contact directory and own-profile inspector.

Names come from three independent stores, in order of preference:

1. ``wa.db`` ``wa_contacts`` (saved address-book name, profile name, number)
2. ``wa.db`` ``wa_vnames`` (verified business name)
3. ``msgstore.db`` ``lid_display_name`` (masked display name for LID chats)

Own profile fields are read from the root-only shared preferences XML. Only
the named identity keys are surfaced; the rest of the file is never returned.
"""

from __future__ import annotations

import re
import threading
import time
import xml.etree.ElementTree as ET
from typing import Any, Optional

from ..config import PACKAGE
from ..root import RootAccess
from .database import DatabaseManager, SnapshotMissing, json_safe


def normalize_jid(jid: Optional[str]) -> str:
    """Strip a device suffix (``:12``) so ``user:12@s.whatsapp.net`` == ``user@s.whatsapp.net``."""
    if not jid:
        return ""
    value = str(jid).strip()
    if "@" not in value:
        return value
    user, server = value.split("@", 1)
    return f"{user.split(':')[0]}@{server}"


def jid_server(jid: Optional[str]) -> str:
    if not jid or "@" not in jid:
        return ""
    return jid.rsplit("@", 1)[1]


def jid_user(jid: Optional[str]) -> str:
    if not jid:
        return ""
    user = jid.split("@", 1)[0]
    return user.split(":", 1)[0]


def format_fallback_jid(jid: Optional[str]) -> str:
    if not jid:
        return "unknown"
    server = jid_server(jid)
    user = jid_user(jid)
    if server == "s.whatsapp.net":
        return "+" + user if user and not user.startswith("+") else user or jid
    if server == "g.us":
        return f"Group {user[-6:]}" if user else jid
    if server == "lid":
        return f"LID {user[-6:]}" if user else jid
    if server == "broadcast":
        return "Broadcast list"
    if server == "newsletter":
        return f"Channel {user[-6:]}" if user else jid
    return jid


def parse_prefs_xml(xml_text: str) -> dict[str, Any]:
    """Parse an Android shared_preferences XML file into a typed dict."""
    values: dict[str, Any] = {}
    if not xml_text or not xml_text.strip():
        return values
    root = ET.fromstring(xml_text)
    for child in root:
        name = child.attrib.get("name")
        if not name:
            continue
        tag = child.tag
        # Android writes non-string scalars as value="...", strings as text content.
        text = child.text if child.text is not None else child.attrib.get("value", "")
        text = text or ""
        try:
            if tag == "string":
                values[name] = text
            elif tag == "boolean":
                values[name] = text.strip().lower() == "true"
            elif tag in ("int", "long"):
                values[name] = int(text.strip())
            elif tag == "float":
                values[name] = float(text.strip())
            elif tag == "set":
                values[name] = [item.text or "" for item in child]
            else:
                values[name] = text
        except ValueError:
            values[name] = text
    return values


class ContactBook:
    """Cached JID -> identity map built from the wa and msgstore snapshots."""

    def __init__(self, db: DatabaseManager):
        self.db = db
        self._lock = threading.RLock()
        self._contacts: dict[str, dict] = {}
        self._by_number: dict[str, str] = {}
        self._verified: dict[str, str] = {}
        self._lid_names: dict[str, dict] = {}
        self._loaded_stamp: Optional[tuple] = None
        self._last_load_seconds = 0.0

    def _stamp(self) -> tuple:
        stamp = []
        for key, filename in (("wa", "wa.db"), ("msgstore", "msgstore.db")):
            path = self.db.data_dir / self.db.db_files[key]
            try:
                st = path.stat()
                stamp.append((st.st_size, st.st_mtime_ns))
            except OSError:
                stamp.append(None)
        return tuple(stamp)

    def invalidate(self) -> None:
        with self._lock:
            self._loaded_stamp = None

    def loaded(self) -> bool:
        return self._loaded_stamp is not None and self._loaded_stamp == self._stamp()

    def _ensure(self) -> None:
        stamp = self._stamp()
        with self._lock:
            if self._loaded_stamp == stamp and stamp[0] is not None:
                return
            started = time.time()
            contacts: dict[str, dict] = {}
            by_number: dict[str, str] = {}
            if stamp[0] is not None:
                rows = self.db.fetchall(
                    "wa",
                    "SELECT jid, wa_name, display_name, given_name, family_name, nickname, "
                    "number, status, is_whatsapp_user, is_business_synced, is_contact_synced "
                    "FROM wa_contacts WHERE jid IS NOT NULL",
                )
                for row in rows:
                    jid = row.get("jid")
                    if not jid:
                        continue
                    key = normalize_jid(jid)
                    entry = {
                        "jid": key,
                        "raw_jid": jid,
                        "name": row.get("display_name") or row.get("wa_name") or row.get("nickname")
                        or " ".join(p for p in (row.get("given_name"), row.get("family_name")) if p).strip()
                        or None,
                        "number": row.get("number"),
                        "profile_name": row.get("wa_name"),
                        "saved_name": row.get("display_name"),
                        "status": row.get("status"),
                        "is_whatsapp_user": bool(row.get("is_whatsapp_user")),
                        "is_business": bool(row.get("is_business_synced")),
                        "is_contact_synced": bool(row.get("is_contact_synced")),
                        "server": jid_server(key),
                    }
                    existing = contacts.get(key)
                    if existing is None or (not existing.get("name") and entry.get("name")):
                        contacts[key] = entry
                    if entry.get("number"):
                        by_number[str(entry["number"]).strip()] = key
                verified: dict[str, str] = {}
                try:
                    for row in self.db.fetchall(
                        "wa", "SELECT jid, verified_name FROM wa_vnames WHERE jid IS NOT NULL"
                    ):
                        if row.get("jid") and row.get("verified_name"):
                            verified[normalize_jid(row["jid"])] = row["verified_name"]
                except Exception:
                    verified = {}
            else:
                verified = {}
            lid_names: dict[str, dict] = {}
            if stamp[1] is not None:
                try:
                    for row in self.db.fetchall(
                        "msgstore",
                        "SELECT j._id AS jid_row_id, j.raw_string AS raw_jid, l.display_name AS display_name, "
                        "l.username AS username FROM lid_display_name l "
                        "LEFT JOIN jid j ON j._id = l.lid_row_id",
                    ):
                        raw = row.get("raw_jid")
                        if raw:
                            lid_names[normalize_jid(raw)] = {
                                "display_name": row.get("display_name"),
                                "username": row.get("username"),
                            }
                except Exception:
                    lid_names = {}
            self._contacts = contacts
            self._by_number = by_number
            self._verified = verified
            self._lid_names = lid_names
            self._loaded_stamp = stamp
            self._last_load_seconds = round(time.time() - started, 3)

    def lookup(self, jid: Optional[str]) -> dict:
        if not jid:
            return {"jid": None, "name": None, "found": False, "server": None}
        self._ensure()
        key = normalize_jid(jid)
        entry = self._contacts.get(key)
        verified = self._verified.get(key)
        lid = self._lid_names.get(key)
        number = None
        if entry is None and jid_server(key) == "s.whatsapp.net":
            number = "+" + jid_user(key)
            number_key = self._by_number.get(number)
            if number_key:
                entry = self._contacts.get(number_key)
        if entry is not None:
            lid_name = (lid or {}).get("display_name") or (lid or {}).get("username")
            name = entry.get("name") or verified or entry.get("profile_name") or lid_name
            return {
                "jid": key,
                "name": name or format_fallback_jid(key),
                "found": True,
                "server": jid_server(key),
                "number": entry.get("number") or number,
                "profile_name": entry.get("profile_name"),
                "saved_name": entry.get("saved_name"),
                "verified_name": verified,
                "status": entry.get("status"),
                "is_whatsapp_user": entry.get("is_whatsapp_user"),
                "is_business": entry.get("is_business"),
                "is_contact_synced": entry.get("is_contact_synced"),
            }
        name = verified or (lid or {}).get("display_name") or (lid or {}).get("username")
        return {
            "jid": key,
            "name": name or format_fallback_jid(key),
            "found": bool(verified or lid),
            "server": jid_server(key),
            "number": number,
            "profile_name": (lid or {}).get("username"),
            "saved_name": None,
            "verified_name": verified,
            "status": None,
            "is_whatsapp_user": None,
            "is_business": None,
            "is_contact_synced": None,
        }

    def search(self, query: str = "", limit: int = 50, only_whatsapp: bool = False) -> list[dict]:
        self._ensure()
        tokens = [t for t in (query or "").lower().split() if t]
        results = []
        for key, entry in self._contacts.items():
            if only_whatsapp and not entry.get("is_whatsapp_user"):
                continue
            haystack = " ".join(
                str(v) for v in (entry.get("name"), entry.get("profile_name"), entry.get("number"), key) if v
            ).lower()
            if tokens and not all(tok in haystack for tok in tokens):
                continue
            item = {
                "jid": key,
                "name": entry.get("name") or self._verified.get(key) or format_fallback_jid(key),
                "number": entry.get("number"),
                "profile_name": entry.get("profile_name"),
                "status": entry.get("status"),
                "is_whatsapp_user": entry.get("is_whatsapp_user"),
                "is_business": entry.get("is_business"),
                "server": entry.get("server"),
                "verified_name": self._verified.get(key),
            }
            results.append(item)
        results.sort(key=lambda item: (item["name"] or "").lower())
        return results[: max(1, min(500, int(limit)))]

    def summary(self) -> dict:
        self._ensure()
        total = len(self._contacts)
        whatsapp = sum(1 for e in self._contacts.values() if e.get("is_whatsapp_user"))
        business = sum(1 for e in self._contacts.values() if e.get("is_business"))
        named = sum(1 for e in self._contacts.values() if e.get("name"))
        servers: dict[str, int] = {}
        for entry in self._contacts.values():
            servers[entry.get("server") or "?"] = servers.get(entry.get("server") or "?", 0) + 1
        return {
            "total": total,
            "named": named,
            "whatsapp_users": whatsapp,
            "business": business,
            "verified_names": len(self._verified),
            "lid_display_names": len(self._lid_names),
            "servers": servers,
            "load_seconds": self._last_load_seconds,
        }


class ProfileInspector:
    PREF_FILE = "com.whatsapp_preferences_light.xml"
    PREF_REMOTE = f"/data/user/0/{PACKAGE}/shared_prefs/{PREF_FILE}"
    AVATARS_REMOTE = f"/data/user/0/{PACKAGE}/files/Avatars"

    ACCOUNT_KEYS = {
        "self_lid": "self_lid",
        "self_user_name": "self_user_name",
        "cc": "country_code",
        "my_current_status": "status_text",
        "my_current_evolved_about_text": "about_text",
        "registration_jid": "registration_jid",
    }

    def __init__(
        self,
        db: DatabaseManager,
        contacts: ContactBook,
        root: Optional[RootAccess] = None,
        prefs_local: Optional[str] = None,
        prefs_remote: Optional[str] = None,
        avatars_remote: Optional[str] = None,
        media: Any = None,
    ):
        self.db = db
        self.contacts = contacts
        self.root = root
        self.prefs_local = prefs_local
        self.prefs_remote = prefs_remote or self.PREF_REMOTE
        self.avatars_remote = avatars_remote or self.AVATARS_REMOTE
        self.prefs_file = self.prefs_remote.rsplit("/", 1)[-1] if self.prefs_remote else self.PREF_FILE
        self.media = media

    def _read_prefs(self) -> tuple[Optional[str], Optional[str]]:
        try:
            if self.prefs_local:
                with open(self.prefs_local, "r", encoding="utf-8", errors="replace") as handle:
                    return handle.read(2 * 1024 * 1024), f"file:{self.prefs_local}"
            if self.root is not None:
                text = self.root.read_text(self.prefs_remote, max_bytes=2 * 1024 * 1024)
                if not text.strip():
                    return None, f"root:{self.prefs_remote} (empty)"
                return text, f"root:{self.prefs_remote}"
        except Exception as exc:
            return None, f"error: {exc}"
        return None, "no root access or local preferences file configured"

    def _avatar_count(self) -> Optional[int]:
        if self.root is None:
            return None
        res = self.root.run(f"ls {self.avatars_remote} 2>/dev/null | wc -l")
        if not res.ok:
            return None
        text = res.stdout.strip()
        return int(text) if text.isdigit() else None

    def own_profile(self) -> dict:
        xml_text, source = self._read_prefs()
        account: dict[str, Any] = {alias: None for alias in self.ACCOUNT_KEYS.values()}
        prefs_key_count = 0
        parse_error = None
        account_xml = None
        if xml_text:
            try:
                prefs = parse_prefs_xml(xml_text)
                prefs_key_count = len(prefs)
                for pref_key, alias in self.ACCOUNT_KEYS.items():
                    value = prefs.get(pref_key)
                    account[alias] = value if isinstance(value, (str, int, float, bool)) or value is None else str(value)
                from xml.sax.saxutils import escape, quoteattr

                lines = ['<?xml version="1.0" encoding="utf-8"?>', "<account>"]
                for pref_key in self.ACCOUNT_KEYS:
                    value = account.get(self.ACCOUNT_KEYS[pref_key])
                    if value not in (None, ""):
                        lines.append(f"  <string name={quoteattr(pref_key)}>{escape(str(value))}</string>")
                lines.append("</account>")
                account_xml = "\n".join(lines)
            except ET.ParseError as exc:
                parse_error = f"cannot parse preferences XML: {exc}"
        elif source and source.startswith("error"):
            parse_error = source

        result: dict[str, Any] = {
            "observed_at": time.time(),
            "prefs_file": self.prefs_file,
            "prefs_source": source,
            "prefs_key_count": prefs_key_count,
            "prefs_error": parse_error,
            "account": account,
            "account_xml": account_xml,
            "snapshots": {
                "msgstore": self.db.snapshot_exists("msgstore"),
                "wa": self.db.snapshot_exists("wa"),
            },
            "avatars_dir_count": self._avatar_count(),
        }

        if result["snapshots"]["wa"]:
            try:
                row = self.db.fetchone(
                    "wa",
                    "SELECT COUNT(*) AS total, "
                    "SUM(CASE WHEN is_whatsapp_user THEN 1 ELSE 0 END) AS whatsapp_users, "
                    "SUM(CASE WHEN is_business_synced THEN 1 ELSE 0 END) AS business, "
                    "SUM(CASE WHEN is_contact_synced THEN 1 ELSE 0 END) AS synced "
                    "FROM wa_contacts",
                )
                result["contacts"] = row
            except Exception as exc:
                result["contacts"] = {"error": str(exc)}
            try:
                result["contact_book"] = self.contacts.summary()
            except Exception as exc:
                result["contact_book"] = {"error": str(exc)}

        if result["snapshots"]["msgstore"]:
            try:
                row = self.db.fetchone(
                    "msgstore",
                    "SELECT (SELECT COUNT(*) FROM message WHERE from_me = 1) AS sent, "
                    "(SELECT COUNT(*) FROM message WHERE from_me = 0) AS received, "
                    "(SELECT MIN(timestamp) FROM message) AS first_timestamp, "
                    "(SELECT MAX(timestamp) FROM message) AS last_timestamp, "
                    "(SELECT COUNT(*) FROM chat WHERE hidden = 0) AS visible_chats",
                )
                result["activity"] = row
            except Exception as exc:
                result["activity"] = {"error": str(exc)}

        if self.media is not None:
            try:
                result["media"] = self.media.summary()
            except Exception as exc:
                result["media"] = {"error": str(exc)}
        return result

    def contact_jid(self, jid: str) -> dict:
        jid = (jid or "").strip()
        if not jid:
            raise ValueError("jid is required")
        key = normalize_jid(jid)
        server = jid_server(key)
        book = self.contacts.lookup(key)
        card: dict[str, Any] = {
            "jid": key,
            "kind": "group" if server == "g.us" else "direct",
            "identity": book,
            "observed_at": time.time(),
        }

        raw_wa = None
        if self.db.snapshot_exists("wa"):
            try:
                raw_wa = self.db.fetchone(
                    "wa",
                    "SELECT jid, wa_name, display_name, given_name, family_name, nickname, number, status, "
                    "status_timestamp, photo_ts, thumb_ts, photo_id_timestamp, is_whatsapp_user, is_business_synced, "
                    "is_contact_synced, is_starred, is_spam_reported FROM wa_contacts "
                    "WHERE jid = ? OR jid = ? LIMIT 1",
                    (jid, key),
                )
            except Exception as exc:
                card["contact_error"] = str(exc)
        card["wa_contact"] = raw_wa

        if server == "g.us" and self.db.snapshot_exists("msgstore"):
            try:
                row = self.db.fetchone(
                    "msgstore",
                    "SELECT c._id AS chat_id, c.subject, c.hidden, c.archived, c.sort_timestamp, "
                    "c.unseen_message_count, j.raw_string AS jid FROM chat c "
                    "LEFT JOIN jid j ON j._id = c.jid_row_id WHERE j.raw_string = ? LIMIT 1",
                    (key,),
                )
                card["group"] = row
                if row:
                    try:
                        members = self.db.fetchone(
                            "msgstore",
                            "SELECT member_count FROM group_membership_count WHERE jid_row_id = "
                            "(SELECT jid_row_id FROM chat WHERE _id = ?)",
                            (row["chat_id"],),
                        )
                        card["group_members"] = (members or {}).get("member_count")
                    except Exception:
                        card["group_members"] = None
                    try:
                        count_row = self.db.fetchone(
                            "msgstore",
                            "SELECT COUNT(*) AS messages, SUM(CASE WHEN from_me = 1 THEN 1 ELSE 0 END) AS sent "
                            "FROM message WHERE chat_row_id = ?",
                            (row["chat_id"],),
                        )
                        card["message_stats"] = count_row
                    except Exception as exc:
                        card["message_stats"] = {"error": str(exc)}
            except Exception as exc:
                card["group_error"] = str(exc)
            if self.db.snapshot_exists("wa"):
                try:
                    desc = self.db.fetchone(
                        "wa",
                        "SELECT description, description_time FROM wa_group_descriptions WHERE jid = ? LIMIT 1",
                        (key,),
                    )
                    if desc:
                        card["description"] = desc.get("description")
                        card["description_time"] = desc.get("description_time")
                except Exception:
                    pass
        elif self.db.snapshot_exists("msgstore"):
            try:
                row = self.db.fetchone(
                    "msgstore",
                    "SELECT c._id AS chat_id, c.subject, c.hidden, c.archived, c.sort_timestamp, "
                    "c.unseen_message_count, j.raw_string AS jid FROM chat c "
                    "LEFT JOIN jid j ON j._id = c.jid_row_id WHERE j.raw_string = ? LIMIT 1",
                    (key,),
                )
                card["chat"] = row
                if row:
                    stats = self.db.fetchone(
                        "msgstore",
                        "SELECT COUNT(*) AS messages, SUM(CASE WHEN from_me = 1 THEN 1 ELSE 0 END) AS sent, "
                        "MIN(timestamp) AS first_timestamp, MAX(timestamp) AS last_timestamp "
                        "FROM message WHERE chat_row_id = ?",
                        (row["chat_id"],),
                    )
                    card["message_stats"] = stats
            except Exception as exc:
                card["chat_error"] = str(exc)
        elif not self.db.snapshot_exists("msgstore"):
            card["chat"] = None
        return card
