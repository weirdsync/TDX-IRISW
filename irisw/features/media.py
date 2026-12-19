"""Media inspector: filesystem listing of exported media plus DB metadata."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any, Optional

from .database import DatabaseManager, like_pattern
from .messaging import ms_to_iso, preview
from .profile import ContactBook, format_fallback_jid, jid_server

DEFAULT_MEDIA_ROOT = "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media"
MAX_SCAN_FILES = 20000
CACHE_TTL_SECONDS = 15.0

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".heic", ".heif", ".avif"}
VIDEO_EXT = {".mp4", ".mkv", ".3gp", ".mov", ".webm", ".m4v", ".avi"}
AUDIO_EXT = {".opus", ".ogg", ".mp3", ".m4a", ".aac", ".wav", ".amr", ".flac"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".zip", ".apk", ".vcf"}
STICKER_EXT = {".webp"}


def file_kind(ext: str) -> str:
    ext = ext.lower()
    if ext in IMAGE_EXT:
        return "image"
    if ext in VIDEO_EXT:
        return "video"
    if ext in AUDIO_EXT:
        return "audio"
    if ext in DOC_EXT:
        return "document"
    return "other"


def _scan_tree(root: Path, cap: int = MAX_SCAN_FILES) -> tuple[list[dict], bool]:
    files: list[dict] = []
    truncated = False
    stack = [root]
    while stack and not truncated:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            if len(files) >= cap:
                truncated = True
                break
            try:
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    stat = entry.stat(follow_symlinks=False)
                    ext = os.path.splitext(entry.name)[1].lower()
                    files.append(
                        {
                            "name": entry.name,
                            "relative_path": os.path.relpath(entry.path, root).replace(os.sep, "/"),
                            "path": entry.path,
                            "size": stat.st_size,
                            "mtime": stat.st_mtime,
                            "ext": ext,
                            "kind": file_kind(ext),
                        }
                    )
            except OSError:
                continue
    return files, truncated


class MediaInspector:
    def __init__(
        self,
        db: DatabaseManager,
        contacts: Optional[ContactBook] = None,
        media_root: str = DEFAULT_MEDIA_ROOT,
        max_files: int = MAX_SCAN_FILES,
        cache_ttl: float = CACHE_TTL_SECONDS,
    ):
        self.db = db
        self.contacts = contacts
        self.media_root = Path(media_root)
        self.max_files = max_files
        self.cache_ttl = cache_ttl
        self._lock = threading.RLock()
        self._file_cache: dict[str, tuple[float, list[dict], bool]] = {}

    # -- filesystem --------------------------------------------------------

    def _top_dirs(self) -> list[str]:
        try:
            entries = list(os.scandir(self.media_root))
        except OSError:
            return []
        names = []
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    names.append(entry.name)
            except OSError:
                continue
        names.sort(key=str.lower)
        return names

    def directories(self, refresh: bool = False) -> dict:
        available = self.media_root.is_dir()
        result: dict[str, Any] = {
            "media_root": str(self.media_root),
            "available": available,
            "observed_at": time.time(),
            "directories": [],
        }
        if not available:
            result["error"] = (
                f"media directory not readable: {self.media_root}. "
                "Grant shared-storage read access to the backend or set --media-root."
            )
            return result
        started = time.time()
        for name in self._top_dirs():
            path = self.media_root / name
            try:
                if refresh or name not in self._file_cache or time.time() - self._file_cache[name][0] > self.cache_ttl:
                    files, truncated = _scan_tree(path, self.max_files)
                    self._file_cache[name] = (time.time(), files, truncated)
                _stamp, files, truncated = self._file_cache[name]
            except Exception as exc:
                result["directories"].append({"name": name, "error": str(exc)})
                continue
            by_kind: dict[str, int] = {}
            for item in files:
                by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
            result["directories"].append(
                {
                    "name": name,
                    "path": str(path),
                    "file_count": len(files),
                    "bytes": sum(item["size"] for item in files),
                    "truncated": truncated,
                    "kinds": by_kind,
                }
            )
        result["scan_seconds"] = round(time.time() - started, 2)
        result["total_files"] = sum(d.get("file_count", 0) for d in result["directories"])
        result["total_bytes"] = sum(d.get("bytes", 0) for d in result["directories"])
        return result

    def files(
        self,
        category: str,
        query: str = "",
        limit: int = 100,
        offset: int = 0,
        sort: str = "name",
        refresh: bool = False,
    ) -> dict:
        if not self.media_root.is_dir():
            raise FileNotFoundError(f"media directory not readable: {self.media_root}")
        top = self._top_dirs()
        if category not in top:
            raise ValueError(f"unknown media category: {category}")
        limit = max(1, min(500, int(limit)))
        offset = max(0, int(offset))
        path = self.media_root / category
        with self._lock:
            cached = self._file_cache.get(category)
            if refresh or cached is None or time.time() - cached[0] > self.cache_ttl:
                files, truncated = _scan_tree(path, self.max_files)
                self._file_cache[category] = (time.time(), files, truncated)
            _stamp, files, truncated = self._file_cache[category]
        tokens = [t for t in (query or "").lower().split() if t]
        items = [
            item
            for item in files
            if not tokens or all(tok in item["relative_path"].lower() for tok in tokens)
        ]
        if sort == "size":
            items.sort(key=lambda item: (-item["size"], item["relative_path"].lower()))
        elif sort == "mtime":
            items.sort(key=lambda item: (-item["mtime"], item["relative_path"].lower()))
        else:
            items.sort(key=lambda item: item["relative_path"].lower())
        total = len(items)
        page = [
            {
                "name": item["name"],
                "relative_path": item["relative_path"],
                "size": item["size"],
                "mtime": item["mtime"],
                "mtime_iso": ms_to_iso(item["mtime"] * 1000),
                "ext": item["ext"],
                "kind": item["kind"],
            }
            for item in items[offset : offset + limit]
        ]
        return {
            "category": category,
            "root": str(path),
            "files": page,
            "total": total,
            "limit": limit,
            "offset": offset,
            "sort": sort,
            "query": query,
            "truncated": truncated,
            "scanned": len(files),
        }

    def hex_preview(self, category: str, relative_path: str, offset: int = 0, length: int = 256) -> dict:
        """Hex dump a bounded window of one media file for the binary viewer."""
        if not self.media_root.is_dir():
            raise FileNotFoundError(f"media directory not readable: {self.media_root}")
        if category not in self._top_dirs():
            raise ValueError(f"unknown media category: {category}")
        root = (self.media_root / category).resolve()
        target = (root / relative_path).resolve()
        if not target.is_relative_to(root):
            raise ValueError("path escapes the media category directory")
        if not target.is_file():
            raise FileNotFoundError(f"file not found: {relative_path}")
        offset = max(0, min(int(offset), 1024 * 1024))
        length = max(16, min(int(length), 1024))
        size = target.stat().st_size
        with target.open("rb") as handle:
            handle.seek(offset)
            chunk = handle.read(min(length, max(0, size - offset)))
        lines = []
        for pos in range(0, len(chunk), 16):
            row = chunk[pos : pos + 16]
            hex_part = " ".join(f"{byte:02x}" for byte in row)
            ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in row)
            lines.append({"offset": offset + pos, "hex": hex_part, "ascii": ascii_part})
        return {
            "category": category,
            "relative_path": os.path.relpath(target, root).replace(os.sep, "/"),
            "size": size,
            "offset": offset,
            "length": len(chunk),
            "eof": offset + len(chunk) >= size,
            "lines": lines,
        }

    # -- database ----------------------------------------------------------

    def summary(self) -> dict:
        info: dict[str, Any] = {
            "observed_at": time.time(),
            "media_root": str(self.media_root),
            "directories": None,
        }
        if self.db.snapshot_exists("msgstore"):
            try:
                totals = self.db.fetchone(
                    "msgstore",
                    "SELECT COUNT(*) AS items, COALESCE(SUM(file_size), 0) AS bytes FROM message_media",
                )
                by_mime = self.db.fetchall(
                    "msgstore",
                    "SELECT COALESCE(mime_type, 'unknown') AS mime_type, COUNT(*) AS count, "
                    "COALESCE(SUM(file_size), 0) AS bytes FROM message_media "
                    "GROUP BY mime_type ORDER BY count DESC LIMIT 12",
                )
                by_type = self.db.fetchall(
                    "msgstore",
                    "SELECT m.message_type AS message_type, COUNT(*) AS count, "
                    "COALESCE(SUM(mm.file_size), 0) AS bytes FROM message_media mm "
                    "JOIN message m ON m._id = mm.message_row_id GROUP BY m.message_type ORDER BY count DESC LIMIT 12",
                )
                info["records"] = {
                    "items": (totals or {}).get("items", 0),
                    "bytes": (totals or {}).get("bytes", 0),
                    "by_mime": by_mime,
                    "by_message_type": by_type,
                }
                root_rows = self.db.fetchall(
                    "msgstore",
                    "SELECT mm.file_path, COUNT(*) AS count FROM message_media mm "
                    "WHERE mm.file_path IS NOT NULL GROUP BY substr(mm.file_path, 1, instr(substr(mm.file_path, 2), '/') + 1) "
                    "ORDER BY count DESC LIMIT 10",
                )
                info["path_prefixes"] = root_rows
            except Exception as exc:
                info["records"] = {"error": str(exc)}
        else:
            info["records"] = None
        if self.media_root.is_dir():
            dirs = self.directories()
            info["directories"] = {
                "available": True,
                "total_files": dirs.get("total_files", 0),
                "total_bytes": dirs.get("total_bytes", 0),
                "categories": [
                    {"name": d["name"], "file_count": d.get("file_count", 0), "bytes": d.get("bytes", 0)}
                    for d in dirs.get("directories", [])
                ],
                "scan_seconds": dirs.get("scan_seconds"),
            }
        else:
            info["directories"] = {"available": False, "error": f"media directory not readable: {self.media_root}"}
        return info

    def _chat_label(self, subject: Optional[str], jid: Optional[str]) -> str:
        server = jid_server(jid)
        if server == "g.us" and subject:
            return str(subject)
        if jid and self.contacts is not None:
            return self.contacts.lookup(jid).get("name") or format_fallback_jid(jid)
        return subject or format_fallback_jid(jid)

    def records(
        self,
        query: str = "",
        mime: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> dict:
        if not self.db.snapshot_exists("msgstore"):
            raise FileNotFoundError("no msgstore snapshot; refresh snapshots first")
        limit = max(1, min(500, int(limit)))
        offset = max(0, int(offset))
        where = []
        params: list[Any] = []
        if query:
            pattern = like_pattern(query)
            where.append(
                "(COALESCE(mm.media_name, '') LIKE ? ESCAPE '\\' OR COALESCE(mm.media_caption, '') LIKE ? ESCAPE '\\' "
                "OR COALESCE(mm.file_path, '') LIKE ? ESCAPE '\\' OR COALESCE(mm.mime_type, '') LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern, pattern, pattern, pattern])
        if mime:
            where.append("mm.mime_type LIKE ? ESCAPE '\\'")
            params.append(like_pattern(mime))
        where_sql = (" WHERE " + " AND ".join(where)) if where else ""
        from_sql = (
            "FROM message_media mm JOIN message m ON m._id = mm.message_row_id "
            "JOIN chat c ON c._id = mm.chat_row_id LEFT JOIN jid j ON j._id = c.jid_row_id"
        )
        total = self.db.scalar("msgstore", "SELECT COUNT(*) " + from_sql + where_sql, tuple(params)) or 0
        rows = self.db.fetchall(
            "msgstore",
            "SELECT mm.message_row_id, mm.chat_row_id, mm.file_path, mm.file_size, mm.mime_type, mm.width, "
            "mm.height, mm.media_name, mm.media_caption, mm.media_duration, m.timestamp, m.from_me, "
            "m.message_type, c.subject, j.raw_string AS chat_jid "
            + from_sql
            + where_sql
            + " ORDER BY m.timestamp DESC, mm.message_row_id DESC LIMIT ? OFFSET ?",
            tuple(params) + (limit, offset),
        )
        items = []
        for row in rows:
            jid = row.get("chat_jid")
            path = row.get("file_path")
            name = row.get("media_name") or (os.path.basename(path) if path else None)
            on_disk: Optional[bool] = None
            if path:
                try:
                    on_disk = os.path.exists(path)
                except OSError:
                    on_disk = None
            items.append(
                {
                    "message_id": row["message_row_id"],
                    "chat_id": row["chat_row_id"],
                    "chat_jid": jid,
                    "chat_name": self._chat_label(row.get("subject"), jid),
                    "from_me": bool(row.get("from_me")),
                    "time": ms_to_iso(row.get("timestamp")),
                    "message_type": row.get("message_type"),
                    "mime_type": row.get("mime_type"),
                    "media_name": name,
                    "media_caption": preview(row.get("media_caption"), 160),
                    "file_size": row.get("file_size"),
                    "width": row.get("width"),
                    "height": row.get("height"),
                    "duration_seconds": row.get("media_duration"),
                    "file_path": path,
                    "on_disk": on_disk,
                }
            )
        return {
            "records": items,
            "total": total,
            "limit": limit,
            "offset": offset,
            "query": query,
            "mime": mime,
        }
