"""Read-only SQLite snapshot manager for the on-device databases.

Root copies ``msgstore.db`` and ``wa.db`` (plus ``-wal`` / ``-shm`` when
present) into a backend-owned directory. Every connection then gets
``PRAGMA query_only = ON`` and a SQLite authorizer that only permits SELECT,
READ, FUNCTION, RECURSIVE and a small set of read-only PRAGMAs. Writes, DDL,
ATTACH and transaction statements are denied inside SQLite itself, so the
snapshot files are never modified even by a buggy query.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from ..root import RootAccess

REMOTE_DB_DIR = "/data/user/0/com.whatsapp/databases"

DB_FILES: dict[str, str] = {"msgstore": "msgstore.db", "wa": "wa.db"}

MAX_ROWS = 1000
DEFAULT_QUERY_TIMEOUT_MS = 4000

READ_PRAGMAS = {
    "table_info",
    "table_xinfo",
    "index_list",
    "index_info",
    "foreign_key_list",
    "database_list",
    "page_count",
    "page_size",
    "freelist_count",
    "user_version",
    "application_id",
    "encoding",
    "schema_version",
}

KEY_TABLES = {
    "msgstore": ["message", "chat", "jid", "message_media", "message_quoted", "call_log", "props"],
    "wa": ["wa_contacts"],
}

_SQLITE = sqlite3
_ALLOW_READ_ACTIONS = {
    _SQLITE.SQLITE_SELECT,
    _SQLITE.SQLITE_READ,
    _SQLITE.SQLITE_FUNCTION,
    _SQLITE.SQLITE_RECURSIVE,
}

_IDENTIFIER = re.compile(r"^[A-Za-z0-9_.]+\.db$")


class DatabaseError(RuntimeError):
    pass


class SnapshotMissing(DatabaseError):
    pass


class QueryRejected(DatabaseError):
    pass


def read_only_authorizer(action: int, arg1: Optional[str], arg2: Optional[str], dbname: Optional[str], source: Optional[str]) -> int:
    """SQLite authorizer callback: allow reads, deny everything else."""
    if action in _ALLOW_READ_ACTIONS:
        return _SQLITE.SQLITE_OK
    if action == _SQLITE.SQLITE_PRAGMA:
        name = (arg1 or "").lower()
        if name in READ_PRAGMAS:
            return _SQLITE.SQLITE_OK
        return _SQLITE.SQLITE_DENY
    return _SQLITE.SQLITE_DENY


def json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        head = raw[:24].hex()
        return f"0x{head}" + ("..." if len(raw) > 24 else "")
    return str(value)


def quote_identifier(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def like_pattern(query: str) -> str:
    escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class DatabaseManager:
    def __init__(
        self,
        data_dir: str | os.PathLike,
        root: Optional[RootAccess] = None,
        source_dir: str = REMOTE_DB_DIR,
        db_files: Optional[dict[str, str]] = None,
    ):
        self.data_dir = Path(data_dir)
        self.root = root
        self.source_dir = source_dir
        self.db_files = dict(db_files or DB_FILES)
        self._connections: dict[str, sqlite3.Connection] = {}
        self._locks: dict[str, threading.RLock] = {name: threading.RLock() for name in self.db_files}
        self._meta: dict[str, dict] = {}
        self._close_lock = threading.RLock()

    # -- naming ------------------------------------------------------------

    def key_for(self, name: str) -> str:
        if name in self.db_files:
            return name
        for key, filename in self.db_files.items():
            if name == filename:
                return key
        raise DatabaseError(f"unknown database: {name}")

    def filename_for(self, name: str) -> str:
        return self.db_files[self.key_for(name)]

    def snapshot_path(self, name: str) -> Path:
        return self.data_dir / self.filename_for(name)

    def snapshot_exists(self, name: str) -> bool:
        try:
            return self.snapshot_path(name).exists()
        except DatabaseError:
            return False

    def snapshot_info(self, name: str) -> dict:
        key = self.key_for(name)
        path = self.snapshot_path(key)
        info: dict[str, Any] = {
            "database": key,
            "filename": self.db_files[key],
            "exists": path.exists(),
            "path": str(path),
        }
        if path.exists():
            stat = path.stat()
            info["size_bytes"] = stat.st_size
            info["mtime"] = stat.st_mtime
        if key in self._meta:
            info["refreshed_at"] = self._meta[key].get("refreshed_at")
            info["source"] = self._meta[key].get("source")
        return info

    # -- snapshots ---------------------------------------------------------

    def refresh(self, name: str, timeout: int = 120) -> dict:
        key = self.key_for(name)
        filename = self.db_files[key]
        self.data_dir.mkdir(parents=True, exist_ok=True)
        dest = self.data_dir / filename
        started = time.time()
        with self._locks[key]:
            self._close_one(key)
            if self.root is not None:
                copied: list[str] = []
                for suffix in ("", "-wal", "-shm"):
                    src = f"{self.source_dir}/{filename}{suffix}"
                    target = str(dest) + suffix
                    if suffix and not self.root.exists(src):
                        self.root.run(f"rm -f {target}")
                        continue
                    self.root.copy_to_workdir(src, target, mode=0o600)
                    copied.append(suffix or "main")
                source = f"root:{self.source_dir}/{filename}"
            else:
                src_path = Path(self.source_dir) / filename
                if not src_path.exists():
                    raise SnapshotMissing(f"source database not found: {src_path}")
                copied = ["main"]
                shutil.copyfile(src_path, dest)
                os.chmod(dest, 0o600)
                for suffix in ("-wal", "-shm"):
                    src_extra = Path(str(src_path) + suffix)
                    target_extra = Path(str(dest) + suffix)
                    if src_extra.exists():
                        shutil.copyfile(src_extra, target_extra)
                        os.chmod(target_extra, 0o600)
                        copied.append(suffix)
                    elif target_extra.exists():
                        target_extra.unlink()
                source = f"file:{src_path}"
            self._meta[key] = {
                "refreshed_at": time.time(),
                "source": source,
                "copied": copied,
                "seconds": round(time.time() - started, 3),
            }
            info = self.snapshot_info(key)
            info["seconds"] = self._meta[key]["seconds"]
            info["copied"] = copied
            return info

    def refresh_all(self) -> dict:
        results = {}
        for key in self.db_files:
            results[key] = self.refresh(key)
        return results

    # -- connections -------------------------------------------------------

    def _close_one(self, key: str) -> None:
        conn = self._connections.pop(key, None)
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass

    def close(self) -> None:
        with self._close_lock:
            for key in list(self._connections):
                self._close_one(key)

    def _connect(self, name: str) -> tuple[str, sqlite3.Connection]:
        key = self.key_for(name)
        path = self.snapshot_path(key)
        if not path.exists():
            raise SnapshotMissing(
                f"no snapshot for {key}; refresh the snapshot first (irisw db refresh or POST /api/db/refresh)"
            )
        conn = self._connections.get(key)
        if conn is None:
            try:
                conn = sqlite3.connect(str(path), timeout=5.0, check_same_thread=False)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA query_only = ON")
                conn.set_authorizer(read_only_authorizer)
            except sqlite3.Error as exc:
                raise DatabaseError(f"cannot open {key} snapshot: {exc}") from exc
            self._connections[key] = conn
        return key, conn

    def has_table(self, name: str, table: str) -> Optional[bool]:
        if not self.snapshot_exists(name):
            return None
        key = self.key_for(name)
        with self._locks[key]:
            _, conn = self._connect(key)
            try:
                row = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?", (table,)
                ).fetchone()
            except sqlite3.Error:
                return None
            return row is not None

    # -- introspection -----------------------------------------------------

    def tables(self, name: str) -> list[dict]:
        key = self.key_for(name)
        with self._locks[key]:
            _, conn = self._connect(key)
            try:
                rows = conn.execute(
                    "SELECT name, type FROM sqlite_master WHERE type IN ('table','view') "
                    "AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            except sqlite3.Error as exc:
                raise DatabaseError(f"cannot list tables: {exc}") from exc
            return [{"name": row["name"], "type": row["type"]} for row in rows]

    def schema(self, name: str, table: str) -> dict:
        key = self.key_for(name)
        with self._locks[key]:
            _, conn = self._connect(key)
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?", (table,)
            ).fetchone()
            if exists is None:
                raise QueryRejected(f"no such table or view: {table}")
            try:
                rows = conn.execute(f"PRAGMA table_info({quote_identifier(table)})").fetchall()
            except sqlite3.Error as exc:
                raise DatabaseError(f"cannot read schema: {exc}") from exc
            return {
                "database": key,
                "table": table,
                "columns": [
                    {
                        "name": row["name"],
                        "type": row["type"],
                        "notnull": bool(row["notnull"]),
                        "pk": bool(row["pk"]),
                    }
                    for row in rows
                ],
            }

    def _columns(self, conn: sqlite3.Connection, table: str) -> list[str]:
        rows = conn.execute(f"PRAGMA table_info({quote_identifier(table)})").fetchall()
        return [row["name"] for row in rows]

    def _assert_table(self, conn: sqlite3.Connection, table: str) -> None:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name = ?", (table,)
        ).fetchone()
        if row is None:
            raise QueryRejected(f"no such table or view: {table}")

    def table_page(
        self,
        name: str,
        table: str,
        limit: int = 50,
        offset: int = 0,
        order_by: Optional[str] = None,
        descending: bool = False,
    ) -> dict:
        key = self.key_for(name)
        limit = max(1, min(500, int(limit)))
        offset = max(0, int(offset))
        with self._locks[key]:
            _, conn = self._connect(key)
            self._assert_table(conn, table)
            columns = self._columns(conn, table)
            order_sql = ""
            if order_by:
                if order_by not in columns:
                    raise QueryRejected(f"order column not in {table}: {order_by}")
                direction = "DESC" if descending else "ASC"
                order_sql = f" ORDER BY {quote_identifier(order_by)} {direction}"
            sql = f"SELECT * FROM {quote_identifier(table)}{order_sql} LIMIT ? OFFSET ?"
            try:
                fetched = conn.execute(sql, (limit + 1, offset)).fetchall()
                total = conn.execute(f"SELECT COUNT(*) AS n FROM {quote_identifier(table)}").fetchone()["n"]
            except sqlite3.Error as exc:
                raise DatabaseError(f"cannot read {table}: {exc}") from exc
            has_more = len(fetched) > limit
            rows = [{col: json_safe(row[col]) for col in columns} for row in fetched[:limit]]
            return {
                "database": key,
                "table": table,
                "columns": columns,
                "rows": rows,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": has_more,
            }

    def query(self, name: str, sql: str, limit: int = 200, timeout_ms: int = DEFAULT_QUERY_TIMEOUT_MS) -> dict:
        key = self.key_for(name)
        text = (sql or "").strip().rstrip(";").strip()
        if not text:
            raise QueryRejected("SQL is empty")
        limit = max(1, min(MAX_ROWS, int(limit)))
        deadline = time.monotonic() + max(50, int(timeout_ms)) / 1000.0
        with self._locks[key]:
            _, conn = self._connect(key)

            def progress() -> int:
                return 1 if time.monotonic() > deadline else 0

            conn.set_progress_handler(progress, 2000)
            try:
                cursor = conn.execute(text)
                columns = [item[0] for item in (cursor.description or [])]
                fetched = cursor.fetchmany(limit + 1) if cursor.description else []
            except sqlite3.OperationalError as exc:
                message = str(exc)
                if "interrupted" in message:
                    raise QueryRejected(f"query cancelled after {timeout_ms} ms") from exc
                if "not authorized" in message or "readonly" in message:
                    raise QueryRejected(f"statement rejected by read-only guard: {message}") from exc
                raise QueryRejected(f"SQL error: {message}") from exc
            except (sqlite3.DatabaseError, sqlite3.Warning, ValueError) as exc:
                raise QueryRejected(f"SQL rejected: {exc}") from exc
            finally:
                try:
                    conn.set_progress_handler(None, 0)
                except sqlite3.Error:
                    pass
            truncated = len(fetched) > limit
            rows = [[json_safe(value) for value in tuple(row)] for row in fetched[:limit]]
            return {
                "database": key,
                "columns": columns,
                "rows": rows,
                "row_count": len(rows),
                "truncated": truncated,
                "limit": limit,
            }

    def stats(self, name: str) -> dict:
        key = self.key_for(name)
        with self._locks[key]:
            _, conn = self._connect(key)
            tables = [
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            ]
            counts: dict[str, int] = {}
            for table in KEY_TABLES.get(key, []):
                if table in tables:
                    counts[table] = conn.execute(f"SELECT COUNT(*) FROM {quote_identifier(table)}").fetchone()[0]
            pragmas = {}
            for pragma in ("page_count", "page_size", "freelist_count", "user_version", "application_id", "encoding"):
                try:
                    row = conn.execute(f"PRAGMA {pragma}").fetchone()
                    pragmas[pragma] = row[0] if row is not None else None
                except sqlite3.Error:
                    pragmas[pragma] = None
        info = self.snapshot_info(key)
        return {
            "database": key,
            "snapshot": info,
            "table_count": len(tables),
            "key_counts": counts,
            "pragmas": pragmas,
            "read_only": True,
        }

    def fetchall(self, name: str, sql: str, params: tuple = ()) -> list[dict]:
        key = self.key_for(name)
        with self._locks[key]:
            _, conn = self._connect(key)
            try:
                rows = conn.execute(sql, params).fetchall()
            except sqlite3.Error as exc:
                raise DatabaseError(f"query failed: {exc}") from exc
            return [{col: json_safe(row[col]) for col in row.keys()} for row in rows]

    def fetchone(self, name: str, sql: str, params: tuple = ()) -> Optional[dict]:
        key = self.key_for(name)
        with self._locks[key]:
            _, conn = self._connect(key)
            try:
                row = conn.execute(sql, params).fetchone()
            except sqlite3.Error as exc:
                raise DatabaseError(f"query failed: {exc}") from exc
            if row is None:
                return None
            return {col: json_safe(row[col]) for col in row.keys()}

    def scalar(self, name: str, sql: str, params: tuple = ()) -> Any:
        key = self.key_for(name)
        with self._locks[key]:
            _, conn = self._connect(key)
            try:
                row = conn.execute(sql, params).fetchone()
            except sqlite3.Error as exc:
                raise DatabaseError(f"query failed: {exc}") from exc
            return None if row is None else row[0]
