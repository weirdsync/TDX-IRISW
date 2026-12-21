"""Read-only SQLite snapshot manager for the on-device databases.

Root copies ``msgstore.db`` and ``wa.db`` (plus ``-wal`` / ``-shm`` when
present) into a backend-owned directory. Every connection then gets
``PRAGMA query_only = ON`` and a SQLite authorizer that only permits SELECT,
READ, FUNCTION, RECURSIVE and a small set of read-only PRAGMAs. Writes, DDL,
ATTACH and transaction statements are denied inside SQLite itself, so the
snapshot files are never modified even by a buggy query.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from ..config import DATABASE_FILES, REQUIRED_DATABASES
from ..root import RootAccess

REMOTE_DB_DIR = "/data/user/0/com.whatsapp/databases"

DB_FILES: dict[str, str] = dict(DATABASE_FILES)

MAX_ROWS = 1000
DEFAULT_QUERY_TIMEOUT_MS = 4000
META_FILE = "snapshot-meta.json"
DEFAULT_STALE_SECONDS = 900


def stale_after_seconds() -> int:
    raw = os.environ.get("IRISW_SNAPSHOT_STALE_SECONDS", "").strip()
    try:
        return max(1, int(raw)) if raw else DEFAULT_STALE_SECONDS
    except ValueError:
        return DEFAULT_STALE_SECONDS


def freshness_of(refreshed_at: Optional[float], now: Optional[float] = None, threshold: Optional[int] = None) -> dict[str, Any]:
    """Label a snapshot's age so consumers never mistake it for live state."""
    limit = stale_after_seconds() if threshold is None else int(threshold)
    if refreshed_at is None:
        return {"state": "snapshot", "freshness": "unknown", "age_seconds": None, "stale_after_seconds": limit}
    age = max(0, round((time.time() if now is None else now) - float(refreshed_at), 1))
    return {
        "state": "snapshot",
        "freshness": "stale" if age > limit else "fresh",
        "age_seconds": age,
        "stale_after_seconds": limit,
    }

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
    "companion_devices": ["device", "devices"],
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
        self._meta_loaded = False
        self._meta_lock = threading.RLock()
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

    def optional(self, name: str) -> bool:
        return self.key_for(name) not in REQUIRED_DATABASES

    def source_exists(self, name: str) -> bool:
        """Whether the source database file is present on the device or in source_dir."""
        key = self.key_for(name)
        filename = self.db_files[key]
        remote = f"{self.source_dir}/{filename}"
        if self.root is not None:
            return self.root.exists(remote)
        return (Path(self.source_dir) / filename).exists()

    # -- persisted snapshot metadata ---------------------------------------

    def _load_meta(self) -> None:
        if self._meta_loaded:
            return
        with self._meta_lock:
            if self._meta_loaded:
                return
            meta_path = self.data_dir / META_FILE
            try:
                stored = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(stored, dict):
                    for key, value in stored.items():
                        if key in self.db_files and isinstance(value, dict):
                            self._meta.setdefault(key, value)
            except (OSError, ValueError):
                pass
            self._meta_loaded = True

    def _save_meta(self) -> None:
        meta_path = self.data_dir / META_FILE
        try:
            meta_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = meta_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._meta, indent=2, sort_keys=True), encoding="utf-8")
            tmp.replace(meta_path)
        except OSError:
            pass

    def snapshot_info(self, name: str) -> dict:
        key = self.key_for(name)
        path = self.snapshot_path(key)
        self._load_meta()
        info: dict[str, Any] = {
            "database": key,
            "filename": self.db_files[key],
            "exists": path.exists(),
            "path": str(path),
        }
        meta = self._meta.get(key) or {}
        refreshed_at = meta.get("refreshed_at")
        source = meta.get("source")
        if path.exists():
            stat = path.stat()
            info["size_bytes"] = stat.st_size
            info["mtime"] = stat.st_mtime
            if refreshed_at is None:
                # Files copied before metadata was persisted fall back to mtime
                # and are labelled as such instead of pretending to be tracked.
                refreshed_at = stat.st_mtime
                info["refreshed_at_source"] = "file_mtime"
            elif source:
                info["source"] = source
        info["refreshed_at"] = refreshed_at
        fresh = freshness_of(refreshed_at if path.exists() else None)
        info["state"] = fresh["state"]
        info["freshness"] = fresh["freshness"] if path.exists() else "missing"
        info["age_seconds"] = fresh["age_seconds"]
        info["stale_after_seconds"] = fresh["stale_after_seconds"]
        return info

    def freshness(self, name: str) -> dict:
        info = self.snapshot_info(name)
        return {
            "database": info["database"],
            "state": info["state"],
            "freshness": info["freshness"],
            "refreshed_at": info.get("refreshed_at"),
            "age_seconds": info.get("age_seconds"),
            "stale_after_seconds": info.get("stale_after_seconds"),
            "has_snapshot": info["exists"],
        }

    # -- snapshots ---------------------------------------------------------

    @staticmethod
    def _remove_files(base: Path) -> None:
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(str(base) + suffix).unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass

    @staticmethod
    def _verify_snapshot(path: Path) -> None:
        """Run SQLite's quick_check against a staged snapshot without checkpointing its WAL."""
        try:
            # Read-only so closing the probe never checkpoints or removes the staged -wal.
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
            try:
                row = conn.execute("PRAGMA quick_check").fetchone()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            raise DatabaseError(f"snapshot verification failed for {path.name}: {exc}") from exc
        result = row[0] if row else "no result"
        if str(result).lower() != "ok":
            raise DatabaseError(f"snapshot verification failed for {path.name}: {result}")

    @staticmethod
    def _install_snapshot(dest: Path, tmp_base: Path) -> None:
        """Swap the verified staged files into place without ever exposing a partial copy."""
        # Old sidecars must go before the main file is replaced so SQLite can
        # never pair a stale WAL with the new snapshot.
        for suffix in ("-wal", "-shm"):
            try:
                Path(str(dest) + suffix).unlink()
            except FileNotFoundError:
                pass
        os.replace(tmp_base, dest)
        for suffix in ("-wal", "-shm"):
            staged = Path(str(tmp_base) + suffix)
            if staged.exists():
                os.replace(staged, Path(str(dest) + suffix))

    def refresh(self, name: str, timeout: int = 120) -> dict:
        key = self.key_for(name)
        filename = self.db_files[key]
        self.data_dir.mkdir(parents=True, exist_ok=True)
        dest = self.data_dir / filename
        tmp_base = dest.with_name(dest.name + ".tmp")
        started = time.time()
        with self._locks[key]:
            self._close_one(key)
            self._remove_files(tmp_base)
            if self.root is not None:
                copied: list[str] = []
                try:
                    for suffix in ("", "-wal", "-shm"):
                        src = f"{self.source_dir}/{filename}{suffix}"
                        target = str(tmp_base) + suffix
                        if suffix and not self.root.exists(src):
                            continue
                        self.root.copy_to_workdir(src, target, mode=0o600)
                        copied.append(suffix or "main")
                except Exception:
                    self._remove_files(tmp_base)
                    raise
                source = f"root:{self.source_dir}/{filename}"
            else:
                src_path = Path(self.source_dir) / filename
                if not src_path.exists():
                    raise SnapshotMissing(f"source database not found: {src_path}")
                copied = ["main"]
                try:
                    shutil.copyfile(src_path, tmp_base)
                    os.chmod(tmp_base, 0o600)
                    for suffix in ("-wal", "-shm"):
                        src_extra = Path(str(src_path) + suffix)
                        if src_extra.exists():
                            target_extra = Path(str(tmp_base) + suffix)
                            shutil.copyfile(src_extra, target_extra)
                            os.chmod(target_extra, 0o600)
                            copied.append(suffix)
                except Exception:
                    self._remove_files(tmp_base)
                    raise
                source = f"file:{src_path}"
            try:
                self._verify_snapshot(tmp_base)
                self._install_snapshot(dest, tmp_base)
            finally:
                # Anything left after a failed check or a partial install is scratch.
                self._remove_files(tmp_base)
            self._load_meta()
            self._meta[key] = {
                "refreshed_at": time.time(),
                "source": source,
                "copied": copied,
                "seconds": round(time.time() - started, 3),
            }
            self._save_meta()
            info = self.snapshot_info(key)
            info["seconds"] = self._meta[key]["seconds"]
            info["copied"] = copied
            info["data_state"] = "snapshot"
            return info

    def refresh_all(self) -> dict:
        results = {}
        for key in self.db_files:
            if self.optional(key) and not self.source_exists(key) and not self.snapshot_exists(key):
                results[key] = {"database": key, "exists": False, "skipped": True, "reason": "not present on device"}
                continue
            try:
                results[key] = self.refresh(key)
            except SnapshotMissing as exc:
                results[key] = {"database": key, "exists": False, "error": str(exc)}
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
            fresh = self.freshness(key)
            return {
                "database": key,
                "table": table,
                "columns": columns,
                "rows": rows,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": has_more,
                "state": "snapshot",
                "freshness": fresh,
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
            fresh = self.freshness(key)
            return {
                "database": key,
                "columns": columns,
                "rows": rows,
                "row_count": len(rows),
                "truncated": truncated,
                "limit": limit,
                "state": "snapshot",
                "freshness": fresh,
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
            "state": "snapshot",
            "freshness": self.freshness(key),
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
