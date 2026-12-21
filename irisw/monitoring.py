"""Structured event log used by the API, dashboard and report generator."""

from __future__ import annotations

import json
import os
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


def iso_time(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventLog:
    """Thread-safe bounded ring of timestamped events with monotonic sequence numbers.

    When ``path`` is given, new events are appended as JSON lines and the file is
    rotated once it passes ``max_bytes``; a fresh process reloads the last
    ``maxlen`` events so the log survives restarts.
    """

    def __init__(self, maxlen: int = 4000, path: Optional[str | os.PathLike] = None, max_bytes: int = 2 * 1024 * 1024):
        self._events: deque[dict] = deque(maxlen=maxlen)
        self._lock = threading.RLock()
        self._seq = 0
        self._path = Path(path) if path else None
        self._max_bytes = max(1024, int(max_bytes))
        self._size = 0
        if self._path is not None:
            self._load()

    def _load(self) -> None:
        if self._path is None or not self._path.is_file():
            return
        try:
            with self._path.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                self._size = handle.tell()
                handle.seek(0)
                raw_lines = handle.read().splitlines()
        except OSError:
            return
        loaded: list[dict] = []
        for raw in raw_lines[-(self._events.maxlen or 0) :]:
            try:
                event = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(event, dict) and isinstance(event.get("seq"), int):
                loaded.append(event)
        loaded.sort(key=lambda item: item.get("seq", 0))
        for event in loaded:
            self._events.append(event)
            if event["seq"] > self._seq:
                self._seq = event["seq"]

    def _persist(self, event: dict) -> None:
        if self._path is None:
            return
        line = (json.dumps(event, ensure_ascii=False, default=str) + "\n").encode("utf-8")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._size + len(line) > self._max_bytes:
                rotated = self._path.with_name(self._path.name + ".1")
                try:
                    os.replace(self._path, rotated)
                except OSError:
                    pass
                self._size = 0
            with self._path.open("ab") as handle:
                handle.write(line)
            self._size += len(line)
        except OSError:
            # Event logging must never break the caller; the ring stays in memory.
            pass

    def add(self, kind: str, message: str = "", data: Optional[dict] = None, level: str = "info") -> dict:
        with self._lock:
            self._seq += 1
            event = {
                "seq": self._seq,
                "ts": round(time.time(), 3),
                "time": iso_time(time.time()),
                "kind": kind,
                "level": level,
                "message": message,
                "data": data or {},
            }
            self._events.append(event)
            self._persist(event)
            return dict(event)

    def error(self, kind: str, message: str, data: Optional[dict] = None) -> dict:
        return self.add(kind, message, data, level="error")

    def since(
        self,
        since: int = 0,
        limit: int = 300,
        kind: Optional[str] = None,
        level: Optional[str] = None,
        offset: int = 0,
    ) -> list[dict]:
        with self._lock:
            items = [e for e in self._events if e["seq"] > since]
        if kind:
            items = [e for e in items if e["kind"] == kind]
        if level:
            items = [e for e in items if e["level"] == level]
        offset = max(0, int(offset or 0))
        if offset:
            items = items[offset : offset + limit]
        else:
            items = items[-limit:]
        return [dict(e) for e in items]

    def tail(self, limit: int = 100, kind: Optional[str] = None, level: Optional[str] = None) -> list[dict]:
        with self._lock:
            items = list(self._events)
        if kind:
            items = [e for e in items if e["kind"] == kind]
        if level:
            items = [e for e in items if e["level"] == level]
        return [dict(e) for e in items[-limit:]]

    def last_seq(self) -> int:
        with self._lock:
            return self._seq

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            if self._path is not None:
                for candidate in (self._path, self._path.with_name(self._path.name + ".1")):
                    try:
                        candidate.unlink()
                    except OSError:
                        pass
                self._size = 0

    def stats(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._events)
        by_kind = Counter(e["kind"] for e in items)
        errors = sum(1 for e in items if e["level"] == "error")
        return {
            "total": len(items),
            "errors": errors,
            "last_seq": self._seq,
            "by_kind": dict(by_kind),
        }
