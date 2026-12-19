"""Structured event log used by the API, dashboard and report generator."""

from __future__ import annotations

import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any, Optional


def iso_time(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class EventLog:
    """Thread-safe bounded ring of timestamped events with monotonic sequence numbers."""

    def __init__(self, maxlen: int = 4000):
        self._events: deque[dict] = deque(maxlen=maxlen)
        self._lock = threading.RLock()
        self._seq = 0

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
            return dict(event)

    def error(self, kind: str, message: str, data: Optional[dict] = None) -> dict:
        return self.add(kind, message, data, level="error")

    def since(self, since: int = 0, limit: int = 300, kind: Optional[str] = None, level: Optional[str] = None) -> list[dict]:
        with self._lock:
            items = [e for e in self._events if e["seq"] > since]
        if kind:
            items = [e for e in items if e["kind"] == kind]
        if level:
            items = [e for e in items if e["level"] == level]
        return [dict(e) for e in items[-limit:]]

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
