"""Parser for tdx.log files written by the FlexDroid anti-ban patch.

Two line shapes show up in the wild:

* old: ``2026-12-12T04:28:33.556Z kirim mode=raw bytes=12345``
* new: ``1797049713859 antiban body-var n=12 add=12``

The importer keeps timestamp, marker, payload pairs and the tail text. Build
markers (``add=``) are summarised so the same-build doctor can flag a log that
was written by an older patch version.
"""

from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 5000

ISO_EPOCH = re.compile(
    r"^\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*(?P<rest>.*)$"
)
EPOCH_MS = re.compile(r"^\[?(?P<ts>\d{13})\]?\s+(?P<rest>.*)$")
LOGCAT = re.compile(
    r"^\[?(?P<date>\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}(?:\.\d+)?)\]?\s+(?:\[\d+\]\s+)?(?:.*?\s+[VDIWEFA]/[^:]+:\s*)?(?P<rest>.*)$"
)
ANTIBAN = re.compile(r"(?:^|\s)antiban\s+([A-Za-z0-9_.:-]+)(?:\s+(.*))?$")
KV = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|\S+)')


def _iso_from_ms(value: int) -> str:
    return datetime.fromtimestamp(value / 1000.0, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_line(raw: str, now: Optional[datetime] = None) -> Optional[dict[str, Any]]:
    line = raw.rstrip("\r\n")
    if not line.strip():
        return None
    ts: Optional[str] = None
    rest = line.strip()
    match = ISO_EPOCH.match(rest)
    if match:
        ts = match.group("ts").replace(" ", "T")
        if not (ts.endswith("Z") or re.search(r"[+-]\d{2}:?\d{2}$", ts)):
            ts += "Z"
        rest = match.group("rest").strip()
    else:
        match = EPOCH_MS.match(rest)
        if match:
            try:
                ts = _iso_from_ms(int(match.group("ts")))
            except (OverflowError, OSError, ValueError):
                ts = None
            rest = match.group("rest").strip()
        else:
            match = LOGCAT.match(rest)
            if match:
                year = (now or datetime.now(tz=timezone.utc)).year
                ts = f"{year}-{match.group('date')}T{match.group('time')}"
                rest = match.group("rest").strip()
    marker: Optional[str] = None
    payload: dict[str, str] = {}
    tail = rest
    ab = ANTIBAN.search(rest)
    if ab:
        marker = ab.group(1)
        tail = (ab.group(2) or "").strip()
        for key, value in KV.findall(tail):
            if value.startswith('"') and value.endswith('"') and len(value) >= 2:
                value = value[1:-1]
            payload[key] = value[:200]
    else:
        pairs = KV.findall(rest)
        if pairs:
            for key, value in pairs:
                payload[key] = value[:200]
    return {
        "ts": ts,
        "marker": marker,
        "payload": payload,
        "text": tail[:400],
        "raw_tag": rest.split(" ", 1)[0] if rest else "",
    }


def _build_from_entries(entries: list[dict]) -> dict:
    add_values: list[int] = []
    for entry in entries:
        raw = entry.get("payload", {}).get("add")
        if raw is None:
            continue
        try:
            add_values.append(int(raw))
        except (TypeError, ValueError):
            continue
    if not add_values:
        return {"hint": None, "add_values": [], "unique": []}
    unique = sorted(set(add_values))
    in_range = all(8 <= value <= 20 for value in unique)
    if unique == [12]:
        hint = "v1"
    elif in_range and any(value != 12 for value in unique):
        # v2 randomises 8..20, so a 12 can still appear in a v2 log next to
        # other values; v1 only ever writes 12.
        hint = "v2"
    elif 12 in unique and not in_range:
        hint = "mixed"
    else:
        hint = "unknown"
    return {"hint": hint, "add_values": add_values[-50:], "unique": unique}


def summarize(entries: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for entry in entries:
        marker = entry.get("marker") or "(no marker)"
        counts[marker] = counts.get(marker, 0) + 1
    return {
        "markers": dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))),
        "build": _build_from_entries(entries),
        "first_ts": next((e["ts"] for e in entries if e.get("ts")), None),
        "last_ts": next((e["ts"] for e in reversed(entries) if e.get("ts")), None),
    }


def parse_text(text: str, marker: Optional[str] = None, limit: int = MAX_ENTRIES) -> list[dict]:
    entries: list[dict] = []
    limit = max(1, min(MAX_ENTRIES, int(limit)))
    for raw in text.splitlines():
        entry = parse_line(raw)
        if entry is None:
            continue
        if marker:
            wanted = marker.lower()
            name = (entry.get("marker") or "").lower()
            if name != wanted and wanted not in name:
                continue
        entries.append(entry)
    return entries[:limit]


def import_file(
    path: str | Path,
    marker: Optional[str] = None,
    limit: int = MAX_ENTRIES,
    since: Optional[str] = None,
    until: Optional[str] = None,
) -> dict:
    source = Path(path).expanduser().resolve()
    if not source.is_file():
        raise FileNotFoundError(f"tdx.log not found: {source}")
    size = source.stat().st_size
    if size > MAX_LOG_BYTES:
        raise ValueError(f"tdx.log is larger than {MAX_LOG_BYTES} bytes: {source}")
    text = source.read_text(encoding="utf-8", errors="replace")
    all_entries = parse_text(text, limit=MAX_ENTRIES)
    summary = summarize(all_entries)
    filtered = parse_text(text, marker=marker, limit=MAX_ENTRIES)
    if since:
        filtered = [e for e in filtered if (e.get("ts") or "") >= since]
    if until:
        filtered = [e for e in filtered if (e.get("ts") or "") <= until]
    limited = filtered[: max(1, min(MAX_ENTRIES, int(limit)))]
    return {
        "source": str(source),
        "size_bytes": size,
        "line_count": len(all_entries),
        "shown": len(limited),
        "marker_filter": marker,
        "summary": summary,
        "entries": limited,
        "state": "snapshot",
    }


def to_csv(entries: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["ts", "marker", "payload", "text"])
    for entry in entries:
        writer.writerow([
            entry.get("ts") or "",
            entry.get("marker") or "",
            json.dumps(entry.get("payload") or {}, sort_keys=True, ensure_ascii=False),
            entry.get("text") or "",
        ])
    return buffer.getvalue()
