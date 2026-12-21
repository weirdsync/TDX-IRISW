"""Report generator: Markdown and JSON artifacts from collected state."""

from __future__ import annotations

import html
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .config import MAX_REPORTS, TOOL_NAME, VERSION

REPORT_ID = re.compile(r"^report-(\d{8}-\d{6}-\d{3})$")
html_escape = html.escape


def _inline_html(text: str) -> str:
    escaped = html_escape(text)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)


def render_html(markdown: str, title: str = "TDX-IRISW Report") -> str:
    """Render the generated Markdown report as a self-contained printable page."""
    blocks: list[str] = []
    paragraph: list[str] = []
    table_rows: list[str] = []
    list_items: list[str] = []

    def flush_paragraph() -> None:
        if paragraph:
            blocks.append("<p>" + " ".join(_inline_html(line) for line in paragraph) + "</p>")
            paragraph.clear()

    def flush_table() -> None:
        if not table_rows:
            return
        rows = [row for row in table_rows if not re.match(r"^\s*\|?[\s:|-]+\|?\s*$", row)]
        table_rows.clear()
        if not rows:
            return

        def cells(row: str) -> list[str]:
            return [cell.strip() for cell in row.strip().strip("|").split("|")]

        header = cells(rows[0])
        out = ["<table>", "<thead><tr>" + "".join(f"<th>{_inline_html(cell)}</th>" for cell in header) + "</tr></thead>", "<tbody>"]
        for row in rows[1:]:
            out.append("<tr>" + "".join(f"<td>{_inline_html(cell)}</td>" for cell in cells(row)) + "</tr>")
        out.append("</tbody></table>")
        blocks.append("\n".join(out))

    def flush_list() -> None:
        if list_items:
            blocks.append("<ul>" + "".join(f"<li>{_inline_html(item)}</li>" for item in list_items) + "</ul>")
            list_items.clear()

    for raw in markdown.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped:
            flush_paragraph()
            flush_table()
            flush_list()
            continue
        if stripped.startswith("|"):
            flush_paragraph()
            flush_list()
            table_rows.append(stripped)
            continue
        flush_table()
        if stripped.startswith("### "):
            flush_paragraph()
            flush_list()
            blocks.append(f"<h3>{_inline_html(stripped[4:])}</h3>")
        elif stripped.startswith("## "):
            flush_paragraph()
            flush_list()
            blocks.append(f"<h2>{_inline_html(stripped[3:])}</h2>")
        elif stripped.startswith("# "):
            flush_paragraph()
            flush_list()
            blocks.append(f"<h1>{_inline_html(stripped[2:])}</h1>")
        elif stripped.startswith("- "):
            flush_paragraph()
            list_items.append(stripped[2:])
        else:
            flush_list()
            paragraph.append(stripped)
    flush_paragraph()
    flush_table()
    flush_list()
    body = "\n".join(blocks)
    return (
        "<!doctype html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{html_escape(title)}</title>\n"
        "<style>"
        "body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#15181c;line-height:1.5}"
        "h1,h2,h3{line-height:1.25}h2{margin-top:2rem;border-bottom:1px solid #d8dde3;padding-bottom:.25rem}"
        "code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#f2f4f7;padding:.1rem .3rem;border-radius:3px}"
        "table{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.92rem}"
        "th,td{border:1px solid #d8dde3;padding:.35rem .5rem;text-align:left;vertical-align:top}"
        "th{background:#f2f4f7}ul{padding-left:1.3rem}"
        "@media print{body{margin:0;max-width:none}}"
        "</style>\n</head>\n<body>\n" + body + "\n</body>\n</html>\n"
    )


def _iso(ts: Optional[float]) -> str:
    if ts is None:
        return "n/a"
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def fmt_bytes(value: Any) -> str:
    try:
        size = float(value)
    except (TypeError, ValueError):
        return "n/a"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(size) < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} TB"


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        cells = [str(cell).replace("|", "\\|").replace("\n", " ") for cell in row]
        lines.append("| " + " | ".join(cells) + " |")
    return lines


def render_markdown(data: dict, plugin_sections: Optional[list[dict]] = None) -> str:
    lines: list[str] = ["# TDX-IRISW Report", ""]
    tool = data.get("tool") or {}
    lines.append(f"Generated: {data.get('generated_at')} | Tool: {tool.get('name', TOOL_NAME)} {tool.get('version', VERSION)}")
    lines.append("")

    target = data.get("target") or {}
    if target:
        lines.append("## Target instance")
        lines.extend(
            [
                f"- Package: `{target.get('package')}`",
                f"- Android user: {target.get('user_id')}",
                f"- Data directory: `{target.get('data_dir')}`",
                f"- Media root: `{target.get('media_root')}`",
            ]
        )
        lines.append("")

    device = data.get("device") or {}
    lines.append("## Device")
    if device:
        lines.extend(
            _table(
                ["Field", "Value"],
                [
                    ["Root", "yes" if device.get("root") else "no"],
                    ["Manufacturer / model", f"{device.get('manufacturer', 'n/a')} {device.get('model', '')}".strip()],
                    ["Android / SDK", f"{device.get('android', 'n/a')} / {device.get('sdk', 'n/a')}"],
                    ["Kernel", device.get("kernel", "n/a")],
                    ["Root manager", device.get("root_manager", "n/a")],
                    ["SELinux", device.get("selinux", "n/a")],
                    ["Injector staged", device.get("injector_present", "n/a")],
                ],
            )
        )
    else:
        lines.append("Device facts were not collected.")
    lines.append("")

    package = data.get("package") or {}
    lines.append("## Target package")
    if package.get("version_name"):
        lines.extend(
            [
                f"- Package: `{package.get('package')}` (user {package.get('user_id') if package.get('user_id') is not None else target.get('user_id', 0)})",
                f"- Version: {package.get('version_name')} (code {package.get('version_code')})",
                f"- SDK: min {package.get('min_sdk')} / target {package.get('target_sdk')}",
                f"- UID: {package.get('uid')}",
            ]
        )
    else:
        lines.append("Package facts unavailable.")
    lines.append("")

    runtime = data.get("runtime") or {}
    lines.append("## Runtime")
    if runtime.get("attached"):
        hello = runtime.get("hello") or {}
        lines.append(f"- State: attached to pid {runtime.get('pid')} ({hello.get('arch', 'n/a')})")
        lines.append(f"- Session uptime: {runtime.get('uptime_seconds', 'n/a')} s")
        lines.append(f"- Hook events buffered: {runtime.get('hook_events_buffered', 0)}")
    else:
        lines.append("- State: detached")
        if runtime.get("last_error"):
            lines.append(f"- Last error: {runtime.get('last_error')}")
    hooks = data.get("hooks") or []
    if hooks:
        lines.append("")
        lines.append("### Active hooks")
        lines.extend(
            _table(
                ["ID", "Signature", "Mode", "Calls", "Events"],
                [[h.get("id"), h.get("signature"), h.get("mode"), h.get("calls"), h.get("events")] for h in hooks],
            )
        )
    else:
        lines.append("- Active hooks: none")
    lines.append("")

    lines.append("## Class discovery")
    discovery = data.get("discovery")
    provenance = data.get("dex_provenance")
    if discovery:
        lines.append(
            f"- Indexed {discovery.get('class_count')} classes across {len(discovery.get('dex_files') or [])} DEX files "
            f"({', '.join(discovery.get('dex_files') or [])})."
        )
    else:
        lines.append("DEX index has not been built.")
    if isinstance(provenance, dict) and provenance and not provenance.get("error"):
        lines.append(
            f"- Provenance: package={provenance.get('package') or 'unknown'}, artifact={provenance.get('artifact_kind')}, "
            f"version={provenance.get('version_name') or 'n/a'} ({provenance.get('version_code')}), "
            f"source={provenance.get('source')}, sha256={provenance.get('sha256')}"
        )
    lines.append("")

    lines.append("## Databases")
    databases = data.get("database") or {}
    if databases:
        for name, stats in databases.items():
            if not isinstance(stats, dict) or stats.get("error"):
                lines.append(f"- `{name}`: {(stats or {}).get('error', 'unavailable')}")
                continue
            snapshot = stats.get("snapshot") or {}
            counts = ", ".join(f"{table}={count}" for table, count in (stats.get("key_counts") or {}).items())
            freshness = snapshot.get("freshness")
            if isinstance(freshness, dict):
                freshness = freshness.get("freshness")
            freshness = freshness or "unknown"
            age = snapshot.get("age_seconds")
            age_text = f"{age}s" if isinstance(age, (int, float)) and not isinstance(age, bool) else "n/a"
            lines.append(
                f"- `{name}`: {snapshot.get('size_bytes', 0)} bytes, {stats.get('table_count')} tables, "
                f"state={snapshot.get('state') or 'snapshot'}, freshness={freshness}, "
                f"age={age_text}, read-only. {counts}"
            )
    else:
        lines.append("No snapshots collected.")
    lines.append("")

    messaging = data.get("messaging")
    lines.append("## Messaging summary")
    if messaging:
        msgs = messaging.get("messages") or {}
        chats = messaging.get("chats") or {}
        lines.append(f"- Messages: {msgs.get('total')} (sent {msgs.get('sent')}, received {msgs.get('received')}, starred {msgs.get('starred')})")
        lines.append(f"- Time span: {msgs.get('first_message_at')} to {msgs.get('last_message_at')}")
        lines.append(f"- Chats: {chats.get('visible')} visible, {chats.get('archived')} archived, {chats.get('hidden')} hidden rows")
        lines.append(f"- Media records: {(messaging.get('media') or {}).get('items')}, quoted messages: {messaging.get('quoted_messages')}")
        freshness = messaging.get("freshness") or {}
        lines.append(f"- Message data state: {messaging.get('state', 'snapshot')}, freshness={freshness.get('freshness', 'unknown')}, age={freshness.get('age_seconds', 'unknown')}s")
        types = messaging.get("message_types") or []
        if types:
            lines.append("- Message types: " + ", ".join(f"{t.get('label')}={t.get('count')}" for t in types))
    else:
        lines.append("No msgstore snapshot available.")
    lines.append("")

    anatomy = data.get("message_anatomy")
    lines.append("## Message anatomy")
    if isinstance(anatomy, dict) and anatomy.get("child_tables"):
        lines.append("- Child tables: " + ", ".join(
            f"{name}={'absent' if not block.get('available') else block.get('count')}"
            for name, block in anatomy.get("child_tables", {}).items()
        ))
        addon_types = anatomy.get("addons_by_type") or []
        if addon_types:
            lines.append("- Add-on types: " + ", ".join(f"type {item.get('addon_type')}={item.get('count')}" for item in addon_types))
    elif isinstance(anatomy, dict) and anatomy.get("error"):
        lines.append(f"- Message anatomy unavailable: {anatomy.get('error')}")
    else:
        lines.append("No msgstore snapshot available.")
    lines.append("")

    profile = data.get("profile")
    lines.append("## Profile and contacts")
    if profile:
        lines.append(f"- Preferences readable: {'yes' if profile.get('prefs_available') else 'no'}")
        present = profile.get("keys_present") or {}
        if present:
            lines.append("- Identity keys present: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in present.items()))
        contacts = profile.get("contacts") or {}
        if contacts:
            lines.append(
                f"- Contacts: {contacts.get('total')} total, {contacts.get('whatsapp_users')} WhatsApp users, "
                f"{contacts.get('business')} business"
            )
        activity = profile.get("activity") or {}
        if activity:
            lines.append(f"- Own activity: {activity.get('sent')} sent, {activity.get('received')} received")
    else:
        lines.append("Profile data unavailable.")
    lines.append("")

    media = data.get("media")
    lines.append("## Media")
    if media:
        records = media.get("records") or {}
        lines.append(
            f"- Database records: {records.get('items', 'n/a')} items, {fmt_bytes(records.get('bytes', 0))}"
        )
        dirs = media.get("directories") or {}
        if dirs.get("available"):
            lines.append(
                f"- Media directory: {dirs.get('total_files')} files, {fmt_bytes(dirs.get('total_bytes', 0))} across "
                f"{len(dirs.get('categories') or [])} categories"
            )
        else:
            lines.append(f"- Media directory: {dirs.get('error', 'not readable')}")
    else:
        lines.append("Media data unavailable.")
    lines.append("")

    compat = data.get("compatibility")
    lines.append("## Version compatibility")
    if compat:
        reference = compat.get("reference_build") or {}
        lines.append(
            f"- Reference build: {reference.get('package')} {reference.get('version_name')} on Android {reference.get('android')}"
        )
        lines.append(f"- Observed version: {compat.get('observed_version') or 'unknown'}")
        summary = compat.get("summary") or {}
        lines.append(
            f"- Anchors: {summary.get('present', 0)} present, {summary.get('absent', 0)} absent, {summary.get('unknown', 0)} unknown"
        )
        anchors = compat.get("anchors") or []
        if anchors:
            lines.extend(
                _table(
                    ["Anchor", "Target", "Status", "Presence"],
                    [
                        [a.get("label"), a.get("target"), a.get("status"), (a.get("presence") or {}).get("state")]
                        for a in anchors
                    ],
                )
            )
    else:
        lines.append("Compatibility evaluation has not been run.")
    lines.append("")

    patches = data.get("patches")
    lines.append("## Patches")
    if patches:
        lines.extend(
            _table(
                ["Name", "ID", "Enabled", "Units", "Build", "Checksum"],
                [
                    [
                        p.get("name"),
                        p.get("id"),
                        "yes" if p.get("enabled") else "no",
                        f"{p.get('enabled_units', 0)}/{p.get('unit_count', 0)}",
                        p.get("build") or "n/a",
                        (p.get("checksum") or "")[:12],
                    ]
                    for p in patches
                ],
            )
        )
    elif data.get("patches_error"):
        lines.append(f"Patch store unavailable: {data.get('patches_error')}")
    else:
        lines.append("No patches imported.")
    lines.append("")

    tdx_log = data.get("tdx_log")
    lines.append("## tdx.log evidence")
    if isinstance(tdx_log, dict):
        summary = tdx_log.get("summary") or {}
        build = summary.get("build") or {}
        lines.append(f"- Source: `{tdx_log.get('source')}` ({tdx_log.get('line_count')} lines, imported {_iso(tdx_log.get('imported_at'))})")
        lines.append(
            f"- Build hint: {build.get('hint') or 'unknown'}"
            + (f" (add values: {', '.join(str(v) for v in build.get('unique') or [])})" if build.get("unique") else "")
        )
        markers = summary.get("markers") or {}
        if markers:
            lines.append("- Markers: " + ", ".join(f"{name}={count}" for name, count in markers.items()))
    else:
        lines.append("No tdx.log imported.")
    lines.append("")

    gate = data.get("gate")
    lines.append("## Same-build gate")
    if isinstance(gate, dict) and gate.get("checks"):
        lines.append(
            f"- Status: {'ok' if gate.get('ok') else 'attention needed'}"
            + (f" (attention: {', '.join(gate.get('attention') or [])})" if gate.get("attention") else "")
        )
        for name, item in (gate.get("checks") or {}).items():
            state = item.get("state") or ("ok" if item.get("ok") is True else ("failed" if item.get("ok") is False else "unknown"))
            detail = f" — {item.get('error')}" if item.get("error") else ""
            lines.append(f"- `{name}`: {state}{detail}")
    else:
        lines.append("Gate was not evaluated.")
    lines.append("")

    if plugin_sections:
        lines.append("## Plugin sections")
        for section in plugin_sections:
            lines.append("")
            lines.append(f"### {section.get('title')} ({section.get('plugin')})")
            if section.get("ok"):
                content = section.get("lines") or []
                if content:
                    for line in content:
                        lines.append(f"- {line}")
                else:
                    lines.append("(empty section)")
            else:
                lines.append(f"Section failed: {section.get('error')}")
        lines.append("")

    errors = data.get("errors") or []
    lines.append("## Recent errors")
    if errors:
        for event in errors:
            lines.append(f"- {event.get('time')} `{event.get('kind')}`: {event.get('message')}")
    else:
        lines.append("No errors recorded in the event log.")
    lines.append("")
    return "\n".join(lines)


class ReportGenerator:
    def __init__(self, reports_dir: str | os.PathLike, plugin_manager: Any = None, max_reports: int = MAX_REPORTS):
        self.reports_dir = Path(reports_dir)
        self.plugin_manager = plugin_manager
        self.max_reports = max(1, int(max_reports))
        self._lock = threading.RLock()

    def generate(self, data: dict) -> dict:
        with self._lock:
            self.reports_dir.mkdir(parents=True, exist_ok=True)
            now = time.time()
            millis = int(now * 1000)
            while True:
                stamp = datetime.fromtimestamp(millis / 1000, tz=timezone.utc).strftime("%Y%m%d-%H%M%S-") + f"{millis % 1000:03d}"
                report_id = f"report-{stamp}"
                if not (self.reports_dir / f"{report_id}.json").exists() and not (self.reports_dir / f"{report_id}.md").exists():
                    break
                millis += 1
            plugin_sections: list[dict] = []
            if self.plugin_manager is not None:
                try:
                    plugin_sections = self.plugin_manager.run_report_sections(data)
                except Exception as exc:
                    plugin_sections = [
                        {"plugin": "system", "id": "error", "title": "Plugin sections", "ok": False, "error": str(exc), "lines": []}
                    ]
            markdown = render_markdown(data, plugin_sections)
            html_text = render_html(markdown)
            document = {
                "id": report_id,
                "tool": {"name": TOOL_NAME, "version": VERSION},
                "generated_at": _iso(now),
                "generated_ts": now,
                "data": data,
                "plugin_sections": plugin_sections,
            }
            json_text = json.dumps(document, indent=2, ensure_ascii=False, default=str) + "\n"
            md_path = self.reports_dir / f"{report_id}.md"
            html_path = self.reports_dir / f"{report_id}.html"
            json_path = self.reports_dir / f"{report_id}.json"
            md_path.write_text(markdown, encoding="utf-8")
            html_path.write_text(html_text, encoding="utf-8")
            tmp = json_path.with_suffix(".tmp")
            tmp.write_text(json_text, encoding="utf-8")
            tmp.replace(json_path)
            self._prune()
            return {
                "id": report_id,
                "generated_at": document["generated_at"],
                "markdown": markdown,
                "html": html_text,
                "json": json_text,
                "files": {
                    "markdown": str(md_path),
                    "json": str(json_path),
                    "html": str(html_path),
                    "markdown_bytes": md_path.stat().st_size,
                    "json_bytes": json_path.stat().st_size,
                    "html_bytes": html_path.stat().st_size,
                },
                "plugin_sections": plugin_sections,
            }

    def _prune(self) -> list[str]:
        """Remove the oldest reports past ``max_reports``; returns removed ids."""
        if not self.reports_dir.is_dir():
            return []
        ids = sorted(
            path.stem
            for path in self.reports_dir.glob("report-*.json")
            if REPORT_ID.match(path.stem)
        )
        removed: list[str] = []
        for report_id in ids[: max(0, len(ids) - self.max_reports)]:
            for suffix in (".json", ".md", ".html"):
                try:
                    (self.reports_dir / f"{report_id}{suffix}").unlink()
                except OSError:
                    pass
            removed.append(report_id)
        return removed

    def list(self) -> list[dict]:
        if not self.reports_dir.is_dir():
            return []
        results: list[dict] = []
        for path in sorted(self.reports_dir.glob("report-*.json"), reverse=True):
            report_id = path.stem
            if not REPORT_ID.match(report_id):
                continue
            md_path = self.reports_dir / f"{report_id}.md"
            html_path = self.reports_dir / f"{report_id}.html"
            meta: dict[str, Any] = {
                "id": report_id,
                "json_path": str(path),
                "markdown_path": str(md_path) if md_path.exists() else None,
                "html_path": str(html_path) if html_path.exists() else None,
                "json_bytes": path.stat().st_size,
                "markdown_bytes": md_path.stat().st_size if md_path.exists() else None,
                "html_bytes": html_path.stat().st_size if html_path.exists() else None,
            }
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
                meta["generated_at"] = document.get("generated_at")
                meta["tool"] = document.get("tool")
            except (OSError, ValueError) as exc:
                meta["error"] = str(exc)
            results.append(meta)
        return results

    def load(self, report_id: str, fmt: str = "json") -> dict:
        if not REPORT_ID.match(report_id or ""):
            raise ValueError(f"invalid report id: {report_id!r}")
        if fmt not in ("json", "md", "html"):
            raise ValueError("format must be json, md or html")
        path = self.reports_dir / f"{report_id}.{fmt}"
        if not path.is_file():
            raise FileNotFoundError(f"report not found: {report_id}.{fmt}")
        text = path.read_text(encoding="utf-8")
        return {"id": report_id, "format": fmt, "content": text, "path": str(path)}
