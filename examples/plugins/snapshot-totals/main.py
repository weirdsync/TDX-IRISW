"""Example TDX-IRISW plugin: read per-database stats from the report context."""


def register(api):
    def snapshots_section(context):
        databases = context.get("database") or {}
        if not databases:
            return "No database snapshots were present when the report was generated."
        lines = []
        for name, stats in databases.items():
            if not isinstance(stats, dict) or stats.get("error"):
                error = stats.get("error") if isinstance(stats, dict) else "unreadable"
                lines.append(f"{name}: {error}")
                continue
            snapshot = stats.get("snapshot") or {}
            lines.append(
                f"{name}: {snapshot.get('size_bytes', 0)} bytes, {stats.get('table_count', 0)} tables, read-only"
            )
            for table, count in (stats.get("key_counts") or {}).items():
                lines.append(f"  {table}: {count}")
        return lines

    api.register_report_section("snapshot-totals", "Snapshot totals (example plugin)", snapshots_section)
    api.log("snapshot-totals registered its report section")
