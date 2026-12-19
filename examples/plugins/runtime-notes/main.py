"""Example TDX-IRISW plugin.

Copy this directory into the plugins directory (default ~/.irisw/plugins), press
"Rescan plugins" in the dashboard or run ``irisw plugin discover``, then load it.
"""


def register(api):
    def runtime_section(context):
        runtime = context.get("runtime") or {}
        package = context.get("package") or {}
        device = context.get("device") or {}
        hello = runtime.get("hello") or {}
        attached = bool(runtime.get("attached"))
        lines = [
            f"Runtime attached: {'yes' if attached else 'no'}"
            + (f" (pid {runtime.get('pid')}, hook events buffered {runtime.get('hook_events_buffered', 0)})" if attached else ""),
            f"Agent arch: {hello.get('arch', 'n/a')}; process: {hello.get('processName', 'n/a')}",
            f"Package: {package.get('package', 'n/a')} {package.get('version_name', 'n/a')} (targetSdk {package.get('target_sdk', 'n/a')})",
            f"Device: {device.get('manufacturer', 'n/a')} {device.get('model', '')} Android {device.get('android', 'n/a')} SDK {device.get('sdk', 'n/a')}",
        ]
        return lines

    api.register_report_section("runtime-notes", "Runtime notes (example plugin)", runtime_section)
    api.log("runtime-notes registered its report section")
