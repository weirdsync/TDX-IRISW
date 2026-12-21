"""Paths, constants and version facts shared across the package."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

TOOL_NAME = "TDX-IRISW"
VERSION = "0.3.0"

PACKAGE = "com.whatsapp"
REMOTE_DIR = "/data/local/tmp/irisw"
REMOTE_INJECTOR = f"{REMOTE_DIR}/frida-inject"
FRIDA_VERSION = "17.32.1"
# SHA-256 of the frida-inject 17.32.1 android-arm64 binary used for verification.
FRIDA_INJECT_SHA256 = "76be72585ca2bea95033a6957a304a1844f054d7e60f729665a4e3c8811fe987"
FRIDA_INJECT_URL = (
    "https://github.com/frida/frida/releases/download/"
    f"{FRIDA_VERSION}/frida-inject-{FRIDA_VERSION}-android-arm64.xz"
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
ATTACH_TIMEOUT = 30
INJECTOR_TTL_SECONDS = 12 * 60 * 60
MAX_EVENT_LOG = 4000
MAX_HOOK_HITS_PER_EVENT = 200
MAX_UPLOAD_BYTES = 2 * 1024 * 1024

# Oldest reports are pruned once the reports directory holds more than this.
MAX_REPORTS = 100
MAX_EVENT_LOG_BYTES = 2 * 1024 * 1024

# Databases copied from the target's databases/ directory. Only msgstore and wa
# are expected everywhere; the rest depend on the app version and are skipped
# when the file is absent on the device.
DATABASE_FILES = {
    "msgstore": "msgstore.db",
    "wa": "wa.db",
    "companion_devices": "companion_devices.db",
    "axolotl": "axolotl.db",
    "stickers": "stickers.db",
    "emoji": "emoji.db",
    "business": "business.db",
}
REQUIRED_DATABASES = {"msgstore", "wa"}


def assets_dir() -> Path:
    return Path(__file__).resolve().parent / "assets"


def web_dir() -> Path:
    return assets_dir() / "web"


def agent_bundle_path() -> Path:
    return assets_dir() / "irisw-agent.js"


def knowledge_path() -> Path:
    return assets_dir() / "knowledge.json"


def builtin_scripts_dir() -> Optional[Path]:
    """JSON step scripts shipped beside the package in the source checkout."""
    candidate = Path(__file__).resolve().parent.parent / "scripts"
    return candidate if candidate.is_dir() else None


class Paths:
    """Writable state directory layout. Override with IRISW_HOME."""

    def __init__(self, home: str | os.PathLike | None = None):
        raw = home or os.environ.get("IRISW_HOME") or (Path.home() / ".irisw")
        self.home = Path(raw).expanduser().resolve()
        self.cache = self.home / "cache"
        self.snapshots = self.home / "snapshots"
        self.reports = self.home / "reports"
        self.scripts = self.home / "scripts"
        self.logs = self.home / "logs"
        self.plugins = self.home / "plugins"
        self.patches_file = self.home / "patches.json"
        self.tdx_log_cache = self.logs / "tdx-log.json"
        self.serve_state = self.home / "serve.json"
        self.serve_log = self.logs / "serve-daemon.log"

    def ensure(self) -> "Paths":
        for directory in (
            self.home,
            self.cache,
            self.snapshots,
            self.reports,
            self.scripts,
            self.logs,
            self.plugins,
        ):
            directory.mkdir(parents=True, exist_ok=True)
        return self

    def snapshots_for(self, target) -> Path:
        """Snapshot directory for a target; the default target keeps the legacy path."""
        if getattr(target, "is_default", False):
            return self.snapshots
        return self.snapshots / "targets" / target.dir_name

    def cache_for(self, target) -> Path:
        """Per-target APK/dex cache directory; the default target keeps the legacy path."""
        if getattr(target, "is_default", False):
            return self.cache
        return self.cache / "targets" / target.dir_name

    def as_dict(self) -> dict:
        return {
            "home": str(self.home),
            "cache": str(self.cache),
            "snapshots": str(self.snapshots),
            "reports": str(self.reports),
            "scripts": str(self.scripts),
            "plugins": str(self.plugins),
        }
