"""Process manager and package facts for the target app instance.

A target is a package name plus an Android user id. Multi-user clones share
the package name under another user (for example user 10) and show up as
``u10_a123`` in ``ps``; clone package variants have a different package name
but the same WhatsApp data layout.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import Optional

from .config import PACKAGE
from .root import RootAccess, quote
from .target import Target

PROC_USER_RE = re.compile(r"^u(\d+)_a(\d+)$")
PM_LIST_RE = re.compile(r"^package:(\S+)\s+uid:([0-9,]+)\s*$")
USER_BLOCK_RE = re.compile(r"^\s+User (\d+):\s*(.*)$")
DUMPSYS_USER_RE = re.compile(r"^\s*UserInfo\{(\d+):")
PACKAGE_LINE_RE = re.compile(r"^\s{0,2}Package \[")


@dataclass
class ProcessInfo:
    pid: int
    user: str
    name: str
    user_id: Optional[int] = None
    app_id: Optional[int] = None

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class PackageInfo:
    package: str
    version_name: Optional[str] = None
    version_code: Optional[int] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    code_path: Optional[str] = None
    base_apk: Optional[str] = None
    last_update: Optional[str] = None
    first_install: Optional[str] = None
    uid: Optional[int] = None
    app_id: Optional[int] = None
    user_id: Optional[int] = None
    installed: Optional[bool] = None
    data_dir: Optional[str] = None

    def as_dict(self) -> dict:
        return asdict(self)


def parse_ps(output: str) -> list[ProcessInfo]:
    rows: list[ProcessInfo] = []
    for line in output.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit():
            continue
        user = parts[1]
        match = PROC_USER_RE.match(user)
        rows.append(
            ProcessInfo(
                pid=int(parts[0]),
                user=user,
                name=parts[2].strip(),
                user_id=int(match.group(1)) if match else None,
                app_id=int(match.group(2)) if match else None,
            )
        )
    return rows


def filter_package(rows: list[ProcessInfo], package: str = PACKAGE, user_id: Optional[int] = None) -> list[dict]:
    result = []
    for row in rows:
        if row.name != package and not row.name.startswith(package + ":"):
            continue
        if user_id is not None and row.user_id != int(user_id):
            continue
        result.append(
            {
                "pid": row.pid,
                "user": row.user,
                "user_id": row.user_id,
                "name": row.name,
                "role": "main" if row.name == package else "secondary",
                "is_main": row.name == package,
            }
        )
    return result


def _package_section(output: str, package: str) -> str:
    lines = output.splitlines()
    marker = re.compile(r"^\s{0,2}Package \[" + re.escape(package) + r"\]")
    for index, line in enumerate(lines):
        if marker.match(line):
            section = [line]
            for following in lines[index + 1 :]:
                if PACKAGE_LINE_RE.match(following):
                    break
                section.append(following)
            return "\n".join(section)
    return output


def parse_dumpsys_package(output: str, package: str = PACKAGE, user_id: Optional[int] = None) -> PackageInfo:
    info = PackageInfo(package=package)
    section = _package_section(output, package)
    patterns = {
        "version_name": r"versionName=([^\s]+)",
        "code_path": r"codePath=([^\s]+)",
        "last_update": r"lastUpdateTime=([0-9-]+ [0-9:]+)",
        "first_install": r"firstInstallTime=([0-9-]+ [0-9:]+)",
    }
    for field, pattern in patterns.items():
        match = re.search(pattern, section)
        if match:
            setattr(info, field, match.group(1))
    match = re.search(r"versionCode=(\d+)\s+minSdk=(\d+)\s+targetSdk=(\d+)", section)
    if match:
        info.version_code = int(match.group(1))
        info.min_sdk = int(match.group(2))
        info.target_sdk = int(match.group(3))
    match = re.search(r"(?:^|\s)(?:appId|userId)=(\d+)", section)
    if match:
        info.app_id = int(match.group(1))
        info.uid = info.app_id

    users: dict[int, dict] = {}
    current: Optional[int] = None
    for line in section.splitlines():
        block = USER_BLOCK_RE.match(line)
        if block:
            current = int(block.group(1))
            entry = users.setdefault(current, {"installed": None, "data_dir": None})
            installed = re.search(r"\binstalled=(true|false)", block.group(2))
            if installed and entry["installed"] is None:
                entry["installed"] = installed.group(1) == "true"
            continue
        if current is not None:
            data = re.search(r"(?:^|\s)dataDir=(\S+)", line)
            if data and users[current]["data_dir"] is None:
                users[current]["data_dir"] = data.group(1)

    if user_id is not None:
        info.user_id = int(user_id)
        if info.app_id is not None:
            info.uid = info.app_id + info.user_id * 100000
        if users:
            entry = users.get(info.user_id)
            if entry is None:
                info.installed = False
            else:
                info.installed = entry.get("installed")
                info.data_dir = entry.get("data_dir")
    return info


def parse_pm_path(output: str) -> list[str]:
    paths = []
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("package:"):
            paths.append(line[len("package:") :])
    return paths


def parse_pm_list_u(output: str) -> list[dict]:
    """Parse ``pm list packages -U`` into package/user entries from uids."""
    entries: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for line in output.splitlines():
        match = PM_LIST_RE.match(line.strip())
        if not match:
            continue
        package = match.group(1)
        for raw_uid in match.group(2).split(","):
            if not raw_uid.isdigit():
                continue
            uid = int(raw_uid)
            user_id = uid // 100000
            key = (package, user_id)
            if key in seen:
                continue
            seen.add(key)
            entries.append(
                {"package": package, "user_id": user_id, "uid": uid, "app_id": uid % 100000}
            )
    return entries


def parse_pm_users(output: str) -> list[dict]:
    """Parse ``pm list users`` without surfacing account display names."""
    users: list[dict] = []
    for line in output.splitlines():
        match = re.search(r"UserInfo\{(\d+):", line)
        if not match:
            continue
        users.append({"user_id": int(match.group(1)), "running": bool(re.search(r"\brunning\b", line))})
    return users


def parse_dumpsys_users(output: str) -> list[dict]:
    """Parse user type, state and parent from ``dumpsys user``."""
    users: dict[int, dict] = {}
    current: Optional[int] = None
    for line in output.splitlines():
        match = DUMPSYS_USER_RE.match(line)
        if match:
            current = int(match.group(1))
            parent = re.search(r"\bparentId=(\d+)", line)
            users[current] = {
                "user_id": current,
                "is_primary": "isPrimary=true" in line,
                "parent_id": int(parent.group(1)) if parent else None,
                "user_type": None,
                "state": None,
            }
            continue
        if current is None:
            continue
        kind = re.match(r"^\s*Type:\s*android\.os\.usertype\.(\S+)", line)
        if kind:
            if users[current]["user_type"] is None:
                users[current]["user_type"] = kind.group(1).split(".")[-1]
            continue
        state = re.match(r"^\s*State:\s*(\S+)", line)
        if state and users[current]["state"] is None:
            users[current]["state"] = state.group(1)
    return list(users.values())


class WhatsAppManager:
    def __init__(
        self,
        root: RootAccess,
        package: str = PACKAGE,
        user_id: int = 0,
        target: Optional[Target] = None,
    ):
        self.root = root
        self.target = target or Target(package, user_id)
        self.package = self.target.package
        self.user_id = self.target.user_id

    # -- processes ---------------------------------------------------------

    def processes(self) -> list[dict]:
        res = self.root.run("ps -A -o PID,USER,NAME")
        if not res.ok:
            raise RuntimeError((res.stderr or res.stdout).strip() or "ps failed")
        return filter_package(parse_ps(res.stdout), self.package, self.user_id)

    def pick_target(self, pid: Optional[int] = None) -> dict:
        """Resolve which process to attach to for this package and Android user."""
        procs = self.processes()
        if not procs:
            raise RuntimeError(f"no running process for {self.package} (user {self.user_id})")
        if pid is not None:
            for proc in procs:
                if proc["pid"] == int(pid):
                    return proc
            raise RuntimeError(f"pid {pid} is not a {self.package} process for user {self.user_id}")
        mains = [p for p in procs if p["is_main"]]
        pool = mains or procs
        pool.sort(key=lambda p: p["pid"])
        return pool[0]

    # -- package facts -----------------------------------------------------

    def apk_paths(self) -> list[str]:
        res = self.root.run(f"pm path --user {int(self.user_id)} {quote(self.package)}")
        if not res.ok:
            return []
        return parse_pm_path(res.stdout)

    def base_apk(self) -> Optional[str]:
        paths = self.apk_paths()
        for path in paths:
            if path.endswith("/base.apk"):
                return path
        return paths[0] if paths else None

    def package_info(self) -> PackageInfo:
        res = self.root.run(f"dumpsys package {quote(self.package)}", timeout=25)
        info = parse_dumpsys_package(res.stdout if res.ok else "", self.package, self.user_id)
        info.base_apk = self.base_apk()
        return info

    # -- target discovery --------------------------------------------------

    def _whatsapp_like(self, package: str) -> bool:
        lowered = package.lower()
        return package == self.package or package == PACKAGE or "whatsapp" in lowered

    def _probe_whatsapp_data(self, entries: list[dict]) -> set[str]:
        specs: list[str] = []
        for entry in entries[:400]:
            package = entry["package"]
            if not re.match(r"^[A-Za-z0-9_.]+$", package):
                continue
            specs.append(quote(f"{package}:{int(entry['user_id'])}"))
        if not specs:
            return set()
        script = (
            "for spec in "
            + " ".join(specs)
            + "; do p=${spec%%:*}; u=${spec##*:}; d=/data/user/$u/$p; "
            "if [ -f \"$d/databases/msgstore.db\" ] || "
            "[ -f \"$d/shared_prefs/com.whatsapp_preferences_light.xml\" ]; then echo \"$spec\"; fi; done"
        )
        res = self.root.run(script, timeout=30)
        if not res.ok:
            return set()
        return {line.strip() for line in res.stdout.splitlines() if line.strip()}

    def discover_targets(self) -> list[dict]:
        """List installed WhatsApp targets across Android users."""
        res = self.root.run("pm list packages -U", timeout=30)
        if not res.ok:
            return []
        entries = parse_pm_list_u(res.stdout)
        if not entries:
            return []

        user_meta: dict[int, dict] = {}
        ures = self.root.run("dumpsys user", timeout=30)
        if ures.ok:
            for item in parse_dumpsys_users(ures.stdout):
                user_meta[item["user_id"]] = item
        pures = self.root.run("pm list users", timeout=15)
        pm_users = {item["user_id"]: item for item in parse_pm_users(pures.stdout)} if pures.ok else {}

        candidates: list[dict] = []
        others: list[dict] = []
        for entry in entries:
            (candidates if self._whatsapp_like(entry["package"]) else others).append(entry)
        if others:
            found = self._probe_whatsapp_data(others)
            for entry in others:
                if f"{entry['package']}:{entry['user_id']}" in found:
                    candidates.append(entry)

        ps_res = self.root.run("ps -A -o PID,USER,NAME")
        ps_rows = parse_ps(ps_res.stdout) if ps_res.ok else []
        results: list[dict] = []
        for entry in candidates:
            target = Target(entry["package"], entry["user_id"])
            meta = user_meta.get(target.user_id) or {}
            pm_user = pm_users.get(target.user_id) or {}
            procs = filter_package(ps_rows, target.package, target.user_id)
            main = next((p["pid"] for p in procs if p["is_main"]), None)
            if main is None and procs:
                main = procs[0]["pid"]
            user_type = meta.get("user_type")
            is_clone = bool(
                (user_type or "").upper() == "CLONE"
                or (meta.get("parent_id") is not None and not meta.get("is_primary"))
            )
            label = f"{target.package} [user {target.user_id}" + (", clone" if is_clone else "") + "]"
            results.append(
                {
                    "key": target.key,
                    "package": target.package,
                    "user_id": target.user_id,
                    "label": label,
                    "uid": entry.get("uid"),
                    "app_id": entry.get("app_id"),
                    "user_type": user_type,
                    "clone": is_clone,
                    "user_state": meta.get("state"),
                    "running": bool(procs),
                    "process_count": len(procs),
                    "main_pid": main,
                    "data_dir": target.data_dir,
                    "db_dir": target.db_dir,
                    "prefs_remote": target.prefs_remote,
                    "avatars_remote": target.avatars_remote,
                    "media_root": target.media_root,
                    "detected": True,
                }
            )
        results.sort(
            key=lambda item: (
                0 if item["package"] == PACKAGE and item["user_id"] == 0 else 1,
                item["package"],
                item["user_id"],
            )
        )
        return results
