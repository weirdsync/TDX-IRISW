"""Root access layer: every privileged device operation goes through here.

Commands are executed with ``su -c`` and shell-quoted with shlex. The runner is
injectable so tests can exercise parsing and command construction without root.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from dataclasses import dataclass
from typing import Callable, Optional

from .config import REMOTE_DIR


class RootError(RuntimeError):
    pass


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


Runner = Callable[[str, Optional[bytes], int], CommandResult]


def quote(value: str) -> str:
    return shlex.quote(str(value))


def _default_runner(command: str, input_bytes: Optional[bytes], timeout: int) -> CommandResult:
    try:
        proc = subprocess.run(
            ["su", "-c", command],
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
    except FileNotFoundError:
        return CommandResult(127, "", "su binary not found")
    except subprocess.TimeoutExpired:
        return CommandResult(124, "", f"command timed out after {timeout}s")
    return CommandResult(
        proc.returncode,
        proc.stdout.decode("utf-8", "replace"),
        proc.stderr.decode("utf-8", "replace"),
    )


class RootAccess:
    def __init__(self, runner: Optional[Runner] = None, timeout: int = 30):
        self._runner = runner or _default_runner
        self.timeout = timeout

    def available(self) -> bool:
        res = self.run("id -u")
        return res.ok and res.stdout.strip() == "0"

    def run(self, command: str, timeout: Optional[int] = None, input_bytes: Optional[bytes] = None) -> CommandResult:
        return self._runner(command, input_bytes, timeout or self.timeout)

    def run_checked(self, command: str, timeout: Optional[int] = None, input_bytes: Optional[bytes] = None) -> CommandResult:
        res = self.run(command, timeout=timeout, input_bytes=input_bytes)
        if not res.ok:
            detail = (res.stderr or res.stdout).strip()[:400]
            raise RootError(f"root command failed ({res.returncode}): {detail}")
        return res

    def read_text(self, path: str, max_bytes: int = 512 * 1024) -> str:
        res = self.run_checked(f"cat {quote(path)}")
        return res.stdout[:max_bytes]

    def exists(self, path: str) -> bool:
        return self.run(f"test -e {quote(path)}").ok

    def sha256(self, path: str) -> Optional[str]:
        res = self.run(f"sha256sum {quote(path)}")
        if not res.ok:
            return None
        parts = res.stdout.split()
        return parts[0] if parts else None

    def ensure_remote_dir(self, path: str = REMOTE_DIR) -> None:
        self.run_checked(f"mkdir -p {quote(path)} && chmod 755 {quote(path)}")

    def stage_bytes(self, remote_path: str, data: bytes, mode: int = 0o644) -> None:
        parent = os.path.dirname(remote_path) or REMOTE_DIR
        cmd = (
            f"mkdir -p {quote(parent)} && chmod 755 {quote(parent)} && "
            f"cat > {quote(remote_path)} && chmod {oct(mode)[2:]} {quote(remote_path)}"
        )
        self.run_checked(cmd, input_bytes=data)

    def stage_file(self, local_path: str, remote_path: str, mode: int = 0o755) -> None:
        with open(local_path, "rb") as handle:
            data = handle.read()
        self.stage_bytes(remote_path, data, mode=mode)

    def unfreeze(self, target: "str | int") -> None:
        """Pin a process out of the Android cgroup freezer for this attach.

        Android 14+ freezes cached apps aggressively. Frida refuses to seize a
        frozen process, so the runtime pins it unfrozen while our session lives.
        """
        self.run(f"cmd activity unfreeze --sticky {quote(str(target))} >/dev/null 2>&1")

    def spawn(self, command: str, log_path: Optional[str] = None) -> subprocess.Popen:
        """Start a long-running root command (the injector) in the background.

        stdout/stderr are redirected to ``log_path`` when given; the returned
        Popen handle belongs to the caller.
        """
        handle = None
        if log_path:
            os.makedirs(os.path.dirname(str(log_path)) or ".", exist_ok=True)
            handle = open(log_path, "wb")
        try:
            return subprocess.Popen(
                ["su", "-c", command],
                stdin=subprocess.DEVNULL,
                stdout=handle if handle is not None else subprocess.DEVNULL,
                stderr=subprocess.STDOUT,
                close_fds=True,
            )
        finally:
            if handle is not None:
                handle.close()

    def copy_to_workdir(self, src: str, dest: str, mode: int = 0o600) -> None:
        """Copy a root-only file to a path readable by the backend process."""
        uid, gid = os.getuid(), os.getgid()
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        cmd = (
            f"cp {quote(src)} {quote(dest)} && "
            f"chown {uid}:{gid} {quote(dest)} && chmod {oct(mode)[2:]} {quote(dest)}"
        )
        self.run_checked(cmd)

    def facts(self) -> dict:
        script = r"""
echo "su_uid=$(id -u 2>/dev/null)"
echo "context=$(cat /proc/self/attr/current 2>/dev/null | tr -d '\0')"
echo "manufacturer=$(getprop ro.product.manufacturer 2>/dev/null)"
echo "model=$(getprop ro.product.model 2>/dev/null)"
echo "android=$(getprop ro.build.version.release 2>/dev/null)"
echo "sdk=$(getprop ro.build.version.sdk 2>/dev/null)"
echo "kernel=$(uname -r 2>/dev/null)"
echo "fingerprint=$(getprop ro.build.fingerprint 2>/dev/null)"
echo "selinux=$(getenforce 2>/dev/null)"
if [ -d /data/adb/ksu ]; then echo "root_manager=KernelSU";
elif [ -d /data/adb/ap ]; then echo "root_manager=APatch";
elif [ -d /data/adb/magisk ] || [ -d /data/adb/modules ]; then echo "root_manager=Magisk";
else echo "root_manager=unknown"; fi
echo "injector_present=$(test -x /data/local/tmp/irisw/frida-inject && echo yes || echo no)"
"""
        res = self.run(script)
        facts: dict = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                facts[key.strip()] = value.strip()
        facts["root"] = res.ok and facts.get("su_uid") == "0"
        facts["su_error"] = None if res.ok else (res.stderr or res.stdout).strip()[:200]
        return facts

    def download_bytes(self, url: str, timeout: int = 120) -> bytes:
        """Download on the backend host (curl), never through the device shell."""
        curl = shutil.which("curl")
        if curl:
            proc = subprocess.run(
                [curl, "-fsSL", "--max-time", str(timeout), url],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if proc.returncode != 0:
                raise RootError(f"download failed: {proc.stderr.decode('utf-8', 'replace')[:300]}")
            return proc.stdout
        from urllib.request import urlopen

        with urlopen(url, timeout=timeout) as response:
            return response.read()
