"""Target app instance: package name plus Android user id.

A WhatsApp clone on a rooted Android device is commonly the same package
installed under a secondary Android user (for example user 10), or a clone
package variant installed under another package name. Everything that touches
device data derives its paths from a ``Target`` so both cases work.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .config import PACKAGE

PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")
PREF_FILE = "com.whatsapp_preferences_light.xml"


@dataclass(frozen=True)
class Target:
    package: str = PACKAGE
    user_id: int = 0

    def __post_init__(self) -> None:
        package = str(self.package or "").strip()
        if not PACKAGE_RE.match(package):
            raise ValueError(f"invalid Android package name: {self.package!r}")
        try:
            user_id = int(self.user_id)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid Android user id: {self.user_id!r}") from exc
        if user_id < 0 or user_id > 999:
            raise ValueError(f"Android user id out of range: {user_id}")
        object.__setattr__(self, "package", package)
        object.__setattr__(self, "user_id", user_id)

    @property
    def key(self) -> str:
        return f"{self.package}@{self.user_id}"

    @property
    def dir_name(self) -> str:
        return f"{self.package}.user{self.user_id}"

    @property
    def label(self) -> str:
        return f"{self.package} [user {self.user_id}]"

    @property
    def is_default(self) -> bool:
        return self.package == PACKAGE and self.user_id == 0

    @property
    def data_dir(self) -> str:
        return f"/data/user/{self.user_id}/{self.package}"

    @property
    def db_dir(self) -> str:
        return f"{self.data_dir}/databases"

    @property
    def prefs_remote(self) -> str:
        return f"{self.data_dir}/shared_prefs/{PREF_FILE}"

    @property
    def avatars_remote(self) -> str:
        return f"{self.data_dir}/files/Avatars"

    @property
    def media_root(self) -> str:
        return f"/storage/emulated/{self.user_id}/Android/media/{self.package}/WhatsApp/Media"

    def as_dict(self) -> dict:
        return {
            "key": self.key,
            "package": self.package,
            "user_id": self.user_id,
            "label": self.label,
            "is_default": self.is_default,
            "data_dir": self.data_dir,
            "db_dir": self.db_dir,
            "prefs_remote": self.prefs_remote,
            "avatars_remote": self.avatars_remote,
            "media_root": self.media_root,
        }
