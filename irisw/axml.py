"""Minimal Android binary XML reader for ``AndroidManifest.xml``.

Only what the DEX provenance header needs: the ``<manifest>`` start element
with its ``package``, ``android:versionName`` and ``android:versionCode``
attributes. Every other chunk is skipped by size. No third-party packages.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import Any, Optional

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ATTR_VERSION_CODE = 0x0101021B
ATTR_VERSION_NAME = 0x0101021C

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_RESOURCE_MAP = 0x0180

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
UTF8_FLAG = 0x100


class AxmlError(ValueError):
    pass


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _string_pool(data: bytes, start: int) -> list[str]:
    header_size = _u16(data, start + 2)
    count = _u32(data, start + 8)
    flags = _u32(data, start + 16)
    strings_start = _u32(data, start + 20)
    offsets_base = start + header_size
    data_base = start + strings_start
    utf8 = bool(flags & UTF8_FLAG)
    out: list[str] = []
    for i in range(count):
        rel = _u32(data, offsets_base + 4 * i)
        pos = data_base + rel
        if utf8:
            # uleb128 utf16 length, then uleb128 byte length, then bytes
            for _ in range(2):
                while data[pos] & 0x80:
                    pos += 1
                pos += 1
            end = data.find(b"\x00", pos)
            if end < 0:
                raise AxmlError("unterminated utf-8 string")
            out.append(data[pos:end].decode("utf-8", "replace"))
        else:
            length = _u16(data, pos)
            pos += 2
            if length & 0x8000:
                pos += 2
                length = _u16(data, pos - 2) | ((length & 0x7FFF) << 16)
            out.append(data[pos : pos + 2 * length].decode("utf-16-le", "replace"))
    return out


def _skip_chunk(data: bytes, offset: int) -> int:
    size = _u32(data, offset + 4)
    if size < 8:
        raise AxmlError("invalid chunk size")
    return offset + size


def parse_manifest_bytes(data: bytes) -> dict[str, Any]:
    """Parse the first ``<manifest>`` element of a binary XML document."""
    if len(data) < 8 or _u16(data, 0) != RES_XML:
        raise AxmlError("not a binary XML document")
    offset = _u16(data, 2)
    strings: list[str] = []
    resource_ids: list[int] = []
    while offset + 8 <= len(data):
        chunk_type = _u16(data, offset)
        if chunk_type == RES_STRING_POOL:
            strings = _string_pool(data, offset)
        elif chunk_type == RES_XML_RESOURCE_MAP:
            count = (_u32(data, offset + 4) - _u16(data, offset + 2)) // 4
            resource_ids = [_u32(data, offset + _u16(data, offset + 2) + 4 * i) for i in range(count)]
        elif chunk_type == RES_XML_START_ELEMENT:
            header_size = _u16(data, offset + 2)
            body = offset + header_size
            name_idx = _u32(data, body + 4)
            attr_start = _u16(data, body + 8)
            attr_size = _u16(data, body + 10)
            attr_count = _u16(data, body + 12)
            name = strings[name_idx] if name_idx < len(strings) else ""
            if name != "manifest":
                return {}
            attrs: dict[str, Any] = {}
            for i in range(attr_count):
                pos = body + attr_start + i * attr_size
                ns_idx = _u32(data, pos)
                attr_name_idx = _u32(data, pos + 4)
                raw_idx = _u32(data, pos + 8)
                data_type = data[pos + 15]
                value = _u32(data, pos + 16)
                attr_name = strings[attr_name_idx] if attr_name_idx < len(strings) else ""
                res_id = resource_ids[attr_name_idx] if attr_name_idx < len(resource_ids) else None
                if res_id == ATTR_VERSION_CODE or attr_name == "versionCode":
                    attrs["version_code"] = str(value)
                elif res_id == ATTR_VERSION_NAME or attr_name == "versionName":
                    if data_type == TYPE_STRING and value < len(strings):
                        attrs["version_name"] = strings[value]
                    elif raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                        attrs["version_name"] = strings[raw_idx]
                elif attr_name == "package" and ns_idx == 0xFFFFFFFF:
                    if data_type == TYPE_STRING and value < len(strings):
                        attrs["package"] = strings[value]
                    elif raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                        attrs["package"] = strings[raw_idx]
            return attrs
        elif chunk_type == RES_XML_END_ELEMENT:
            return {}
        offset = _skip_chunk(data, offset)
    raise AxmlError("no start element found")


def read_apk_manifest(apk_path: str | Path) -> dict[str, Any]:
    """Read package/version metadata from an APK; returns {} when unavailable."""
    try:
        with zipfile.ZipFile(apk_path) as archive:
            data = archive.read("AndroidManifest.xml")
    except (OSError, KeyError, zipfile.BadZipFile):
        return {}
    try:
        metadata = parse_manifest_bytes(data)
    except (AxmlError, struct.error, IndexError):
        return {}
    version_code = metadata.get("version_code")
    return {
        "package": metadata.get("package"),
        "version_name": metadata.get("version_name"),
        "version_code": int(version_code) if version_code and str(version_code).isdigit() else None,
    }
