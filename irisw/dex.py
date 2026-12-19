"""Minimal DEX reader and APK class index.

Only the structures needed for class, method and field discovery are parsed.
No disassembly and no third-party dependencies: header, string/type/proto/
field/method tables, class definitions and class_data_item.
"""

from __future__ import annotations

import json
import struct
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Optional


class DexError(ValueError):
    pass


ACC_METHOD = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0040, "bridge"),
    (0x0080, "varargs"),
    (0x0100, "native"),
    (0x0400, "abstract"),
    (0x0800, "strict"),
    (0x1000, "synthetic"),
    (0x10000, "constructor"),
    (0x20000, "declared-synchronized"),
]
ACC_FIELD = [
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0040, "volatile"),
    (0x0080, "transient"),
    (0x1000, "synthetic"),
    (0x4000, "enum"),
]
ACC_CLASS = [
    (0x0001, "public"),
    (0x0010, "final"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
]

PRIMITIVES = {
    "V": "void",
    "Z": "boolean",
    "B": "byte",
    "S": "short",
    "C": "char",
    "I": "int",
    "J": "long",
    "F": "float",
    "D": "double",
}


def flags_to_names(flags: int, table: list[tuple[int, str]]) -> list[str]:
    return [name for bit, name in table if flags & bit]


def descriptor_to_name(descriptor: str) -> str:
    """Convert a DEX type descriptor to a Java type name."""
    dims = 0
    while descriptor.startswith("["):
        dims += 1
        descriptor = descriptor[1:]
    if descriptor in PRIMITIVES:
        base = PRIMITIVES[descriptor]
    elif descriptor.startswith("L") and descriptor.endswith(";"):
        base = descriptor[1:-1].replace("/", ".")
    else:
        base = descriptor
    return base + "[]" * dims


def _read_uleb(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise DexError("truncated uleb128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7
    raise DexError("invalid uleb128")


class DexFile:
    NO_INDEX = 0xFFFFFFFF

    def __init__(self, data: bytes, name: str = "classes.dex"):
        if len(data) < 112 or data[:4] != b"dex\n" or data[7:8] != b"\x00":
            raise DexError("not a DEX file")
        self.data = data
        self.name = name
        self.version = data[4:7].decode("ascii", "replace")
        self.file_size = self._u32(32)
        if self.file_size > len(data):
            raise DexError("DEX file is truncated")
        self.string_ids_size = self._u32(56)
        self.string_ids_off = self._u32(60)
        self.type_ids_size = self._u32(64)
        self.type_ids_off = self._u32(68)
        self.proto_ids_size = self._u32(72)
        self.proto_ids_off = self._u32(76)
        self.field_ids_size = self._u32(80)
        self.field_ids_off = self._u32(84)
        self.method_ids_size = self._u32(88)
        self.method_ids_off = self._u32(92)
        self.class_defs_size = self._u32(96)
        self.class_defs_off = self._u32(100)
        self._strings: Optional[list[str]] = None
        self._types: Optional[list[str]] = None

    def _u32(self, offset: int) -> int:
        return struct.unpack_from("<I", self.data, offset)[0]

    def _u16(self, offset: int) -> int:
        return struct.unpack_from("<H", self.data, offset)[0]

    @property
    def strings(self) -> list[str]:
        if self._strings is None:
            out: list[str] = []
            for i in range(self.string_ids_size):
                pos = self._u32(self.string_ids_off + 4 * i)
                _, pos = _read_uleb(self.data, pos)  # utf16 length
                end = self.data.find(b"\x00", pos)
                if end < 0:
                    end = len(self.data)
                out.append(self.data[pos:end].decode("utf-8", "replace"))
            self._strings = out
        return self._strings

    @property
    def types(self) -> list[str]:
        if self._types is None:
            strings = self.strings
            self._types = [strings[self._u32(self.type_ids_off + 4 * i)] for i in range(self.type_ids_size)]
        return self._types

    def type_descriptor(self, type_idx: int) -> Optional[str]:
        if type_idx == self.NO_INDEX or type_idx >= len(self.types):
            return None
        return self.types[type_idx]

    def proto(self, proto_idx: int) -> dict:
        base = self.proto_ids_off + 12 * proto_idx
        _, return_type_idx, parameters_off = struct.unpack_from("<III", self.data, base)
        params: list[str] = []
        if parameters_off:
            count = self._u32(parameters_off)
            for i in range(count):
                params.append(descriptor_to_name(self.types[self._u16(parameters_off + 4 + 2 * i)]))
        return {
            "return_type": descriptor_to_name(self.types[return_type_idx]),
            "parameters": params,
        }

    def field(self, field_idx: int) -> dict:
        class_idx, type_idx, name_idx = struct.unpack_from("<HHI", self.data, self.field_ids_off + 8 * field_idx)
        return {
            "class": descriptor_to_name(self.types[class_idx]),
            "type": descriptor_to_name(self.types[type_idx]),
            "name": self.strings[name_idx],
        }

    def method(self, method_idx: int) -> dict:
        class_idx, proto_idx, name_idx = struct.unpack_from("<HHI", self.data, self.method_ids_off + 8 * method_idx)
        return {
            "class": descriptor_to_name(self.types[class_idx]),
            "name": self.strings[name_idx],
            "proto_idx": proto_idx,
        }

    def iter_class_defs(self):
        for i in range(self.class_defs_size):
            base = self.class_defs_off + 32 * i
            values = struct.unpack_from("<8I", self.data, base)
            yield {"index": i, "class_idx": values[0], "access_flags": values[1], "superclass_idx": values[2],
                   "interfaces_off": values[3], "source_file_idx": values[4], "annotations_off": values[5],
                   "class_data_off": values[6], "static_values_off": values[7]}

    def class_names(self) -> list[str]:
        types = self.types
        out = []
        for class_def in self.iter_class_defs():
            type_idx = class_def["class_idx"]
            if type_idx < len(types):
                out.append(descriptor_to_name(types[type_idx]))
        return out

    def class_detail(self, class_idx: int) -> dict:
        target = None
        for class_def in self.iter_class_defs():
            if class_def["class_idx"] == class_idx:
                target = class_def
                break
        if target is None:
            raise DexError(f"class_idx {class_idx} not found in {self.name}")
        types = self.types
        superclass = self.type_descriptor(target["superclass_idx"])
        interfaces: list[str] = []
        if target["interfaces_off"]:
            count = self._u32(target["interfaces_off"])
            for i in range(count):
                interfaces.append(descriptor_to_name(types[self._u16(target["interfaces_off"] + 4 + 2 * i)]))

        static_fields: list[dict] = []
        instance_fields: list[dict] = []
        direct_methods: list[dict] = []
        virtual_methods: list[dict] = []
        data_off = target["class_data_off"]
        if data_off:
            pos = data_off
            counts = []
            for _ in range(4):
                value, pos = _read_uleb(self.data, pos)
                counts.append(value)

            def read_fields(count: int, static: bool) -> list[dict]:
                nonlocal pos
                result = []
                idx = 0
                for _ in range(count):
                    diff, pos = _read_uleb(self.data, pos)
                    access, pos = _read_uleb(self.data, pos)
                    idx += diff
                    if idx < self.field_ids_size:
                        info = self.field(idx)
                        result.append({
                            "name": info["name"], "type": info["type"], "access_flags": access,
                            "access": flags_to_names(access, ACC_FIELD), "static": static,
                        })
                return result

            def read_methods(count: int) -> list[dict]:
                nonlocal pos
                result = []
                idx = 0
                for _ in range(count):
                    diff, pos = _read_uleb(self.data, pos)
                    access, pos = _read_uleb(self.data, pos)
                    _code_off, pos = _read_uleb(self.data, pos)
                    idx += diff
                    if idx < self.method_ids_size:
                        info = self.method(idx)
                        proto = self.proto(info["proto_idx"])
                        result.append({
                            "name": info["name"],
                            "return_type": proto["return_type"],
                            "parameters": proto["parameters"],
                            "access_flags": access,
                            "access": flags_to_names(access, ACC_METHOD),
                            "static": bool(access & 0x8),
                            "constructor": info["name"] in ("<init>", "<clinit>"),
                            "signature": f"{info['name']}({','.join(proto['parameters'])}){proto['return_type']}",
                        })
                return result

            static_fields = read_fields(counts[0], True)
            instance_fields = read_fields(counts[1], False)
            direct_methods = read_methods(counts[2])
            virtual_methods = read_methods(counts[3])

        if target["source_file_idx"] != self.NO_INDEX and target["source_file_idx"] < len(self.strings):
            source_file = self.strings[target["source_file_idx"]]
        else:
            source_file = None
        return {
            "name": descriptor_to_name(types[class_idx]) if class_idx < len(types) else None,
            "descriptor": types[class_idx] if class_idx < len(types) else None,
            "dex": self.name,
            "class_idx": class_idx,
            "superclass": descriptor_to_name(superclass) if superclass else None,
            "interfaces": interfaces,
            "access_flags": target["access_flags"],
            "access": flags_to_names(target["access_flags"], ACC_CLASS),
            "source_file": source_file,
            "fields": static_fields + instance_fields,
            "methods": direct_methods + virtual_methods,
        }


class DexIndex:
    """Lazy, cached class index over the DEX files inside an APK."""

    SCHEMA = 1

    def __init__(self, apk_path: str, cache_dir: Optional[str] = None):
        self.apk_path = Path(apk_path)
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self._lock = threading.RLock()
        self._index: Optional[dict] = None
        self._loaded_at = 0.0
        self._dex_cache: dict[int, DexFile] = {}

    def _stat(self) -> tuple[int, int]:
        st = self.apk_path.stat()
        return st.st_size, st.st_mtime_ns

    def _cache_file(self) -> Optional[Path]:
        if not self.cache_dir:
            return None
        size, mtime_ns = self._stat()
        return self.cache_dir / f"dex-index-{size}-{mtime_ns}.json"

    def build(self, force: bool = False) -> dict:
        with self._lock:
            cache_file = self._cache_file()
            if not force and cache_file and cache_file.exists():
                try:
                    cached = json.loads(cache_file.read_text())
                    if cached.get("schema") == self.SCHEMA and cached.get("apk_size") == self._stat()[0]:
                        self._index = cached
                        self._loaded_at = time.time()
                        return self._summary()
                except (OSError, ValueError):
                    pass
            if not self.apk_path.exists():
                raise DexError(f"APK not found: {self.apk_path}")
            size, mtime_ns = self._stat()
            started = time.time()
            dex_names: list[str] = []
            classes: list[list] = []
            with zipfile.ZipFile(self.apk_path) as archive:
                dex_names = sorted(
                    n for n in archive.namelist() if n.startswith("classes") and n.endswith(".dex") and "/" not in n
                )
                for dex_idx, dex_name in enumerate(dex_names):
                    try:
                        dex = DexFile(archive.read(dex_name), dex_name)
                    except DexError:
                        continue
                    seen = set()
                    for class_def in dex.iter_class_defs():
                        type_idx = class_def["class_idx"]
                        if type_idx >= len(dex.types):
                            continue
                        type_desc = dex.types[type_idx]
                        if not type_desc.startswith("L"):
                            continue
                        name = descriptor_to_name(type_desc)
                        if name in seen:
                            continue
                        seen.add(name)
                        classes.append([name, dex_idx, class_def["index"]])
            classes.sort(key=lambda item: item[0])
            self._index = {
                "schema": self.SCHEMA,
                "apk": str(self.apk_path),
                "apk_size": size,
                "apk_mtime_ns": mtime_ns,
                "built_at": time.time(),
                "build_seconds": round(time.time() - started, 2),
                "dex_files": dex_names,
                "classes": classes,
            }
            self._loaded_at = time.time()
            if cache_file:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                tmp = cache_file.with_suffix(".tmp")
                tmp.write_text(json.dumps(self._index, separators=(",", ":")))
                tmp.replace(cache_file)
            return self._summary()

    def _summary(self) -> dict:
        idx = self._require()
        return {
            "apk": idx["apk"],
            "apk_size": idx["apk_size"],
            "dex_files": idx["dex_files"],
            "class_count": len(idx["classes"]),
            "built_at": idx["built_at"],
            "build_seconds": idx["build_seconds"],
            "cached": True,
            "loaded_at": self._loaded_at,
        }

    def _require(self) -> dict:
        if self._index is None:
            return self._load_or_build()
        return self._index

    def _load_or_build(self) -> dict:
        with self._lock:
            if self._index is None:
                self.build()
            assert self._index is not None
            return self._index

    def summary(self) -> dict:
        return self._summary()

    def search(self, query: str, limit: int = 100) -> list[dict]:
        idx = self._require()
        tokens = [t for t in (query or "").lower().split() if t]
        scored = []
        for order, item in enumerate(idx["classes"]):
            name = item[0]
            lower = name.lower()
            if tokens and not all(tok in lower for tok in tokens):
                continue
            if not tokens:
                score = 4
            elif lower == tokens[0]:
                score = 0
            elif lower.endswith("." + tokens[0]) or lower.split(".")[-1] == tokens[0]:
                score = 1
            elif lower.startswith(tokens[0]):
                score = 2
            else:
                score = 3
            scored.append((score, len(name), order, name, idx["dex_files"][item[1]]))
        scored.sort()
        return [{"name": n, "dex": d, "source": "dex"} for _, _, _, n, d in scored[:limit]]

    def inspect(self, name: str) -> dict:
        idx = self._require()
        match = None
        for item in idx["classes"]:
            if item[0] == name:
                match = item
                break
        if match is None:
            raise KeyError(f"class not found in DEX index: {name}")
        _, dex_idx, class_def_index = match
        dex = self._dex_for(dex_idx, idx)
        class_defs = list(dex.iter_class_defs())
        if class_def_index >= len(class_defs):
            raise DexError(f"class def index {class_def_index} out of range")
        detail = dex.class_detail(class_defs[class_def_index]["class_idx"])
        detail["source"] = "dex"
        detail["apk_version"] = Path(self.apk_path).name
        return detail

    def _dex_for(self, dex_idx: int, idx: dict) -> DexFile:
        dex = self._dex_cache.get(dex_idx)
        if dex is not None:
            return dex
        dex_name = idx["dex_files"][dex_idx]
        with zipfile.ZipFile(self.apk_path) as archive:
            dex = DexFile(archive.read(dex_name), dex_name)
        if len(self._dex_cache) >= 2:
            self._dex_cache.pop(next(iter(self._dex_cache)))
        self._dex_cache[dex_idx] = dex
        return dex
