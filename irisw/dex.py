"""Minimal DEX reader, APK/DEX class index and offline code analysis.

The parser covers the structures needed for class, method and field
discovery plus code_item offset recovery: header, string/type/proto/field/
method tables, class definitions, class_data_item and code_off. Instruction
decoding lives in :mod:`irisw.dexcode`. No third-party dependencies.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Optional

from . import axml, dexcode
from .errors import NotFound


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
        return self.class_detail_from_def(target)

    def class_detail_from_def(self, target: dict) -> dict:
        class_idx = target["class_idx"]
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
                    code_off, pos = _read_uleb(self.data, pos)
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
                            "method_idx": idx,
                            "code_off": code_off,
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


DEFAULT_SINK_PATTERNS: list[dict[str, Any]] = [
    {"id": "json.getString", "class": "org.json.JSONObject", "method": "getString", "description": "org.json.JSONObject.getString"},
    {"id": "cipher.doFinal", "class": "javax.crypto.Cipher", "method": "doFinal", "description": "javax.crypto.Cipher.doFinal"},
    {"id": "mac.doFinal", "class": "javax.crypto.Mac", "method": "doFinal", "description": "javax.crypto.Mac.doFinal"},
    {"id": "base64.android.decode", "class": "android.util.Base64", "method": "decode", "description": "android.util.Base64.decode"},
    {"id": "base64.jdk.decode", "class": "java.util.Base64$Decoder", "method": "decode", "description": "java.util.Base64$Decoder.decode"},
]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _natural_key(name: str) -> tuple:
    parts: list[tuple[int, Any]] = []
    for part in re.split(r"(\d+)", name):
        if part.isdigit():
            parts.append((0, int(part)))
        elif part:
            parts.append((1, part.lower()))
    # classes.dex is the primary DEX and sorts before classes2.dex, classes3.dex...
    primary = 0 if name == "classes.dex" else 1
    return (primary, parts)


class DexIndex:
    """Lazy, cached class index over an APK, a DEX directory or a single DEX.

    ``source`` records where the artifact came from: ``device`` for the APK
    copied through root from the installed package, ``local`` for an APK/DEX
    artifact the operator supplied for offline audit. Every build hashes the
    artifact bytes and extracts package/version metadata from
    ``AndroidManifest.xml`` when the artifact is an APK.
    """

    SCHEMA = 2

    def __init__(self, apk_path: str, cache_dir: Optional[str] = None, source: str = "device"):
        self.apk_path = Path(apk_path)
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.source = source if source in ("device", "local") else "device"
        self._lock = threading.RLock()
        self._index: Optional[dict] = None
        self._loaded_at = 0.0
        self._dex_cache: dict[int, DexFile] = {}

    # -- artifact handling -------------------------------------------------

    @property
    def artifact_kind(self) -> str:
        if self.apk_path.is_dir():
            return "dex-dir"
        if self.apk_path.suffix.lower() == ".dex":
            return "dex"
        return "apk"

    def _stat(self) -> tuple[int, int]:
        if self.apk_path.is_dir():
            total = 0
            newest = 0
            for item in self.apk_path.iterdir():
                if item.is_file() and item.suffix.lower() == ".dex":
                    st = item.stat()
                    total += st.st_size
                    newest = max(newest, st.st_mtime_ns)
            return total, newest
        st = self.apk_path.stat()
        return st.st_size, st.st_mtime_ns

    def _member_names(self) -> list[str]:
        kind = self.artifact_kind
        if kind == "apk":
            with zipfile.ZipFile(self.apk_path) as archive:
                return sorted(
                    (n for n in archive.namelist() if n.startswith("classes") and n.endswith(".dex") and "/" not in n),
                    key=_natural_key,
                )
        if kind == "dex-dir":
            return sorted((p.name for p in self.apk_path.iterdir() if p.is_file() and p.suffix.lower() == ".dex"), key=_natural_key)
        return [self.apk_path.name]

    def _read_member(self, name: str) -> bytes:
        kind = self.artifact_kind
        if kind == "apk":
            with zipfile.ZipFile(self.apk_path) as archive:
                return archive.read(name)
        if kind == "dex-dir":
            return (self.apk_path / name).read_bytes()
        return self.apk_path.read_bytes()

    def _digest(self) -> tuple[str, list[dict[str, Any]]]:
        kind = self.artifact_kind
        if kind == "apk":
            return sha256_file(self.apk_path), []
        if kind == "dex":
            data = self.apk_path.read_bytes()
            return hashlib.sha256(data).hexdigest(), [{"name": self.apk_path.name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}]
        digests = []
        combined = hashlib.sha256()
        for name in self._member_names():
            data = (self.apk_path / name).read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            digests.append({"name": name, "sha256": digest, "size": len(data)})
            combined.update(f"{name}:{digest}\n".encode("utf-8"))
        return combined.hexdigest(), digests

    def _manifest(self) -> dict[str, Any]:
        if self.artifact_kind != "apk":
            return {}
        return axml.read_apk_manifest(self.apk_path)

    def _cache_file(self) -> Optional[Path]:
        if not self.cache_dir:
            return None
        size, mtime_ns = self._stat()
        prefix = "dex-index" if self.artifact_kind == "apk" else f"dex-index-{self.artifact_kind}"
        return self.cache_dir / f"{prefix}-{size}-{mtime_ns}.json"

    # -- build -------------------------------------------------------------

    def build(self, force: bool = False) -> dict:
        with self._lock:
            if not self.apk_path.exists():
                raise DexError(f"artifact not found: {self.apk_path}")
            size, mtime_ns = self._stat()
            digest, dex_digests = self._digest()
            if self.artifact_kind == "apk":
                dex_digests = []
            cache_file = self._cache_file()
            if not force and cache_file and cache_file.exists():
                try:
                    cached = json.loads(cache_file.read_text())
                    if (
                        cached.get("schema") == self.SCHEMA
                        and cached.get("apk_size") == size
                        and cached.get("apk_sha256") == digest
                        and cached.get("source") == self.source
                    ):
                        self._index = cached
                        self._loaded_at = time.time()
                        return self._summary()
                except (OSError, ValueError):
                    pass
            started = time.time()
            dex_names: list[str] = []
            classes: list[list] = []
            member_digests: list[dict[str, Any]] = []
            for dex_idx, dex_name in enumerate(self._member_names()):
                try:
                    raw = self._read_member(dex_name)
                    dex = DexFile(raw, dex_name)
                except (DexError, OSError, KeyError, zipfile.BadZipFile):
                    continue
                dex_names.append(dex_name)
                if self.artifact_kind != "apk":
                    member_digests.append({"name": dex_name, "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)})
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
            manifest = self._manifest()
            self._index = {
                "schema": self.SCHEMA,
                "artifact_kind": self.artifact_kind,
                "source": self.source,
                "apk": str(self.apk_path),
                "apk_size": size,
                "apk_mtime_ns": mtime_ns,
                "apk_sha256": digest,
                "manifest": manifest,
                "package": manifest.get("package"),
                "version_name": manifest.get("version_name"),
                "version_code": manifest.get("version_code"),
                "built_at": time.time(),
                "build_seconds": round(time.time() - started, 2),
                "dex_files": dex_names,
                "dex_digests": member_digests,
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
            "artifact_kind": idx["artifact_kind"],
            "source": idx["source"],
            "package": idx.get("package"),
            "version_name": idx.get("version_name"),
            "version_code": idx.get("version_code"),
            "sha256": idx["apk_sha256"],
            "dex_files": idx["dex_files"],
            "dex_digests": idx.get("dex_digests", []),
            "class_count": len(idx["classes"]),
            "built_at": idx["built_at"],
            "build_seconds": idx["build_seconds"],
            "cached": True,
            "loaded_at": self._loaded_at,
        }

    def provenance(self) -> dict:
        """Compact version header attached to every DEX result."""
        idx = self._require()
        return {
            "package": idx.get("package"),
            "version_name": idx.get("version_name"),
            "version_code": idx.get("version_code"),
            "artifact_kind": idx["artifact_kind"],
            "source": idx["source"],
            "sha256": idx["apk_sha256"],
            "size_bytes": idx["apk_size"],
            "built_at": idx["built_at"],
            "dex_files": list(idx["dex_files"]),
            "dex_digests": list(idx.get("dex_digests", [])),
            "path": idx["apk"],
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
        provenance = self.provenance()
        return [
            {"name": n, "dex": d, "source": "dex", "provenance": provenance}
            for _, _, _, n, d in scored[:limit]
        ]

    def _class_tuple(self, name: str) -> Optional[list]:
        idx = self._require()
        for item in idx["classes"]:
            if item[0] == name:
                return item
        return None

    def inspect(self, name: str) -> dict:
        idx = self._require()
        match = self._class_tuple(name)
        if match is None:
            raise NotFound(f"class not found in DEX index: {name}")
        _, dex_idx, class_def_index = match
        dex = self._dex_for(dex_idx, idx)
        class_defs = list(dex.iter_class_defs())
        if class_def_index >= len(class_defs):
            raise DexError(f"class def index {class_def_index} out of range")
        detail = dex.class_detail_from_def(class_defs[class_def_index])
        detail["source"] = "dex"
        detail["apk_version"] = Path(self.apk_path).name
        detail["dex_index"] = dex_idx
        detail["provenance"] = self.provenance()
        return detail

    def _dex_for(self, dex_idx: int, idx: dict) -> DexFile:
        dex = self._dex_cache.get(dex_idx)
        if dex is not None:
            return dex
        dex_name = idx["dex_files"][dex_idx]
        raw = self._read_member(dex_name)
        dex = DexFile(raw, dex_name)
        if len(self._dex_cache) >= 4:
            self._dex_cache.pop(next(iter(self._dex_cache)))
        self._dex_cache[dex_idx] = dex
        return dex

    # -- method code and static analysis ------------------------------------

    def method(self, class_name: str, method_name: str, signature: Optional[str] = None) -> dict[str, Any]:
        """Resolve one method (and its owning DexFile) by class, name and signature."""
        if not method_name:
            raise DexError("method name is required")
        idx = self._require()
        match = self._class_tuple(class_name)
        if match is None:
            raise NotFound(f"class not found in DEX index: {class_name}")
        detail = self.inspect(class_name)
        candidates = [item for item in detail["methods"] if item["name"] == method_name]
        if signature:
            wanted = signature.strip()
            candidates = [
                item for item in candidates
                if item["signature"] == wanted
                or item["signature"] == wanted.replace(" ", "")
                or f"{class_name}.{item['signature']}" == wanted
            ]
        if not candidates:
            available = ", ".join(item["signature"] for item in detail["methods"] if item["name"] == method_name) or "none"
            raise NotFound(f"method not found: {class_name}.{method_name}" + (f" ({available})" if available else ""))
        if len(candidates) > 1:
            available = " | ".join(item["signature"] for item in candidates)
            raise DexError(f"method is ambiguous; pass signature: {available}")
        method = dict(candidates[0])
        method["declaring_class"] = class_name
        method.setdefault("parameters", [])
        dex = self._dex_for(match[1], idx)
        return {"method": method, "dex": dex, "dex_index": match[1], "class_detail": detail}

    def analyze_calls(
        self,
        class_name: str,
        method_name: str,
        signature: Optional[str] = None,
        callee: Optional[str] = None,
    ) -> dict[str, Any]:
        resolved = self.method(class_name, method_name, signature)
        method = resolved["method"]
        dex = resolved["dex"]
        if not method.get("code_off"):
            raise DexError(f"method has no code: {class_name}.{method['signature']} (native or abstract)")
        result = dexcode.analyze_calls(dex, method)
        sites = result["call_sites"]
        if callee:
            needle = callee.lower()
            sites = [site for site in sites if site.get("callee") and needle in site["callee"]["full"].lower()]
        return {
            "method": result["method"],
            "call_sites": sites,
            "total": len(sites),
            "callee_filter": callee or None,
        }

    def trace(
        self,
        class_name: str,
        method_name: str,
        signature: Optional[str] = None,
        depth: int = 2,
        max_nodes: int = 60,
        callee_filter: Optional[str] = None,
    ) -> dict[str, Any]:
        """Follow call-sites through methods present in this index.

        Every edge states its confidence: bytes in the DEX resolve the callee,
        but virtual/interface dispatch may land on an override, reflection is
        invisible to static analysis, native methods have no Dalvik code, and
        callbacks/workers are not followed.
        """
        depth = max(0, min(5, int(depth)))
        max_nodes = max(1, min(400, int(max_nodes)))
        idx = self._require()
        known_classes = {item[0] for item in idx["classes"]}
        class_cache: dict[str, Optional[dict]] = {}

        def load_class(name: str) -> Optional[dict]:
            if name not in class_cache:
                if name not in known_classes:
                    class_cache[name] = None
                else:
                    try:
                        class_cache[name] = self.inspect(name)
                    except Exception:
                        class_cache[name] = None
            return class_cache[name]

        root = self.method(class_name, method_name, signature)
        method_index = self._method_index(idx)
        root_method = root["method"]
        nodes: list[dict[str, Any]] = []
        node_index: dict[tuple, int] = {}
        queue: list[tuple[int, int]] = []

        def add_node(resolved: dict, level: int, boundary: Optional[str]) -> int:
            method = resolved["method"]
            key = (method.get("declaring_class"), method["name"], method["signature"])
            if key in node_index:
                return node_index[key]
            node_id = len(nodes)
            node_index[key] = node_id
            node = {
                "id": node_id,
                "class": method.get("declaring_class"),
                "name": method["name"],
                "signature": method["signature"],
                "access": method.get("access"),
                "dex": resolved["dex"].name,
                "depth": level,
                "boundary": boundary,
                "edges": [],
            }
            nodes.append(node)
            if not boundary and method.get("code_off") and level < depth:
                queue.append((node_id, level))
            return node_id

        add_node(root, 0, None)
        expanded = 0
        while queue and len(nodes) < max_nodes:
            node_id, level = queue.pop(0)
            node = nodes[node_id]
            resolved = self.method(node["class"], node["name"], node["signature"])
            method = resolved["method"]
            if not method.get("code_off"):
                continue
            expanded += 1
            analysis = dexcode.analyze_calls(resolved["dex"], method)
            for site in analysis["call_sites"]:
                callee = site.get("callee")
                edge: dict[str, Any] = {
                    "offset": site["offset"],
                    "invoke_kind": site["invoke_kind"],
                    "callee": callee["full"] if callee else None,
                    "try_covered": site["try"]["covered"],
                    "dynamic_dispatch": site["invoke_kind"] in ("virtual", "interface", "polymorphic"),
                    "to": None,
                    "boundary": None,
                }
                if callee is None:
                    edge["boundary"] = "unresolved-method-index"
                    node["edges"].append(edge)
                    continue
                if callee_filter and callee_filter.lower() not in callee["full"].lower():
                    continue
                target_record = method_index.get((callee["class"], callee["name"], callee["signature"]))
                if target_record is None:
                    edge["boundary"] = "not-in-index (framework, library or inherited declaration)"
                    node["edges"].append(edge)
                    continue
                target_method, target_dex_idx = target_record
                target_boundary = None
                if "abstract" in target_method.get("access", []) or "native" in target_method.get("access", []):
                    target_boundary = "native-or-abstract:" + ",".join(x for x in target_method["access"] if x in ("native", "abstract"))
                elif not target_method.get("code_off"):
                    target_boundary = "no-code"
                elif level + 1 > depth:
                    target_boundary = "max-depth"
                elif len(nodes) >= max_nodes:
                    target_boundary = "max-nodes"
                if target_boundary:
                    edge["boundary"] = target_boundary
                    node["edges"].append(edge)
                    continue
                try:
                    target_tuple = self._class_tuple(callee["class"])
                    assert target_tuple is not None
                    target_dex = self._dex_for(target_tuple[1], idx)
                    child = {
                        "method": {**target_method, "declaring_class": callee["class"]},
                        "dex": target_dex,
                        "dex_index": target_dex_idx,
                        "class_detail": load_class(callee["class"]),
                    }
                except Exception as exc:
                    edge["boundary"] = f"unresolved: {exc}"
                    node["edges"].append(edge)
                    continue
                child_id = add_node(child, level + 1, None)
                edge["to"] = child_id
                node["edges"].append(edge)
        return {
            "root": 0,
            "depth": depth,
            "max_nodes": max_nodes,
            "nodes": nodes,
            "node_count": len(nodes),
            "expanded": expanded,
            "truncated": bool(queue) or len(nodes) >= max_nodes,
            "boundaries": [
                "virtual/interface/polymorphic calls are resolved to the DEX target and may dispatch to an override",
                "reflection, JNI and invoke-custom targets cannot be resolved statically",
                "callbacks, threads, handlers and worker queues are not followed",
                "inherited methods outside the indexed classes are reported as not-in-index",
            ],
        }

    def _method_index(self, idx: dict) -> dict[tuple[str, str, str], tuple[dict, int]]:
        """Index all declared signatures once so cross-class traces stay tractable."""
        cached = getattr(self, "_method_lookup_cache", None)
        if cached and cached[0] is idx:
            return cached[1]
        lookup: dict[tuple[str, str, str], tuple[dict, int]] = {}
        by_dex: dict[int, list[list]] = {}
        for item in idx["classes"]:
            by_dex.setdefault(item[1], []).append(item)
        for dex_idx, class_items in by_dex.items():
            dex = self._dex_for(dex_idx, idx)
            class_defs = list(dex.iter_class_defs())
            for class_item in class_items:
                if class_item[2] >= len(class_defs):
                    continue
                detail = dex.class_detail_from_def(class_defs[class_item[2]])
                class_name = detail["name"]
                for method in detail["methods"]:
                    lookup[(class_name, method["name"], method["signature"])] = (method, dex_idx)
        self._method_lookup_cache = (idx, lookup)
        return lookup

    def sinks(
        self,
        patterns: Optional[list[dict[str, Any]]] = None,
        class_prefix: Optional[str] = None,
        max_results: int = 100,
        max_methods: int = 20000,
        include_allocations: bool = True,
    ) -> dict[str, Any]:
        """Scan methods for sink call-sites / length-based allocations.

        Results are candidates only. Reachability is not computed and the
        absence of a local try-range is not treated as evidence of a crash.
        """
        idx = self._require()
        active_patterns = patterns or DEFAULT_SINK_PATTERNS
        class_prefix = (class_prefix or "").strip() or None
        max_results = max(1, min(1000, int(max_results)))
        max_methods = max(1, min(200000, int(max_methods)))
        by_dex: dict[int, list[list]] = {}
        for item in idx["classes"]:
            if class_prefix and not item[0].startswith(class_prefix):
                continue
            by_dex.setdefault(item[1], []).append(item)
        records: list[dict[str, Any]] = []
        methods_scanned = 0
        classes_scanned = 0
        truncated = False
        for dex_idx in sorted(by_dex):
            if truncated:
                break
            dex = self._dex_for(dex_idx, idx)
            class_defs = list(dex.iter_class_defs())
            for item in by_dex[dex_idx]:
                if truncated:
                    break
                if len(records) >= max_results or methods_scanned >= max_methods:
                    truncated = True
                    break
                classes_scanned += 1
                def_index = item[2]
                if def_index >= len(class_defs):
                    continue
                try:
                    detail = dex.class_detail_from_def(class_defs[def_index])
                except Exception:
                    continue
                for method in detail["methods"]:
                    if not method.get("code_off"):
                        continue
                    if methods_scanned >= max_methods or len(records) >= max_results:
                        truncated = True
                        break
                    methods_scanned += 1
                    method_meta = dict(method)
                    method_meta["declaring_class"] = detail["name"]
                    try:
                        found = dexcode.analyze_sinks(dex, method_meta, active_patterns, include_allocations=include_allocations)
                    except Exception:
                        continue
                    records.extend(found)
                    if len(records) > max_results:
                        records = records[:max_results]
                        truncated = True
                        break
        return {
            "records": records,
            "count": len(records),
            "truncated": truncated,
            "class_prefix": class_prefix,
            "patterns": active_patterns,
            "include_allocations": include_allocations,
            "classes_scanned": classes_scanned,
            "methods_scanned": methods_scanned,
            "assessment": "candidate-only",
            "reachability": "not-computed",
            "upper_catch": "not-traced",
            "notes": [
                "Candidates only: no input-to-sink reachability was computed and no runtime reproduction was performed.",
                "A missing local try-range does not prove an uncaught exception; callers, callbacks and worker queues were not traced.",
                "Argument register sources come from a linear last-definition scan without branch simulation.",
            ],
        }

    # -- stable export -----------------------------------------------------

    def export_jsonl(
        self,
        handle,
        class_prefix: Optional[str] = None,
        with_instructions: bool = False,
        limit: Optional[int] = None,
    ) -> dict[str, Any]:
        """Write a stable JSONL index of classes, methods and (optionally) instructions."""
        idx = self._require()
        prefix = (class_prefix or "").strip() or None

        def emit(record: dict[str, Any]) -> None:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")

        emit({"record": "header", "schema": 1, "tool": "TDX-IRISW", "provenance": self.provenance()})
        by_dex: dict[int, list[list]] = {}
        for item in idx["classes"]:
            if prefix and not item[0].startswith(prefix):
                continue
            by_dex.setdefault(item[1], []).append(item)
        classes_written = 0
        methods_written = 0
        instructions_written = 0
        truncated = False
        for dex_idx in sorted(by_dex):
            if truncated:
                break
            dex = self._dex_for(dex_idx, idx)
            class_defs = list(dex.iter_class_defs())
            for item in by_dex[dex_idx]:
                if limit is not None and classes_written >= limit:
                    truncated = True
                    break
                def_index = item[2]
                if def_index >= len(class_defs):
                    continue
                try:
                    detail = dex.class_detail_from_def(class_defs[def_index])
                except Exception:
                    continue
                classes_written += 1
                emit({
                    "record": "class",
                    "name": detail["name"],
                    "dex": detail["dex"],
                    "superclass": detail["superclass"],
                    "interfaces": detail["interfaces"],
                    "access": detail["access"],
                    "source_file": detail["source_file"],
                    "fields": [
                        {"name": f["name"], "type": f["type"], "static": f["static"], "access": f["access"]}
                        for f in detail["fields"]
                    ],
                })
                for method in detail["methods"]:
                    method_meta = dict(method)
                    method_meta["declaring_class"] = detail["name"]
                    record: dict[str, Any] = {
                        "record": "method",
                        "class": detail["name"],
                        "dex": detail["dex"],
                        "name": method["name"],
                        "signature": method["signature"],
                        "access": method["access"],
                        "code_off": method.get("code_off"),
                        "method_idx": method.get("method_idx"),
                    }
                    if method.get("code_off"):
                        try:
                            code = dexcode.parse_code_item(dex.data, method["code_off"])
                            record.update({"registers": code["registers_size"], "ins": code["ins_size"], "outs": code["outs_size"], "units": code["insns_size"], "tries": code["tries_size"]})
                            if with_instructions:
                                decoded = dexcode.decode_method_instructions(dex, method_meta)
                                record["instructions"] = decoded
                                instructions_written += len(decoded)
                        except Exception as exc:
                            record["code_error"] = str(exc)
                    emit(record)
                    methods_written += 1
        emit({"record": "footer", "classes": classes_written, "methods": methods_written, "truncated": truncated})
        return {
            "classes": classes_written,
            "methods": methods_written,
            "instructions": instructions_written if with_instructions else None,
            "truncated": truncated,
            "schema": 1,
        }
