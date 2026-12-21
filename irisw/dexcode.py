"""Dalvik bytecode decoding for call-site and try/catch analysis.

Pure Python, stdlib only. It parses ``code_item`` structures from a DEX and
decodes instruction formats, resolves method/field/string/type indices through
the owning :class:`irisw.dex.DexFile`, and recovers linear "last definition"
sources for registers. Linear recovery is a heuristic and is labelled as such
in every result: branches are not simulated.

Decoded results are plain dicts so the CLI, API and reports can emit them
directly as JSON.
"""

from __future__ import annotations

import struct
from typing import TYPE_CHECKING, Any, Iterator, Optional

if TYPE_CHECKING:  # pragma: no cover - import cycle only matters for type checkers
    from .dex import DexFile


class CodeError(ValueError):
    pass


# -- instruction table -------------------------------------------------------

_INVOKE = {
    0x6E: ("invoke-virtual", "35c", "virtual"),
    0x6F: ("invoke-super", "35c", "super"),
    0x70: ("invoke-direct", "35c", "direct"),
    0x71: ("invoke-static", "35c", "static"),
    0x72: ("invoke-interface", "35c", "interface"),
    0x74: ("invoke-virtual/range", "3rc", "virtual"),
    0x75: ("invoke-super/range", "3rc", "super"),
    0x76: ("invoke-direct/range", "3rc", "direct"),
    0x77: ("invoke-static/range", "3rc", "static"),
    0x78: ("invoke-interface/range", "3rc", "interface"),
    0xFA: ("invoke-polymorphic", "45cc", "polymorphic"),
    0xFB: ("invoke-polymorphic/range", "4rcc", "polymorphic"),
    0xFC: ("invoke-custom", "35c", "custom"),
    0xFD: ("invoke-custom/range", "3rc", "custom"),
}
INVOKE_OPCODES = set(_INVOKE)

_UNOP = [
    "neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double",
    "int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float",
    "long-to-double", "float-to-int", "float-to-long", "float-to-double",
    "double-to-int", "double-to-long", "double-to-float", "int-to-byte",
    "int-to-char", "int-to-short",
]
_BINOP = [
    "add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int",
    "xor-int", "shl-int", "shr-int", "ushr-int",
    "add-long", "sub-long", "mul-long", "div-long", "rem-long", "and-long",
    "or-long", "xor-long", "shl-long", "shr-long", "ushr-long",
    "add-float", "sub-float", "mul-float", "div-float", "rem-float",
    "add-double", "sub-double", "mul-double", "div-double", "rem-double",
]
_LIT16 = ["add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16", "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16"]
_LIT8 = ["add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8", "and-int/lit8", "or-int/lit8", "xor-int/lit8", "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8"]
_FIELD_NAMES = ["iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char", "iget-short"]
_FIELD_PUTS = ["iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short"]
_SGETS = ["sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short"]
_SPUTS = ["sput", "sput-wide", "sput-object", "sput-boolean", "sput-byte", "sput-char", "sput-short"]


def _build_table() -> dict[int, tuple[str, str]]:
    table: dict[int, tuple[str, str]] = {
        0x00: ("nop", "10x"), 0x01: ("move", "12x"), 0x02: ("move/from16", "22x"),
        0x03: ("move/16", "32x"), 0x04: ("move-wide", "12x"), 0x05: ("move-wide/from16", "22x"),
        0x06: ("move-wide/16", "32x"), 0x07: ("move-object", "12x"), 0x08: ("move-object/from16", "22x"),
        0x09: ("move-object/16", "32x"), 0x0A: ("move-result", "11x"), 0x0B: ("move-result-wide", "11x"),
        0x0C: ("move-result-object", "11x"), 0x0D: ("move-exception", "11x"), 0x0E: ("return-void", "10x"),
        0x0F: ("return", "11x"), 0x10: ("return-wide", "11x"), 0x11: ("return-object", "11x"),
        0x12: ("const/4", "11n"), 0x13: ("const/16", "21s"), 0x14: ("const", "31i"),
        0x15: ("const/high16", "21h"), 0x16: ("const-wide/16", "21s"), 0x17: ("const-wide/32", "31i"),
        0x18: ("const-wide", "51l"), 0x19: ("const-wide/high16", "21h"), 0x1A: ("const-string", "21c"),
        0x1B: ("const-string/jumbo", "31c"), 0x1C: ("const-class", "21c"), 0x1D: ("monitor-enter", "11x"),
        0x1E: ("monitor-exit", "11x"), 0x1F: ("check-cast", "21c"), 0x20: ("instance-of", "22c"),
        0x21: ("array-length", "12x"), 0x22: ("new-instance", "21c"), 0x23: ("new-array", "22c"),
        0x24: ("filled-new-array", "35c"), 0x25: ("filled-new-array/range", "3rc"), 0x26: ("fill-array-data", "31t"),
        0x27: ("throw", "11x"), 0x28: ("goto", "10t"), 0x29: ("goto/16", "20t"), 0x2A: ("goto/32", "30t"),
        0x2B: ("packed-switch", "31t"), 0x2C: ("sparse-switch", "31t"),
    }
    cmp_names = ["cmpl-float", "cmpg-float", "cmpl-double", "cmpg-double", "cmp-long"]
    for i, name in enumerate(cmp_names):
        table[0x2D + i] = (name, "23x")
    if_names = ["if-eq", "if-ne", "if-lt", "if-ge", "if-gt", "if-le"]
    for i, name in enumerate(if_names):
        table[0x32 + i] = (name, "22t")
        table[0x38 + i] = (name + "z", "21t")
    for i, name in enumerate(["aget", "aget-wide", "aget-object", "aget-boolean", "aget-byte", "aget-char", "aget-short"]):
        table[0x44 + i] = (name, "23x")
    for i, name in enumerate(["aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte", "aput-char", "aput-short"]):
        table[0x4B + i] = (name, "23x")
    for i, name in enumerate(_FIELD_NAMES):
        table[0x52 + i] = (name, "22c")
    for i, name in enumerate(_FIELD_PUTS):
        table[0x59 + i] = (name, "22c")
    for i, name in enumerate(_SGETS):
        table[0x60 + i] = (name, "21c")
    for i, name in enumerate(_SPUTS):
        table[0x67 + i] = (name, "21c")
    for opcode, (name, fmt, _kind) in _INVOKE.items():
        table[opcode] = (name, fmt)
    for i, name in enumerate(_UNOP):
        table[0x7B + i] = (name, "12x")
    for i, name in enumerate(_BINOP):
        table[0x90 + i] = (name, "23x")
        table[0xB0 + i] = (name + "/2addr", "12x")
    for i, name in enumerate(_LIT16):
        table[0xD0 + i] = (name, "22s")
    for i, name in enumerate(_LIT8):
        table[0xD8 + i] = (name, "22b")
    table[0xFE] = ("const-method-handle", "21c")
    table[0xFF] = ("const-method-type", "21c")
    return table


OPCODES = _build_table()
FORMAT_UNITS = {
    "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1,
    "20t": 2, "22x": 2, "21t": 2, "21s": 2, "21h": 2, "21c": 2, "23x": 2,
    "22b": 2, "22t": 2, "22s": 2, "22c": 2,
    "30t": 3, "32x": 3, "31i": 3, "31t": 3, "31c": 3, "35c": 3, "3rc": 3,
    "45cc": 4, "4rcc": 4, "51l": 5,
}
INSTRUCTION_SIZE_UNITS = dict(FORMAT_UNITS)


def _s8(value: int) -> int:
    return value - 0x100 if value & 0x80 else value


def _s16(value: int) -> int:
    return value - 0x10000 if value & 0x8000 else value


def _s32(value: int) -> int:
    return value - 0x100000000 if value & 0x80000000 else value


def _s64(value: int) -> int:
    return value - 0x10000000000000000 if value & 0x8000000000000000 else value


def _args_for(format_name: str, units: list[int]) -> dict[str, Any]:
    first = units[0]
    if format_name == "10x":
        return {}
    if format_name == "12x":
        return {"a": (first >> 8) & 0xF, "b": (first >> 12) & 0xF}
    if format_name == "11n":
        lit = (first >> 12) & 0xF
        return {"a": (first >> 8) & 0xF, "lit": lit - 16 if lit & 0x8 else lit}
    if format_name == "11x":
        return {"a": (first >> 8) & 0xFF}
    if format_name == "10t":
        return {"target": _s8((first >> 8) & 0xFF)}
    if format_name == "20t":
        return {"target": _s16(units[1])}
    if format_name == "22x":
        return {"a": (first >> 8) & 0xFF, "b": units[1]}
    if format_name == "21t":
        return {"a": (first >> 8) & 0xFF, "target": _s16(units[1])}
    if format_name == "21s":
        return {"a": (first >> 8) & 0xFF, "lit": _s16(units[1])}
    if format_name == "21h":
        value = _s16(units[1])
        shift = 48 if (first & 0xFF) == 0x19 else 16
        return {"a": (first >> 8) & 0xFF, "lit": value << shift}
    if format_name == "21c":
        return {"a": (first >> 8) & 0xFF, "idx": units[1]}
    if format_name == "23x":
        return {"a": (first >> 8) & 0xFF, "b": units[1] & 0xFF, "c": (units[1] >> 8) & 0xFF}
    if format_name == "22b":
        return {"a": (first >> 8) & 0xFF, "b": units[1] & 0xFF, "lit": _s8((units[1] >> 8) & 0xFF)}
    if format_name == "22t":
        return {"a": (first >> 8) & 0xF, "b": (first >> 12) & 0xF, "target": _s16(units[1])}
    if format_name == "22s":
        return {"a": (first >> 8) & 0xF, "b": (first >> 12) & 0xF, "lit": _s16(units[1])}
    if format_name == "22c":
        return {"a": (first >> 8) & 0xF, "b": (first >> 12) & 0xF, "idx": units[1]}
    if format_name == "32x":
        return {"a": units[1], "b": units[2]}
    if format_name == "30t":
        return {"target": _s32(units[1] | (units[2] << 16))}
    if format_name == "31i":
        return {"a": (first >> 8) & 0xFF, "lit": _s32(units[1] | (units[2] << 16))}
    if format_name == "31t":
        return {"a": (first >> 8) & 0xFF, "target": _s32(units[1] | (units[2] << 16))}
    if format_name == "31c":
        return {"a": (first >> 8) & 0xFF, "idx": units[1] | (units[2] << 16)}
    if format_name in ("35c", "45cc"):
        count = (first >> 12) & 0xF
        g = (first >> 8) & 0xF
        third = units[2]
        pool = [third & 0xF, (third >> 4) & 0xF, (third >> 8) & 0xF, (third >> 12) & 0xF, g]
        out = {"idx": units[1], "regs": pool[:count]}
        if format_name == "45cc":
            out["proto_idx"] = units[3]
        return out
    if format_name in ("3rc", "4rcc"):
        count = (first >> 8) & 0xFF
        start = units[2]
        out = {"idx": units[1], "regs": list(range(start, start + count))}
        if format_name == "4rcc":
            out["proto_idx"] = units[3]
        return out
    if format_name == "51l":
        low = units[1] | (units[2] << 16)
        high = units[3] | (units[4] << 16)
        return {"a": (first >> 8) & 0xFF, "lit": _s64(low | (high << 32))}
    return {}


def decode_instructions(insns: bytes, insns_size: int) -> Iterator[dict[str, Any]]:
    """Yield decoded instructions for ``insns_size`` 16-bit code units."""
    units = list(struct.unpack_from(f"<{insns_size}H", insns, 0)) if insns_size else []
    offset = 0
    while offset < insns_size:
        first = units[offset]
        opcode = first & 0xFF
        if opcode == 0x00 and first != 0:
            # pseudo-instruction payloads are data, not executed code
            ident = first >> 8
            if ident == 0x01:
                width = (units[offset + 1] * 2) + 4
            elif ident == 0x02:
                width = (units[offset + 1] * 4) + 2
            elif ident == 0x03:
                width = (units[offset + 1] * 2) + 4
            else:
                width = 1
            yield {"offset": offset, "opcode": 0, "mnemonic": "nop", "format": "10x", "units": width, "payload": True}
            offset += max(1, width)
            continue
        info = OPCODES.get(opcode)
        if info is None:
            yield {"offset": offset, "opcode": opcode, "mnemonic": f"unused_{opcode:02x}", "format": "10x", "units": 1}
            offset += 1
            continue
        mnemonic, fmt = info
        width = FORMAT_UNITS[fmt]
        chunk = units[offset : offset + width]
        while len(chunk) < width:
            chunk.append(0)
        entry = {"offset": offset, "opcode": opcode, "mnemonic": mnemonic, "format": fmt, "units": width}
        entry.update(_args_for(fmt, chunk))
        yield entry
        offset += width


# -- code item and try/catch -------------------------------------------------


def _read_uleb(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise CodeError("truncated uleb128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if byte < 0x80:
            return result, pos
        shift += 7
    raise CodeError("invalid uleb128")


def _read_sleb(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise CodeError("truncated sleb128")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            if byte & 0x40:
                result -= 1 << shift
            return result, pos
    raise CodeError("invalid sleb128")


def parse_code_item(dex_data: bytes, code_off: int) -> dict[str, Any]:
    if code_off <= 0 or code_off + 16 > len(dex_data):
        raise CodeError("invalid code_item offset")
    registers_size, ins_size, outs_size, tries_size = struct.unpack_from("<4H", dex_data, code_off)
    insns_size = struct.unpack_from("<I", dex_data, code_off + 12)[0]
    insns_off = code_off + 16
    if insns_off + insns_size * 2 > len(dex_data):
        raise CodeError("code_item instructions exceed DEX size")
    insns = dex_data[insns_off : insns_off + insns_size * 2]
    tries: list[dict[str, Any]] = []
    tries_off = insns_off + insns_size * 2
    if tries_size:
        if insns_size % 2:
            tries_off += 2
        handlers_base = tries_off + tries_size * 8
        for i in range(tries_size):
            start_addr, insn_count, handler_off = struct.unpack_from("<IHH", dex_data, tries_off + i * 8)
            pos = handlers_base + handler_off
            size, pos = _read_sleb(dex_data, pos)
            catch_all = None
            if size <= 0:
                catch_all, pos = _read_uleb(dex_data, pos)
                count = -size
            else:
                count = size
            handlers = []
            for _ in range(count):
                type_idx, pos = _read_uleb(dex_data, pos)
                addr, pos = _read_uleb(dex_data, pos)
                handlers.append({"type_idx": type_idx, "addr": addr})
            if catch_all is not None:
                handlers.append({"type_idx": None, "addr": catch_all})
            tries.append(
                {
                    "start_addr": start_addr,
                    "insn_count": insn_count,
                    "end_addr": start_addr + insn_count,
                    "handlers": handlers,
                }
            )
    return {
        "registers_size": registers_size,
        "ins_size": ins_size,
        "outs_size": outs_size,
        "tries_size": tries_size,
        "insns_size": insns_size,
        "insns": insns,
        "tries": tries,
    }


def try_coverage(code: dict[str, Any], offset: int) -> dict[str, Any]:
    for item in code.get("tries", []):
        if item["start_addr"] <= offset < item["end_addr"]:
            return {
                "covered": True,
                "local_catch": True,
                "range": {"start": item["start_addr"], "end": item["end_addr"], "units": item["insn_count"]},
                "handlers": item["handlers"],
            }
    return {"covered": False, "local_catch": False, "range": None, "handlers": []}


# -- resolution helpers ------------------------------------------------------


def _resolve_type(dex: "DexFile", idx: Optional[int]) -> Optional[str]:
    if idx is None:
        return None
    from .dex import descriptor_to_name

    desc = dex.type_descriptor(idx)
    return descriptor_to_name(desc) if desc else None


def _resolve_string(dex: DexFile, idx: Optional[int], limit: int = 120) -> Optional[str]:
    if idx is None or idx >= len(dex.strings):
        return None
    value = dex.strings[idx]
    if len(value) > limit:
        return value[:limit].rstrip() + "..."
    return value


def _resolve_method(dex: DexFile, idx: int) -> Optional[dict[str, Any]]:
    if idx is None or idx < 0 or idx >= dex.method_ids_size:
        return None
    info = dex.method(idx)
    proto = dex.proto(info["proto_idx"])
    signature = f"{info['name']}({','.join(proto['parameters'])}){proto['return_type']}"
    return {
        "class": info["class"],
        "name": info["name"],
        "signature": signature,
        "full": f"{info['class']}.{signature}",
        "parameters": proto["parameters"],
        "return_type": proto["return_type"],
    }


def _resolve_field(dex: DexFile, idx: int) -> Optional[dict[str, Any]]:
    if idx is None or idx < 0 or idx >= dex.field_ids_size:
        return None
    info = dex.field(idx)
    return {"class": info["class"], "name": info["name"], "type": info["type"], "full": f"{info['class']}.{info['name']}"}


# -- register tracking -------------------------------------------------------

_MOVE_PREFIXES = ("move",)
_MOVE_RESULT = ("move-result", "move-result-wide", "move-result-object")
# Opcodes whose first register operand is NOT written by the instruction.
_NO_DEST = {
    "nop", "return-void", "return", "return-wide", "return-object", "monitor-enter", "monitor-exit",
    "throw", "check-cast", "filled-new-array", "filled-new-array/range", "fill-array-data",
    "packed-switch", "sparse-switch", "goto", "goto/16", "goto/32",
}


def _is_wide(mnemonic: str) -> bool:
    base = mnemonic.split("/")[0]
    if base.endswith("-wide"):
        return True
    if base in ("move-wide", "move-result-wide"):
        return True
    return any(token in base for token in ("-long", "-double")) or base in ("const-wide",)


class _RegisterTracker:
    """Linear reaching-definition tracker (no branch simulation)."""

    def __init__(self, dex: DexFile, code: dict[str, Any], meta: dict[str, Any]):
        self.dex = dex
        self.code = code
        self.meta = meta
        self.defs: dict[int, dict[str, Any]] = {}
        self.parameters = self._parameter_map()

    def _parameter_map(self) -> dict[int, str]:
        registers_size = self.code["registers_size"]
        ins_size = self.code["ins_size"]
        first = registers_size - ins_size
        names: list[str] = []
        if not self.meta.get("static"):
            names.append("this")
        for index, param_type in enumerate(self.meta.get("parameters") or []):
            names.append(f"param{index}:{param_type}")
            if param_type in ("long", "double"):
                names.append(f"param{index}:{param_type}(high)")
        out: dict[int, str] = {}
        for offset, name in enumerate(names):
            if first + offset < registers_size:
                out[first + offset] = name
        return out

    def _describe(self, entry: dict[str, Any]) -> dict[str, Any]:
        mnemonic = entry["mnemonic"]
        detail: Any = None
        if mnemonic.startswith("const-string"):
            detail = _resolve_string(self.dex, entry.get("idx"))
        elif mnemonic == "const-class":
            detail = _resolve_type(self.dex, entry.get("idx"))
        elif mnemonic.startswith(("iget", "iput", "sget", "sput")):
            detail = _resolve_field(self.dex, entry.get("idx"))
        elif mnemonic == "new-instance":
            detail = _resolve_type(self.dex, entry.get("idx"))
        elif mnemonic in ("new-array", "filled-new-array", "filled-new-array/range"):
            detail = {"type": _resolve_type(self.dex, entry.get("idx")), "size_registers": entry.get("regs") or ([entry.get("b")] if entry.get("b") is not None else [])}
        elif entry["opcode"] in INVOKE_OPCODES:
            detail = _resolve_method(self.dex, entry.get("idx"))
        elif mnemonic == "check-cast":
            detail = _resolve_type(self.dex, entry.get("idx"))
        elif mnemonic in ("const/4", "const/16", "const", "const/high16", "const-wide/16", "const-wide/32", "const-wide", "const-wide/high16"):
            detail = entry.get("lit")
        return {"offset": entry["offset"], "mnemonic": mnemonic, "detail": detail}

    def _writes(self, entry: dict[str, Any]) -> list[int]:
        mnemonic = entry["mnemonic"]
        if mnemonic in _NO_DEST or mnemonic.startswith("iput") or mnemonic.startswith("sput") or mnemonic.startswith("aput"):
            return []
        if mnemonic.startswith(("packed-switch", "sparse-switch", "goto", "if-", "nop")):
            return []
        if entry["opcode"] in INVOKE_OPCODES:
            return []
        a = entry.get("a")
        if a is None:
            return []
        if mnemonic.startswith("move") and not mnemonic.startswith("move-exception"):
            regs = [a]
            if _is_wide(mnemonic):
                regs.append(a + 1)
            return regs
        if mnemonic in ("move-exception",):
            return [a]
        regs = [a]
        if _is_wide(mnemonic) and not entry["mnemonic"].endswith("to-int") and "-to-" not in mnemonic and "cmp" not in mnemonic:
            regs.append(a + 1)
        return regs

    def feed(self, entry: dict[str, Any]) -> None:
        mnemonic = entry["mnemonic"]
        if mnemonic.startswith("move-result"):
            # The value comes from the previous invoke result; recorded by caller via last_result.
            source = {"kind": "invoke-result", "previous_offset": self.meta.get("_last_invoke_offset")}
            for reg in self._writes(entry):
                self.defs[reg] = {"kind": "invoke-result", "offset": entry["offset"], "mnemonic": mnemonic, "detail": source, "origin": None}
            self.meta["_last_invoke_offset"] = None
            return
        if mnemonic in ("move", "move/from16", "move/16", "move-wide", "move-wide/from16", "move-wide/16", "move-object", "move-object/from16", "move-object/16"):
            src = entry.get("b")
            origin = self.defs.get(src)
            def_record = {**self._describe(entry), "from_register": src, "origin": origin}
            for reg in self._writes(entry):
                self.defs[reg] = def_record
            return
        description = self._describe(entry)
        for reg in self._writes(entry):
            self.defs[reg] = description
        if entry["opcode"] in INVOKE_OPCODES:
            self.meta["_last_invoke_offset"] = entry["offset"]
        elif mnemonic in ("filled-new-array", "filled-new-array/range"):
            self.meta["_last_invoke_offset"] = None

    def resolve(self, register: int) -> dict[str, Any]:
        record = self.defs.get(register)
        if record is None:
            parameter = self.parameters.get(register)
            if parameter is not None:
                return {"register": f"v{register}", "kind": "parameter", "value": parameter}
            return {"register": f"v{register}", "kind": "unknown", "note": "no definition found before call-site in linear scan"}
        chain = []
        current = record
        seen = 0
        while current is not None and seen < 6:
            chain.append({"offset": current.get("offset"), "mnemonic": current.get("mnemonic")})
            current = current.get("origin")
            seen += 1
        kind = "move-chain" if len(chain) > 1 else ("move" if record.get("from_register") is not None else "definition")
        origin = record
        while origin.get("from_register") is not None and origin.get("origin") is not None:
            origin = origin["origin"]
        return {
            "register": f"v{register}",
            "kind": kind,
            "offset": origin.get("offset"),
            "mnemonic": origin.get("mnemonic"),
            "detail": origin.get("detail"),
            "chain": chain,
        }


# -- public analysis ---------------------------------------------------------


def _prepare(dex: DexFile, method: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    code = parse_code_item(dex.data, method["code_off"])
    instructions = list(decode_instructions(code["insns"], code["insns_size"]))
    return code, instructions


def _handler_out(dex: DexFile, handler: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": _resolve_type(dex, handler.get("type_idx")) if handler.get("type_idx") is not None else "all",
        "addr": handler["addr"],
    }


def analyze_calls(dex: DexFile, method: dict[str, Any], resolve_handlers: bool = True) -> dict[str, Any]:
    """Return every invoke call-site in a method with local try/catch context."""
    code, instructions = _prepare(dex, method)
    meta = {"static": method.get("static", False), "parameters": method.get("parameters") or [], "class": method.get("declaring_class")}
    tracker = _RegisterTracker(dex, code, meta)
    call_sites: list[dict[str, Any]] = []
    for entry in instructions:
        if entry["opcode"] in INVOKE_OPCODES:
            callee = _resolve_method(dex, entry.get("idx"))
            coverage = try_coverage(code, entry["offset"])
            invoke_kind = _INVOKE[entry["opcode"]][2]
            try:
                args = []
                for index, reg in enumerate(entry.get("regs") or []):
                    args.append({"index": index, **tracker.resolve(reg)})
            except Exception:
                args = []
            boundary = None
            if callee is None:
                boundary = "unresolved-method-index"
            elif invoke_kind in ("virtual", "interface", "polymorphic"):
                boundary = f"dynamic-dispatch:{invoke_kind}"
            elif invoke_kind == "custom":
                boundary = "invoke-custom:runtime-resolved"
            call_sites.append(
                {
                    "offset": entry["offset"],
                    "byte_offset": entry["offset"] * 2,
                    "opcode": f"0x{entry['opcode']:02x}",
                    "invoke_kind": invoke_kind,
                    "callee": callee,
                    "registers": [f"v{r}" for r in (entry.get("regs") or [])],
                    "arguments": args,
                    "try": {
                        "covered": coverage["covered"],
                        "local_catch": coverage["local_catch"],
                        "range": coverage["range"],
                        "handlers": [_handler_out(dex, h) for h in coverage["handlers"]] if resolve_handlers else coverage["handlers"],
                    },
                    "boundary": boundary,
                }
            )
        tracker.feed(entry)
    return {"method": _method_out(dex, method, code), "call_sites": call_sites}


def _method_out(dex: DexFile, method: dict[str, Any], code: dict[str, Any]) -> dict[str, Any]:
    return {
        "class": method.get("declaring_class"),
        "name": method.get("name"),
        "signature": method.get("signature"),
        "dex": dex.name,
        "access": method.get("access"),
        "code_off": method["code_off"],
        "registers_size": code["registers_size"],
        "ins_size": code["ins_size"],
        "insns_size": code["insns_size"],
        "try_count": code["tries_size"],
    }


def analyze_sinks(
    dex: DexFile,
    method: dict[str, Any],
    patterns: list[dict[str, Any]],
    include_allocations: bool = True,
) -> list[dict[str, Any]]:
    """Find candidate sink call-sites / new-array allocations in a method.

    The result never claims reachability or a crash; it only reports the local
    instruction, recovered linear register sources and local try-range.
    """
    code, instructions = _prepare(dex, method)
    meta = {"static": method.get("static", False), "parameters": method.get("parameters") or [], "class": method.get("declaring_class")}
    tracker = _RegisterTracker(dex, code, meta)
    found: list[dict[str, Any]] = []
    for entry in instructions:
        mnemonic = entry["mnemonic"]
        sink_kind = None
        callee = None
        type_name = None
        matched = None
        if entry["opcode"] in INVOKE_OPCODES:
            callee = _resolve_method(dex, entry.get("idx"))
            if callee is not None:
                for pattern in patterns:
                    if pattern.get("class") and pattern["class"].lower() not in callee["class"].lower():
                        continue
                    if pattern.get("method") and pattern["method"] != callee["name"]:
                        continue
                    if pattern.get("contains") and pattern["contains"].lower() not in callee["full"].lower():
                        continue
                    sink_kind = "invoke"
                    matched = pattern["id"]
                    break
        elif include_allocations and mnemonic in ("new-array",):
            type_name = _resolve_type(dex, entry.get("idx"))
            sink_kind = "allocation"
            matched = "allocation.new-array"
        if sink_kind:
            coverage = try_coverage(code, entry["offset"])
            if sink_kind == "invoke":
                arg_regs = list(entry.get("regs") or [])
            else:
                arg_regs = [entry.get("b")] if entry.get("b") is not None else []
            arguments = [{"index": i, **tracker.resolve(reg)} for i, reg in enumerate(arg_regs) if reg is not None]
            found.append(
                {
                    "sink": {
                        "kind": sink_kind,
                        "pattern": matched,
                        "offset": entry["offset"],
                        "byte_offset": entry["offset"] * 2,
                        "instruction": mnemonic,
                        "callee": callee,
                        "allocated_type": type_name,
                    },
                    "caller": {"class": method.get("declaring_class"), "name": method.get("name"), "signature": method.get("signature"), "dex": dex.name},
                    "arguments": arguments,
                    "local_try": {
                        "covered": coverage["covered"],
                        "range": coverage["range"],
                        "handlers": [_handler_out(dex, h) for h in coverage["handlers"]],
                    },
                    "reachability": "not-computed",
                    "upper_catch": "not-traced",
                    "assessment": "candidate-only",
                    "register_recovery": "linear-scan",
                    "note": "Candidate, not a confirmed crash: reachability is not computed, a missing local try-range does not prove an uncaught exception, and callers/callbacks/workers were not traced.",
                }
            )
        tracker.feed(entry)
    return found


def decode_method_instructions(dex: DexFile, method: dict[str, Any]) -> list[dict[str, Any]]:
    """Compact instruction listing used by the stable index export."""
    code, instructions = _prepare(dex, method)
    out = []
    for entry in instructions:
        item: dict[str, Any] = {"offset": entry["offset"], "mnemonic": entry["mnemonic"]}
        if entry.get("idx") is not None and entry["opcode"] in INVOKE_OPCODES:
            callee = _resolve_method(dex, entry["idx"])
            item["callee"] = callee["full"] if callee else f"method@{entry['idx']}"
        out.append(item)
    return out
