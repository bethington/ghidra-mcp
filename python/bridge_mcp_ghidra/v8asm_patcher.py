#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Byte-level patching for V8 code-cache files (``.jsc``).

A ``.jsc`` file is a V8 ``SerializedCodeData`` blob: a small header followed
by serialized bytecode. This module parses the header, lets callers replace
bytes, and can recompute the header checksum so a patched file is accepted
again by an embedder.

Capabilities:

1. parse the header (magic, version hash, flags hash, payload length, checksum)
2. replace arbitrary bytes at a file offset
3. rewrite the header checksum (portable V8 checksum algorithm below)
4. rewrite the version hash so a cache can be tried against another V8 build
5. locate candidate ``BytecodeArray`` instruction regions heuristically

Usage::

    patcher = V8AsmPatcher("input.jsc")
    info = patcher.parse()
    patcher.patch_bytes(offset, new_bytes)
    patcher.rewrite_checksum()
    patcher.save("output.jsc")

This is a low-level utility. Patching a serialized cache is only safe on a
copy of the file you have the right to modify.
"""
import os
import struct
from typing import Any, Dict, List, Optional, Tuple


# Header layouts of V8 SerializedCodeData. The high 16 bits of the magic
# word are fixed (0xC0DE); the low 16 bits depend on the V8 version.
HEADER_LAYOUTS = {
    "legacy": {
        "size": 24,
        "fields": [
            ("magic", 0, 4),
            ("version_hash", 4, 4),
            ("source_hash", 8, 4),
            ("flags_hash", 12, 4),
            ("payload_length", 16, 4),
            ("checksum", 20, 4),
        ],
        "checksum_data_end": 20,  # checksum covers bytes [0, 20)
    },
    "with_ro_checksum": {
        "size": 28,
        "fields": [
            ("magic", 0, 4),
            ("version_hash", 4, 4),
            ("source_hash", 8, 4),
            ("flags_hash", 12, 4),
            ("ro_snapshot_checksum", 16, 4),
            ("payload_length", 20, 4),
            ("checksum", 24, 4),
        ],
        "checksum_data_end": 24,
    },
}


def v8_checksum(data: bytes) -> int:
    """V8 ``SerializedData::Checksum``: sum the little-endian uint32 words.

    A trailing partial word is zero-padded, matching V8's own loop, and the
    result is truncated to 32 bits.
    """
    total = 0
    if len(data) % 4 != 0:
        data = data + b"\x00" * (4 - len(data) % 4)
    for i in range(0, len(data), 4):
        val = struct.unpack_from("<I", data, i)[0]
        total = (total + val) & 0xFFFFFFFF
    return total


class V8AsmPatcher:
    """Parse, patch and re-checksum a ``.jsc`` file."""

    def __init__(self, filepath: str = None, data: bytes = None):
        self._filepath = filepath
        self._data = data
        self._header: Dict[str, Any] = {}
        self._layout_name: Optional[str] = None
        self._payload_offset = 0
        self._stats = {"patches": 0, "checksum_rewrites": 0}

    def load(self, filepath: str = None) -> dict:
        """Load a ``.jsc`` file from disk and parse its header."""
        fp = filepath or self._filepath
        if not fp or not os.path.exists(fp):
            return {"error": f"File not found: {fp}"}
        with open(fp, "rb") as f:
            self._data = bytearray(f.read())
        self._filepath = fp
        result = self._parse_header()
        self._stats["loaded"] = 1
        return result

    def load_bytes(self, data: bytes) -> dict:
        """Load a ``.jsc`` file from bytes and parse its header."""
        self._data = bytearray(data)
        return self._parse_header()

    def parse(self) -> dict:
        """Parse the header of the already loaded data."""
        return self._parse_header()

    def _parse_header(self) -> dict:
        """Detect the header layout and read its fields."""
        self._layout_name = None
        self._header = {}
        if not self._data or len(self._data) < 24:
            return {"error": "Data too short for .jsc header"}

        magic = struct.unpack_from("<I", bytes(self._data), 0)[0]
        if (magic >> 16) != 0xC0DE:
            return {"error": f"Invalid magic: 0x{magic:08X}, expected 0xC0DExxxx"}

        # A layout matches when the declared payload length accounts for the
        # rest of the file, optionally with zero padding between header and
        # payload.
        for name, layout in HEADER_LAYOUTS.items():
            if len(self._data) < layout["size"]:
                continue
            size = layout["size"]
            pl_off = next(
                offset for field_name, offset, _size in layout["fields"]
                if field_name == "payload_length"
            )
            payload_length = struct.unpack_from("<I", bytes(self._data), pl_off)[0]
            implied_size = len(self._data) - payload_length
            if implied_size == size:
                self._layout_name = name
                break
            if implied_size > size and implied_size % 4 == 0:
                padding = self._data[size:implied_size]
                if all(b == 0 for b in padding):
                    self._layout_name = name
                    break

        if not self._layout_name:
            return {"error": "Cannot determine header layout"}

        layout = HEADER_LAYOUTS[self._layout_name]
        self._header = {"layout": self._layout_name, "header_size": layout["size"]}
        for field_name, offset, _size in layout["fields"]:
            val = struct.unpack_from("<I", bytes(self._data), offset)[0]
            self._header[field_name] = val

        expected_total = layout["size"] + self._header.get("payload_length", 0)
        if expected_total != len(self._data):
            self._header["size_mismatch"] = f"expected {expected_total}, got {len(self._data)}"

        self._payload_offset = layout["size"]
        return dict(self._header)

    # -- patch operations --------------------------------------------------

    def patch_bytes(self, offset: int, new_bytes: bytes) -> dict:
        """Write new bytes at a file offset.

        Args:
            offset: file offset
            new_bytes: replacement bytes

        Returns:
            {"offset": ..., "size": ..., "old": hex, "new": hex} or {"error": ...}
        """
        if not self._data:
            return {"error": "No data loaded"}
        if offset < 0 or offset + len(new_bytes) > len(self._data):
            return {"error": f"Offset {offset} + {len(new_bytes)} exceeds file size {len(self._data)}"}

        old = bytes(self._data[offset:offset + len(new_bytes)])
        self._data[offset:offset + len(new_bytes)] = new_bytes
        self._stats["patches"] += 1
        return {
            "offset": offset,
            "size": len(new_bytes),
            "old": old.hex(),
            "new": new_bytes.hex(),
        }

    def patch_bytecode(self, func_index: int,
                       bytecode_offset: int,
                       new_bytes: bytes) -> dict:
        """Patch bytes inside the instruction region of a candidate ``BytecodeArray``.

        The array is located heuristically (see ``_find_bytecode_arrays``),
        not by decoding the snapshot. Confirm the offset with a disassembly
        before saving.

        Args:
            func_index: index of the candidate (0-based)
            bytecode_offset: offset within the instruction region
            new_bytes: replacement instruction bytes

        Returns:
            Same shape as ``patch_bytes``.
        """
        bytecode_candidates = self._find_bytecode_arrays()
        if func_index < 0 or func_index >= len(bytecode_candidates):
            return {"error": f"Function index {func_index} out of range (0-{len(bytecode_candidates)-1})"}

        ba_start, _ba_len = bytecode_candidates[func_index]
        target_offset = ba_start + bytecode_offset
        return self.patch_bytes(target_offset, new_bytes)

    def rewrite_checksum(self) -> dict:
        """Recompute the header checksum over the bytes it protects.

        Returns:
            {"old_checksum": hex, "new_checksum": hex, "valid": bool}
        """
        if not self._data or not self._layout_name:
            return {"error": "No data loaded or header not parsed"}

        layout = HEADER_LAYOUTS[self._layout_name]
        checksum_end = layout["checksum_data_end"]
        checksum_data = bytes(self._data[:checksum_end])

        old_checksum = self._header.get("checksum", 0)
        new_checksum = v8_checksum(checksum_data)

        cs_offset = next(
            offset for field_name, offset, _size in layout["fields"]
            if field_name == "checksum"
        )
        struct.pack_into("<I", self._data, cs_offset, new_checksum)
        self._header["checksum"] = new_checksum
        self._stats["checksum_rewrites"] += 1

        return {
            "old_checksum": f"0x{old_checksum:08X}",
            "new_checksum": f"0x{new_checksum:08X}",
            "valid": True,
        }

    def rewrite_version_hash(self, new_hash: int) -> dict:
        """Write a new ``version_hash`` (to try a cache against another V8 build).

        Args:
            new_hash: target V8 version hash

        Returns:
            {"old": hex, "new": hex}
        """
        if not self._data:
            return {"error": "No data loaded"}
        old_hash = self._header.get("version_hash", 0)
        struct.pack_into("<I", self._data, 4, new_hash)
        self._header["version_hash"] = new_hash
        return {
            "old": f"0x{old_hash:08X}",
            "new": f"0x{new_hash:08X}",
        }

    def rewrite_flags_hash(self, new_flags: int) -> dict:
        """Write a new ``flags_hash`` (same offset in both known layouts)."""
        if not self._data:
            return {"error": "No data loaded"}
        old = self._header.get("flags_hash", 0)
        struct.pack_into("<I", self._data, 12, new_flags)
        self._header["flags_hash"] = new_flags
        return {"old": f"0x{old:08X}", "new": f"0x{new_flags:08X}"}

    # -- helpers -----------------------------------------------------------

    def _find_bytecode_arrays(self) -> List[Tuple[int, int]]:
        """Heuristically locate candidate ``BytecodeArray`` instruction regions.

        Scans the payload for a plausible little-endian length word followed
        by bytes that look like V8 opcodes (all below 0x80 in the sample).

        Returns:
            A list of ``(instruction_start_offset, length)`` pairs.
        """
        if not self._data or not self._layout_name:
            return []
        layout = HEADER_LAYOUTS[self._layout_name]
        payload = bytes(self._data[layout["size"]:])

        candidates = []
        i = 0
        while i < len(payload) - 4:
            length = struct.unpack_from("<I", payload, i)[0]
            if 16 < length < 100000:
                if i + 4 + length <= len(payload):
                    sample = payload[i + 4:i + 8]
                    if all(b < 0x80 for b in sample):
                        absolute_offset = layout["size"] + i + 4  # skip the length word
                        candidates.append((absolute_offset, length))
                        i += length
                        continue
            i += 4

        return candidates

    def save(self, filepath: str = None) -> dict:
        """Write the current bytes to disk (defaults to the original path).

        Returns:
            {"saved": path, "size": bytes}
        """
        fp = filepath or self._filepath
        if not fp:
            return {"error": "No output path specified"}
        with open(fp, "wb") as f:
            f.write(bytes(self._data))
        return {"saved": fp, "size": len(self._data), "patches": self._stats["patches"]}

    def get_info(self) -> dict:
        """Return a summary of the loaded file: size, header, payload size, stats."""
        info = {
            "file": self._filepath,
            "size": len(self._data) if self._data else 0,
            "header": dict(self._header) if self._header else {},
            "stats": dict(self._stats),
        }
        if self._data:
            info["payload_size"] = len(self._data) - (
                self._header.get("header_size", 0) if self._header else 0
            )
        return info

    def get_bytes(self) -> bytes:
        """Return the current (possibly patched) bytes."""
        return bytes(self._data) if self._data else b""
