#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Static scanning of PE files: headers, sections, strings and encoded blobs.

Pure standard library. Nothing here runs the file or calls Ghidra; the tool
is meant to give a quick first look at a Windows executable before importing
it into a Ghidra project.

Capabilities:

1. parse the PE header (machine, PE32/PE32+, sections)
2. scan ``.rdata`` / ``.data`` / ``.text`` for strings, API paths, Go module
   paths, Rust crate identifiers and AI model names
3. flag base64 blobs that decode to readable text and high-entropy blocks
   that look XOR-encoded

Files larger than ``MAX_SCAN_BYTES`` are scanned only up to that limit;
``truncated`` is set in the result.
"""
import base64
import math
import os
import re
import struct
from collections import Counter, defaultdict
from typing import Any, Dict, List

#: Upper bound on how many bytes of a file are read and scanned.
MAX_SCAN_BYTES = 64 * 1024 * 1024
#: Per-section scan cap.
MAX_SECTION_BYTES = 32 * 1024 * 1024
#: Upper bound on how far XOR candidate detection looks.
MAX_XOR_SCAN_BYTES = 16 * 1024 * 1024
#: Cap on reported encoded blobs.
MAX_ENCODED_RESULTS = 20

_SCANNED_SECTIONS = (".rdata", ".data", ".text")
_MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0x01C0: "arm",
    0xAA64: "arm64",
    0x0200: "ia64",
}
_STRING_RE = re.compile(r"[\x20-\x7E]{4,}")
_API_RE = re.compile(r"/[a-zA-Z0-9_/.-]{3,80}")
_GO_MODULE_RE = re.compile(r"[a-z0-9]+\.[a-z0-9][a-z0-9/_.@-]{5,60}")
_RUST_CRATE_RE = re.compile(r"[a-zA-Z0-9_-]+-\d+\.\d+\.\d+")
_MODEL_RES = (
    re.compile(r"[gc]pt[-\s]?\d+\.?\d*", re.IGNORECASE),
    re.compile(r"gemini[-\s]?\d+\.?\d*", re.IGNORECASE),
    re.compile(r"claude[-\s]?\d+", re.IGNORECASE),
    re.compile(r"deepseek[-\s]?\w+", re.IGNORECASE),
)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


class PeScanError(ValueError):
    """Raised when a file cannot be scanned as a PE image."""


def parse_pe_header(data: bytes) -> Dict[str, Any]:
    """Parse the DOS/PE header and section table from ``data``."""
    info: Dict[str, Any] = {"format": "unknown", "machine": None, "sections": []}
    if len(data) < 0x40 or data[:2] != b"MZ":
        info["error"] = "Not a PE file (MZ header not found)"
        return info

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        info["error"] = "PE signature not found"
        return info

    machine = struct.unpack_from("<H", data, pe_offset + 4)[0]
    num_sections = struct.unpack_from("<H", data, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    info["machine"] = _MACHINE_NAMES.get(machine, f"0x{machine:04X}")

    optional_offset = pe_offset + 24
    magic = 0
    if optional_offset + 2 <= len(data):
        magic = struct.unpack_from("<H", data, optional_offset)[0]
    info["format"] = {0x10B: "PE32", 0x20B: "PE32+"}.get(
        magic, "PE32+" if machine == 0x8664 else "PE32"
    )

    section_table = optional_offset + optional_size
    for index in range(min(num_sections, 96)):
        offset = section_table + index * 40
        if offset + 40 > len(data):
            break
        raw_name = data[offset:offset + 8]
        name = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in raw_name).rstrip(".")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", data, offset + 8)
        info["sections"].append({
            "name": name,
            "vsize": vsize,
            "vaddr": hex(vaddr),
            "rsize": rsize,
            "raddr": hex(raddr),
            "size_kb": round(rsize / 1024, 1),
        })
    return info


def _scan_text(text: str) -> Dict[str, Any]:
    """Extract strings, API paths, module paths, crate ids and model names."""
    strings: Dict[str, int] = defaultdict(int)
    for match in _STRING_RE.finditer(text):
        value = match.group(0).strip()
        if 4 <= len(value) <= 200:
            strings[value] += 1

    apis = set(_API_RE.findall(text))
    go_modules = set(_GO_MODULE_RE.findall(text))
    rust_crates = set(_RUST_CRATE_RE.findall(text))
    models = set()
    for pattern in _MODEL_RES:
        for match in pattern.finditer(text):
            models.add(match.group(0).lower())

    return {
        "total_strings": len(strings),
        "strings": strings,
        "apis": apis,
        "go_modules": go_modules,
        "rust_crates": rust_crates,
        "models": models,
    }


def is_readable(data: bytes) -> bool:
    """True when at least 70% of the bytes are printable ASCII or whitespace."""
    if len(data) < 8:
        return False
    printable = sum(0x20 <= b <= 0x7E or b in (0x0A, 0x0D, 0x09) for b in data)
    return printable / len(data) > 0.7


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy of ``data`` in bits per byte."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        if probability > 0:
            entropy -= probability * math.log2(probability)
    return entropy


def detect_encoded_strings(data: bytes) -> List[Dict[str, Any]]:
    """Find base64 blobs that decode to text and high-entropy XOR candidates."""
    results: List[Dict[str, Any]] = []

    text = data.decode("latin-1", errors="replace")
    attempts = 0
    for match in _BASE64_RE.finditer(text):
        if attempts >= 50 or len(results) >= MAX_ENCODED_RESULTS:
            break
        encoded = match.group(0)
        if len(encoded) > 512:
            continue
        padded = encoded + "=" * (-len(encoded) % 4)
        try:
            decoded = base64.b64decode(padded, validate=False)
        except Exception:
            continue
        attempts += 1
        if is_readable(decoded):
            results.append({
                "type": "base64",
                "offset": match.start(),
                "encoded": encoded[:60],
                "decoded": decoded[:100].decode("latin-1", errors="replace"),
            })

    xor_found = 0
    for offset in range(0, min(len(data), MAX_XOR_SCAN_BYTES), 512):
        if xor_found >= 10:
            break
        block = data[offset:offset + 512]
        if len(block) < 64:
            continue
        entropy = shannon_entropy(block)
        printable_ratio = sum(0x20 <= b <= 0x7E for b in block) / len(block)
        if entropy > 6.0 and 0.4 < printable_ratio < 0.9:
            results.append({
                "type": "xor_candidate",
                "offset": offset,
                "entropy": round(entropy, 2),
                "printable_ratio": round(printable_ratio, 2),
                "sample": block[:48].hex(),
            })
            xor_found += 1

    return results[:MAX_ENCODED_RESULTS]


def scan_pe(path: str) -> Dict[str, Any]:
    """Scan a PE file and return headers, extracted features and encoded blobs.

    Raises:
        PeScanError: the file does not exist or is not a PE image.
    """
    if not path or not os.path.exists(path):
        raise PeScanError(f"File not found: {path}")
    size = os.path.getsize(path)
    with open(path, "rb") as handle:
        data = handle.read(MAX_SCAN_BYTES)
    truncated = size > len(data)

    pe = parse_pe_header(data)
    if pe.get("error"):
        raise PeScanError(pe["error"])

    strings: Dict[str, int] = defaultdict(int)
    apis: set = set()
    go_modules: set = set()
    rust_crates: set = set()
    models: set = set()

    for section in pe["sections"]:
        if not any(marker in section["name"] for marker in _SCANNED_SECTIONS):
            continue
        raddr = int(section["raddr"], 16)
        rsize = min(section["rsize"], MAX_SECTION_BYTES)
        if rsize <= 0 or raddr >= len(data):
            continue
        chunk = data[raddr:raddr + rsize].decode("latin-1", errors="replace")
        try:
            features = _scan_text(chunk)
        except Exception:
            continue
        for value, count in features["strings"].items():
            strings[value] += count
        apis |= features["apis"]
        go_modules |= features["go_modules"]
        rust_crates |= features["rust_crates"]
        models |= features["models"]

    return {
        "file": os.path.basename(path),
        "size_bytes": size,
        "size_mb": round(size / 1024 / 1024, 2),
        "truncated": truncated,
        "pe": pe,
        "total_strings": len(strings),
        "apis_found": len(apis),
        "models_found": len(models),
        "go_modules": len(go_modules),
        "rust_crates": len(rust_crates),
        "sample_strings": sorted(strings.keys(), key=lambda s: -len(s))[:50],
        "sample_apis": sorted(apis)[:30],
        "sample_models": sorted(models),
        "sample_go": sorted(go_modules)[:20],
        "sample_rust": sorted(rust_crates)[:20],
        "encrypted": detect_encoded_strings(data),
    }
