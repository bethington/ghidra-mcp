#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Static bridge tools for raw binary analysis.

Three tools:

1. ``scan_pe_file`` -- PE header, strings, API paths, module identifiers and
   encoded blobs from a file on disk (pure standard library)
2. ``binary_analyze_report`` -- filter and rank function/string/import JSON
   from Ghidra and build an LLM analysis prompt (pure standard library)
3. ``disasm_bytes`` -- disassemble a hex byte string with Capstone (optional
   dependency, imported on first use)

All three are read-only: they inspect data, never modify a program or file.
"""
import json
import os
from typing import Annotated, Any, Dict

from pydantic import Field

from . import dispatch, state
from .config import READ_ONLY_TOOL
from .server import mcp

_disassembler: Any = None


def get_disassembler():
    """Return the shared CapstoneDisassembler, constructing it on first use."""
    global _disassembler
    if _disassembler is None:
        from .capstone_disasm import CapstoneDisassembler
        _disassembler = CapstoneDisassembler()
    return _disassembler


def _load_json(value: str, label: str) -> Any:
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise dispatch.GhidraToolError(f"Invalid {label} JSON: {exc}") from exc


# -- PE scanner ------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def scan_pe_file(
    filepath: Annotated[str, Field(description="Absolute path to the PE file (.exe/.dll)")],
) -> str:
    """
    Scan a PE file: headers and sections, strings, API paths, Go/Rust identifiers and encoded blobs.

    Static only: the file is read, never run, and Ghidra is not invoked. Files
    larger than 64 MB are scanned only up to that limit (`truncated` is set).

    Args:
        filepath: Absolute path to the PE file
    """
    if not filepath or not os.path.exists(filepath):
        raise dispatch.GhidraToolError(f"File not found: {filepath}")

    def _scan() -> Dict[str, Any]:
        from .pe_scanner import PeScanError, scan_pe
        try:
            return scan_pe(filepath)
        except PeScanError as exc:
            raise dispatch.GhidraToolError(str(exc)) from exc

    result = await state.run_in_worker(_scan)
    return json.dumps(result, ensure_ascii=False)


# -- report builder --------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def binary_analyze_report(
    functions_json: Annotated[str, Field(
        description='JSON array of functions, each with "name" and optional "address"/"reference_count"'
    )],
    strings_json: Annotated[str, Field(description="Optional JSON array of strings or {value: ...} objects")] = "",
    imports_json: Annotated[str, Field(description="Optional JSON array of import entries")] = "",
) -> str:
    """
    Filter and rank functions, strings and imports exported from Ghidra, and build an LLM analysis prompt.

    Runtime/compiler-generated functions are counted separately, strings are
    filtered for noise, and user functions are ranked by reference count.

    Args:
        functions_json: JSON array of function objects
        strings_json: Optional JSON array of strings
        imports_json: Optional JSON array of imports
    """
    functions = _load_json(functions_json, "functions")
    strings = _load_json(strings_json, "strings") if strings_json else []
    imports = _load_json(imports_json, "imports") if imports_json else []

    if not isinstance(functions, list):
        raise dispatch.GhidraToolError("functions_json must be a JSON array")
    if strings and not isinstance(strings, list):
        raise dispatch.GhidraToolError("strings_json must be a JSON array")
    if imports and not isinstance(imports, list):
        raise dispatch.GhidraToolError("imports_json must be a JSON array")

    from .binary_report import build_report
    result = await state.run_in_worker(build_report, functions, strings, imports)
    return json.dumps(result, ensure_ascii=False)


# -- raw byte disassembly --------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def disasm_bytes(
    code_hex: Annotated[str, Field(description='Hex bytecode, e.g. "48 89 5c 24 08 48 8b 05"')],
    arch: Annotated[str, Field(description="Architecture: x86, x64, arm or arm64")] = "x86",
    bits: Annotated[int, Field(description="Bit width for x86: 32 or 64")] = 64,
    backend: Annotated[str, Field(description='Disassembly backend: "auto" (default) or "capstone"')] = "auto",
) -> str:
    """
    Disassemble raw bytes with Capstone.

    Requires the optional `capstone` package. Supported architectures are
    x86 (32/64-bit), arm and arm64.

    Args:
        code_hex: Hex bytecode
        arch: Architecture name (x86, x64, arm, arm64)
        bits: Bit width for x86
        backend: Backend name ("auto" or "capstone")
    """
    if backend not in ("auto", "capstone"):
        raise dispatch.GhidraToolError(
            f"Unsupported backend: {backend} (available: auto, capstone)"
        )
    if arch not in ("x86", "x64", "arm", "arm64"):
        raise dispatch.GhidraToolError(f"Unsupported arch: {arch}")
    if bits not in (32, 64):
        raise dispatch.GhidraToolError("bits must be 32 or 64")

    compact = code_hex.replace(" ", "").replace("\n", "").replace("\t", "")
    if not compact:
        raise dispatch.GhidraToolError("Empty bytecode")
    try:
        code = bytes.fromhex(compact)
    except ValueError as exc:
        raise dispatch.GhidraToolError(f"Invalid hex bytecode: {exc}") from exc

    engine = get_disassembler()
    if not engine.is_available:
        raise dispatch.GhidraToolError(
            "capstone is not installed; install the optional 'capstone' package to disassemble bytes"
        )

    result = await state.run_in_worker(engine.disasm, code, arch, bits, 0, 0)
    if result.errors and not result.instructions:
        raise dispatch.GhidraToolError(result.errors[0])
    return json.dumps(result.to_dict(engine.available_backends()), ensure_ascii=False)
