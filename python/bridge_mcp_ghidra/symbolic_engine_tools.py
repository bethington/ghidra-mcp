#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Static bridge tools for optional symbolic-execution engines.

Six tools across three optional backends:

1. angr -- ``angr_load_binary``, ``angr_symbolic_execute``, ``angr_analyze_cfg``
2. miasm -- ``miasm_disasm``
3. Triton -- ``triton_analyze``, ``triton_taint``

None of these packages is a bridge dependency. Each engine is imported on
first use and reports a clear error when it is missing; the bridge itself
always starts.
"""
import json
import os
from typing import Annotated, Any, Dict

from pydantic import Field

from . import dispatch, state
from .config import READ_ONLY_TOOL
from .server import mcp

_engines: Dict[str, Any] = {}


def get_angr_engine():
    """Return the shared AngrEngine, constructing it on first use."""
    if "angr" not in _engines:
        from .angr_engine import AngrEngine
        _engines["angr"] = AngrEngine()
    return _engines["angr"]


def get_miasm_engine():
    """Return the shared MiasmEngine, constructing it on first use."""
    if "miasm" not in _engines:
        from .miasm_engine import MiasmEngine
        _engines["miasm"] = MiasmEngine()
    return _engines["miasm"]


def get_triton_engine():
    """Return the shared TritonEngine, constructing it on first use."""
    if "triton" not in _engines:
        from .triton_engine import TritonEngine
        _engines["triton"] = TritonEngine()
    return _engines["triton"]


def _require(engine, name: str) -> None:
    if not engine.is_available:
        detail = engine.get_available() if hasattr(engine, "get_available") else {}
        raise dispatch.GhidraToolError(f"{name} is not installed (available: {detail})")


def _parse_json_list(value: str, fallback_as_single: bool = True):
    """Parse a JSON array from a tool argument, tolerating a bare string."""
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return [value] if fallback_as_single else []
    if isinstance(parsed, list):
        return parsed
    return [parsed]


def _parse_address(value: str, field_name: str) -> int:
    try:
        return int(value, 0)
    except ValueError as exc:
        raise dispatch.GhidraToolError(f"{field_name} must be an integer address: {value!r}") from exc


# -- angr ------------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def angr_load_binary(
    filepath: Annotated[str, Field(description="Absolute path to the binary to load")],
) -> str:
    """
    Load a binary into the shared angr project.

    Call this first, or pass `filepath` to `angr_symbolic_execute` /
    `angr_analyze_cfg` to load on demand. Requires the optional `angr` package.

    Args:
        filepath: Absolute path to the binary
    """
    if not os.path.exists(filepath):
        raise dispatch.GhidraToolError(f"File not found: {filepath}")
    engine = get_angr_engine()
    _require(engine, "angr")
    result = await state.run_in_worker(engine.load_binary, filepath)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def angr_symbolic_execute(
    filepath: Annotated[str, Field(description="Binary to load first; optional when already loaded")] = "",
    target_func: Annotated[str, Field(description='Function to start from, e.g. "main"; entry point when empty')] = "",
    constraints: Annotated[str, Field(
        description='JSON array of register constraints such as \'["rax >= 0x1000", "rbx == 0"]\''
    )] = "",
    find_addr: Annotated[str, Field(description='Hex address at which to stop, e.g. "0x401000"')] = "",
    avoid_addr: Annotated[str, Field(description='Hex address to avoid, e.g. "0x401100"')] = "",
) -> str:
    """
    Symbolically execute a binary with angr, optionally bounded by constraints and find/avoid addresses.

    Requires the optional `angr` package.

    Args:
        filepath: Binary to load first (optional when one is already loaded)
        target_func: Function to start from (defaults to the entry point)
        constraints: JSON array of simple register constraints
        find_addr: Stop at the first state reaching this address
        avoid_addr: Prune states reaching this address
    """
    engine = get_angr_engine()
    _require(engine, "angr")

    if filepath:
        if not os.path.exists(filepath):
            raise dispatch.GhidraToolError(f"File not found: {filepath}")
        loaded = await state.run_in_worker(engine.load_binary, filepath)
        if "error" in loaded:
            raise dispatch.GhidraToolError(loaded["error"])

    parsed_constraints = _parse_json_list(constraints) if constraints else None
    find = _parse_address(find_addr, "find_addr") if find_addr else 0
    avoid = _parse_address(avoid_addr, "avoid_addr") if avoid_addr else 0

    result = await state.run_in_worker(engine.symbolic_execute, target_func,
                                       parsed_constraints, find, avoid)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def angr_analyze_cfg(
    filepath: Annotated[str, Field(description="Binary to load first; optional when already loaded")] = "",
) -> str:
    """
    Build a CFG with angr and report node, edge and function counts plus call-graph density.

    Requires the optional `angr` package (and `networkx` for the call graph).

    Args:
        filepath: Binary to load first (optional when one is already loaded)
    """
    engine = get_angr_engine()
    _require(engine, "angr")

    if filepath:
        if not os.path.exists(filepath):
            raise dispatch.GhidraToolError(f"File not found: {filepath}")
        loaded = await state.run_in_worker(engine.load_binary, filepath)
        if "error" in loaded:
            raise dispatch.GhidraToolError(loaded["error"])

    cfg = await state.run_in_worker(engine.build_cfg)
    if "error" in cfg:
        raise dispatch.GhidraToolError(cfg["error"])
    call_graph = await state.run_in_worker(engine.analyze_call_graph)
    result = {**cfg, "call_graph": call_graph}
    return json.dumps(result, ensure_ascii=False)


# -- miasm -----------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def miasm_disasm(
    code_hex: Annotated[str, Field(description='Hex bytecode, e.g. "48 89 5c 24 08"')],
    arch: Annotated[str, Field(description="Architecture: x86_64, x86_32, arml, aarch64l, mips32l, ppc32b")] = "x86_64",
    addr: Annotated[int, Field(description="Base address used when reporting instruction addresses")] = 0x1000,
) -> str:
    """
    Disassemble a byte string with miasm and split it into basic blocks.

    Requires the optional `miasm` package.

    Args:
        code_hex: Hex bytecode
        arch: Architecture name (short aliases such as x64/arm64 are accepted)
        addr: Base address for reported instruction addresses
    """
    code = code_hex.replace(" ", "").replace("\n", "").replace("\t", "")
    if not code:
        raise dispatch.GhidraToolError("Empty bytecode")
    try:
        bytes.fromhex(code)
    except ValueError as exc:
        raise dispatch.GhidraToolError(f"Invalid hex bytecode: {exc}") from exc

    engine = get_miasm_engine()
    _require(engine, "miasm")
    result = await state.run_in_worker(engine.disasm_bytes, code_hex, arch, addr)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)


# -- Triton ----------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def triton_analyze(
    code_hex: Annotated[str, Field(description='Hex bytecode, e.g. "48 89 c0"')],
    symbolic_vars: Annotated[str, Field(
        description='JSON array of registers to symbolize, e.g. \'["rax", "rbx"]\''
    )] = "",
) -> str:
    """
    Symbolically execute a bytecode snippet with Triton and report the final state.

    Requires the optional `triton` package.

    Args:
        code_hex: Hex bytecode (x86-64)
        symbolic_vars: JSON array of register names to mark symbolic
    """
    symbolic = _parse_json_list(symbolic_vars) if symbolic_vars else None
    engine = get_triton_engine()
    _require(engine, "Triton")
    result = await state.run_in_worker(engine.analyze_bytes, code_hex, 0x1000, symbolic)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def triton_taint(
    code_hex: Annotated[str, Field(description='Hex bytecode, e.g. "48 89 c0"')],
) -> str:
    """
    Mark rax tainted, execute a bytecode snippet with Triton and report tainted registers and flags.

    Requires the optional `triton` package.

    Args:
        code_hex: Hex bytecode (x86-64)
    """
    engine = get_triton_engine()
    _require(engine, "Triton")
    result = await state.run_in_worker(engine.taint_analysis, code_hex)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)
