#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Static bridge tools: IDA-style analysis over data the bridge already has.

Thirteen tools, none of which needs IDA Pro:

1. FLIRT-style signatures: ``ida_flirt_scan``, ``ida_add_signatures``,
   ``ida_import_sigs_from_ghidra``
2. PCode summaries: ``ida_analyze_pcode``, ``ida_detect_chains``
3. netnode-style persistence: ``ida_save_annotation``, ``ida_get_annotation``,
   ``ida_flirt_save_state``, ``ida_flirt_load_state``
4. code hints: ``ida_z3_optimize``, ``ida_z3_types``, ``ida_z3_path``
   (path solving needs z3; the other two work without it)
5. status: ``ida_bridge_status``

Data lives in a SQLite netnode store under ``GHIDRA_MCP_DATA_DIR`` (default
``~/.ghidra-mcp/data``). Write tools, and only write tools, are annotated
``WRITE_TOOL``.
"""
import json
from typing import Annotated, Any

from pydantic import Field

from . import dispatch, state
from .config import READ_ONLY_TOOL, WRITE_TOOL
from .ida_bridge import get_bridge
from .server import mcp


def _load_json(value: str, label: str) -> Any:
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise dispatch.GhidraToolError(f"Invalid {label} JSON: {exc}") from exc


def _load_object(value: str, label: str) -> dict:
    parsed = _load_json(value, label)
    if not isinstance(parsed, dict):
        raise dispatch.GhidraToolError(f"{label} must be a JSON object")
    return parsed


def _load_array(value: str, label: str) -> list:
    parsed = _load_json(value, label)
    if not isinstance(parsed, list):
        raise dispatch.GhidraToolError(f"{label} must be a JSON array")
    return parsed


def _require_text(value: str, label: str) -> str:
    text = (value or "").strip()
    if not text:
        raise dispatch.GhidraToolError(f"{label} must not be empty")
    return text


# -- FLIRT-style signatures ------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_flirt_scan(
    functions_data: Annotated[str, Field(
        description='JSON array of functions, each with "name", "address" and a "bytes" hex field'
    )],
) -> str:
    """
    Match a Ghidra function export against the registered FLIRT-style signature libraries.

    Args:
        functions_data: JSON array of {"name", "address", "bytes"} objects
    """
    data = _load_array(functions_data, "functions_data")
    bridge = get_bridge()
    result = await state.run_in_worker(bridge.flirt_scan_program, data)
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_analyze_pcode(
    pcode_data: Annotated[str, Field(description="JSON object exported from a function's PCode view")],
) -> str:
    """
    Summarize PCode basic blocks: opcode counts, call targets, branch/indirect flags and complexity.

    Args:
        pcode_data: JSON object with "basic_blocks" (each with "pcodes") and optional "high_pcodes"
    """
    data = _load_object(pcode_data, "pcode_data")
    bridge = get_bridge()
    result = await state.run_in_worker(bridge.analyze_pcode, data)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_detect_chains(
    pcode_data: Annotated[str, Field(description="JSON object exported from a function's PCode view")],
    suspicious_apis: Annotated[str, Field(
        description="Optional JSON array of API names to flag (defaults to common Windows APIs)"
    )] = "",
) -> str:
    """
    Flag CALL targets in a PCode export whose exported names match suspicious APIs.

    Names are only available when the PCode export includes a name/symbol/label
    field on the CALL input; numeric-only call targets cannot be matched.

    Args:
        pcode_data: JSON object with "basic_blocks"
        suspicious_apis: Optional JSON array of API names
    """
    data = _load_object(pcode_data, "pcode_data")
    apis = None
    if suspicious_apis:
        apis = _load_array(suspicious_apis, "suspicious_apis")
    bridge = get_bridge()
    result = await state.run_in_worker(bridge.detect_api_chains, data, apis)
    return json.dumps(result, ensure_ascii=False)


# -- netnode-style persistence ---------------------------------------------


@mcp.tool(annotations=WRITE_TOOL, structured_output=False)
async def ida_save_annotation(
    func_addr: Annotated[str, Field(description='Function address, e.g. "0x401000"')],
    annotation: Annotated[str, Field(description="JSON value to store for the function")],
) -> str:
    """
    Store a JSON annotation for a function address in the netnode database.

    Args:
        func_addr: Function address
        annotation: JSON annotation
    """
    address = _require_text(func_addr, "func_addr")
    value = _load_json(annotation, "annotation")
    bridge = get_bridge()
    await state.run_in_worker(bridge.save_function_annotation, address, value)
    return json.dumps({"status": "saved", "func_addr": address})


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_get_annotation(
    func_addr: Annotated[str, Field(description='Function address, e.g. "0x401000"')],
) -> str:
    """
    Read the stored annotation for a function address (null when none was saved).

    Args:
        func_addr: Function address
    """
    address = _require_text(func_addr, "func_addr")
    bridge = get_bridge()
    annotation = await state.run_in_worker(bridge.get_function_annotations, address)
    return json.dumps({"func_addr": address, "annotation": annotation}, ensure_ascii=False)


@mcp.tool(annotations=WRITE_TOOL, structured_output=False)
async def ida_flirt_save_state(
    key: Annotated[str, Field(description="State key")],
    data: Annotated[str, Field(description="JSON value to store")],
) -> str:
    """
    Save an arbitrary JSON analysis state value in the netnode database.

    Args:
        key: State key
        data: JSON value
    """
    state_key = _require_text(key, "key")
    value = _load_json(data, "data")
    bridge = get_bridge()
    await state.run_in_worker(bridge.save_analysis_state, state_key, value)
    return json.dumps({"status": "saved", "key": state_key})


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_flirt_load_state(
    key: Annotated[str, Field(description="State key")],
) -> str:
    """
    Load a previously saved analysis state value (null when absent).

    Args:
        key: State key
    """
    state_key = _require_text(key, "key")
    bridge = get_bridge()
    value = await state.run_in_worker(bridge.load_analysis_state, state_key)
    return json.dumps({"key": state_key, "data": value}, ensure_ascii=False)


# -- signature library management ------------------------------------------


@mcp.tool(annotations=WRITE_TOOL, structured_output=False)
async def ida_add_signatures(
    library_name: Annotated[str, Field(description="Library name to create or extend")],
    patterns: Annotated[str, Field(
        description='JSON object mapping function name to a hex pattern, e.g. {"memcpy": "558bec"}'
    )],
) -> str:
    """
    Create or extend a signature library from name-to-hex-pattern entries and persist it.

    Args:
        library_name: Library name
        patterns: JSON object of {"function name": "hex bytes"}
    """
    name = _require_text(library_name, "library_name")
    raw_patterns = _load_object(patterns, "patterns")
    pattern_bytes = {}
    for func_name, hex_text in raw_patterns.items():
        if not isinstance(hex_text, str):
            raise dispatch.GhidraToolError(f"Pattern for {func_name} must be a hex string")
        try:
            pattern_bytes[func_name] = bytes.fromhex(hex_text.replace(" ", ""))
        except ValueError as exc:
            raise dispatch.GhidraToolError(f"Invalid hex for {func_name}: {exc}") from exc
    if not pattern_bytes:
        raise dispatch.GhidraToolError("No patterns provided")

    bridge = get_bridge()
    count = await state.run_in_worker(bridge.flirt_add_signatures, name, pattern_bytes)
    return json.dumps({"added": count, "library": name})


@mcp.tool(annotations=WRITE_TOOL, structured_output=False)
async def ida_import_sigs_from_ghidra(
    functions: Annotated[str, Field(
        description='JSON array of functions with "name" and a "bytes" hex field'
    )],
) -> str:
    """
    Build a signature library from a Ghidra function export and persist it.

    Args:
        functions: JSON array of {"name", "bytes"} objects
    """
    data = _load_array(functions, "functions")
    bridge = get_bridge()
    count = await state.run_in_worker(bridge.import_signatures_from_ghidra, data)
    return json.dumps({"imported": count})


# -- code hints ------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_z3_optimize(
    decompiled_code: Annotated[str, Field(description="Decompiled C-like code text")],
) -> str:
    """
    Rewrite mixed boolean-arithmetic idioms and emit type hints for large hex constants.

    Works without z3; z3 is not required for the rewriting or type hints.

    Args:
        decompiled_code: Decompiled code text
    """
    code = _require_text(decompiled_code, "decompiled_code")
    bridge = get_bridge()
    result = await state.run_in_worker(bridge.z3_optimize_code, code)
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_z3_types(
    func_name: Annotated[str, Field(description="Function name")],
    arg_values: Annotated[str, Field(
        description='JSON object mapping argument names to integer values, e.g. {"v1": 4096}'
    )],
) -> str:
    """
    Classify argument values (null, char, enum flag, int, pointer, negative) for a function.

    Args:
        func_name: Function name
        arg_values: JSON object of {"argument": value}
    """
    values = _load_object(arg_values, "arg_values")
    bridge = get_bridge()
    result = await state.run_in_worker(bridge.z3_infer_function_types, func_name, values)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_z3_path(
    conditions: Annotated[str, Field(
        description='JSON array of Python-style constraints, e.g. ["x > 5", "x < 10"]'
    )],
) -> str:
    """
    Ask Z3 whether a set of path constraints can be satisfied together.

    Requires the optional `z3` package.

    Args:
        conditions: JSON array of constraint expressions
    """
    parsed = _load_array(conditions, "conditions")
    bridge = get_bridge()
    result = await state.run_in_worker(bridge.z3_path_analysis, parsed)
    if "error" in result:
        raise dispatch.GhidraToolError(result["error"])
    return json.dumps(result, ensure_ascii=False)


# -- status ----------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def ida_bridge_status() -> str:
    """
    Report IDA bridge state: signature library stats, netnode store size and z3 availability.
    """
    bridge = get_bridge()
    result = await state.run_in_worker(bridge.get_signature_stats)
    return json.dumps(result, ensure_ascii=False, indent=2)
