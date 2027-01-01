#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Static bridge tools wrapping the v8asm toolkit.

Ten tools cover the v8asm workflow for V8 code-cache (``.jsc``) files:

1. ``v8_disassemble_jsc`` -- disassemble a ``.jsc`` to bytecode text
2. ``v8_decompile_jsc`` -- decompile disassembly text to pseudo JavaScript
3. ``v8_check_version`` -- detect the V8 version of a ``.jsc``
4. ``v8_symbolic_optimize`` -- constant folding, MBA rewriting, dead code
5. ``v8_patch_bytecode`` -- patch bytes and recompute the header checksum
6. ``v8_patch_info`` -- show the ``.jsc`` header
7. ``v8_analyze_callgraph`` -- call graph over a disassembly
8. ``v8_analyze_obfuscation`` -- obfuscation score
9. ``v8_analyze_complexity`` -- per-function complexity metrics
10. ``v8_analyze_full`` -- combined report

Three tools (disassemble, decompile, check version) shell out to the
`v8asm <https://github.com/...>`_ Python modules. Point ``GHIDRA_MCP_V8ASM_DIR``
at a v8asm source checkout to enable them; without it they raise a clear
error. The remaining seven tools are self-contained: patching and the
analysis passes work on text/bytes alone, and Z3 is optional (only dead
code elimination needs it).
"""
import json
import os
import subprocess
import sys
import tempfile
from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from . import dispatch, state
from .config import READ_ONLY_TOOL, WRITE_TOOL
from .server import mcp


#: Environment variable pointing at a v8asm source checkout.
V8ASM_DIR_ENV = "GHIDRA_MCP_V8ASM_DIR"


def v8asm_dir() -> Optional[str]:
    """Return the configured v8asm checkout, or ``None`` when it is not set."""
    value = os.environ.get(V8ASM_DIR_ENV, "").strip()
    if value and os.path.isdir(value):
        return value
    return None


def _run_v8asm_module(module: str, args: List[str], timeout: int = 60) -> Dict[str, Any]:
    """Run ``python -m <module> <args>`` inside the v8asm checkout."""
    v8asm_root = v8asm_dir()
    if v8asm_root is None:
        return {
            "error": (
                f"v8asm checkout not configured: set {V8ASM_DIR_ENV} to the "
                "v8asm source directory"
            ),
            "success": False,
        }

    env = os.environ.copy()
    env["PYTHONPATH"] = v8asm_root + os.pathsep + env.get("PYTHONPATH", "")

    try:
        result = subprocess.run(
            [sys.executable, "-m", module] + args,
            capture_output=True, text=True, timeout=timeout,
            cwd=v8asm_root, env=env,
        )
        return {
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode,
            "success": result.returncode == 0,
        }
    except subprocess.TimeoutExpired:
        return {"error": f"Timeout after {timeout}s", "success": False}


def _import_lazy(module_name: str):
    """Import a sibling bridge module on first use."""
    pkg = __package__ or "bridge_mcp_ghidra"
    return __import__(f"{pkg}.{module_name}", fromlist=[module_name])


def _patches_from_json(patches: str) -> List[Dict[str, Any]]:
    try:
        parsed = json.loads(patches) if isinstance(patches, str) else patches
    except json.JSONDecodeError as exc:
        raise dispatch.GhidraToolError(f"Invalid patches JSON: {exc}") from exc
    if not isinstance(parsed, list):
        raise dispatch.GhidraToolError("patches must be a JSON array of objects")
    return parsed


# -- disassembly / decompilation / version detection -----------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_disassemble_jsc(
    filepath: Annotated[str, Field(description="Absolute path to the .jsc file")],
    version: Annotated[str, Field(description='Optional V8 version, e.g. "13.6.233.10"; auto-detect when empty')] = "",
    snapshot_blob: Annotated[str, Field(
        description="Optional V8 startup snapshot used to resolve read-only strings"
    )] = "",
    payload_offset: Annotated[int, Field(
        description="Optional raw payload offset, bypassing the .jsc header (-1 = use header)"
    )] = -1,
) -> str:
    """
    Disassemble a V8 `.jsc` code cache to readable bytecode text.

    Uses v8asm's standalone disassembler (does not load a V8 runtime).
    Requires `GHIDRA_MCP_V8ASM_DIR`.

    Args:
        filepath: Absolute path to the .jsc file
        version: Optional V8 version (e.g. "13.6.233.10"); detected when empty
        snapshot_blob: Optional V8 startup snapshot path
        payload_offset: Optional raw payload offset (-1 uses the header)
    """
    if not os.path.exists(filepath):
        raise dispatch.GhidraToolError(f"File not found: {filepath}")

    args = [filepath]
    if version:
        args.extend(["--version", version])
    if snapshot_blob:
        args.extend(["--snapshot-blob", snapshot_blob])
    if payload_offset >= 0:
        args.extend(["--payload-offset", str(payload_offset)])

    result = await state.run_in_worker(_run_v8asm_module, "disassembler", args, 120)
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_decompile_jsc(
    disasm_text: Annotated[str, Field(description="Disassembly text produced by v8_disassemble_jsc")],
    level: Annotated[int, Field(
        description="Decompiler level: 1 linear, 2 CFG, 3 simplified, 4 high-level (default)"
    )] = 4,
    runtime: Annotated[bool, Field(description="Inject runtime helpers so the pseudo code can run")] = False,
) -> str:
    """
    Decompile v8asm disassembly text to pseudo JavaScript.

    Requires `GHIDRA_MCP_V8ASM_DIR`.

    Args:
        disasm_text: Disassembly text produced by v8_disassemble_jsc
        level: Decompiler level (1-4; default 4)
        runtime: Inject runtime helpers
    """
    if not disasm_text or not disasm_text.strip():
        raise dispatch.GhidraToolError("Empty disassembly text")

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".disasm.txt", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(disasm_text)
            tmp_path = handle.name

        args = [tmp_path, "--level", str(level)]
        if runtime:
            args.append("--runtime")

        result = await state.run_in_worker(
            _run_v8asm_module, "decompiler.v8decompiler", args, 120
        )
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)

    if result["success"]:
        return json.dumps({
            "success": True,
            "decompiled": result["stdout"],
            "level": level,
            "has_runtime": runtime,
        }, ensure_ascii=False)
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_check_version(
    filepath: Annotated[str, Field(description="Path to a .jsc file whose version hash is looked up")] = "",
    version_hash: Annotated[str, Field(description="Hex version hash to search for directly")] = "",
    calculate_version: Annotated[str, Field(description='V8 version such as "13.6.233.10" whose hash to compute')] = "",
) -> str:
    """
    Detect the V8 version of a `.jsc` file, or compute a version hash.

    Provide exactly one of `filepath`, `version_hash` or `calculate_version`.
    Requires `GHIDRA_MCP_V8ASM_DIR`.

    Args:
        filepath: .jsc file to detect the version of
        version_hash: Hex hash to search for
        calculate_version: V8 version string to hash
    """
    if filepath:
        if not os.path.exists(filepath):
            raise dispatch.GhidraToolError(f"File not found: {filepath}")
        args = [filepath]
    elif version_hash:
        args = ["--hash", version_hash]
    elif calculate_version:
        args = ["--calculate", calculate_version]
    else:
        raise dispatch.GhidraToolError("Provide filepath, version_hash, or calculate_version")

    result = await state.run_in_worker(_run_v8asm_module, "checkversion", args, 300)
    return json.dumps(result, ensure_ascii=False)


# -- symbolic optimization ------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_symbolic_optimize(
    pseudo_js: Annotated[str, Field(description="Pseudo JavaScript produced by v8_decompile_jsc")],
    level: Annotated[str, Field(description='Pass set: "fold", "mba" or "full" (default)')] = "full",
) -> str:
    """
    Optimize decompiler output with constant folding, MBA rewriting and dead code elimination.

    Z3 is optional: without it, dead code elimination is skipped and the
    other passes still run.

    Args:
        pseudo_js: Pseudo JavaScript from v8_decompile_jsc
        level: "fold" only folds constants, "mba" adds MBA rewriting, "full" runs every pass
    """
    if level not in ("fold", "mba", "full"):
        raise dispatch.GhidraToolError('level must be one of "fold", "mba", "full"')

    sym = _import_lazy("v8asm_symbolic")
    engine = sym.get_symbolic()
    result = await state.run_in_worker(engine.optimize, pseudo_js, level)
    return json.dumps(result, ensure_ascii=False)


# -- patching --------------------------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_patch_info(
    filepath: Annotated[str, Field(description="Absolute path to the .jsc file")],
) -> str:
    """
    Show the header of a V8 `.jsc` file: magic, version hash, flags, checksum and payload length.

    Args:
        filepath: Absolute path to the .jsc file
    """
    patcher_module = _import_lazy("v8asm_patcher")
    patcher = patcher_module.V8AsmPatcher()
    info = await state.run_in_worker(patcher.load, filepath)
    if "error" in info:
        raise dispatch.GhidraToolError(info["error"])
    return json.dumps(info, ensure_ascii=False)


@mcp.tool(annotations=WRITE_TOOL, structured_output=False)
async def v8_patch_bytecode(
    filepath: Annotated[str, Field(description="Input .jsc file path")],
    output_path: Annotated[str, Field(description="Output path; overwrites the input when empty")] = "",
    patches: Annotated[str, Field(description=(
        'JSON array, e.g. [{"offset": 256, "bytes": "9090"}] or '
        '[{"func_index": 0, "bytecode_offset": 5, "bytes": "55"}]'
    ))] = "",
    rewrite_checksum: Annotated[bool, Field(description="Recompute the header checksum after patching")] = True,
) -> str:
    """
    Patch bytes in a `.jsc` file and optionally recompute its header checksum.

    Patches address absolute file offsets, or an offset inside a candidate
    `BytecodeArray` located heuristically. Check the result with
    `v8_disassemble_jsc` before replacing a production file.

    Args:
        filepath: Input .jsc file path
        output_path: Output path (defaults to overwriting the input)
        patches: JSON list of {"offset", "bytes"} or {"func_index", "bytecode_offset", "bytes"}
        rewrite_checksum: Recompute the header checksum (default true)
    """
    if not os.path.exists(filepath):
        raise dispatch.GhidraToolError(f"File not found: {filepath}")
    if not patches:
        raise dispatch.GhidraToolError("No patches provided")

    patch_list = _patches_from_json(patches)

    def _apply() -> Dict[str, Any]:
        patcher_module = _import_lazy("v8asm_patcher")
        patcher = patcher_module.V8AsmPatcher()
        info = patcher.load(filepath)
        if "error" in info:
            raise dispatch.GhidraToolError(info["error"])

        results: List[Dict[str, Any]] = []
        for entry in patch_list:
            if not isinstance(entry, dict) or "bytes" not in entry:
                raise dispatch.GhidraToolError(f"Invalid patch entry: {entry}")
            try:
                new_bytes = bytes.fromhex(entry["bytes"])
            except ValueError as exc:
                raise dispatch.GhidraToolError(f"Invalid hex bytes in {entry}: {exc}") from exc
            if "offset" in entry:
                results.append(patcher.patch_bytes(entry["offset"], new_bytes))
            elif "func_index" in entry and "bytecode_offset" in entry:
                results.append(
                    patcher.patch_bytecode(entry["func_index"], entry["bytecode_offset"], new_bytes)
                )
            else:
                raise dispatch.GhidraToolError(f"Invalid patch entry: {entry}")

        if rewrite_checksum and not any("error" in r for r in results):
            results.append(patcher.rewrite_checksum())

        out_path = output_path or filepath
        save_result = patcher.save(out_path)
        return {
            "patches_applied": len(results),
            "details": results,
            "save": save_result,
            "final_info": patcher.get_info(),
        }

    return json.dumps(await state.run_in_worker(_apply), ensure_ascii=False)


# -- cross-function analysis ----------------------------------------------


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_analyze_callgraph(
    disasm_text: Annotated[str, Field(description="Disassembly text produced by v8_disassemble_jsc")],
) -> str:
    """
    Extract the function call graph from v8asm disassembly output.

    Counts CALL / CALL_RUNTIME edges between functions and computes the
    maximum call depth.

    Args:
        disasm_text: Disassembly text from v8_disassemble_jsc
    """
    analysis = _import_lazy("v8asm_analysis").get_analysis()
    result = await state.run_in_worker(analysis.extract_callgraph, disasm_text)
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_analyze_obfuscation(
    disasm_text: Annotated[str, Field(description="Disassembly text produced by v8_disassemble_jsc")],
) -> str:
    """
    Score bytecode-level obfuscation from 0 to 100.

    Checks Nop density, CallRuntime frequency, dead code sequences, large
    constants and Wide/ExtraWide opcode usage.

    Args:
        disasm_text: Disassembly text from v8_disassemble_jsc
    """
    analysis = _import_lazy("v8asm_analysis").get_analysis()
    result = await state.run_in_worker(analysis.detect_obfuscation, disasm_text)
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_analyze_complexity(
    disasm_text: Annotated[str, Field(description="Disassembly text produced by v8_disassemble_jsc")],
) -> str:
    """
    Report per-function complexity: instructions, branches, calls and returns.

    Args:
        disasm_text: Disassembly text from v8_disassemble_jsc
    """
    analysis = _import_lazy("v8asm_analysis").get_analysis()
    result = await state.run_in_worker(analysis.measure_complexity, disasm_text)
    return json.dumps(result, ensure_ascii=False)


@mcp.tool(annotations=READ_ONLY_TOOL, structured_output=False)
async def v8_analyze_full(
    disasm_text: Annotated[str, Field(description="Disassembly text produced by v8_disassemble_jsc")],
) -> str:
    """
    Combined report over a disassembly: call graph, complexity, obfuscation and closures.

    Args:
        disasm_text: Disassembly text from v8_disassemble_jsc
    """
    analysis = _import_lazy("v8asm_analysis").get_analysis()
    result = await state.run_in_worker(analysis.full_report, disasm_text)
    return json.dumps(result, ensure_ascii=False)
