"""Unit tests for the v8asm static tools (``bridge_mcp_ghidra/v8asm_*.py``).

Everything here runs without a v8asm checkout and without z3: the patcher,
the symbolic passes (without the z3-only dead code pass) and the analysis
package are pure Python.
"""

import asyncio
import importlib.util
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from bridge_mcp_ghidra import config, dispatch  # noqa: E402
from bridge_mcp_ghidra import v8asm_analysis, v8asm_patcher, v8asm_symbolic, v8asm_tools  # noqa: E402


def build_jsc(payload: bytes = b"\x01\x02\x03\x04", layout: str = "legacy",
              padding: bytes = b"") -> bytes:
    """Build a minimal .jsc file with a valid header for the chosen layout."""
    if layout == "legacy":
        header = bytearray(24)
        struct.pack_into("<IIIII", header, 0, 0xC0DE1234, 0x11223344, 0x55667788,
                         0x99AABBCC, len(payload))
        checksum_offset = 20
        checksum_end = 20
    else:
        header = bytearray(28)
        struct.pack_into("<IIIIII", header, 0, 0xC0DE5678, 0x11223344, 0x55667788,
                         0x99AABBCC, 0xDEADBEEF, len(payload))
        checksum_offset = 24
        checksum_end = 24
    struct.pack_into("<I", header, checksum_offset, v8asm_patcher.v8_checksum(bytes(header[:checksum_end])))
    return bytes(header) + padding + payload


class TestV8Checksum(unittest.TestCase):
    def test_sums_uint32_words(self):
        self.assertEqual(v8asm_patcher.v8_checksum(b"\x01\x00\x00\x00\x02\x00\x00\x00"), 3)

    def test_pads_partial_trailing_word(self):
        self.assertEqual(v8asm_patcher.v8_checksum(b"\x01\x00\x00\x00\xff"), 0x100)

    def test_wraps_at_32_bits(self):
        data = b"\xff\xff\xff\xff" + b"\x02\x00\x00\x00"
        self.assertEqual(v8asm_patcher.v8_checksum(data), 1)


class TestV8AsmPatcher(unittest.TestCase):
    def test_parses_legacy_layout(self):
        patcher = v8asm_patcher.V8AsmPatcher()
        info = patcher.load_bytes(build_jsc())

        self.assertEqual(info["layout"], "legacy")
        self.assertEqual(info["header_size"], 24)
        self.assertEqual(info["magic"], 0xC0DE1234)
        self.assertEqual(info["payload_length"], 4)
        self.assertEqual(patcher.get_info()["payload_size"], 4)

    def test_parses_ro_checksum_layout(self):
        # Regression: the layout probe used to read the wrong field for the
        # 28-byte layout and never recognised it.
        patcher = v8asm_patcher.V8AsmPatcher()
        info = patcher.load_bytes(build_jsc(layout="with_ro_checksum"))

        self.assertEqual(info["layout"], "with_ro_checksum")
        self.assertEqual(info["ro_snapshot_checksum"], 0xDEADBEEF)
        self.assertEqual(info["payload_length"], 4)

    def test_accepts_zero_padding_between_header_and_payload(self):
        patcher = v8asm_patcher.V8AsmPatcher()
        info = patcher.load_bytes(build_jsc(padding=b"\x00\x00\x00\x00"))

        self.assertEqual(info["layout"], "legacy")

    def test_rejects_bad_magic_and_short_data(self):
        self.assertIn("error", v8asm_patcher.V8AsmPatcher().load_bytes(b"\x00" * 32))
        self.assertIn("error", v8asm_patcher.V8AsmPatcher().load_bytes(b"\x00" * 4))

    def test_patch_bytes_replaces_and_reports_old_value(self):
        patcher = v8asm_patcher.V8AsmPatcher()
        patcher.load_bytes(build_jsc())
        result = patcher.patch_bytes(24, b"\xaa\xbb")

        self.assertEqual(result["old"], "0102")
        self.assertEqual(result["new"], "aabb")
        self.assertEqual(patcher.get_bytes()[24:26], b"\xaa\xbb")

    def test_patch_bytes_rejects_out_of_range_offset(self):
        patcher = v8asm_patcher.V8AsmPatcher()
        patcher.load_bytes(build_jsc())

        result = patcher.patch_bytes(999, b"\x00")

        self.assertIn("error", result)

    def test_rewrite_checksum_matches_recomputation(self):
        patcher = v8asm_patcher.V8AsmPatcher()
        patcher.load_bytes(build_jsc())
        patcher.patch_bytes(24, b"\xff")
        result = patcher.rewrite_checksum()

        self.assertEqual(result["new_checksum"], f"0x{struct.unpack_from('<I', patcher.get_bytes(), 20)[0]:08X}")
        self.assertEqual(
            struct.unpack_from("<I", patcher.get_bytes(), 20)[0],
            v8asm_patcher.v8_checksum(patcher.get_bytes()[:20]),
        )

    def test_rewrite_version_and_flags_hash(self):
        patcher = v8asm_patcher.V8AsmPatcher()
        patcher.load_bytes(build_jsc())

        version = patcher.rewrite_version_hash(0xCAFEBABE)
        flags = patcher.rewrite_flags_hash(0x0BADF00D)

        self.assertEqual(version["new"], "0xCAFEBABE")
        self.assertEqual(flags["new"], "0x0BADF00D")
        self.assertEqual(struct.unpack_from("<I", patcher.get_bytes(), 4)[0], 0xCAFEBABE)
        self.assertEqual(struct.unpack_from("<I", patcher.get_bytes(), 12)[0], 0x0BADF00D)

    def test_patch_bytecode_uses_heuristic_candidates(self):
        # A length word (0x20) followed by low bytes looks like a BytecodeArray.
        payload = struct.pack("<I", 0x20) + bytes([0x10] * 0x20)
        patcher = v8asm_patcher.V8AsmPatcher()
        patcher.load_bytes(build_jsc(payload=payload))

        result = patcher.patch_bytecode(0, 2, b"\xee")

        self.assertNotIn("error", result)
        self.assertEqual(patcher.get_bytes()[24 + 4 + 2], 0xEE)

    def test_get_bytes_is_empty_without_data(self):
        self.assertEqual(v8asm_patcher.V8AsmPatcher().get_bytes(), b"")


class TestV8AsmSymbolic(unittest.TestCase):
    def test_constant_fold_uses_safe_evaluator(self):
        engine = v8asm_symbolic.V8AsmSymbolic()

        folded = engine.constant_fold("let r1 = 0x10 + 0x20;\nlet r2 = 2 * (3 + 4);")

        self.assertIn("let r1 = 0x30;", folded)
        self.assertIn("let r2 = 0xe;", folded)
        self.assertEqual(engine.get_stats()["const_folds"], 2)

    def test_constant_fold_propagates_and_keeps_identifier_boundaries(self):
        engine = v8asm_symbolic.V8AsmSymbolic()

        folded = engine.constant_fold("let r1 = 5;\nlet r10 = r1 + 1;\nreturn r1;")

        self.assertIn("let r10 = 5 + 1;", folded)
        self.assertIn("return 5;", folded)
        self.assertIn("r10 = ", folded)

    def test_safe_evaluator_rejects_names_calls_and_float_division(self):
        self.assertIsNone(v8asm_symbolic._safe_int_eval("r1 + 1"))
        self.assertIsNone(v8asm_symbolic._safe_int_eval("__import__('os')"))
        self.assertIsNone(v8asm_symbolic._safe_int_eval("7 / 2"))
        self.assertIsNone(v8asm_symbolic._safe_int_eval("[1, 2]"))

    def test_mba_pass_rewrites_known_identities_without_z3(self):
        engine = v8asm_symbolic.V8AsmSymbolic()
        engine._z3_available = False
        engine._z3 = None
        code = "let r1 = (x ^ y) + 2*(x & y);\nlet r2 = (a + b) - (a & b);"

        result = engine.deobfuscate_mba(code)

        self.assertIn("let r1 = x + y;", result)
        self.assertIn("let r2 = a | b;", result)
        self.assertEqual(engine.get_stats()["mba_simplified"], 2)

    def test_optimize_level_fold_skips_mba(self):
        engine = v8asm_symbolic.V8AsmSymbolic()
        engine._z3_available = False

        result = engine.optimize("let r1 = 0x10 + 0x20;\nlet r2 = (a ^ b) + 2*(a & b);", "fold")

        self.assertIn("let r1 = 0x30;", result["optimized"])
        self.assertIn("(a ^ b)", result["optimized"])

    def test_infer_types_orders_char_and_negative_before_pointers(self):
        engine = v8asm_symbolic.V8AsmSymbolic()

        types = engine.infer_types({
            "zero": 0, "char": 0x41, "small": 7, "neg": 0xFFFFFFF6,
            "enum": 0x1234, "ptr": 0x7FF600000000, "aligned": 0x1400000,
            "unaligned": 0x1400001,
        })

        self.assertEqual(types["zero"], "null_ptr")
        self.assertEqual(types["char"], "char")
        self.assertEqual(types["small"], "int")
        self.assertEqual(types["neg"], "negative_int")
        self.assertEqual(types["enum"], "enum_flag")
        self.assertEqual(types["ptr"], "pointer_64")
        self.assertEqual(types["aligned"], "pointer_aligned")
        self.assertEqual(types["unaligned"], "pointer")

    def test_dead_code_eliminate_without_z3_is_a_noop(self):
        engine = v8asm_symbolic.V8AsmSymbolic()
        engine._z3_available = False
        engine._z3 = None

        result = engine.dead_code_eliminate(["x > 5", "x < 3"])

        self.assertTrue(result["satisfiable"])
        self.assertEqual(result["dead"], [])

    @unittest.skipUnless(importlib.util.find_spec("z3") is not None, "z3 is not installed")
    def test_dead_code_pass_marks_unsatisfiable_branch(self):
        engine = v8asm_symbolic.V8AsmSymbolic()

        result = engine.optimize("if (x > 5) {\n  return 1;\n}", "full")

        self.assertIn("// DEAD CODE", result["optimized"])


SAMPLE_DISASM = """\
function main
  LdaZero
  Star r0
  CALL_RUNTIME Add
  CALL 0x1234
  JumpIfFalse 0x30
  Nop
  Return
function helper
  CALL main
  Nop
  Nop
  Nop
  Nop
  Jump 0x10
"""


class TestV8AsmAnalysis(unittest.TestCase):
    def setUp(self):
        self.engine = v8asm_analysis.V8AsmAnalysis()

    def test_callgraph_splits_functions_and_edges(self):
        graph = self.engine.extract_callgraph(SAMPLE_DISASM)

        self.assertEqual(graph["function_count"], 2)
        self.assertGreaterEqual(graph["call_count"], 3)
        self.assertEqual(graph["graph"]["helper"], ["main"])
        self.assertIn("main", graph["graph"])
        self.assertEqual(self.engine.get_stats()["functions_analyzed"], 2)

    def test_complexity_counts_instructions_and_calls(self):
        result = self.engine.measure_complexity(SAMPLE_DISASM)

        names = [f["name"] for f in result["per_function"]]
        self.assertEqual(names, ["main", "helper"])
        self.assertEqual(result["totals"]["total_functions"], 2)
        helper = result["per_function"][1]
        self.assertEqual(helper["calls"], 1)

    def test_obfuscation_reports_indicators_for_suspicious_input(self):
        disasm = "\n".join(["Nop"] * 40 + ["CallRuntime [f]"] * 60
                           + ["0xDEADBEEF"] * 12 + ["Wide LdaSmi"] * 25)

        result = self.engine.detect_obfuscation(disasm)

        self.assertGreater(result["score"], 20)
        self.assertIn(result["risk"], ("medium", "high"))
        self.assertTrue(any("Nop density" in i for i in result["indicators"]))
        self.assertTrue(any("CallRuntime" in i for i in result["indicators"]))

    def test_closures_count_creation_sites(self):
        disasm = "CreateClosure f1\n  CreateFunctionContext\nSFI f1\n    SFI f2"

        result = self.engine.analyze_closures(disasm)

        self.assertEqual(result["closure_count"], 2)
        self.assertEqual(result["sfi_count"], 2)
        self.assertEqual(result["max_depth"], 2)

    def test_full_report_combines_sections(self):
        report = self.engine.full_report(SAMPLE_DISASM)

        for key in ("callgraph", "complexity", "obfuscation", "closures", "top_complex"):
            self.assertIn(key, report)

    def test_dataflow_summarizes_slots_and_variables(self):
        code = "let r0 = context_slot(3);\nfoo(12);\nlet x = r0;"

        result = self.engine.analyze_dataflow(code)

        self.assertEqual(result["context_slots"], 1)
        self.assertGreaterEqual(result["cross_func_refs"], 1)
        self.assertIn("r0", result["variables"])


class TestV8AsmToolRegistration(unittest.TestCase):
    NAMES = (
        "v8_disassemble_jsc", "v8_decompile_jsc", "v8_check_version",
        "v8_symbolic_optimize", "v8_patch_info", "v8_patch_bytecode",
        "v8_analyze_callgraph", "v8_analyze_obfuscation",
        "v8_analyze_complexity", "v8_analyze_full",
    )

    def test_names_are_in_config_and_registered(self):
        from bridge_mcp_ghidra.server import mcp

        for name in self.NAMES:
            self.assertIn(name, config.STATIC_TOOL_NAMES)
            self.assertIn(name, config.MANAGEMENT_TOOL_NAMES)
            tool = mcp._tool_manager._tools.get(name)
            self.assertIsNotNone(tool, name)
            self.assertIsNone(tool.output_schema, name)

    def test_only_patch_bytecode_is_a_write_tool(self):
        from bridge_mcp_ghidra.server import mcp

        for name in self.NAMES:
            tool = mcp._tool_manager._tools[name]
            expected = name != "v8_patch_bytecode"
            self.assertEqual(tool.annotations.read_only_hint, expected, name)

    def test_exports_exist_on_package(self):
        import bridge_mcp_ghidra as bridge

        for name in self.NAMES:
            self.assertTrue(callable(getattr(bridge, name)), name)


class TestV8AsmTools(unittest.TestCase):
    def test_v8asm_dir_requires_existing_directory(self):
        with patch.dict(os.environ, {"GHIDRA_MCP_V8ASM_DIR": "/definitely/missing"}):
            self.assertIsNone(v8asm_tools.v8asm_dir())
        with patch.dict(os.environ, {"GHIDRA_MCP_V8ASM_DIR": ""}):
            self.assertIsNone(v8asm_tools.v8asm_dir())
        with patch.dict(os.environ, {"GHIDRA_MCP_V8ASM_DIR": tempfile.gettempdir()}):
            self.assertEqual(v8asm_tools.v8asm_dir(), tempfile.gettempdir())

    def test_run_module_without_checkout_reports_configuration_error(self):
        with patch.dict(os.environ, {"GHIDRA_MCP_V8ASM_DIR": ""}):
            result = v8asm_tools._run_v8asm_module("disassembler", ["x.jsc"])

        self.assertFalse(result["success"])
        self.assertIn("GHIDRA_MCP_V8ASM_DIR", result["error"])

    def test_disassemble_rejects_missing_file(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(v8asm_tools.v8_disassemble_jsc("/definitely/missing.jsc"))

    def test_decompile_rejects_empty_text(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(v8asm_tools.v8_decompile_jsc("   "))

    def test_check_version_requires_one_selector(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(v8asm_tools.v8_check_version())

    def test_symbolic_optimize_rejects_unknown_level(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(v8asm_tools.v8_symbolic_optimize("let r1 = 1;", "nope"))

    def test_patch_info_reads_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.jsc"
            path.write_bytes(build_jsc())

            payload = json.loads(asyncio.run(v8asm_tools.v8_patch_info(str(path))))

        self.assertEqual(payload["layout"], "legacy")
        self.assertEqual(payload["payload_length"], 4)

    def test_patch_bytecode_roundtrip_updates_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "sample.jsc"
            target = Path(tmp) / "patched.jsc"
            source.write_bytes(build_jsc())
            patches = json.dumps([{"offset": 24, "bytes": "ffff"}])
            source_before = source.read_bytes()

            result = json.loads(asyncio.run(
                v8asm_tools.v8_patch_bytecode(str(source), str(target), patches)
            ))
            patched = target.read_bytes()
            source_after = source.read_bytes()

        self.assertEqual(patched[24:26], b"\xff\xff")
        self.assertEqual(result["final_info"]["header"]["checksum"],
                         v8asm_patcher.v8_checksum(patched[:20]))
        # The source file is untouched when an output path is given.
        self.assertEqual(source_after, source_before)

    def test_patch_bytecode_rejects_bad_hex_and_bad_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.jsc"
            path.write_bytes(build_jsc())
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(v8asm_tools.v8_patch_bytecode(str(path), patches="not json"))
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(v8asm_tools.v8_patch_bytecode(
                    str(path), patches=json.dumps([{"offset": 24, "bytes": "zz"}])
                ))

    def test_analysis_tools_return_json(self):
        for name in ("v8_analyze_callgraph", "v8_analyze_obfuscation",
                     "v8_analyze_complexity", "v8_analyze_full"):
            tool = getattr(v8asm_tools, name)
            result = json.loads(asyncio.run(tool(SAMPLE_DISASM)))
            self.assertIsInstance(result, dict, name)


if __name__ == "__main__":
    unittest.main()
