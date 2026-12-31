"""Unit tests for the raw binary analysis tools (PE scanner, report builder, Capstone)."""

import asyncio
import base64
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from bridge_mcp_ghidra import binary_analysis_tools as tools  # noqa: E402
from bridge_mcp_ghidra import binary_report, capstone_disasm, config, dispatch, pe_scanner  # noqa: E402

READABLE = b"This is a readable secret sentence used by the scanner test."
BASE64_TEXT = base64.b64encode(READABLE)

RDATA = (
    b"hello world from rdata\x00"
    b"https://api.example.com/v1/items\x00"
    b"github.com/example/project/module\x00"
    b"tokio-1.2.3\x00"
    b"gpt-4o\x00"
    + BASE64_TEXT + b"\x00"
)


def build_pe(section_name: bytes = b".rdata", section_data: bytes = RDATA,
             raw_offset: int = 0x400, machine: int = 0x8664,
             opt_magic: int = 0x20B) -> bytes:
    """Build a minimal PE32+ image with one section."""
    pe_offset = 0x40
    image = bytearray(raw_offset + len(section_data) + 0x100)
    image[0:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe_offset)
    image[pe_offset:pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<H", image, pe_offset + 4, machine)
    struct.pack_into("<H", image, pe_offset + 6, 1)          # one section
    struct.pack_into("<H", image, pe_offset + 20, 0xF0)      # optional header size
    optional = pe_offset + 24
    struct.pack_into("<H", image, optional, opt_magic)
    table = optional + 0xF0
    image[table:table + 8] = section_name.ljust(8, b"\x00")
    struct.pack_into("<IIII", image, table + 8, 0x1000, 0x1000, len(section_data), raw_offset)
    image[raw_offset:raw_offset + len(section_data)] = section_data
    return bytes(image)


class TestPeHeader(unittest.TestCase):
    def test_parses_pe32_plus_header_and_sections(self):
        info = pe_scanner.parse_pe_header(build_pe())

        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["machine"], "x86-64")
        self.assertEqual(len(info["sections"]), 1)
        section = info["sections"][0]
        self.assertEqual(section["name"], ".rdata")
        self.assertEqual(section["rsize"], len(RDATA))
        self.assertEqual(section["raddr"], "0x400")

    def test_parses_pe32_header(self):
        info = pe_scanner.parse_pe_header(build_pe(machine=0x14C, opt_magic=0x10B))
        self.assertEqual(info["format"], "PE32")
        self.assertEqual(info["machine"], "x86")

    def test_rejects_non_pe_and_truncated_input(self):
        self.assertIn("error", pe_scanner.parse_pe_header(b"not a pe file" * 10))
        self.assertIn("error", pe_scanner.parse_pe_header(b"MZ" + b"\x00" * 30))
        broken = bytearray(build_pe())
        broken[0x40:0x44] = b"XXXX"
        self.assertIn("error", pe_scanner.parse_pe_header(bytes(broken)))


class TestPeScanner(unittest.TestCase):
    def test_scan_pe_extracts_features(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(build_pe())

            result = pe_scanner.scan_pe(str(path))

        self.assertEqual(result["file"], "sample.exe")
        self.assertFalse(result["truncated"])
        self.assertEqual(result["apis_found"], 2)
        self.assertTrue(any("api.example.com/v1/items" in api for api in result["sample_apis"]))
        self.assertGreaterEqual(result["go_modules"], 1)
        self.assertIn("github.com/example/project/module", result["sample_go"])
        self.assertEqual(result["rust_crates"], 1)
        self.assertIn("tokio-1.2.3", result["sample_rust"])
        self.assertEqual(result["models_found"], 1)
        self.assertEqual(result["sample_models"], ["gpt-4"])
        self.assertGreaterEqual(result["total_strings"], 4)
        self.assertTrue(any(e["type"] == "base64" for e in result["encrypted"]))

    def test_scan_pe_raises_for_missing_and_non_pe_files(self):
        with self.assertRaises(pe_scanner.PeScanError):
            pe_scanner.scan_pe("/definitely/missing.exe")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "not-pe.bin"
            path.write_bytes(b"\x00" * 256)
            with self.assertRaises(pe_scanner.PeScanError):
                pe_scanner.scan_pe(str(path))

    def test_scan_text_handles_empty_input(self):
        result = pe_scanner._scan_text("")
        self.assertEqual(result["total_strings"], 0)
        self.assertEqual(result["apis"], set())
        self.assertEqual(result["models"], set())


class TestEncodedStrings(unittest.TestCase):
    def test_is_readable_thresholds(self):
        self.assertFalse(pe_scanner.is_readable(b"abc"))
        self.assertTrue(pe_scanner.is_readable(b"readable text here"))
        self.assertFalse(pe_scanner.is_readable(bytes(range(32))))

    def test_shannon_entropy(self):
        self.assertEqual(pe_scanner.shannon_entropy(b"\x00" * 100), 0.0)
        uniform = bytes(range(256)) * 4
        self.assertGreater(pe_scanner.shannon_entropy(uniform), 7.9)

    def test_detects_base64_blob(self):
        data = b"prefix " + BASE64_TEXT + b" suffix"

        results = pe_scanner.detect_encoded_strings(data)

        base64_hits = [entry for entry in results if entry["type"] == "base64"]
        self.assertEqual(len(base64_hits), 1)
        self.assertIn("readable secret", base64_hits[0]["decoded"])

    def test_detects_xor_candidate_block(self):
        block = bytes([0x41 + (i % 26) for i in range(300)]
                      + [(i * 53 + 7) % 256 for i in range(212)])
        self.assertGreater(pe_scanner.shannon_entropy(block), 6.0)
        ratio = sum(0x20 <= b <= 0x7E for b in block) / len(block)
        self.assertTrue(0.4 < ratio < 0.9)

        results = pe_scanner.detect_encoded_strings(block)

        xor_hits = [entry for entry in results if entry["type"] == "xor_candidate"]
        self.assertEqual(len(xor_hits), 1)
        self.assertEqual(xor_hits[0]["offset"], 0)
        self.assertEqual(len(xor_hits[0]["sample"]), 96)


class TestBinaryReport(unittest.TestCase):
    def test_system_function_classification(self):
        self.assertTrue(binary_report.is_system_function("printf"))
        self.assertTrue(binary_report.is_system_function("__libc_start_main"))
        self.assertTrue(binary_report.is_system_function("_Z3foov"))
        self.assertFalse(binary_report.is_system_function("main"))
        self.assertFalse(binary_report.is_system_function("process_packet"))
        self.assertFalse(binary_report.is_system_function(""))

    def test_effective_string_filter(self):
        self.assertTrue(binary_report.is_effective_string("Connect to server"))
        self.assertFalse(binary_report.is_effective_string(""))
        self.assertFalse(binary_report.is_effective_string("x"))
        self.assertFalse(binary_report.is_effective_string("12.34 - 56"))
        self.assertFalse(binary_report.is_effective_string("GCC: (GNU) 13.2"))
        self.assertFalse(binary_report.is_effective_string("_framework_"))
        self.assertFalse(binary_report.is_effective_string("a" * 201))

    def test_build_report_ranks_and_filters(self):
        functions = [
            {"name": "main", "address": "0x1000", "reference_count": 1},
            {"name": "decrypt_payload", "address": "0x1100", "reference_count": 9},
            {"name": "helper", "address": "0x1200", "reference_count": "3"},
            {"name": "printf", "address": "extern", "reference_count": 5},
            {"name": "thunk_FUN_00401000", "address": "0x1300", "reference_count": 2},
            "not-a-dict",
        ]
        strings = ["Connect to server", "Connect to server", "123.45", {"value": "https://c2.example"}]

        report = binary_report.build_report(functions, strings, [{"name": "printf", "library": "msvcrt"}])

        self.assertEqual(report["total_functions"], 6)
        self.assertEqual(report["system_functions"], 2)
        self.assertEqual(report["user_functions"], 3)
        self.assertEqual([f["name"] for f in report["top_functions"]],
                         ["decrypt_payload", "helper", "main"])
        self.assertEqual(report["top_functions"][1]["ref_count"], 3)
        self.assertEqual(report["effective_strings"], ["Connect to server", "https://c2.example"])
        self.assertEqual(report["effective_strings_count"], 2)
        self.assertEqual(len(report["imports"]), 1)
        self.assertIn("decrypt_payload", report["llm_prompt"])
        self.assertIn("printf", report["llm_prompt"])

    def test_build_report_tolerates_missing_inputs(self):
        report = binary_report.build_report(None, None, None)

        self.assertEqual(report["total_functions"], 0)
        self.assertEqual(report["effective_strings"], [])
        self.assertIn("Total functions: 0", report["llm_prompt"])
        self.assertIn("Effective strings", binary_report.build_report([], ["readable text"])["llm_prompt"])


class TestCapstoneDisassembler(unittest.TestCase):
    def test_reports_not_installed_without_capstone(self):
        engine = capstone_disasm.CapstoneDisassembler()
        if engine.is_available:
            self.skipTest("capstone is installed in this environment")
        result = engine.disasm(b"\x90", "x86", 64)

        self.assertEqual(result.errors, ["Capstone not installed"])
        self.assertEqual(engine.available_backends(), [])

    def test_rejects_unknown_arch_when_available(self):
        engine = capstone_disasm.CapstoneDisassembler()
        if not engine.is_available:
            self.skipTest("capstone is not installed in this environment")
        result = engine.disasm(b"\x90", "sparc", 64)

        self.assertEqual(result.errors, ["Unsupported arch: sparc"])

    def test_disassembles_x86_nop_when_available(self):
        engine = capstone_disasm.CapstoneDisassembler()
        if not engine.is_available:
            self.skipTest("capstone is not installed in this environment")
        result = engine.disasm(b"\x90\xc3", "x86", 64)

        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.instructions), 2)
        self.assertEqual(result.instructions[0].mnemonic, "nop")
        self.assertIn("0x0: nop", result.to_dict()["instructions"][0])


class TestBinaryAnalysisTools(unittest.TestCase):
    def test_scan_pe_tool_returns_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(build_pe())

            result = json.loads(asyncio.run(tools.scan_pe_file(str(path))))

        self.assertEqual(result["pe"]["format"], "PE32+")

    def test_scan_pe_tool_rejects_missing_file(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.scan_pe_file("/definitely/missing.exe"))

    def test_report_tool_validates_json(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.binary_analyze_report("{not json"))
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.binary_analyze_report('{"name": "main"}'))
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.binary_analyze_report("[]", strings_json='"text"'))

    def test_report_tool_builds_report(self):
        functions = json.dumps([{"name": "main", "reference_count": 1},
                                {"name": "worker", "reference_count": 4}])
        result = json.loads(asyncio.run(
            tools.binary_analyze_report(functions, json.dumps(["readable string"]))
        ))

        self.assertEqual(result["user_functions"], 2)
        self.assertEqual(result["top_functions"][0]["name"], "worker")
        self.assertIn("llm_prompt", result)

    def test_disasm_bytes_validates_arguments(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.disasm_bytes("90", backend="xedparse"))
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.disasm_bytes("90", arch="mips"))
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.disasm_bytes("90", bits=16))
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.disasm_bytes("zz"))
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.disasm_bytes("   "))

    def test_disasm_bytes_without_capstone(self):
        engine = capstone_disasm.CapstoneDisassembler()
        if engine.is_available:
            self.skipTest("capstone is installed in this environment")
        with patch.object(tools, "get_disassembler", return_value=engine):
            with self.assertRaises(dispatch.GhidraToolError) as ctx:
                asyncio.run(tools.disasm_bytes("90"))
        self.assertIn("capstone is not installed", str(ctx.exception))


class TestBinaryAnalysisRegistration(unittest.TestCase):
    NAMES = ("scan_pe_file", "binary_analyze_report", "disasm_bytes")

    def test_names_registered_in_config_and_mcp(self):
        from bridge_mcp_ghidra.server import mcp

        for name in self.NAMES:
            self.assertIn(name, config.STATIC_TOOL_NAMES)
            self.assertIn(name, config.MANAGEMENT_TOOL_NAMES)
            tool = mcp._tool_manager._tools.get(name)
            self.assertIsNotNone(tool, name)
            self.assertTrue(tool.annotations.read_only_hint, name)
            self.assertIsNone(tool.output_schema, name)

    def test_exports_exist_on_package(self):
        import bridge_mcp_ghidra as bridge

        for name in self.NAMES:
            self.assertTrue(callable(getattr(bridge, name)), name)


if __name__ == "__main__":
    unittest.main()
