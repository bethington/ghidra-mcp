"""Unit tests for the optional symbolic-execution engine tools.

angr, miasm and Triton are not installed in the unit-test environment, so
these tests cover the graceful "not available" paths, argument validation and
the tool wrappers through small fake engines.
"""

import asyncio
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from bridge_mcp_ghidra import config, dispatch, symbolic_engine_tools as tools  # noqa: E402
from bridge_mcp_ghidra.angr_engine import AngrEngine  # noqa: E402
from bridge_mcp_ghidra.miasm_engine import MiasmEngine, _ARCH_ALIASES  # noqa: E402
from bridge_mcp_ghidra.triton_engine import TritonEngine  # noqa: E402


class TestEngineWithoutOptionalPackages(unittest.TestCase):
    def test_angr_engine_reports_unavailable_and_guards_calls(self):
        engine = AngrEngine()

        self.assertFalse(engine.is_available)
        self.assertIn("angr", engine.get_available())
        self.assertIn("error", engine.load_binary("/definitely/missing.bin"))
        self.assertEqual(engine.build_cfg()["error"], "No binary loaded")
        self.assertEqual(engine.analyze_call_graph()["error"], "Build CFG first")
        self.assertEqual(engine.symbolic_execute()["error"], "No binary loaded")
        self.assertIn("available", engine.get_stats())

    def test_angr_engine_missing_file_error_before_import(self):
        result = AngrEngine().load_binary("/definitely/missing.bin")
        self.assertIn("File not found", result["error"])

    def test_triton_engine_reports_unavailable(self):
        engine = TritonEngine()

        self.assertFalse(engine.is_available)
        self.assertEqual(engine.analyze_bytes("90")["error"], "Triton not available")
        self.assertEqual(engine.taint_analysis("90")["error"], "Triton not available")
        self.assertFalse(engine.get_stats()["available"])

    def test_miasm_engine_reports_unavailable_and_keeps_arch_aliases(self):
        engine = MiasmEngine()

        self.assertFalse(engine.is_available)
        self.assertEqual(engine.disasm_bytes("90")["error"], "Miasm not available")
        self.assertEqual(_ARCH_ALIASES["x64"], "x86_64")
        self.assertEqual(_ARCH_ALIASES["arm64"], "aarch64l")


class FakeAngr:
    is_available = True

    def __init__(self):
        self.calls = []
        self.load_error = None
        self.execute_result = {"found": True, "active": 0, "deadended": 1, "errored": 0}
        self.cfg_result = {"nodes": 3, "edges": 2, "functions": 1}
        self.call_graph_result = {"nodes": 1, "edges": 0, "density": 0.0}

    def get_available(self):
        return {"angr": "9.2"}

    def load_binary(self, path):
        self.calls.append(("load", path))
        return {"error": self.load_error} if self.load_error else {"file": path}

    def symbolic_execute(self, target_func, constraints, find_addr, avoid_addr):
        self.calls.append(("execute", target_func, constraints, find_addr, avoid_addr))
        return self.execute_result

    def build_cfg(self):
        self.calls.append(("cfg",))
        return self.cfg_result

    def analyze_call_graph(self):
        return self.call_graph_result


class FakeUnavailable:
    is_available = False

    def get_available(self):
        return {"angr": False}


class TestAngrTools(unittest.TestCase):
    def _run(self, coro):
        return json.loads(asyncio.run(coro))

    def test_symbolic_execute_parses_constraints_and_addresses(self):
        fake = FakeAngr()
        with patch.object(tools, "get_angr_engine", return_value=fake):
            result = self._run(tools.angr_symbolic_execute(
                target_func="main",
                constraints='["rax >= 0x1000", "rbx == 0"]',
                find_addr="0x401000",
                avoid_addr="0x401100",
            ))

        self.assertTrue(result["found"])
        self.assertEqual(fake.calls, [("execute", "main",
                                       ["rax >= 0x1000", "rbx == 0"],
                                       0x401000, 0x401100)])

    def test_constraints_fall_back_to_single_string(self):
        fake = FakeAngr()
        with patch.object(tools, "get_angr_engine", return_value=fake):
            asyncio.run(tools.angr_symbolic_execute(constraints="rax >= 1"))

        self.assertEqual(fake.calls[0][2], ["rax >= 1"])

    def test_symbolic_execute_rejects_bad_address(self):
        with patch.object(tools, "get_angr_engine", return_value=FakeAngr()):
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(tools.angr_symbolic_execute(find_addr="not-an-address"))

    def test_load_binary_runs_before_execute(self):
        fake = FakeAngr()
        with patch.object(tools, "get_angr_engine", return_value=fake):
            with patch("os.path.exists", return_value=True):
                asyncio.run(tools.angr_symbolic_execute(filepath="/tmp/target"))

        self.assertEqual(fake.calls[0], ("load", "/tmp/target"))
        self.assertEqual(fake.calls[1][0], "execute")

    def test_missing_file_is_rejected(self):
        with patch.object(tools, "get_angr_engine", return_value=FakeAngr()):
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(tools.angr_load_binary("/definitely/missing.bin"))

    def test_unavailable_engine_raises_clear_error(self):
        with patch.object(tools, "get_angr_engine", return_value=FakeUnavailable()):
            with self.assertRaises(dispatch.GhidraToolError) as ctx:
                asyncio.run(tools.angr_analyze_cfg())
        self.assertIn("not installed", str(ctx.exception))

    def test_engine_error_becomes_tool_error(self):
        fake = FakeAngr()
        fake.load_error = "boom"
        with patch.object(tools, "get_angr_engine", return_value=fake):
            with patch("os.path.exists", return_value=True):
                with self.assertRaises(dispatch.GhidraToolError):
                    asyncio.run(tools.angr_load_binary("/tmp/target"))

    def test_analyze_cfg_merges_call_graph(self):
        fake = FakeAngr()
        with patch.object(tools, "get_angr_engine", return_value=fake):
            result = self._run(tools.angr_analyze_cfg())

        self.assertEqual(result["nodes"], 3)
        self.assertEqual(result["call_graph"]["density"], 0.0)

    def test_analyze_cfg_raises_when_cfg_fails(self):
        fake = FakeAngr()
        fake.cfg_result = {"error": "No binary loaded"}
        with patch.object(tools, "get_angr_engine", return_value=fake):
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(tools.angr_analyze_cfg())


class FakeMiasm:
    is_available = True

    def __init__(self):
        self.calls = []

    def disasm_bytes(self, code_hex, arch, addr):
        self.calls.append((code_hex, arch, addr))
        return {"arch": arch, "instructions": [], "blocks": 0, "available": True}


class FakeTriton:
    is_available = True

    def __init__(self):
        self.calls = []

    def analyze_bytes(self, code_hex, addr, symbolic_vars):
        self.calls.append(("analyze", code_hex, addr, symbolic_vars))
        return {"steps": 1, "rip": "0x1001", "rax_sym": ""}

    def taint_analysis(self, code_hex):
        self.calls.append(("taint", code_hex))
        return {"rip_tainted": False, "rax_tainted": True, "flags_tainted": []}


class TestMiasmAndTritonTools(unittest.TestCase):
    def test_miasm_disasm_forwards_arguments(self):
        fake = FakeMiasm()
        with patch.object(tools, "get_miasm_engine", return_value=fake):
            result = json.loads(asyncio.run(tools.miasm_disasm("48 89 c0", "x64", 0x2000)))

        self.assertEqual(result["arch"], "x64")
        self.assertEqual(fake.calls, [("48 89 c0", "x64", 0x2000)])

    def test_miasm_disasm_validates_hex(self):
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.miasm_disasm("zz"))
        with self.assertRaises(dispatch.GhidraToolError):
            asyncio.run(tools.miasm_disasm("   "))

    def test_miasm_unavailable(self):
        with patch.object(tools, "get_miasm_engine", return_value=FakeUnavailable()):
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(tools.miasm_disasm("90"))

    def test_triton_analyze_parses_symbolic_vars(self):
        fake = FakeTriton()
        with patch.object(tools, "get_triton_engine", return_value=fake):
            asyncio.run(tools.triton_analyze("48 89 c0", '["rax", "rbx"]'))

        self.assertEqual(fake.calls, [("analyze", "48 89 c0", 0x1000, ["rax", "rbx"])])

    def test_triton_taint_forwards_code(self):
        fake = FakeTriton()
        with patch.object(tools, "get_triton_engine", return_value=fake):
            result = json.loads(asyncio.run(tools.triton_taint("90")))

        self.assertTrue(result["rax_tainted"])
        self.assertEqual(fake.calls, [("taint", "90")])

    def test_triton_unavailable(self):
        with patch.object(tools, "get_triton_engine", return_value=FakeUnavailable()):
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(tools.triton_analyze("90"))


class TestSymbolicToolRegistration(unittest.TestCase):
    NAMES = (
        "angr_load_binary", "angr_symbolic_execute", "angr_analyze_cfg",
        "miasm_disasm", "triton_analyze", "triton_taint",
    )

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
