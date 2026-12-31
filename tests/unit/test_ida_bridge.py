"""Unit tests for the IDA-style bridge tools, signature engine, netnode store and z3 helpers."""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from bridge_mcp_ghidra import config, dispatch, ida_bridge_tools as tools  # noqa: E402
from bridge_mcp_ghidra.ida_bridge import IDABridge  # noqa: E402
from bridge_mcp_ghidra.netnode_store import NetnodeStore  # noqa: E402
from bridge_mcp_ghidra.signature_engine import (  # noqa: E402
    Signature,
    SignatureEngine,
    SignatureLibrary,
    batch_generate_signatures,
    crc16,
    crc32,
    signature_from_ghidra_function,
)
from bridge_mcp_ghidra.z3_engine import Z3Engine  # noqa: E402

PCODE = {
    "name": "FUN_001000",
    "basic_blocks": [
        {
            "pcodes": [
                {"mnemonic": "COPY"},
                {"mnemonic": "CALL", "inputs": [
                    {"is_constant": False, "space": "ram", "offset": 0x401000}
                ]},
                {"mnemonic": "CBRANCH"},
                {"mnemonic": "CALL", "inputs": [{"name": "WinExec"}]},
                {"mnemonic": "CALL", "inputs": [{"label": "SocketConnect"}]},
                {"mnemonic": "BRANCHIND"},
            ]
        }
    ],
    "high_pcodes": [{"mnemonic": "CALL"}, {"mnemonic": "COPY"}],
}


def pad(pattern: bytes, size: int = 32) -> bytes:
    return pattern + b"\x90" * max(0, size - len(pattern))


class TestChecksums(unittest.TestCase):
    def test_crc16_check_value(self):
        self.assertEqual(crc16(b"123456789"), 0xBB3D)

    def test_crc32_check_value(self):
        self.assertEqual(crc32(b"123456789"), 0xCBF43926)


class TestSignatureLibrary(unittest.TestCase):
    def test_signature_fingerprints_and_dict_roundtrip(self):
        pattern = b"\x48\x83\xec\x28"
        signature = Signature("f", library="lib", pattern=pattern)

        self.assertEqual(signature.crc, crc16(pattern))
        self.assertEqual(signature.crc_full, crc32(pattern))
        self.assertEqual(signature.size, 4)
        restored = Signature.from_dict(signature.to_dict())
        self.assertEqual(restored.pattern, pattern)
        self.assertEqual(restored.name, "f")
        self.assertEqual(restored.library, "lib")

    def test_matches_exact_pattern_inside_long_head(self):
        library = SignatureLibrary("t")
        signature = Signature("f", pattern=b"\x55\x57\x41\x54")
        library.add(signature)

        match = library.match(pad(b"\x55\x57\x41\x54"))

        self.assertIs(match, signature)
        self.assertEqual(library.get_stats()["match_hits"], 1)

    def test_short_pattern_matches_full_32_byte_head(self):
        # Regression: the CRC used to be computed over the 32-byte head while
        # the signature only covers its own (shorter) pattern, so short
        # patterns never matched a real function head.
        library = SignatureLibrary("t")
        signature = Signature("f", pattern=b"\x48\x83\xec\x28\xe8")
        library.add(signature)

        self.assertIs(library.match(pad(b"\x48\x83\xec\x28\xe8")), signature)

    def test_crc_collision_with_different_bytes_is_rejected(self):
        seen = {}
        collision = None
        for value in range(5000):
            data = ((value * 0x9E3779B1) & 0xFFFFFFFF).to_bytes(4, "little")
            digest = crc16(data)
            if digest in seen and seen[digest] != data:
                collision = (seen[digest], data)
                break
            seen.setdefault(digest, data)
        self.assertIsNotNone(collision)

        library = SignatureLibrary("t")
        library.add(Signature("a", pattern=collision[0]))

        self.assertIsNone(library.match(pad(collision[1])))

    def test_mask_signature_ignores_wildcard_bytes(self):
        library = SignatureLibrary("t")
        masked = Signature("masked", pattern=b"\x48\x83\x00\x00\x00\x00", mask="xx????")
        library.add(masked)

        probe = b"\x48\x83\xec\x28\xe8\x90" + b"\x00" * 26
        mismatch = b"\x48\x84\xec\x28\xe8\x90" + b"\x00" * 26

        self.assertIs(library.match(probe), masked)
        self.assertIsNone(library.match(mismatch))

    def test_best_scoring_candidate_wins(self):
        library = SignatureLibrary("t")
        loose = Signature("loose", pattern=b"\x11\x22\x00", mask="xx?")
        strict = Signature("strict", pattern=b"\x11\x22\x33")
        library.add(loose)
        library.add(strict)

        probe = b"\x11\x22\x44" + b"\x90" * 29

        self.assertIs(library.match(probe), loose)

    def test_export_import_roundtrip(self):
        library = SignatureLibrary("roundtrip")
        library.add(Signature("exact", pattern=b"\xaa\xbb\xcc\xdd"))
        library.add(Signature("masked", pattern=b"\xaa\x00\x00\xdd", mask="x??x"))

        restored = SignatureLibrary.import_json(library.export_json())

        self.assertEqual(restored.name, "roundtrip")
        self.assertEqual(restored.total, 2)
        self.assertEqual(restored.match(pad(b"\xaa\xbb\xcc\xdd")).name, "exact")
        self.assertEqual(restored.match(pad(b"\xaa\x99\x88\xdd")).name, "masked")

    def test_match_batch_reports_fields(self):
        library = SignatureLibrary("t")
        library.add(Signature("f", library="lib", pattern=b"\x55\x57"))

        results = library.match_batch([
            {"name": "sub_1", "address": "0x1", "head32": pad(b"\x55\x57")},
            {"name": "sub_2", "address": "0x2", "head32": pad(b"\x90\x90")},
        ])

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["func_name"], "sub_1")
        self.assertEqual(results[0]["matched_name"], "f")
        self.assertEqual(results[0]["library"], "lib")
        self.assertEqual(library.get_stats()["match_attempts"], 2)


class TestSignatureEngine(unittest.TestCase):
    def test_builtin_rules_registered(self):
        engine = SignatureEngine()
        library = engine.add_builtin_rules()

        self.assertEqual(library.total, 30)
        self.assertEqual(engine.list_libraries(), ["builtin_patterns"])
        self.assertEqual(engine.get_stats()["total_signatures"], 30)

    def test_scan_matches_builtin_pattern_from_ghidra_export(self):
        engine = SignatureEngine()
        engine.add_builtin_rules()
        raw = b"\x55\x57\x41\x54\x41\x55\x41\x56" + b"\x90" * 40

        prepared = engine.prepare_ghidra_scan([
            {"name": "sub_1000", "address": "0x1000", "bytes": raw.hex()}
        ])
        matches = engine.scan(prepared)

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_name"], "std::rt::lang_start_internal")
        self.assertEqual(matches[0]["library"], "builtin_patterns")

    def test_prepare_ghidra_scan_skips_bad_entries(self):
        engine = SignatureEngine()

        prepared = engine.prepare_ghidra_scan([
            {"name": "good", "address": "0x1", "bytes": "55 57 41"},
            {"name": "raw", "address": "0x2", "bytes": b"\x55\x57"},
            {"name": "badhex", "address": "0x3", "bytes": "zz"},
            {"name": "nodata", "address": "0x4"},
            "not-a-dict",
        ])

        self.assertEqual([entry["name"] for entry in prepared], ["good", "raw", "nodata"])
        self.assertEqual(prepared[0]["head32"], b"\x55\x57\x41")

    def test_prepare_ghidra_scan_rejects_non_list(self):
        self.assertEqual(SignatureEngine().prepare_ghidra_scan({"name": "x"}), [])

    def test_signature_from_ghidra_function(self):
        signature = signature_from_ghidra_function({
            "name": "func", "address": "0x10", "bytes": "55 57 41 54",
        })

        self.assertIsNotNone(signature)
        self.assertEqual(signature.pattern, b"\x55\x57\x41\x54")
        self.assertEqual(signature.info["address"], "0x10")
        self.assertIsNone(signature_from_ghidra_function({"name": "x", "bytes": "zz"}))
        self.assertIsNone(signature_from_ghidra_function({"name": "x"}))
        self.assertIsNone(signature_from_ghidra_function("nope"))

    def test_batch_generate_signatures_skips_invalid(self):
        library = batch_generate_signatures([
            {"name": "a", "bytes": "9090"},
            {"name": "b", "bytes": "nothex"},
        ])

        self.assertEqual(library.total, 1)
        self.assertEqual(library.name, "ghidra_export")

    def test_save_and_load_from_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = NetnodeStore("sigs", db_path=str(Path(tmp) / "sigs.db"))
            engine = SignatureEngine(store=store)
            engine.add_builtin_rules()

            self.assertTrue(engine.save_to_store("builtin_patterns"))
            self.assertFalse(engine.save_to_store("missing"))

            fresh = SignatureEngine(store=store)
            loaded = fresh.load_from_store("builtin_patterns")
            self.assertEqual(loaded.total, 30)
            self.assertIsNone(fresh.load_from_store("missing"))
            self.assertFalse(SignatureEngine().save_to_store("x"))
            store.close()


class TestNetnodeStore(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = str(Path(self._tmp.name) / "store.db")
        self.store = NetnodeStore("test", db_path=self.db_path)
        self.addCleanup(self.store.close)

    def test_value_roundtrip_and_defaults(self):
        self.assertFalse(self.store.exists("k"))
        self.assertTrue(self.store.set_value("k", {"a": [1, 2], "b": "text"}))

        self.assertTrue(self.store.exists("k"))
        self.assertEqual(self.store.get_value("k"), {"a": [1, 2], "b": "text"})
        self.assertEqual(self.store.get_value("missing", "fallback"), "fallback")

    def test_supval_overwrite_and_search(self):
        self.store.set_supval("func:0x401000", "annotation", {"tag": "crypto"})
        self.store.set_supval("func:0x402000", "annotation", {"tag": "net"})
        self.store.set_supval("func:0x401000", "annotation", {"tag": "crypto", "note": "x"})

        self.assertEqual(self.store.get_supval("func:0x401000", "annotation"),
                         {"tag": "crypto", "note": "x"})
        self.assertIsNone(self.store.get_supval("func:0x403000", "annotation"))
        self.assertEqual(self.store.search_by_supval("annotation", {"tag": "net"}), ["func:0x402000"])

    def test_blob_roundtrip_and_size(self):
        self.assertTrue(self.store.set_blob("sig_lib:x", b"\x00\x01\x02"))

        self.assertEqual(self.store.get_blob("sig_lib:x"), b"\x00\x01\x02")
        self.assertIsNone(self.store.get_blob("missing"))
        size = self.store.get_size()
        self.assertEqual(size["blobs"], 1)
        self.assertEqual(size["blob_size_bytes"], 3)
        self.assertEqual(size["nodes"], 1)

    def test_delete_removes_node_and_blob(self):
        self.store.set_blob("n", b"data")
        self.assertTrue(self.store.delete("n"))
        self.assertFalse(self.store.exists("n"))
        self.assertFalse(self.store.delete("n"))
        self.assertIsNone(self.store.get_blob("n"))

    def test_values_persist_across_instances(self):
        self.store.set_value("saved", {"phase": 2})
        self.store.close()

        reopened = NetnodeStore("test", db_path=self.db_path)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.get_value("saved"), {"phase": 2})

    def test_default_data_dir_follows_env(self):
        with patch.dict(os.environ, {"GHIDRA_MCP_DATA_DIR": self._tmp.name}):
            self.assertEqual(NetnodeStore.default_data_dir(), self._tmp.name)
            store = NetnodeStore("envns")
            self.addCleanup(store.close)
            self.assertTrue(store.get_stats()["db_path"].startswith(self._tmp.name))


class TestZ3Engine(unittest.TestCase):
    def test_mba_rewrites(self):
        engine = Z3Engine()

        self.assertEqual(engine.deobfuscate_mba("let r = (x ^ y) + 2*(x & y);"),
                         "let r = x + y;")
        self.assertEqual(engine.deobfuscate_mba("v = ~(~a | ~b);"), "v = a & b;")
        self.assertEqual(engine.deobfuscate_mba("r = (x << 5) + (x >> 27);"),
                         "r = rol(x, 5);")
        self.assertEqual(engine.deobfuscate_mba("r = (x << 5) + (x >> 26);"),
                         "r = (x << 5) + (x >> 26);")
        self.assertEqual(engine.deobfuscate_mba("v = (a + b) - (a & b);"), "v = a | b;")
        self.assertGreaterEqual(engine.get_stats()["mba_simplified"], 4)

    def test_infer_types(self):
        engine = Z3Engine()

        types = engine.infer_types({
            "zero": 0, "char": 0x41, "flag": 8, "small": 42,
            "small2": 0x81,
            "ptr": 0x7FF600000000, "neg64": 0xFFFFFFFFFFFFFFF6,
            "neg32": -10, "text": "abc",
        })

        self.assertEqual(types["zero"], "null")
        self.assertEqual(types["char"], "char('A')")
        self.assertEqual(types["flag"], "enum_flag")
        self.assertEqual(types["small"], "char('*')")
        self.assertEqual(types["small2"], "int")
        self.assertEqual(types["ptr"], "pointer")
        self.assertEqual(types["neg64"], "negative_int")
        self.assertEqual(types["neg32"], "int")
        self.assertEqual(types["text"], "unknown")
        self.assertEqual(engine.get_stats()["types_inferred"], 9)

    def test_symbolic_execute_without_z3(self):
        engine = Z3Engine()
        if engine.is_available:
            self.skipTest("z3 is installed in this environment")
        result = engine.symbolic_execute(["x > 1"])

        self.assertEqual(result["error"], "z3 is not installed")
        self.assertIsNone(result["sat"])
        self.assertEqual(result["model"], {})

    def test_symbolic_execute_with_z3(self):
        engine = Z3Engine()
        if not engine.is_available:
            self.skipTest("z3 is not installed in this environment")

        sat = engine.symbolic_execute(["x > 10", "x < 20", "y == x * 2"])
        unsat = engine.symbolic_execute(["x > 10", "x < 5"])
        pinned = engine.symbolic_execute(["x > 10"], {"x": 5})

        self.assertTrue(sat["sat"])
        self.assertTrue(11 <= sat["model"]["x"] <= 19)
        self.assertEqual(sat["model"]["y"], sat["model"]["x"] * 2)
        self.assertFalse(unsat["sat"])
        self.assertFalse(pinned["sat"])


class TestIDABridge(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = NetnodeStore("bridge", db_path=str(Path(self._tmp.name) / "bridge.db"))
        self.addCleanup(self.store.close)
        self.bridge = IDABridge(store=self.store)

    def test_analyze_pcode(self):
        result = self.bridge.analyze_pcode(PCODE)

        self.assertEqual(result["function"], "FUN_001000")
        self.assertEqual(result["basic_blocks"], 1)
        self.assertEqual(result["total_pcodes"], 6)
        self.assertEqual(result["high_pcodes"], 2)
        self.assertEqual(result["complexity"], "low")
        self.assertEqual(result["opcode_breakdown"]["CALL"], 3)
        self.assertEqual(result["call_targets"], ["0x401000"])
        self.assertTrue(result["has_indirect_calls"])
        self.assertTrue(result["has_branches"])

    def test_analyze_pcode_rejects_empty_or_non_dict(self):
        self.assertIn("error", self.bridge.analyze_pcode({}))
        self.assertIn("error", self.bridge.analyze_pcode("nope"))

    def test_detect_api_chains_matches_exported_names(self):
        chains = self.bridge.detect_api_chains(PCODE)

        by_api = {chain["api"]: chain for chain in chains}
        self.assertIn("WinExec", by_api)
        self.assertEqual(by_api["WinExec"]["severity"], "high")
        self.assertIn("Socket", by_api)
        self.assertEqual(by_api["Socket"]["severity"], "medium")
        self.assertEqual(len(chains), 2)

    def test_detect_api_chains_custom_list_and_numeric_only(self):
        self.assertEqual(self.bridge.detect_api_chains(PCODE, ["WinExec"]),
                         [{"type": "suspicious_api", "api": "WinExec",
                           "target": "WinExec", "severity": "high"}])
        numeric_only = {"basic_blocks": [{"pcodes": [
            {"mnemonic": "CALL", "inputs": [{"space": "ram", "offset": 0x401000}]}
        ]}]}
        self.assertEqual(self.bridge.detect_api_chains(numeric_only), [])

    def test_flirt_scan_program(self):
        raw = b"\x55\x57\x41\x54\x41\x55\x41\x56" + b"\x90" * 40
        result = self.bridge.flirt_scan_program([
            {"name": "sub_1000", "address": "0x1000", "bytes": raw.hex()}
        ])

        self.assertEqual(result["scanned"], 1)
        self.assertEqual(result["matches"], 1)
        self.assertEqual(result["libraries_found"], {"builtin_patterns": 1})
        self.assertEqual(result["match_details"][0]["identified_as"],
                         "std::rt::lang_start_internal")
        self.assertEqual(self.bridge.flirt_scan_program([])["scanned"], 0)

    def test_flirt_add_signatures_extends_existing_library(self):
        self.assertEqual(self.bridge.flirt_add_signatures("custom", {"f1": b"\xde\xad\xbe\xef"}), 1)
        self.assertEqual(self.bridge.flirt_add_signatures("custom", {"f2": b"\xca\xfe\xba\xbe"}), 1)

        library = self.bridge.sig_engine.get_library("custom")
        self.assertEqual(library.total, 2)
        matches = self.bridge.flirt_scan_program([
            {"name": "sub_1", "address": "0x1", "bytes": (b"\xde\xad\xbe\xef" + b"\x90" * 28).hex()}
        ])
        self.assertEqual(matches["match_details"][0]["identified_as"], "f1")

    def test_import_signatures_from_ghidra(self):
        count = self.bridge.import_signatures_from_ghidra([
            {"name": "a", "address": "0x1", "bytes": "9090"},
            {"name": "b", "bytes": "zz"},
        ])

        self.assertEqual(count, 1)
        self.assertIn("ghidra_export", self.bridge.list_signature_libraries())
        self.assertIsNotNone(self.store.get_blob("sig_lib:ghidra_export"))

    def test_annotation_and_state_roundtrip(self):
        self.bridge.save_function_annotation("0x401000", {"tag": "crypto"})
        self.assertEqual(self.bridge.get_function_annotations("0x401000"), {"tag": "crypto"})
        self.assertIsNone(self.bridge.get_function_annotations("0x402000"))

        self.bridge.save_analysis_state("phase", {"step": 2})
        self.assertEqual(self.bridge.load_analysis_state("phase"), {"step": 2})
        self.assertIsNone(self.bridge.load_analysis_state("missing"))

    def test_z3_optimize_code_without_z3(self):
        code = "int f(int x, int y) { return (x ^ y) + 2*(x & y) + 0x401000; }"

        result = self.bridge.z3_optimize_code(code)

        self.assertTrue(result["mba_optimized"])
        self.assertEqual(result["constants_analyzed"], 1)
        kinds = {item["type"] for item in result["suggestions"]}
        self.assertIn("mba_simplified", kinds)
        self.assertIn("type_hint", kinds)

    def test_z3_infer_function_types(self):
        result = self.bridge.z3_infer_function_types("f", {"v1": 0x401000, "v2": 0x41, "v3": 4096})

        self.assertEqual(result["function"], "f")
        self.assertEqual(result["inferred_types"]["v1"], "pointer")
        self.assertEqual(result["inferred_types"]["v2"], "char('A')")
        self.assertEqual(result["inferred_types"]["v3"], "int")
        self.assertIn("error", self.bridge.z3_infer_function_types("f", "nope"))

    def test_z3_path_analysis_requires_z3(self):
        if self.bridge.z3.is_available:
            self.skipTest("z3 is installed in this environment")
        self.assertEqual(self.bridge.z3_path_analysis(["x > 1"])["error"], "z3 is not installed")
        self.assertIn("error", self.bridge.z3_path_analysis("nope"))

    def test_get_signature_stats(self):
        stats = self.bridge.get_signature_stats()

        self.assertIn("builtin_patterns", stats["available_libraries"])
        self.assertIn("bridge_stats", stats)
        self.assertIn("signature_stats", stats)
        self.assertIn("netnode_size", stats)
        self.assertIn("z3_available", stats)


class TestIDABridgeTools(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        store = NetnodeStore("tools", db_path=str(Path(self._tmp.name) / "tools.db"))
        self.addCleanup(store.close)
        self.bridge = IDABridge(store=store)
        patcher = patch.object(tools, "get_bridge", return_value=self.bridge)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _run(self, coro):
        return json.loads(asyncio.run(coro))

    def test_json_and_argument_validation(self):
        bad_calls = [
            (tools.ida_flirt_scan, ("{}",)),
            (tools.ida_analyze_pcode, ("[]",)),
            (tools.ida_detect_chains, ("{}", "{}")),
            (tools.ida_save_annotation, ("", "{}")),
            (tools.ida_save_annotation, ("0x1", "not json")),
            (tools.ida_flirt_save_state, ("", "{}")),
            (tools.ida_add_signatures, ("lib", "[]")),
            (tools.ida_add_signatures, ("lib", json.dumps({"a": "zz"}))),
            (tools.ida_add_signatures, ("lib", "{}")),
            (tools.ida_import_sigs_from_ghidra, ("{}",)),
            (tools.ida_z3_types, ("f", "[]")),
            (tools.ida_z3_path, ("{}",)),
        ]
        for function, args in bad_calls:
            with self.assertRaises(dispatch.GhidraToolError, msg=function.__name__):
                asyncio.run(function(*args))

    def test_annotation_roundtrip_tools(self):
        saved = self._run(tools.ida_save_annotation("0x401000", '{"tag": "crypto"}'))
        loaded = self._run(tools.ida_get_annotation("0x401000"))
        missing = self._run(tools.ida_get_annotation("0x402000"))

        self.assertEqual(saved["status"], "saved")
        self.assertEqual(loaded["annotation"], {"tag": "crypto"})
        self.assertIsNone(missing["annotation"])

    def test_state_roundtrip_tools(self):
        self._run(tools.ida_flirt_save_state("phase", '{"step": 2}'))
        loaded = self._run(tools.ida_flirt_load_state("phase"))
        self.assertEqual(loaded["data"], {"step": 2})

    def test_signature_tools(self):
        added = self._run(tools.ida_add_signatures("custom", '{"myfunc": "deadbeef"}'))
        self.assertEqual(added["added"], 1)

        functions = [{"name": "sub_1", "address": "0x1",
                      "bytes": (b"\xde\xad\xbe\xef" + b"\x90" * 28).hex()}]
        scan = self._run(tools.ida_flirt_scan(json.dumps(functions)))
        self.assertEqual(scan["matches"], 1)

        imported = self._run(tools.ida_import_sigs_from_ghidra(
            json.dumps([{"name": "a", "bytes": "9090"}])
        ))
        self.assertEqual(imported["imported"], 1)

    def test_pcode_tools(self):
        analysis = self._run(tools.ida_analyze_pcode(json.dumps(PCODE)))
        self.assertEqual(analysis["function"], "FUN_001000")

        chains = self._run(tools.ida_detect_chains(json.dumps(PCODE), '["WinExec"]'))
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["api"], "WinExec")

    def test_z3_tools(self):
        optimized = self._run(tools.ida_z3_optimize("r = (x ^ y) + 2*(x & y);"))
        self.assertTrue(optimized["mba_optimized"])

        typed = self._run(tools.ida_z3_types("f", '{"v1": 4198400}'))
        self.assertEqual(typed["inferred_types"]["v1"], "pointer")

        if not self.bridge.z3.is_available:
            with self.assertRaises(dispatch.GhidraToolError):
                asyncio.run(tools.ida_z3_path('["x > 1"]'))
        else:
            path = self._run(tools.ida_z3_path('["x > 1", "x < 3"]'))
            self.assertTrue(path["sat"])

    def test_bridge_status_tool(self):
        status = self._run(tools.ida_bridge_status())
        self.assertIn("builtin_patterns", status["available_libraries"])


class TestIDABridgeRegistration(unittest.TestCase):
    NAMES = (
        "ida_flirt_scan", "ida_analyze_pcode", "ida_detect_chains",
        "ida_save_annotation", "ida_get_annotation", "ida_flirt_save_state",
        "ida_flirt_load_state", "ida_add_signatures", "ida_import_sigs_from_ghidra",
        "ida_z3_optimize", "ida_z3_types", "ida_z3_path", "ida_bridge_status",
    )
    WRITE_NAMES = frozenset({
        "ida_save_annotation", "ida_flirt_save_state",
        "ida_add_signatures", "ida_import_sigs_from_ghidra",
    })

    def test_names_registered_in_config_and_mcp(self):
        from bridge_mcp_ghidra.server import mcp

        for name in self.NAMES:
            self.assertIn(name, config.STATIC_TOOL_NAMES)
            self.assertIn(name, config.MANAGEMENT_TOOL_NAMES)
            tool = mcp._tool_manager._tools.get(name)
            self.assertIsNotNone(tool, name)
            self.assertEqual(tool.annotations.read_only_hint, name not in self.WRITE_NAMES, name)
            self.assertIsNone(tool.output_schema, name)

    def test_exports_exist_on_package(self):
        import bridge_mcp_ghidra as bridge

        for name in self.NAMES:
            self.assertTrue(callable(getattr(bridge, name)), name)


if __name__ == "__main__":
    unittest.main()
