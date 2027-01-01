"""Unit tests for the JavaScript bundle summarizer (``js_bundle.py``).

Every fixture is a small synthetic bundle; no JavaScript engine, Ghidra, or
network is needed.
"""

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from bridge_mcp_ghidra import js_bundle as jb  # noqa: E402


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)


# ---------------------------------------------------------------------------
# stats
# ---------------------------------------------------------------------------


class TestStats(unittest.TestCase):
    def test_counts_match_the_source(self):
        source = (
            "function alpha(a, b) { return a + b; }\n"
            "const beta = (x) => alpha(x, 1);\n"
            'const mod = require("./mod.js");\n'
            "import { thing } from './esm.mjs';\n"
            "export default beta;\n"
        )

        stats = jb.analyze_js_bundle_text(source)["stats"]

        self.assertEqual(stats["chars"], len(source))
        self.assertEqual(stats["lines"], 5)
        self.assertEqual(stats["function_defs"], 1)
        self.assertEqual(stats["arrow_functions"], 1)
        self.assertEqual(stats["require_calls"], 1)
        self.assertEqual(stats["import_statements"], 1)
        self.assertEqual(stats["export_statements"], 1)

    def test_empty_source_has_zeroed_stats(self):
        summary = jb.analyze_js_bundle_text("")

        self.assertEqual(summary["stats"]["chars"], 0)
        self.assertEqual(summary["stats"]["lines"], 0)
        self.assertEqual(summary["stats"]["avg_line_length"], 0.0)
        self.assertEqual(summary["modules"], [])
        self.assertEqual(summary["urls"], [])


# ---------------------------------------------------------------------------
# module wrappers
# ---------------------------------------------------------------------------


class TestModuleWrappers(unittest.TestCase):
    def test_esbuild_wrappers_are_recognised(self):
        source = (
            "var modA = (() => {\n"
            "  var __defProp = Object.defineProperty;\n"
            "  var modB = __esm(() => {\n"
            "    function helperOne(a, b) { return a + b; }\n"
            "    function ab() {}\n"
            "  });\n"
            "})();\n"
        )

        modules = jb.analyze_js_bundle_text(source)["modules"]

        self.assertEqual(
            modules,
            [
                {"name": "modA", "kind": "esbuild_iife"},
                {"name": "modB", "kind": "esbuild_lazy"},
                {"name": "helperOne", "kind": "function"},
            ],
        )

    def test_short_function_names_are_not_modules(self):
        source = "function ab() {}\nfunction abc() {}\n"

        modules = jb.analyze_js_bundle_text(source)["modules"]

        self.assertEqual(modules, [{"name": "abc", "kind": "function"}])

    def test_duplicate_wrapper_names_are_listed_once(self):
        source = "var modA = (() => {\nvar modA = (() => {\n"

        modules = jb.analyze_js_bundle_text(source)["modules"]

        self.assertEqual(modules, [{"name": "modA", "kind": "esbuild_iife"}])

    def test_wrapper_list_is_capped(self):
        source = "".join(f"var mod{i} = (() => {{\n" for i in range(jb.MAX_MODULES + 10))

        modules = jb.analyze_js_bundle_text(source)["modules"]

        self.assertEqual(len(modules), jb.MAX_MODULES)
        self.assertEqual(modules[0]["name"], "mod0")


# ---------------------------------------------------------------------------
# urls, env vars, versions, flags
# ---------------------------------------------------------------------------


class TestLiterals(unittest.TestCase):
    def test_urls_are_collected_and_sorted(self):
        source = (
            'const a = "https://api.example.com/v1/items";\n'
            'const b = "http://cdn.example.com/app.js";\n'
            'const c = "file:///opt/app/config.json";\n'
            'const d = "https://api.example.com/v1/items";\n'
        )

        urls = jb.analyze_js_bundle_text(source)["urls"]

        self.assertEqual(
            urls,
            [
                "file:///opt/app/config.json",
                "http://cdn.example.com/app.js",
                "https://api.example.com/v1/items",
            ],
        )

    def test_short_http_tokens_are_not_urls(self):
        urls = jb.analyze_js_bundle_text('const s = "http://a";')["urls"]
        self.assertEqual(urls, [])

    def test_env_vars_cover_dot_and_bracket_access(self):
        source = (
            "if (process.env.MY_API_KEY) {}\n"
            'const env = process.env["NODE_ENV"];\n'
            "const again = process.env.NODE_ENV;\n"
        )

        env_vars = jb.analyze_js_bundle_text(source)["env_vars"]

        self.assertEqual(env_vars, ["MY_API_KEY", "NODE_ENV"])

    def test_versions_include_four_part_and_prerelease(self):
        source = (
            'const a = "1.4.5";\n'
            'const b = "13.6.233.10";\n'
            'const c = "2.0.0-beta.1";\n'
            'const d = "1.2";\n'
        )

        versions = jb.analyze_js_bundle_text(source)["versions"]

        self.assertEqual(versions, ["1.4.5", "13.6.233.10", "2.0.0-beta.1"])

    def test_feature_flags_exclude_env_var_names(self):
        source = (
            'const name = "FEATURE_NEW_UI";\n'
            'const retries = "MAX_RETRIES";\n'
            'if (process.env.MY_API_KEY) { const x = "MY_API_KEY"; }\n'
            'const notAFlag = "lowercase_name";\n'
            'const tooShort = "AB_C";\n'
        )

        flags = jb.analyze_js_bundle_text(source)["feature_flags"]

        self.assertEqual(flags, ["FEATURE_NEW_UI", "MAX_RETRIES"])

    def test_literal_lists_are_capped(self):
        source = "".join(f'const u{i} = "https://example.com/{i}";\n' for i in range(50))

        urls = jb.analyze_js_bundle_text(source)["urls"]

        self.assertEqual(len(urls), jb.MAX_URLS)
        self.assertEqual(urls, sorted(urls))


# ---------------------------------------------------------------------------
# module specifiers, bun paths, call hotspots, strings
# ---------------------------------------------------------------------------


class TestBundleStructure(unittest.TestCase):
    def test_module_specifiers_keep_relative_and_file_paths(self):
        source = (
            'const a = require("./chunk-abc.js");\n'
            "import x from './x.mjs';\n"
            'const lazy = import("./lazy.js");\n'
            'const pkg = require("lib/core.js");\n'
            'const builtin = require("fs");\n'
            'import y from "lodash";\n'
        )

        specifiers = jb.analyze_js_bundle_text(source)["module_specifiers"]

        self.assertEqual(
            specifiers,
            ["./chunk-abc.js", "./lazy.js", "./x.mjs", "lib/core.js"],
        )

    def test_bun_virtual_paths_are_reported(self):
        source = (
            'const a = "B:/~BUN/root/app.js";\n'
            'const b = "$bunfs/root/x.js";\n'
            'const c = "/~BUN/root/y.js";\n'
        )

        paths = jb.analyze_js_bundle_text(source)["bun_paths"]

        self.assertEqual(
            paths,
            ["$bunfs/root/x.js", "/~BUN/root/y.js", "B:/~BUN/root/app.js"],
        )

    def test_call_hotspots_rank_and_drop_rare_methods(self):
        source = (
            "obj.foo(1); obj.foo(2); obj.foo(3); obj.foo(4);\n"
            "obj.zzz(1); obj.zzz(2); obj.zzz(3);\n"
            "obj.aaa(1); obj.aaa(2); obj.aaa(3);\n"
            "obj.bar(1); obj.bar(2);\n"
        )

        hotspots = jb.analyze_js_bundle_text(source)["call_hotspots"]

        self.assertEqual(
            hotspots,
            [
                {"method": "foo", "calls": 4},
                {"method": "aaa", "calls": 3},
                {"method": "zzz", "calls": 3},
            ],
        )

    def test_strings_skip_urls_paths_specifiers_and_short_literals(self):
        key_like = "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2"
        source = (
            'const a = "https://example.com/x";\n'
            'const b = "B:/~BUN/root/app.js";\n'
            'const c = "./chunk-abc.js";\n'
            f'const d = "{key_like}";\n'
            'const e = "hello world from bundle";\n'
            'const f = "short";\n'
            'const g = "feature description for users";\n'
        )

        strings = jb.analyze_js_bundle_text(source)["strings"]

        self.assertEqual(
            strings,
            ["feature description for users", "hello world from bundle"],
        )

    def test_strings_prefer_longer_values_and_are_capped(self):
        source = "".join(
            f'const s{i} = "some sentence padded to length {i}";\n' for i in range(60)
        )

        strings = jb.analyze_js_bundle_text(source)["strings"]

        self.assertEqual(len(strings), jb.MAX_STRINGS)
        self.assertEqual(strings, sorted(strings, key=lambda v: (-len(v), v)))

    def test_string_scanner_handles_escapes_and_comment_apostrophes(self):
        source = (
            "// don't pair this apostrophe with the next quote\n"
            'const a = "say \\"hi\\" to the whole team";\n'
            'const b = "second meaningful sentence";\n'
        )

        strings = jb.analyze_js_bundle_text(source)["strings"]

        self.assertEqual(
            strings,
            ['say \\"hi\\" to the whole team', "second meaningful sentence"],
        )


# ---------------------------------------------------------------------------
# file loading and the static tool
# ---------------------------------------------------------------------------


class TestSummarizeJsBundle(TempDirTestCase):
    def test_summarize_reports_file_and_bytes(self):
        bundle = self.tmp / "bundle.js"
        source = 'const target = "https://api.example.com/v1/items";\n'
        bundle.write_text(source, encoding="utf-8")

        summary = jb.summarize_js_bundle(bundle)

        self.assertEqual(summary["file"], str(bundle))
        self.assertEqual(summary["file_bytes"], bundle.stat().st_size)
        self.assertEqual(summary["urls"], ["https://api.example.com/v1/items"])

    def test_missing_file_is_a_loud_error(self):
        with self.assertRaises(jb.JsBundleError) as raised:
            jb.summarize_js_bundle(self.tmp / "nope.js")
        self.assertIn("file not found", str(raised.exception))

    def test_empty_file_is_rejected(self):
        empty = self.tmp / "empty.js"
        empty.write_text("   \n", encoding="utf-8")
        with self.assertRaises(jb.JsBundleError) as raised:
            jb.summarize_js_bundle(empty)
        self.assertIn("file is empty", str(raised.exception))


class TestAnalyzeJsBundleTool(TempDirTestCase):
    def test_tool_returns_json_summary(self):
        import bridge_mcp_ghidra as bridge

        bundle = self.tmp / "bundle.js"
        bundle.write_text(
            'const name = "FEATURE_NEW_UI";\nconst url = "https://api.example.com/v1";\n',
            encoding="utf-8",
        )

        payload = json.loads(asyncio.run(bridge.analyze_js_bundle(str(bundle))))

        self.assertEqual(payload["urls"], ["https://api.example.com/v1"])
        self.assertEqual(payload["feature_flags"], ["FEATURE_NEW_UI"])
        self.assertEqual(payload["file"], str(bundle))

    def test_tool_raises_ghidra_tool_error_on_missing_file(self):
        import bridge_mcp_ghidra as bridge

        with self.assertRaises(bridge.dispatch.GhidraToolError) as raised:
            asyncio.run(bridge.analyze_js_bundle(str(self.tmp / "nope.js")))
        self.assertIn("file not found", str(raised.exception))

    def test_tool_is_registered_as_read_only_static_tool(self):
        import bridge_mcp_ghidra
        from bridge_mcp_ghidra import config
        from bridge_mcp_ghidra.server import mcp

        self.assertIn("analyze_js_bundle", config.STATIC_TOOL_NAMES)
        self.assertIn("analyze_js_bundle", config.MANAGEMENT_TOOL_NAMES)
        tool = mcp._tool_manager._tools["analyze_js_bundle"]
        self.assertTrue(tool.annotations.read_only_hint)
        self.assertTrue(hasattr(bridge_mcp_ghidra, "analyze_js_bundle"))


if __name__ == "__main__":
    unittest.main()
