"""Unit tests for the Bun standalone binary tools (``bun_standalone.py``).

Every fixture is a synthetic ``StandaloneModuleGraph`` assembled the way Bun's
writer lays it out (``src/StandaloneModuleGraph.zig``): data buffer, module
table, ``Offsets`` struct, trailer. No Bun binary, Ghidra, or network needed.
"""

import asyncio
import json
import struct
import tempfile
import unittest
from pathlib import Path

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from bridge_mcp_ghidra import bun_standalone as bun

TRAILER = bun.BUN_TRAILER


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def build_graph(modules, entry_point_id=0, flags=0x17C, with_header=True):
    """Assemble a Bun StandaloneModuleGraph from module dicts.

    Each module dict carries ``name`` (str) plus optional ``contents``,
    ``sourcemap`` and ``bytecode`` (bytes).
    """
    payload = bytearray()
    records = bytearray()
    for module in modules:
        name_bytes = module["name"].encode("utf-8")
        name_off = len(payload)
        payload += name_bytes + b"\0"  # Bun stores names NUL-terminated, length excludes NUL
        contents = module.get("contents", b"")
        contents_off = len(payload)
        payload += contents
        sourcemap = module.get("sourcemap", b"")
        sourcemap_off = len(payload)
        payload += sourcemap
        bytecode = module.get("bytecode", b"")
        bytecode_off = len(payload)
        payload += bytecode
        records += struct.pack(
            "<8I",
            name_off,
            len(name_bytes),
            contents_off,
            len(contents),
            sourcemap_off,
            len(sourcemap),
            bytecode_off,
            len(bytecode),
        )
        records += b"\0" * 16  # reserved
        records += bytes([1, 1, 1, 0])  # encoding latin1, loader js, esm, server side
    assert len(records) == bun.MODULE_RECORD_SIZE * len(modules)
    modules_off = len(payload)
    payload += records
    offsets = struct.pack(
        "<QIIIIII", len(payload), modules_off, len(records), entry_point_id, 0, 0, flags
    )
    body = bytes(payload) + offsets + TRAILER
    if not with_header:
        return body
    return struct.pack("<Q", len(body)) + body


def build_pe(section_name, section_bytes):
    """Minimal PE image with one section (no optional header)."""
    e_lfanew = 0x40
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0)
    raw_ptr = 0x100
    section = bytearray(40)
    section[0:8] = section_name.encode().ljust(8, b"\0")
    struct.pack_into(
        "<IIII", section, 8, len(section_bytes), 0x1000, len(section_bytes), raw_ptr
    )
    header = bytes(dos) + b"PE\0\0" + coff + bytes(section)
    return header.ljust(raw_ptr, b"\0") + section_bytes


def sample_modules():
    return [
        {
            "name": "B:/~BUN/root/app.exe",
            "contents": b"console.log('entry');\n",
            "sourcemap": b'{"version":3}',
        },
        {
            "name": "B:/~BUN/root/node_modules/pkg/index.js",
            "contents": b"export const answer = 42;\n",
            "bytecode": b"\x01" * 40,
        },
    ]


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)


# ---------------------------------------------------------------------------
# Graph parsing
# ---------------------------------------------------------------------------


class TestBunStandaloneGraph(TempDirTestCase):
    def test_parses_modules_entry_point_and_metadata(self):
        graph = bun.BunStandalone.from_bytes(
            build_graph(sample_modules(), flags=0x17C), "test"
        )

        self.assertGreater(graph.byte_count, 0)
        self.assertEqual(graph.flags, 0x17C)
        self.assertEqual(graph.entry_point_id, 0)
        self.assertEqual([m.index for m in graph.modules], [0, 1])
        self.assertEqual(graph.modules[0].name, "B:/~BUN/root/app.exe")
        self.assertEqual(graph.modules[0].contents, b"console.log('entry');\n")
        self.assertEqual(graph.modules[0].sourcemap, b'{"version":3}')
        self.assertTrue(graph.modules[0].is_entry)
        self.assertEqual(graph.entry_point.name, "B:/~BUN/root/app.exe")
        self.assertFalse(graph.modules[1].is_entry)
        self.assertEqual(graph.modules[1].module_format, "esm")
        self.assertEqual(graph.modules[1].loader, "js")
        self.assertEqual(graph.modules[1].encoding, "latin1")
        self.assertEqual(graph.modules[1].side, "server")

    def test_bytecode_is_measured_not_copied(self):
        graph = bun.BunStandalone.from_bytes(build_graph(sample_modules()), "test")
        module = graph.modules[1]
        self.assertEqual(module.bytecode_size, 40)
        self.assertEqual(module.summary()["bytecode_bytes"], 40)
        self.assertEqual(module.summary()["source_bytes"], len(module.contents))

    def test_entry_point_follows_entry_point_id(self):
        graph = bun.BunStandalone.from_bytes(
            build_graph(sample_modules(), entry_point_id=1), "test"
        )
        self.assertTrue(graph.modules[1].is_entry)
        self.assertEqual(graph.entry_point.index, 1)

    def test_trailer_missing_is_a_loud_error(self):
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.BunStandalone.from_bytes(b"not a bun executable", "test")
        self.assertIn("trailer", str(raised.exception))

    def test_graph_cut_inside_offsets_is_rejected(self):
        with self.assertRaises(bun.BunFormatError):
            bun.BunStandalone.from_bytes(b"short" + TRAILER, "test")

    def test_byte_count_overrun_is_rejected(self):
        blob = bytearray(build_graph(sample_modules()))
        offsets_pos = len(blob) - len(TRAILER) - bun.OFFSETS_SIZE
        struct.pack_into("<Q", blob, offsets_pos, 10**6)
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.BunStandalone.from_bytes(bytes(blob), "test")
        self.assertIn("byte_count", str(raised.exception))

    def test_module_table_length_must_be_a_multiple_of_52(self):
        blob = bytearray(build_graph(sample_modules()))
        offsets_pos = len(blob) - len(TRAILER) - bun.OFFSETS_SIZE
        struct.pack_into("<I", blob, offsets_pos + 12, 50)  # modules_len = 50
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.BunStandalone.from_bytes(bytes(blob), "test")
        self.assertIn("multiple of 52", str(raised.exception))

    def test_module_table_past_buffer_is_rejected(self):
        blob = bytearray(build_graph(sample_modules()))
        offsets_pos = len(blob) - len(TRAILER) - bun.OFFSETS_SIZE
        struct.pack_into("<I", blob, offsets_pos + 8, 10**6)  # modules_off
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.BunStandalone.from_bytes(bytes(blob), "test")
        self.assertIn("module table", str(raised.exception))

    def test_entry_point_id_outside_table_is_rejected(self):
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.BunStandalone.from_bytes(
                build_graph(sample_modules(), entry_point_id=2), "test"
            )
        self.assertIn("entry point id", str(raised.exception))

    def test_module_slice_past_buffer_is_rejected(self):
        blob = bytearray(build_graph(sample_modules()))
        # First module record starts right after the payload's string data:
        # locate it through the Offsets struct.
        offsets_pos = len(blob) - len(TRAILER) - bun.OFFSETS_SIZE
        modules_off = struct.unpack_from("<I", blob, offsets_pos + 8)[0]
        data_start = offsets_pos - struct.unpack_from("<Q", blob, offsets_pos)[0]
        record_start = data_start + modules_off
        struct.pack_into("<I", blob, record_start + 12, 10**6)  # contents_len
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.BunStandalone.from_bytes(bytes(blob), "test")
        self.assertIn("runs past", str(raised.exception))


# ---------------------------------------------------------------------------
# PE / appended-blob loading
# ---------------------------------------------------------------------------


class TestBunBinaryLocations(TempDirTestCase):
    def test_reads_the_bun_section_of_a_pe_file(self):
        pe = self.tmp / "app.exe"
        pe.write_bytes(build_pe(".bun", build_graph(sample_modules())))

        graph = bun.load_bun_standalone(pe)

        self.assertEqual(graph.location, "PE section .bun")
        self.assertEqual(len(graph.modules), 2)
        self.assertEqual(graph.entry_point.name, "B:/~BUN/root/app.exe")

    def test_pe_without_bun_section_lists_its_sections(self):
        pe = self.tmp / "plain.exe"
        blob = build_graph(sample_modules())
        pe.write_bytes(build_pe(".text", blob[:16]))

        with self.assertRaises(bun.BunFormatError) as raised:
            bun.load_bun_standalone(pe)
        message = str(raised.exception)
        self.assertIn("no .bun section", message)
        self.assertIn(".text", message)

    def test_reads_a_graph_appended_to_a_non_pe_file(self):
        elf = self.tmp / "app"
        elf.write_bytes(b"\x7fELF" + b"\0" * 100 + build_graph(sample_modules(), with_header=False))

        graph = bun.load_bun_standalone(elf)

        self.assertEqual(graph.location, "appended to the executable")
        self.assertEqual(len(graph.modules), 2)

    def test_missing_file_is_a_loud_error(self):
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.load_bun_standalone(self.tmp / "nope.exe")
        self.assertIn("file not found", str(raised.exception))

    def test_random_bytes_are_not_a_bun_executable(self):
        junk = self.tmp / "junk.bin"
        junk.write_bytes(b"\0" * 4096)
        with self.assertRaises(bun.BunFormatError) as raised:
            bun.load_bun_standalone(junk)
        self.assertIn("not a Bun standalone executable", str(raised.exception))


# ---------------------------------------------------------------------------
# summarize / extract
# ---------------------------------------------------------------------------


class TestSummarizeAndExtract(TempDirTestCase):
    def test_summarize_reports_counts_and_modules(self):
        pe = self.tmp / "app.exe"
        pe.write_bytes(build_pe(".bun", build_graph(sample_modules())))

        summary = bun.summarize_bun_binary(str(pe))

        self.assertEqual(summary["graph_location"], "PE section .bun")
        self.assertEqual(summary["module_count"], 2)
        self.assertEqual(summary["entry_point"], "B:/~BUN/root/app.exe")
        self.assertEqual(
            summary["total_source_bytes"], sum(len(m["contents"]) for m in sample_modules())
        )
        self.assertEqual(summary["total_bytecode_bytes"], 40)
        self.assertEqual(summary["modules"][0]["sourcemap_bytes"], len(b'{"version":3}'))
        self.assertTrue(summary["modules"][0]["entry"])
        self.assertFalse(summary["modules"][1]["entry"])

    def test_extract_writes_sources_and_sourcemaps(self):
        pe = self.tmp / "app.exe"
        pe.write_bytes(build_pe(".bun", build_graph(sample_modules())))
        out = self.tmp / "out"

        manifest = bun.extract_bun_modules(str(pe), str(out))

        self.assertEqual(manifest["extracted"], 2)
        files = {Path(f["path"]): f for f in manifest["files"]}
        entry_path = out / "app.exe"
        pkg_path = out / "node_modules" / "pkg" / "index.js"
        self.assertTrue(entry_path.is_file())
        self.assertEqual(entry_path.read_bytes(), b"console.log('entry');\n")
        self.assertTrue(pkg_path.is_file())
        self.assertEqual(pkg_path.read_bytes(), b"export const answer = 42;\n")
        self.assertEqual((out / "app.exe.map").read_bytes(), b'{"version":3}')
        self.assertEqual(files[entry_path]["sourcemap_path"], str(out / "app.exe.map"))
        self.assertNotIn("sourcemap_path", files[pkg_path])

    def test_default_output_dir_is_a_fresh_temp_directory(self):
        pe = self.tmp / "app.exe"
        pe.write_bytes(build_pe(".bun", build_graph(sample_modules())))

        manifest = bun.extract_bun_modules(str(pe))

        self.assertTrue(Path(manifest["output_dir"]).is_dir())
        self.assertEqual(manifest["extracted"], 2)

    def test_module_names_cannot_escape_the_output_directory(self):
        pe = self.tmp / "app.exe"
        modules = [
            {"name": "B:/~BUN/root/../../escape.js", "contents": b"escape"},
            {"name": "/etc/passwd", "contents": b"abs"},
            {"name": "C:\\proj\\nested\\mod.js", "contents": b"win"},
        ]
        pe.write_bytes(build_pe(".bun", build_graph(modules)))
        out = self.tmp / "out"

        manifest = bun.extract_bun_modules(str(pe), str(out))

        written = sorted(Path(f["path"]).relative_to(out).as_posix() for f in manifest["files"])
        self.assertEqual(written, ["escape.js", "etc/passwd", "proj/nested/mod.js"])
        self.assertFalse((self.tmp / "escape.js").exists())
        self.assertTrue(all(out in Path(f["path"]).parents for f in manifest["files"]))

    def test_module_name_with_nothing_usable_gets_an_indexed_name(self):
        self.assertEqual(str(bun._module_output_name("///", 7)), "module_007.js")

    def test_bunfs_prefix_is_dropped(self):
        self.assertEqual(
            str(bun._module_output_name("B:/~BUN/root/node_modules/pkg/index.js", 0)),
            "node_modules/pkg/index.js",
        )
        self.assertEqual(
            str(bun._module_output_name("$bunfs/root/src/main.ts", 0)),
            "src/main.ts",
        )


# ---------------------------------------------------------------------------
# MCP static tool wrappers
# ---------------------------------------------------------------------------


class TestBunStaticTools(TempDirTestCase):
    def test_analyze_bun_binary_tool_returns_json(self):
        import bridge_mcp_ghidra as bridge

        pe = self.tmp / "app.exe"
        pe.write_bytes(build_pe(".bun", build_graph(sample_modules())))

        payload = json.loads(asyncio.run(bridge.analyze_bun_binary(str(pe))))

        self.assertEqual(payload["module_count"], 2)
        self.assertEqual(payload["entry_point"], "B:/~BUN/root/app.exe")

    def test_analyze_bun_binary_tool_raises_tool_error(self):
        import bridge_mcp_ghidra as bridge

        junk = self.tmp / "junk.bin"
        junk.write_bytes(b"\0" * 128)

        with self.assertRaises(bridge.dispatch.GhidraToolError) as raised:
            asyncio.run(bridge.analyze_bun_binary(str(junk)))
        self.assertIn("not a Bun standalone executable", str(raised.exception))

    def test_extract_bun_modules_tool_writes_files(self):
        import bridge_mcp_ghidra as bridge

        pe = self.tmp / "app.exe"
        pe.write_bytes(build_pe(".bun", build_graph(sample_modules())))
        out = self.tmp / "out"

        payload = json.loads(asyncio.run(bridge.extract_bun_modules(str(pe), str(out))))

        self.assertEqual(payload["extracted"], 2)
        self.assertTrue((out / "app.exe").is_file())

    def test_extract_bun_modules_tool_raises_tool_error_on_unwritable_target(self):
        import bridge_mcp_ghidra as bridge

        pe = self.tmp / "app.exe"
        pe.write_bytes(build_pe(".bun", build_graph(sample_modules())))
        blocker = self.tmp / "blocker"
        blocker.write_text("a file, not a directory", encoding="utf-8")

        with self.assertRaises(bridge.dispatch.GhidraToolError):
            asyncio.run(bridge.extract_bun_modules(str(pe), str(blocker / "sub")))


if __name__ == "__main__":
    unittest.main()
