"""Read the module graph a Bun standalone executable embeds.

``bun build --compile`` appends a ``StandaloneModuleGraph`` to the executable: the
bundled JavaScript sources, optional sourcemaps and compiled bytecode, followed
by the module table, an ``Offsets`` struct and a fixed trailer. On Windows the
graph sits in a ``.bun`` PE section; on ELF and Mach-O it is appended to the
file. The layout, from Bun's ``src/StandaloneModuleGraph.zig``::

    [u64 size, PE section only]  data buffer  [module table]  [Offsets]  [trailer]

    trailer       = b"\\n---- Bun! ----\\n"
    Offsets       = byte_count: u64, modules: StringPointer, entry_point_id: u32,
                    exec_argv: StringPointer, flags: u32        (32 bytes)
    StringPointer = offset: u32, length: u32      (relative to the data buffer)
    module record = 52 bytes: name, contents, sourcemap, bytecode as
                    StringPointers, 16 reserved bytes, then u8 encoding,
                    u8 loader, u8 module_format, u8 side

Everything here is stdlib-only, so reading a binary adds no wheel dependency.
"""

from __future__ import annotations

import re
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

BUN_TRAILER = b"\n---- Bun! ----\n"
BUN_SECTION_NAME = ".bun"
OFFSETS_SIZE = 32
MODULE_RECORD_SIZE = 52

ENCODING_NAMES = {0: "binary", 1: "latin1", 2: "utf8"}
LOADER_NAMES = {0: "file", 1: "js", 9: "wasm", 10: "napi"}
MODULE_FORMAT_NAMES = {0: "none", 1: "esm", 2: "cjs"}
SIDE_NAMES = {0: "server", 1: "client"}

# A Mach-O code signature can follow the trailer; scan enough of the tail to
# find it there as well as on ELF files, where it is the last thing in the file.
_TRAILER_SCAN_BYTES = 4 * 1024 * 1024


class BunFormatError(ValueError):
    """The file is not a Bun standalone executable, or its module graph is corrupt."""


@dataclass(frozen=True)
class BunModule:
    """One embedded module: its name, source bytes and bytecode metadata."""

    index: int
    name: str
    contents: bytes
    sourcemap: bytes | None
    bytecode_size: int
    encoding: str
    loader: str
    module_format: str
    side: str
    is_entry: bool

    def summary(self) -> dict:
        return {
            "index": self.index,
            "name": self.name,
            "source_bytes": len(self.contents),
            "sourcemap_bytes": len(self.sourcemap) if self.sourcemap else 0,
            "bytecode_bytes": self.bytecode_size,
            "encoding": self.encoding,
            "loader": self.loader,
            "module_format": self.module_format,
            "side": self.side,
            "entry": self.is_entry,
        }


@dataclass(frozen=True)
class BunStandalone:
    """A parsed standalone module graph."""

    location: str
    byte_count: int
    flags: int
    entry_point_id: int
    modules: tuple[BunModule, ...]

    @classmethod
    def from_bytes(cls, blob: bytes, location: str) -> BunStandalone:
        """Parse the graph out of a ``.bun`` section or an appended blob."""
        trailer_pos = blob.rfind(BUN_TRAILER)
        if trailer_pos < 0:
            raise BunFormatError(
                f"not a Bun standalone executable: trailer {BUN_TRAILER!r} not found"
            )
        offsets_pos = trailer_pos - OFFSETS_SIZE
        if offsets_pos < 0:
            raise BunFormatError("Bun graph is truncated: it ends inside the Offsets struct")
        (
            byte_count,
            modules_off,
            modules_len,
            entry_point_id,
            _argv_off,
            _argv_len,
            flags,
        ) = struct.unpack_from("<QIIIIII", blob, offsets_pos)
        data_start = offsets_pos - byte_count
        if data_start < 0:
            raise BunFormatError(
                f"Bun Offsets byte_count {byte_count} overruns the "
                f"{offsets_pos} bytes before the Offsets struct"
            )
        payload = blob[data_start:offsets_pos]
        modules = _parse_module_table(payload, modules_off, modules_len, entry_point_id)
        return cls(
            location=location,
            byte_count=byte_count,
            flags=flags,
            entry_point_id=entry_point_id,
            modules=modules,
        )

    @property
    def entry_point(self) -> BunModule | None:
        if 0 <= self.entry_point_id < len(self.modules):
            return self.modules[self.entry_point_id]
        return None


def _read_slice(payload: bytes, offset: int, length: int, what: str) -> bytes:
    if length == 0:
        return b""
    if offset + length > len(payload):
        raise BunFormatError(
            f"Bun {what} (offset {offset}, length {length}) runs past the "
            f"{len(payload)}-byte data buffer"
        )
    return payload[offset : offset + length]


def _parse_module_table(
    payload: bytes, offset: int, length: int, entry_point_id: int
) -> tuple[BunModule, ...]:
    if length % MODULE_RECORD_SIZE:
        raise BunFormatError(
            f"Bun module table length {length} is not a multiple of {MODULE_RECORD_SIZE}"
        )
    if offset + length > len(payload):
        raise BunFormatError(
            f"Bun module table (offset {offset}, length {length}) runs past the "
            f"{len(payload)}-byte data buffer"
        )
    count = length // MODULE_RECORD_SIZE
    if count and entry_point_id >= count:
        raise BunFormatError(
            f"Bun entry point id {entry_point_id} is outside the {count}-module table"
        )
    modules: list[BunModule] = []
    for index in range(count):
        start = offset + index * MODULE_RECORD_SIZE
        record = payload[start : start + MODULE_RECORD_SIZE]
        (
            name_off,
            name_len,
            contents_off,
            contents_len,
            sourcemap_off,
            sourcemap_len,
            bytecode_off,
            bytecode_len,
        ) = struct.unpack_from("<8I", record, 0)
        name = _read_slice(payload, name_off, name_len, f"module {index} name").decode(
            "utf-8", "replace"
        )
        if bytecode_len:
            _read_slice(payload, bytecode_off, bytecode_len, f"module {index} bytecode")
        modules.append(
            BunModule(
                index=index,
                name=name,
                contents=_read_slice(
                    payload, contents_off, contents_len, f"module {index} ({name}) contents"
                ),
                sourcemap=(
                    _read_slice(
                        payload, sourcemap_off, sourcemap_len, f"module {index} ({name}) sourcemap"
                    )
                    if sourcemap_len
                    else None
                ),
                bytecode_size=bytecode_len,
                encoding=ENCODING_NAMES.get(record[48], f"unknown({record[48]})"),
                loader=LOADER_NAMES.get(record[49], f"unknown({record[49]})"),
                module_format=MODULE_FORMAT_NAMES.get(record[50], f"unknown({record[50]})"),
                side=SIDE_NAMES.get(record[51], f"unknown({record[51]})"),
                is_entry=index == entry_point_id,
            )
        )
    return tuple(modules)


def _read_pe_section(file_path: Path, section_name: str = BUN_SECTION_NAME) -> bytes | None:
    """Return the raw bytes of a PE section; None when the file is not a PE image.

    A PE image without the requested section raises: a Bun-compiled Windows
    executable always carries ``.bun``, so its absence means this is a different
    kind of binary, and listing the sections says which one.
    """
    with file_path.open("rb") as fh:
        dos = fh.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            return None
        e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
        fh.seek(e_lfanew)
        if fh.read(4) != b"PE\0\0":
            return None
        coff = fh.read(20)
        if len(coff) < 20:
            raise BunFormatError(f"{file_path}: truncated PE COFF header")
        section_count = struct.unpack_from("<H", coff, 2)[0]
        optional_size = struct.unpack_from("<H", coff, 16)[0]
        fh.seek(e_lfanew + 24 + optional_size)
        table = fh.read(section_count * 40)
        if len(table) != section_count * 40:
            raise BunFormatError(f"{file_path}: truncated PE section table")
        names: list[str] = []
        for index in range(section_count):
            entry = table[index * 40 : (index + 1) * 40]
            name = entry[:8].rstrip(b"\0").decode("ascii", "replace")
            names.append(name)
            if name != section_name:
                continue
            raw_size, raw_ptr = struct.unpack_from("<II", entry, 16)
            fh.seek(raw_ptr)
            data = fh.read(raw_size)
            if len(data) != raw_size:
                raise BunFormatError(
                    f"{file_path}: section {section_name} runs past the end of the file"
                )
            return data
    raise BunFormatError(
        f"{file_path}: PE file has no {section_name} section "
        f"(sections: {', '.join(names) or 'none'})"
    )


def load_bun_standalone(file_path: str | Path) -> BunStandalone:
    """Parse the embedded module graph of a Bun standalone executable."""
    path = Path(file_path)
    if not path.is_file():
        raise BunFormatError(f"file not found: {file_path}")

    section = _read_pe_section(path)
    if section is not None:
        return BunStandalone.from_bytes(section, location=f"PE section {BUN_SECTION_NAME}")

    size = path.stat().st_size
    with path.open("rb") as fh:
        tail_start = max(0, size - _TRAILER_SCAN_BYTES)
        fh.seek(tail_start)
        tail = fh.read()
        rel = tail.rfind(BUN_TRAILER)
        if rel < 0:
            raise BunFormatError(
                f"{file_path}: not a Bun standalone executable (no {BUN_TRAILER!r} "
                f"trailer in the last {size - tail_start} bytes)"
            )
        offsets_pos = tail_start + rel - OFFSETS_SIZE
        if offsets_pos < 0:
            raise BunFormatError(f"{file_path}: Bun graph is truncated: no room for the Offsets")
        fh.seek(offsets_pos)
        offsets = fh.read(OFFSETS_SIZE)
        if len(offsets) != OFFSETS_SIZE:
            raise BunFormatError(f"{file_path}: Bun Offsets struct is truncated")
        byte_count = struct.unpack_from("<Q", offsets, 0)[0]
        data_start = offsets_pos - byte_count
        if data_start < 0:
            raise BunFormatError(f"{file_path}: Bun byte_count {byte_count} overruns the file")
        fh.seek(data_start)
        blob = fh.read(byte_count + OFFSETS_SIZE + len(BUN_TRAILER))
    return BunStandalone.from_bytes(blob, location="appended to the executable")


def summarize_bun_binary(file_path: str) -> dict:
    """JSON-ready summary of a Bun standalone executable's module graph."""
    graph = load_bun_standalone(file_path)
    return {
        "file": str(file_path),
        "graph_location": graph.location,
        "byte_count": graph.byte_count,
        "flags": graph.flags,
        "entry_point_id": graph.entry_point_id,
        "entry_point": graph.entry_point.name if graph.entry_point else None,
        "module_count": len(graph.modules),
        "total_source_bytes": sum(len(m.contents) for m in graph.modules),
        "total_bytecode_bytes": sum(m.bytecode_size for m in graph.modules),
        "modules": [m.summary() for m in graph.modules],
    }


_BUNFS_MARKERS = ("/~BUN/root/", "/$bunfs/root/", "~BUN/root/", "$bunfs/root/")
_UNSAFE_PATH_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')


def _module_output_name(name: str, index: int) -> PurePosixPath:
    """Turn a module name (``B:/~BUN/root/app.exe``) into a relative output path.

    Everything up to and including ``~BUN/root/`` is dropped and ``..`` parts
    are discarded, so a module can never write outside the output directory.
    """
    cleaned = name.replace("\\", "/")
    for marker in _BUNFS_MARKERS:
        pos = cleaned.find(marker)
        if pos != -1:
            cleaned = cleaned[pos + len(marker) :]
            break
    else:
        if len(cleaned) >= 2 and cleaned[1] == ":":
            cleaned = cleaned[2:]
        cleaned = cleaned.lstrip("/")
    parts = [
        _UNSAFE_PATH_CHARS.sub("_", part)
        for part in PurePosixPath(cleaned).parts
        if part not in ("", ".", "..", "/")
    ]
    parts = [part for part in parts if part not in ("", ".", "..")]
    if not parts:
        parts = [f"module_{index:03d}.js"]
    return PurePosixPath(*parts)


def extract_bun_modules(file_path: str, output_dir: str = "") -> dict:
    """Write every module embedded in a Bun standalone executable to ``output_dir``."""
    graph = load_bun_standalone(file_path)
    target = Path(output_dir) if output_dir else Path(tempfile.mkdtemp(prefix="bun_modules_"))
    target.mkdir(parents=True, exist_ok=True)

    files: list[dict] = []
    for module in graph.modules:
        relative = _module_output_name(module.name, module.index)
        destination = target.joinpath(*relative.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(module.contents)
        entry = {
            "index": module.index,
            "name": module.name,
            "path": str(destination),
            "bytes": len(module.contents),
        }
        if module.sourcemap:
            map_path = destination.with_name(destination.name + ".map")
            map_path.write_bytes(module.sourcemap)
            entry["sourcemap_path"] = str(map_path)
        files.append(entry)

    return {
        "file": str(file_path),
        "output_dir": str(target),
        "extracted": len(files),
        "files": files,
    }

