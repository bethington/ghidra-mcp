#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Miasm-backed disassembly of short bytecode snippets.

Miasm is an optional dependency and is imported on first use only. The
disassembler works on an in-memory buffer; block splitting follows control
flow, and addresses are reported relative to ``addr``.
"""
import logging
from typing import Any, Dict

logging.getLogger("miasm").setLevel(logging.ERROR)

# Tool callers use short names; the miasm Machine registry uses its own.
_ARCH_ALIASES = {
    "x86": "x86_32",
    "x64": "x86_64",
    "arm": "arml",
    "arm64": "aarch64l",
    "mips": "mips32l",
    "ppc": "ppc32b",
}


class MiasmEngine:
    """Thin wrapper that disassembles a byte string with miasm."""

    def __init__(self):
        self._stats = {"disasm": 0, "ir": 0}
        self._available = self._check()

    def _check(self) -> bool:
        try:
            from miasm.analysis.machine import Machine
            Machine("x86_64")
            return True
        except Exception:
            return False

    @property
    def is_available(self) -> bool:
        return self._available

    def disasm_bytes(self, code_hex: str, arch: str = "x86_64",
                     addr: int = 0x1000) -> Dict[str, Any]:
        """Disassemble a hex byte string, reporting instruction addresses from ``addr``."""
        if not self._available:
            return {"error": "Miasm not available"}

        try:
            from miasm.analysis.machine import Machine
            from miasm.core.locationdb import LocationDB

            raw = code_hex.replace(" ", "").replace("\n", "").replace("\t", "")
            if not raw:
                return {"error": "empty bytecode", "instructions": []}
            code = bytes.fromhex(raw)
            arch_name = _ARCH_ALIASES.get(arch, arch)
            loc_db = LocationDB()
            machine = Machine(arch_name)

            # dis_engine's buffer starts at offset 0: dis_multiblock() takes an
            # offset into the buffer, not a virtual address. Passing addr
            # (0x1000) made miasm read past the buffer.
            mdis = machine.dis_engine(bs=code, loc_db=loc_db)
            asm_cfg = mdis.dis_multiblock(0)

            instructions = []
            block_count = 0
            for block in asm_cfg.blocks:
                block_count += 1
                for instr in getattr(block, "lines", []) or []:
                    instructions.append({
                        "addr": hex(addr + instr.offset),
                        "mnem": instr.name,
                        "args": str(instr.args),
                    })

            self._stats["disasm"] += 1
            return {
                "arch": arch_name,
                "instructions": instructions,
                "blocks": block_count,
                "available": True,
            }
        except ValueError as exc:
            return {"error": f"Invalid hex bytecode: {exc}", "instructions": []}
        except Exception as exc:
            return {"error": str(exc), "instructions": []}

    def get_stats(self) -> Dict[str, Any]:
        return {"available": self._available, "stats": dict(self._stats)}
