#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Disassembly of raw byte strings with Capstone.

Capstone is an optional dependency, imported on first use. Without it the
disassembler reports ``Capstone not installed`` and the bridge still starts.

Supported architectures: ``x86`` (``x64`` is an alias with ``bits=64``),
``arm`` and ``arm64``.
"""
import importlib.util
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

#: Architecture names accepted by :meth:`CapstoneDisassembler.disasm`.
ARCHES = ("x86", "x64", "arm", "arm64")


@dataclass
class Instruction:
    """One decoded instruction."""

    address: int
    mnemonic: str
    operands: str
    bytes: bytes
    size: int
    backend: str = "capstone"

    def __str__(self) -> str:
        text = f"0x{self.address:X}: {self.mnemonic} {self.operands}".rstrip()
        return text


@dataclass
class DisasmResult:
    """Result of a disassembly request."""

    arch: str
    bits: int
    instructions: List[Instruction] = field(default_factory=list)
    backend: str = "capstone"
    errors: List[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "\n".join(str(instruction) for instruction in self.instructions)

    def to_dict(self, available_backends: Optional[List[str]] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "backend": self.backend,
            "arch": self.arch,
            "bits": self.bits,
            "instructions": [str(instruction) for instruction in self.instructions],
            "count": len(self.instructions),
            "errors": list(self.errors),
        }
        if available_backends is not None:
            payload["available_backends"] = available_backends
        return payload


class CapstoneDisassembler:
    """Disassemble byte strings with Capstone when it is installed."""

    def __init__(self):
        self._cs = None
        if importlib.util.find_spec("capstone") is not None:
            try:
                import capstone
                self._cs = capstone
            except Exception:
                self._cs = None

    @property
    def is_available(self) -> bool:
        return self._cs is not None

    def available_backends(self) -> List[str]:
        return ["capstone"] if self.is_available else []

    def _arch_constants(self, arch: str, bits: int):
        """Return ``(cs_arch, cs_mode)`` for an architecture, or ``None``."""
        cs = self._cs
        if arch == "x64":
            arch, bits = "x86", 64
        if arch == "x86":
            mode = cs.CS_MODE_64 if bits == 64 else cs.CS_MODE_32
            return cs.CS_ARCH_X86, mode
        if arch == "arm":
            return cs.CS_ARCH_ARM, cs.CS_MODE_ARM
        if arch == "arm64":
            cs_arch = getattr(cs, "CS_ARCH_ARM64",
                              getattr(cs, "CS_ARCH_AARCH64", cs.CS_ARCH_ARM))
            return cs_arch, cs.CS_MODE_ARM
        return None

    def disasm(self, code: bytes, arch: str = "x86", bits: int = 64,
               start_addr: int = 0, count: int = 0) -> DisasmResult:
        """Disassemble ``code`` and return the decoded instructions.

        Args:
            code: raw bytes
            arch: one of ``x86``, ``x64``, ``arm``, ``arm64``
            bits: 32 or 64 (used by x86; x64 implies 64)
            start_addr: address reported for the first instruction
            count: stop after this many instructions (0 = all)
        """
        result = DisasmResult(arch=arch, bits=bits, backend="capstone")
        if not self.is_available:
            result.errors.append("Capstone not installed")
            return result

        constants = self._arch_constants(arch, bits)
        if constants is None:
            result.errors.append(f"Unsupported arch: {arch}")
            return result

        cs_arch, cs_mode = constants
        try:
            md = self._cs.Cs(cs_arch, cs_mode)
            md.detail = False
            md.skipdata = True
            for insn in md.disasm(code, start_addr, count):
                result.instructions.append(Instruction(
                    address=insn.address,
                    mnemonic=insn.mnemonic,
                    operands=insn.op_str,
                    bytes=bytes(insn.bytes),
                    size=insn.size,
                    backend="capstone",
                ))
        except Exception as exc:
            result.errors.append(str(exc))
        return result
