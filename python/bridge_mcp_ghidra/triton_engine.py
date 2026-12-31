#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Triton-backed dynamic symbolic execution and taint analysis.

Triton is an optional dependency and is imported on first use only.
"""
import logging
from typing import Any, Dict, List, Optional

logging.getLogger("triton").setLevel(logging.ERROR)

_MAX_STEPS = 100
_TAINT_FLAGS = ("cf", "pf", "af", "zf", "sf", "of")


class TritonEngine:
    """Small wrapper around a TritonContext for x86-64 bytecode snippets."""

    def __init__(self):
        self._ctx = None
        self._triton = None
        self._stats = {"dse": 0, "taint": 0, "snapshots": 0}
        self._available = self._check()

    def _check(self) -> bool:
        try:
            import triton
            self._triton = triton
            return True
        except Exception:
            self._triton = None
            return False

    @property
    def is_available(self) -> bool:
        return self._available

    def _ensure(self):
        if not self._ctx:
            self._ctx = self._triton.TritonContext()
            self._ctx.setArchitecture(self._triton.ARCH.X86_64)

    def analyze_bytes(self, code_hex: str, addr: int = 0x1000,
                      symbolic_vars: Optional[List[str]] = None) -> Dict[str, Any]:
        """Symbolically execute up to 100 instructions of a bytecode snippet.

        Args:
            code_hex: hex bytecode, spaces allowed
            addr: load address
            symbolic_vars: register names to mark as symbolic

        Returns:
            {"steps": n, "rip": hex, "rax_sym": str} or {"error": ...}
        """
        if not self._available:
            return {"error": "Triton not available"}

        try:
            code = bytes.fromhex(code_hex.replace(" ", ""))
        except ValueError as exc:
            return {"error": f"Invalid hex bytecode: {exc}"}

        self._ensure()
        ctx = self._ctx
        ctx.setConcreteMemoryAreaValue(addr, code)
        ctx.setConcreteRegisterValue(ctx.registers.rip, addr)

        for name in symbolic_vars or []:
            register = getattr(ctx.registers, name, None)
            if register is not None:
                ctx.symbolizeRegister(register, f"sym_{name}")

        try:
            start = addr
            end = addr + len(code)
            steps = 0
            while steps < _MAX_STEPS:
                rip = ctx.getConcreteRegisterValue(ctx.registers.rip)
                if not (start <= rip < end):
                    break
                ctx.processing()
                steps += 1

            rax_symbolic = ""
            if symbolic_vars:
                expression = ctx.getSymbolicRegister(ctx.registers.rax)
                rax_symbolic = str(expression) if expression else ""

            result = {
                "steps": steps,
                "rip": hex(ctx.getConcreteRegisterValue(ctx.registers.rip)),
                "rax_sym": rax_symbolic,
            }
            self._stats["dse"] += 1
            return result
        except Exception as exc:
            return {"error": str(exc), "steps": 0}

    def taint_analysis(self, code_hex: str) -> Dict[str, Any]:
        """Mark rax tainted and report which registers/flags become tainted."""
        if not self._available:
            return {"error": "Triton not available"}

        try:
            code = bytes.fromhex(code_hex.replace(" ", ""))
        except ValueError as exc:
            return {"error": f"Invalid hex bytecode: {exc}"}

        self._ensure()
        ctx = self._ctx
        start = 0x1000
        ctx.setConcreteMemoryAreaValue(start, code)
        ctx.setConcreteRegisterValue(ctx.registers.rip, start)
        ctx.taintRegister(ctx.registers.rax)

        try:
            end = start + len(code)
            for _ in range(50):
                rip = ctx.getConcreteRegisterValue(ctx.registers.rip)
                if not (start <= rip < end):
                    break
                ctx.processing()

            result = {
                "rip_tainted": ctx.isRegisterTainted(ctx.registers.rip),
                "rax_tainted": ctx.isRegisterTainted(ctx.registers.rax),
                "flags_tainted": [name for name, tainted in self._taint_flags(ctx) if tainted],
            }
            self._stats["taint"] += 1
            return result
        except Exception as exc:
            return {"error": str(exc)}

    def _taint_flags(self, ctx) -> List[tuple]:
        flags = []
        for name in _TAINT_FLAGS:
            register = getattr(ctx.registers, name, None)
            if register is not None:
                flags.append((name, ctx.isRegisterTainted(register)))
        return flags

    def get_stats(self) -> Dict[str, Any]:
        return {"available": self._available, "stats": dict(self._stats)}
