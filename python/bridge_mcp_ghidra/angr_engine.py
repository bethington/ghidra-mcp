#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Angr-backed symbolic execution, CFG and call-graph analysis.

Angr is an optional dependency: importing this module does not import angr.
``AngrEngine`` checks availability on construction and each method re-imports
what it needs, so the bridge works (and reports "not installed") without it.

Capabilities:

1. load a binary into an angr project
2. build a CFG and analyse the call graph (NetworkX)
3. whole-program symbolic execution with simple register constraints and
   find/avoid addresses
4. value-set analysis (VFG) and data dependency graph (DDG)
5. raw PCode disassembly through PyPCode
"""
import logging
import os
from typing import Any, Dict, List, Optional

logging.getLogger("angr").setLevel(logging.ERROR)

_REGISTER_CONSTRAINT_OPS = (">=", "<=", "==", ">", "<")


class AngrEngine:
    """Angr symbolic execution + CFG/call-graph helpers."""

    def __init__(self, timeout_ms: int = 30000):
        self._project = None
        self._cfg = None
        self._timeout = timeout_ms
        self._stats = {"loaded": 0, "cfg_built": 0, "symex": 0, "pcode_analyses": 0}
        self._available = self._check_available()

    def _check_available(self) -> Dict[str, Any]:
        status: Dict[str, Any] = {}
        try:
            import angr
            status["angr"] = getattr(angr, "__version__", True)
        except Exception:
            status["angr"] = False
        try:
            import pypcode
            status["pypcode"] = getattr(pypcode, "__version__", True)
        except Exception:
            status["pypcode"] = False
        try:
            import claripy  # noqa: F401
            status["claripy"] = True
        except Exception:
            status["claripy"] = False
        try:
            import networkx  # noqa: F401
            status["networkx"] = True
        except Exception:
            status["networkx"] = False
        return status

    @property
    def is_available(self) -> bool:
        return bool(self._available.get("angr"))

    def get_available(self) -> Dict[str, Any]:
        return dict(self._available)

    # -- binary loading ----------------------------------------------------

    def load_binary(self, path: str, arch: str = "auto") -> Dict[str, Any]:
        """Load a binary into an angr project."""
        if not os.path.exists(path):
            return {"error": f"File not found: {path}"}
        if not self.is_available:
            return {"error": "Angr not installed", "available": self.get_available()}

        try:
            import angr
            self._project = angr.Project(path, auto_load_libs=False)
            self._stats["loaded"] += 1
            return {
                "file": os.path.basename(path),
                "arch": str(self._project.arch),
                "entry": hex(self._project.entry),
            }
        except Exception as exc:
            return {"error": str(exc)}

    # -- CFG / call graph --------------------------------------------------

    def build_cfg(self, resolve_indirect: bool = True) -> Dict[str, Any]:
        """Build a fast CFG and return its size."""
        if not self._project:
            return {"error": "No binary loaded"}
        try:
            self._cfg = self._project.analyses.CFGFast()
            self._stats["cfg_built"] += 1
            return {
                "nodes": len(list(self._cfg.graph.nodes())),
                "edges": len(list(self._cfg.graph.edges())),
                "functions": len(self._cfg.functions),
            }
        except Exception as exc:
            return {"error": str(exc)}

    def analyze_call_graph(self) -> Dict[str, Any]:
        """Build the call graph as a NetworkX DiGraph and report node/edge counts."""
        if not self._cfg:
            return {"error": "Build CFG first"}
        try:
            import networkx as nx
        except Exception as exc:
            return {"error": f"networkx not available: {exc}"}

        graph = nx.DiGraph()
        for func_addr, func in self._cfg.functions.items():
            name = func.name if func.name else hex(func_addr)
            graph.add_node(name)
            for _call_site, targets in func.call_sites.items():
                for target in targets:
                    target_func = self._cfg.functions.get(target)
                    target_name = target_func.name if target_func else hex(target)
                    graph.add_edge(name, target_name)

        return {
            "nodes": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "density": nx.density(graph),
        }

    # -- symbolic execution ------------------------------------------------

    def symbolic_execute(self, target_func: str = "",
                         constraints: List[str] = None,
                         find_addr: int = 0,
                         avoid_addr: int = 0) -> Dict[str, Any]:
        """Explore paths from ``target_func`` (or the entry point).

        Constraints are simple three-token strings such as ``"rax >= 0x1000"``.
        ``find_addr`` stops exploration at the first state reaching the
        address; ``avoid_addr`` prunes states that reach the other address.

        Returns:
            {"found": bool, "active": n, "deadended": n, "errored": n}
        """
        if not self._project:
            return {"error": "No binary loaded"}
        if not self.is_available:
            return {"error": "Angr not installed"}

        self._stats["symex"] += 1
        try:
            import angr
        except Exception as exc:
            return {"error": str(exc)}

        state = None
        if target_func and self._cfg:
            for addr, func in self._cfg.functions.items():
                if func.name == target_func:
                    state = self._project.factory.entry_state(
                        addr=addr,
                        add_options={angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS},
                    )
                    break

        if state is None:
            state = self._project.factory.entry_state(
                add_options={angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS},
            )

        for condition in constraints or []:
            try:
                parts = str(condition).split()
                if len(parts) < 3 or parts[1] not in _REGISTER_CONSTRAINT_OPS:
                    continue
                reg = getattr(state.regs, parts[0], None)
                if reg is None:
                    continue
                value = int(parts[2], 0)
                op = parts[1]
                if op == ">=":
                    state.add_constraints(reg >= value)
                elif op == "<=":
                    state.add_constraints(reg <= value)
                elif op == "==":
                    state.add_constraints(reg == value)
                elif op == ">":
                    state.add_constraints(reg > value)
                elif op == "<":
                    state.add_constraints(reg < value)
            except Exception:
                continue

        simgr = self._project.factory.simulation_manager(state)
        try:
            if find_addr:
                simgr.explore(find=find_addr, avoid=avoid_addr or None, num_find=1)
            else:
                simgr.run(n=50)
        except Exception as exc:
            return {"error": str(exc)}

        found_states = getattr(simgr, "found", None) or []
        result: Dict[str, Any] = {
            "found": len(found_states) > 0,
            "active": len(simgr.active),
            "deadended": len(simgr.deadended),
            "errored": len(simgr.errored) if hasattr(simgr, "errored") else 0,
        }

        if result["found"]:
            found_state = found_states[0]
            registers = {}
            for name in ("rax", "rbx", "rcx", "rdx", "rdi", "rsi", "rsp", "rbp"):
                try:
                    value = getattr(found_state.regs, name)
                    if value.symbolic:
                        registers[name] = f"symbolic({value})"
                    else:
                        registers[name] = hex(found_state.solver.eval(value))
                except Exception:
                    registers[name] = "?"
            result["registers"] = registers

        return result

    # -- VSA / DDG ---------------------------------------------------------

    def value_set_analysis(self, func_name: str = "") -> Dict[str, Any]:
        """Run a VFG value-set analysis."""
        if not self._project or not self._cfg:
            return {"error": "Load + CFG first"}
        try:
            from angr.analyses import VFG
            vfg = self._project.analysis(VFG)
            self._stats["vsa"] = self._stats.get("vsa", 0) + 1
            return {
                "vfg_nodes": len(vfg.final_state_annos) if hasattr(vfg, "final_state_annos") else 0,
                "analyzed": True,
            }
        except Exception as exc:
            return {"error": str(exc)}

    def data_dependency(self, func_name: str, var_offset: int = 0) -> Dict[str, Any]:
        """Run a DDG data-dependency analysis for a function."""
        if not self._project:
            return {"error": "No binary loaded"}
        try:
            from angr.analyses import DDG
            cfg = self._cfg or self._project.analysis(self._project.analyses.CFGFast)
            function = None
            for _addr, func in cfg.functions.items():
                if func.name == func_name:
                    function = func
                    break
            if not function:
                return {"error": f"Function {func_name} not found"}

            self._project.analysis(DDG, call_depth=2)
            self._stats["ddg"] = self._stats.get("ddg", 0) + 1
            return {"function": func_name, "depths": 2, "analyzed": True}
        except Exception as exc:
            return {"error": str(exc)}

    # -- PCode via PyPCode -------------------------------------------------

    def pcode_analyze(self, bytes_hex: str, arch: str = "x86:LE:64:default") -> Dict[str, Any]:
        """Disassemble raw bytes with PyPCode and return the first 20 instructions."""
        if not self._available.get("pypcode"):
            return {"error": "PyPCode not available"}
        try:
            from pypcode import Context
            code = bytes.fromhex(bytes_hex.replace(" ", ""))
            ctx = Context(arch)
            disasm = ctx.disassemble(code, 0x1000)
            insns = list(disasm.instructions)[:20]

            details = []
            for insn in insns:
                details.append({
                    "addr": hex(insn.addr),
                    "mnem": insn.mnem,
                    "body": insn.body[:16] if isinstance(insn.body, str) else str(insn.body)[:16],
                })

            self._stats["pcode_analyses"] += 1
            return {"instructions": len(insns), "details": details}
        except Exception as exc:
            return {"error": str(exc)}

    def get_stats(self) -> Dict[str, Any]:
        return {"available": self.get_available(), "stats": dict(self._stats)}
