#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""IDA-style helpers built from bridge-side pieces.

The tools built on this module do not need IDA Pro. They emulate a few IDA
features on data the bridge already has:

- FLIRT-style function signature matching (``signature_engine.py``)
- PCode microcode summaries over the bridge's function PCode export
- netnode-style persistence for annotations and state (``netnode_store.py``)
- pattern and (with z3) solver-assisted hints for decompiled code
  (``z3_engine.py``)

One process-wide instance is shared through :func:`get_bridge`.
"""
import re
from typing import Any, Dict, List, Optional

from .netnode_store import NetnodeStore
from .signature_engine import (
    Signature,
    SignatureEngine,
    SignatureLibrary,
    batch_generate_signatures,
)
from .z3_engine import Z3Engine

#: APIs flagged by ``detect_api_chains`` when no custom list is given.
DEFAULT_SUSPICIOUS_APIS = (
    "VirtualAlloc", "WriteProcessMemory", "CreateThread", "WinExec", "Socket",
)
_HIGH_SEVERITY_APIS = frozenset({"WinExec", "WriteProcessMemory"})
_CALL_TARGET_FIELDS = ("name", "symbol", "label")


class IDABridge:
    """State and helpers behind the ``ida_*`` static tools."""

    def __init__(self, store: Optional[NetnodeStore] = None):
        self.store = store or NetnodeStore("ida_bridge")
        self.sig_engine = SignatureEngine(store=self.store)
        self.sig_engine.add_builtin_rules()
        self.z3 = Z3Engine()
        self._stats = {
            "flirt_scans": 0,
            "flirt_matches": 0,
            "pcode_analyses": 0,
            "netnode_ops": 0,
            "z3_optimizations": 0,
        }

    # -- FLIRT-style signatures -------------------------------------------

    def flirt_scan_program(self, functions_data: List[dict]) -> dict:
        """Scan a Ghidra function export against every registered library."""
        self._stats["flirt_scans"] += 1
        if not isinstance(functions_data, list) or not functions_data:
            return {"scanned": 0, "matches": 0, "libraries_found": {}, "match_details": []}

        prepared = self.sig_engine.prepare_ghidra_scan(functions_data)
        matches = self.sig_engine.scan(prepared)
        self._stats["flirt_matches"] += len(matches)

        libraries: Dict[str, int] = {}
        for match in matches:
            library = match.get("library", "unknown")
            libraries[library] = libraries.get(library, 0) + 1

        return {
            "scanned": len(prepared),
            "matches": len(matches),
            "libraries_found": libraries,
            "match_details": [
                {
                    "func": match["func_name"],
                    "address": match["address"],
                    "identified_as": match["matched_name"],
                    "library": match["library"],
                }
                for match in matches
            ],
        }

    def flirt_add_signatures(self, library_name: str,
                             patterns: Dict[str, bytes]) -> int:
        """Create (or extend) a library from ``{function name: pattern bytes}``."""
        library = SignatureLibrary(library_name)
        existing = self.sig_engine.get_library(library_name)
        if existing is not None:
            for signature in existing.all_signatures():
                library.add(signature)
        for func_name, pattern_bytes in patterns.items():
            library.add(Signature(func_name, library=library_name, pattern=pattern_bytes))
        self.sig_engine.add_library(library)
        self.sig_engine.save_to_store(library_name)
        return len(patterns)

    def list_signature_libraries(self) -> List[str]:
        return self.sig_engine.list_libraries()

    def import_signatures_from_ghidra(self, functions: List[dict],
                                      library_name: str = "ghidra_export") -> int:
        """Turn a Ghidra function export into a signature library and persist it."""
        library = batch_generate_signatures(functions, library_name)
        self.sig_engine.add_library(library)
        self.sig_engine.save_to_store(library.name)
        return library.total

    # -- PCode summaries ---------------------------------------------------

    def analyze_pcode(self, pcode_data: dict) -> dict:
        """Summarize PCode basic blocks: opcode counts, call targets, complexity."""
        self._stats["pcode_analyses"] += 1
        if not isinstance(pcode_data, dict) or not pcode_data:
            return {"error": "no pcode data"}

        func_name = pcode_data.get("name", "unknown")
        blocks = pcode_data.get("basic_blocks", []) or []
        high_pcodes = pcode_data.get("high_pcodes", []) or []

        op_counts: Dict[str, int] = {}
        call_targets: List[str] = []
        has_indirect = False
        has_branches = False

        for block in blocks if isinstance(blocks, list) else []:
            if not isinstance(block, dict):
                continue
            for pcode in block.get("pcodes", []) or []:
                if not isinstance(pcode, dict):
                    continue
                mnemonic = str(pcode.get("mnemonic", "?"))
                op_counts[mnemonic] = op_counts.get(mnemonic, 0) + 1
                if "INDIRECT" in str(pcode) or mnemonic in ("BRANCHIND", "CALLIND"):
                    has_indirect = True
                if mnemonic in ("CBRANCH", "BRANCH", "BRANCHIND"):
                    has_branches = True
                if mnemonic == "CALL":
                    for target in self._call_targets(pcode):
                        call_targets.append(target)

        high_op_counts: Dict[str, int] = {}
        for pcode in high_pcodes if isinstance(high_pcodes, list) else []:
            if isinstance(pcode, dict):
                mnemonic = str(pcode.get("mnemonic", "?"))
                high_op_counts[mnemonic] = high_op_counts.get(mnemonic, 0) + 1

        total_ops = sum(op_counts.values())
        complexity = "low"
        if total_ops > 100:
            complexity = "high"
        elif total_ops > 30:
            complexity = "medium"

        return {
            "function": func_name,
            "basic_blocks": len(blocks) if isinstance(blocks, list) else 0,
            "total_pcodes": total_ops,
            "high_pcodes": len(high_pcodes) if isinstance(high_pcodes, list) else 0,
            "complexity": complexity,
            "opcode_breakdown": dict(sorted(op_counts.items(), key=lambda item: -item[1])[:15]),
            "high_opcode_breakdown": dict(sorted(high_op_counts.items(), key=lambda item: -item[1])[:15]),
            "call_targets": call_targets[:20],
            "has_indirect_calls": has_indirect,
            "has_branches": has_branches,
        }

    @staticmethod
    def _call_targets(pcode: dict) -> List[str]:
        """Addresses/names referenced by a CALL PCode op's inputs."""
        targets: List[str] = []
        for operand in pcode.get("inputs", []) or []:
            if not isinstance(operand, dict):
                continue
            if operand.get("is_constant"):
                continue
            if operand.get("space") not in (None, "ram"):
                continue
            offset = operand.get("offset")
            if isinstance(offset, int):
                targets.append(f"0x{offset:X}")
            elif isinstance(offset, str) and offset:
                targets.append(offset if offset.startswith("0x") else f"0x{offset}")
        return targets

    def detect_api_chains(self, pcode_data: dict,
                          suspicious_apis: Optional[List[str]] = None) -> List[dict]:
        """Flag CALL targets whose exported names match suspicious APIs.

        PCode exports often carry only numeric call targets; names are matched
        when an input entry has a ``name``/``symbol``/``label`` field.
        """
        apis = list(suspicious_apis) if suspicious_apis else list(DEFAULT_SUSPICIOUS_APIS)
        blocks = (pcode_data or {}).get("basic_blocks", []) if isinstance(pcode_data, dict) else []
        chains: List[dict] = []
        seen = set()

        for block in blocks if isinstance(blocks, list) else []:
            if not isinstance(block, dict):
                continue
            for pcode in block.get("pcodes", []) or []:
                if not isinstance(pcode, dict) or pcode.get("mnemonic") != "CALL":
                    continue
                for operand in pcode.get("inputs", []) or []:
                    if not isinstance(operand, dict):
                        continue
                    labels = [str(operand.get(field)) for field in _CALL_TARGET_FIELDS
                              if operand.get(field)]
                    for label in labels:
                        for api in apis:
                            key = (api.lower(), label.lower())
                            if api.lower() in label.lower() and key not in seen:
                                seen.add(key)
                                chains.append({
                                    "type": "suspicious_api",
                                    "api": api,
                                    "target": label,
                                    "severity": "high" if api in _HIGH_SEVERITY_APIS else "medium",
                                })
        return chains

    # -- netnode persistence ----------------------------------------------

    def save_analysis_state(self, key: str, data: Any) -> None:
        self.store.set_value(key, data)
        self._stats["netnode_ops"] += 1

    def load_analysis_state(self, key: str) -> Any:
        self._stats["netnode_ops"] += 1
        return self.store.get_value(key)

    def save_function_annotation(self, func_addr: str, annotation: dict) -> None:
        self.store.set_supval(f"func:{func_addr}", "annotation", annotation)
        self._stats["netnode_ops"] += 1

    def get_function_annotations(self, func_addr: str) -> Optional[dict]:
        return self.store.get_supval(f"func:{func_addr}", "annotation")

    # -- z3-assisted hints -------------------------------------------------

    def z3_optimize_code(self, decompiled_code: str) -> dict:
        """Rewrite MBA idioms and emit type hints for large hex constants."""
        rewritten = self.z3.deobfuscate_mba(decompiled_code)
        suggestions = []
        if rewritten != decompiled_code:
            suggestions.append({
                "type": "mba_simplified",
                "detail": "mixed boolean-arithmetic idiom rewritten",
                "result": rewritten[:200],
            })

        constants = set()
        for match in re.finditer(r"\b0x[0-9a-fA-F]+\b", decompiled_code):
            value = int(match.group(0), 16)
            if value > 0x1000:
                constants.add(value)
        for value in sorted(constants)[:10]:
            hint = self.z3.infer_types({"val": value}).get("val", "")
            if hint not in ("int", "enum_flag"):
                suggestions.append({
                    "type": "type_hint",
                    "detail": f"constant 0x{value:X} may be {hint}",
                })

        self._stats["z3_optimizations"] += 1
        return {
            "suggestions": suggestions,
            "mba_optimized": rewritten != decompiled_code,
            "constants_analyzed": len(constants),
        }

    def z3_infer_function_types(self, func_name: str, arg_values: dict) -> dict:
        """Classify argument values and report them under the function name."""
        if not isinstance(arg_values, dict):
            return {"error": "arg_values must be a JSON object"}
        inferred = self.z3.infer_types(arg_values)
        self._stats["z3_optimizations"] += 1
        return {"function": func_name, "inferred_types": inferred}

    def z3_path_analysis(self, conditions: list) -> dict:
        """Check whether path conditions are satisfiable (needs z3)."""
        if not isinstance(conditions, list):
            return {"error": "conditions must be a JSON array"}
        result = self.z3.symbolic_execute([str(condition) for condition in conditions])
        self._stats["z3_optimizations"] += 1
        return result

    # -- status ------------------------------------------------------------

    def get_signature_stats(self) -> dict:
        return {
            "bridge_stats": dict(self._stats),
            "signature_stats": self.sig_engine.get_stats(),
            "netnode_size": self.store.get_size(),
            "z3_available": self.z3.is_available,
            "available_libraries": self.list_signature_libraries(),
        }


_bridge: Optional[IDABridge] = None


def get_bridge() -> IDABridge:
    """Return the process-wide IDABridge, constructing it on first use."""
    global _bridge
    if _bridge is None:
        _bridge = IDABridge()
    return _bridge
