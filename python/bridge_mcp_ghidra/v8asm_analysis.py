#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Cross-function analysis over v8asm disassembly and decompiler output.

The functions here work on plain text: whatever ``v8asm`` prints for a
function or a script. Nothing in this module imports v8asm or executes
bytecode.

Capabilities:

1. Call graph extraction -- call edges between functions in disassembly
2. Dataflow hints -- context slot and variable references in decompiler output
3. Closure analysis -- ``CreateClosure`` / ``CreateFunctionContext`` sites
4. Complexity metrics -- instruction, branch, call and return counts
5. Obfuscation heuristics -- Nop density, runtime call density, wide opcodes
"""
import re
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set


class V8AsmAnalysis:
    """Cross-function analysis over v8asm output: call graph, closures, complexity."""

    def __init__(self):
        self._stats = {"callgraph_depth": 0, "functions_analyzed": 0, "closures_found": 0}

    def extract_callgraph(self, disasm_output: str) -> Dict[str, Any]:
        """Extract the call graph from v8asm disassembly output.

        Args:
            disasm_output: full text output of a v8asm disassembly

        Returns:
            {"functions": [...], "calls": [...], "graph": {...}}
        """
        functions = self._parse_functions(disasm_output)
        self._stats["functions_analyzed"] = len(functions)

        calls = []
        call_graph: Dict[str, List[str]] = defaultdict(list)

        for func in functions:
            name = func["name"]
            # Look for CALL and CALL_RUNTIME instructions in the body.
            for line in func["body"]:
                # Matches CALL <addr/rN> and CALL_RUNTIME <name>.
                m = re.search(r"CALL(?:_RUNTIME)?[^a-zA-Z]*\s+(\S+)", line)
                if m:
                    target = m.group(1).strip(",; ")
                    calls.append({
                        "from": name,
                        "to": target,
                        "at_offset": func.get("offset", 0),
                    })
                    call_graph[name].append(target)

        depth = self._calc_depth(call_graph)
        self._stats["callgraph_depth"] = depth

        return {
            "function_count": len(functions),
            "call_count": len(calls),
            "max_depth": depth,
            "functions": functions,
            "calls": calls,
            "graph": {k: sorted(set(v)) for k, v in call_graph.items()},
        }

    def analyze_dataflow(self, decompiler_output: str) -> Dict[str, Any]:
        """Summarise context slot and variable references in decompiler output.

        Args:
            decompiler_output: pseudo-JS text produced by the v8asm decompiler

        Returns:
            {"variables": {...}, "context_slots": [...], "cross_function": [...]}
        """
        lines = decompiler_output.split("\n")
        context_slots = []
        cross_func_refs = []
        variables = defaultdict(list)

        for i, line in enumerate(lines):
            if "context_slot" in line or "script_context" in line:
                context_slots.append({
                    "line": i,
                    "text": line.strip(),
                })

            # Calls written as "<name>(1234)" (decoder-style calls).
            for m in re.finditer(r"([a-zA-Z_]\w*)\s*\(\s*(\d+)\s*\)", line):
                cross_func_refs.append({
                    "caller_func": m.group(1),
                    "arg": int(m.group(2)),
                    "line": i,
                })

            # Variable assignments.
            for m in re.finditer(r"(?:let\s+)?([a-zA-Z_]\w*)\s*=", line):
                var = m.group(1)
                if var not in ("let", "var", "const", "function", "return",
                               "if", "else", "for", "while", "do", "switch"):
                    variables[var].append({"line": i, "text": line.strip()})

        return {
            "context_slots": len(context_slots),
            "cross_func_refs": len(cross_func_refs),
            "variables": {k: len(v) for k, v in variables.items()},
            "context_slot_details": context_slots[:20],
            "cross_func_details": cross_func_refs[:20],
        }

    def analyze_closures(self, disasm_output: str) -> Dict[str, Any]:
        """Find closure creation sites and SharedFunctionInfo indentation depth.

        Args:
            disasm_output: v8asm disassembly output

        Returns:
            {"closures": [...], "max_depth": N, "tree": [...]}
        """
        closures = []
        depth_map = defaultdict(int)

        for line in disasm_output.split("\n"):
            if "CreateClosure" in line or "CreateFunctionContext" in line:
                closures.append(line.strip())
            # Indentation level of SFI entries hints at closure nesting.
            m = re.match(r"^(\s*)(SFI|SharedFunctionInfo)", line)
            if m:
                indent = len(m.group(1))
                depth_map[line.strip()[:60]] = indent // 2

        max_depth = max(depth_map.values()) if depth_map else 0
        self._stats["closures_found"] = len(closures)

        return {
            "closure_count": len(closures),
            "sfi_count": len(depth_map),
            "max_depth": max_depth,
            "closures": closures[:20],
        }

    def measure_complexity(self, disasm_output: str) -> Dict[str, Any]:
        """Compute per-function instruction, branch, call and return counts.

        Returns:
            {"per_function": [...], "totals": {...}}
        """
        functions = self._parse_functions(disasm_output)
        per_func = []

        for func in functions:
            body = func["body"]
            inst_count = len(body)
            branch_count = sum(1 for l in body if "JUMP" in l or "Jump" in l or "Branch" in l)
            call_count = sum(1 for l in body if "CALL" in l)
            ret_count = sum(1 for l in body if "Return" in l)

            per_func.append({
                "name": func["name"],
                "offset": func.get("offset", 0),
                "instructions": inst_count,
                "branches": branch_count,
                "calls": call_count,
                "returns": ret_count,
                "complexity": "high" if inst_count > 200 else (
                    "medium" if inst_count > 50 else "low"),
            })

        totals = {
            "total_functions": len(per_func),
            "total_instructions": sum(f["instructions"] for f in per_func),
            "total_branches": sum(f["branches"] for f in per_func),
            "total_calls": sum(f["calls"] for f in per_func),
        }

        return {"per_function": per_func, "totals": totals}

    def detect_obfuscation(self, disasm_output: str) -> Dict[str, Any]:
        """Score bytecode-level obfuscation indicators.

        Checks:

        - unusually high ``Nop`` density
        - excessive ``CallRuntime`` counts
        - runs of three or more consecutive ``Nop`` lines
        - many large (8+ hex digit) constants, possibly obfuscation keys
        - frequent ``Wide`` / ``ExtraWide`` opcodes

        Returns:
            {"score": 0-100, "indicators": [...], "details": {...}}
        """
        lines = disasm_output.split("\n")
        indicators = []
        score = 0

        # 1. Nop density.
        nop_count = sum(1 for l in lines if "Nop" in l or "nop" in l)
        nop_ratio = nop_count / max(len(lines), 1)
        if nop_ratio > 0.05:
            indicators.append(f"High Nop density: {nop_count}/{len(lines)} ({nop_ratio:.1%})")
            score += min(30, int(nop_ratio * 200))

        # 2. CallRuntime density.
        rt_call_count = sum(1 for l in lines if "CallRuntime" in l or "CALL_RUNTIME" in l)
        if rt_call_count > 50:
            indicators.append(f"Excessive CallRuntime: {rt_call_count}")
            score += min(25, rt_call_count // 10)

        # 3. Dead code sequences (repeated Nop / jump lines).
        seq_count = 0
        for i in range(len(lines) - 3):
            if all("Nop" in lines[i + j] for j in range(3)):
                seq_count += 1
        if seq_count > 3:
            indicators.append(f"Dead code sequences (3+ consecutive Nops): {seq_count}")
            score += 20

        # 4. Large constants (possible obfuscation keys).
        large_consts = set()
        for m in re.finditer(r"0x([0-9a-fA-F]{8,})", disasm_output):
            large_consts.add(m.group()[:20])
        if len(large_consts) > 10:
            indicators.append(f"Large constants (possible obfuscation keys): {len(large_consts)}")
            score += min(15, len(large_consts))

        # 5. Wide / ExtraWide opcode usage.
        wide_count = sum(1 for l in lines if "Wide" in l or "ExtraWide" in l)
        if wide_count > 20:
            indicators.append(f"High Wide/ExtraWide usage: {wide_count}")
            score += 10

        risk = "high" if score > 50 else ("medium" if score > 20 else "low")

        return {
            "score": score,
            "risk": risk,
            "indicators": indicators,
            "details": {
                "nop_count": nop_count,
                "call_runtime_count": rt_call_count,
                "large_constants": len(large_consts),
                "wide_instructions": wide_count,
            },
        }

    def full_report(self, disasm_output: str) -> Dict[str, Any]:
        """Combined report: call graph, complexity, obfuscation and closures."""
        callgraph = self.extract_callgraph(disasm_output)
        complexity = self.measure_complexity(disasm_output)
        obfuscation = self.detect_obfuscation(disasm_output)
        closures = self.analyze_closures(disasm_output)

        return {
            "callgraph": {
                "functions": callgraph["function_count"],
                "calls": callgraph["call_count"],
                "max_depth": callgraph["max_depth"],
            },
            "complexity": complexity["totals"],
            "obfuscation": obfuscation,
            "closures": {
                "count": closures["closure_count"],
                "max_depth": closures["max_depth"],
            },
            "top_complex": sorted(
                complexity["per_function"],
                key=lambda x: -x["instructions"]
            )[:10],
        }

    # -- internals ---------------------------------------------------------

    def _parse_functions(self, text: str) -> List[Dict[str, Any]]:
        """Split disassembly text into per-function blocks.

        Recognises ``function <name>`` headers (optionally prefixed with
        ``#``) and bytecode block headers (``# bytecode #``, ``SFI``,
        ``SharedFunctionInfo``). Lines starting with ``#`` or ``//`` are
        treated as comments and not counted as instructions.
        """
        functions = []
        lines = text.split("\n")
        current_func = None
        current_body = []
        func_pattern = re.compile(r"^(?:#\s*)?function\s+(\S+)|"
                                  r"^(?:# bytecode #|SFI|SharedFunctionInfo)", re.I)

        for line in lines:
            m = func_pattern.search(line)
            if m:
                if current_func:
                    current_func["body"] = current_body
                    functions.append(current_func)
                name = m.group(1) if m.lastindex and m.group(1) else f"func_{len(functions)}"
                current_func = {
                    "name": name,
                    "offset": len(functions),
                    "body": [],
                }
                current_body = []
            elif current_func:
                stripped = line.strip()
                if stripped and not stripped.startswith("#") and not stripped.startswith("//"):
                    current_body.append(stripped)

        if current_func:
            current_func["body"] = current_body
            functions.append(current_func)

        return functions

    def _calc_depth(self, graph: Dict[str, List[str]]) -> int:
        """Maximum call depth of the graph, by DFS (cycles are cut at depth 100)."""
        visited: Set[str] = set()
        max_depth = [0]

        def dfs(node: str, depth: int):
            if depth > 100:  # guard against cycles
                return
            max_depth[0] = max(max_depth[0], depth)
            visited.add(node)
            for child in graph.get(node, []):
                if child not in visited:
                    dfs(child, depth + 1)

        for root in graph:
            if root not in visited:
                dfs(root, 1)

        return max_depth[0]

    def get_stats(self) -> dict:
        return dict(self._stats)


_instance: Optional[V8AsmAnalysis] = None


def get_analysis() -> V8AsmAnalysis:
    global _instance
    if _instance is None:
        _instance = V8AsmAnalysis()
    return _instance
