#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Z3-backed helpers for decompiled code and path constraints.

Z3 is optional and imported on first use. Two passes work without it:

- ``deobfuscate_mba`` rewrites fixed mixed boolean-arithmetic identities
  (``(x ^ y) + 2*(x & y)`` -> ``x + y`` and similar) by pattern
- ``infer_types`` classifies integer values (null, char, enum flag, int,
  pointer, negative)

``symbolic_execute`` asks Z3 whether a list of Python-style constraints is
satisfiable. Constraints are parsed with :mod:`ast` and only integer
literals, variables, comparisons, boolean operators and bit arithmetic are
accepted; nothing is passed to ``eval``.
"""
import ast
import operator
import re
from typing import Any, Dict, List, Optional

_BINARY_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
}
_UNARY_OPS = {
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
}
_COMPARE_OPS = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}

_ENUM_VALUES = frozenset({1, 2, 4, 8, 16, 32, 64, 128, 256})

_MBA_RULES = (
    (re.compile(
        r"\(?([A-Za-z_]\w*)\s*<<\s*(\d+)\)?\s*\+\s*\(?\1\s*>>\s*(\d+)\)?"
    ), None),  # custom replacer below
    (re.compile(
        r"\(([A-Za-z_]\w*)\s*\^\s*([A-Za-z_]\w*)\)\s*\+\s*2\s*\*\s*\(\1\s*&\s*\2\)"
    ), lambda m: f"{m.group(1)} + {m.group(2)}"),
    (re.compile(
        r"~\(~([A-Za-z_]\w*)\s*\|\s*~([A-Za-z_]\w*)\)"
    ), lambda m: f"{m.group(1)} & {m.group(2)}"),
    (re.compile(
        r"~\(~([A-Za-z_]\w*)\s*&\s*~([A-Za-z_]\w*)\)"
    ), lambda m: f"{m.group(1)} | {m.group(2)}"),
    (re.compile(
        r"\(([A-Za-z_]\w*)\s*\+\s*([A-Za-z_]\w*)\)\s*-\s*\(\1\s*&\s*\2\)"
    ), lambda m: f"{m.group(1)} | {m.group(2)}"),
    (re.compile(
        r"~\(~([A-Za-z_]\w*)\s*\+\s*([A-Za-z_]\w*)\)"
    ), lambda m: f"{m.group(1)} - {m.group(2)}"),
)


def _rol_replacer(match: "re.Match") -> str:
    """Rewrite ``(x << a) + (x >> b)`` to ``rol(x, a)`` when a + b == 32."""
    shift_left, shift_right = int(match.group(2)), int(match.group(3))
    if shift_left + shift_right != 32:
        return match.group(0)
    return f"rol({match.group(1)}, {shift_left})"


class Z3Engine:
    """MBA rewriting, type hints and (with z3) constraint solving."""

    def __init__(self, timeout_ms: int = 5000):
        self._timeout = timeout_ms
        self._z3_module = None
        self._z3_checked = False
        self._stats = {"mba_simplified": 0, "types_inferred": 0, "paths_analyzed": 0}

    @property
    def is_available(self) -> bool:
        """True when z3 can be imported."""
        if not self._z3_checked:
            self._z3_checked = True
            try:
                import z3
                self._z3_module = z3
            except Exception:
                self._z3_module = None
        return self._z3_module is not None

    # -- passes that do not need z3 ---------------------------------------

    def deobfuscate_mba(self, code_block: str, var_names: List[str] = None) -> str:
        """Rewrite known mixed boolean-arithmetic identities in ``code_block``."""
        result = code_block
        for pattern, replacer in _MBA_RULES:
            replacement = _rol_replacer if replacer is None else replacer
            result, count = pattern.subn(replacement, result)
            self._stats["mba_simplified"] += count
        return result

    def infer_types(self, values: Dict[str, int], arch: str = "x64") -> Dict[str, str]:
        """Classify integer values as null/char/enum_flag/int/pointer/etc."""
        types = {}
        for name, raw_value in values.items():
            if isinstance(raw_value, bool) or not isinstance(raw_value, int):
                types[name] = "unknown"
                continue
            types[name] = self._classify_value(raw_value, arch)
        self._stats["types_inferred"] += len(types)
        return types

    @staticmethod
    def _classify_value(value: int, arch: str = "x64") -> str:
        """Heuristic type of a constant value."""
        if value == 0:
            return "null"
        if 0x20 <= value <= 0x7E:
            return f"char('{chr(value)}')"
        if value in _ENUM_VALUES:
            return "enum_flag"
        if -1000 < value < 1000:
            return "int"
        if arch == "x64":
            if value < 0 or 0xFFFF800000000000 <= value <= 0xFFFFFFFFFFFFFFFF:
                return "negative_int"
            if value <= 0x7FFFFFFFFFFF:
                return "pointer" if value > 0x100000 else "int"
            return "large_int"
        if value < 0:
            return "negative_int"
        if value > 0x100000:
            return "pointer" if value <= 0xFFFFFFFF else "large_int"
        return "int"

    # -- constraint solving (needs z3) ------------------------------------

    def _to_z3(self, node: ast.AST, context: Dict[str, Any], z3: Any):
        """Convert an ast expression node into a z3 bit-vector predicate."""
        if isinstance(node, ast.Expression):
            return self._to_z3(node.body, context, z3)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                return z3.BoolVal(node.value)
            if isinstance(node.value, int):
                return z3.BitVecVal(node.value, 64)
            raise ValueError(f"unsupported constant: {node.value!r}")
        if isinstance(node, ast.Name):
            if node.id == "True":
                return z3.BoolVal(True)
            if node.id == "False":
                return z3.BoolVal(False)
            if node.id not in context:
                context[node.id] = z3.BitVec(node.id, 64)
            return context[node.id]
        if isinstance(node, ast.UnaryOp):
            operand = self._to_z3(node.operand, context, z3)
            if isinstance(node.op, ast.Not):
                return z3.Not(operand)
            if type(node.op) in _UNARY_OPS:
                return _UNARY_OPS[type(node.op)](operand)
            raise ValueError(f"unsupported unary operator: {node.op}")
        if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
            left = self._to_z3(node.left, context, z3)
            right = self._to_z3(node.right, context, z3)
            return _BINARY_OPS[type(node.op)](left, right)
        if isinstance(node, ast.BoolOp):
            values = [self._to_z3(value, context, z3) for value in node.values]
            return z3.And(*values) if isinstance(node.op, ast.And) else z3.Or(*values)
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            compare = _COMPARE_OPS.get(type(node.ops[0]))
            if compare is None:
                raise ValueError(f"unsupported comparison: {node.ops[0]}")
            left = self._to_z3(node.left, context, z3)
            right = self._to_z3(node.comparators[0], context, z3)
            return compare(left, right)
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "Not" and len(node.args) == 1):
            return z3.Not(self._to_z3(node.args[0], context, z3))
        raise ValueError(f"unsupported constraint element: {type(node).__name__}")

    def symbolic_execute(self, constraints: List[str],
                         inputs: Dict[str, int] = None) -> Dict[str, Any]:
        """Check whether ``constraints`` can be satisfied together.

        Args:
            constraints: Python-style expressions such as ``"x > 10"`` or
                ``"y == x * 2"``
            inputs: optional known values ``{variable: value}``

        Returns:
            {"sat": bool | None, "model": {...}, "paths": [], "skipped": [...]}
            With z3 missing, ``sat`` is ``None`` and ``error`` explains why.
        """
        if not self.is_available:
            return {
                "error": "z3 is not installed",
                "sat": None,
                "model": {},
                "paths": [],
                "skipped": list(constraints or []),
            }

        z3 = self._z3_module
        solver = z3.Solver()
        solver.set("timeout", self._timeout)
        context: Dict[str, Any] = {}
        skipped: List[str] = []

        for expression in constraints or []:
            try:
                tree = ast.parse(str(expression), mode="eval")
                solver.add(self._to_z3(tree, context, z3))
            except Exception:
                skipped.append(str(expression))

        for name, value in (inputs or {}).items():
            if name not in context:
                context[name] = z3.BitVec(name, 64)
            solver.add(context[name] == int(value))

        status = solver.check()
        result: Dict[str, Any] = {
            "sat": status == z3.sat,
            "model": {},
            "paths": [],
            "skipped": skipped,
        }
        if status == z3.sat:
            model = solver.model()
            for name, variable in context.items():
                assigned = model[variable]
                if assigned is None:
                    assigned = model.eval(variable, model_completion=True)
                result["model"][name] = (
                    assigned.as_long() if hasattr(assigned, "as_long") else int(str(assigned))
                )

        self._stats["paths_analyzed"] += 1
        return result

    def get_stats(self) -> Dict[str, int]:
        return dict(self._stats)
