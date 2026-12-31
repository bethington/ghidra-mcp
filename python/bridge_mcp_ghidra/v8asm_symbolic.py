#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Math-aware passes over v8asm decompiler output.

v8asm's decompiler recovers pseudo JavaScript mostly by pattern matching.
This module adds a few symbolic passes on top of that text:

1. constant folding -- evaluate constant expressions and propagate assignments
2. MBA deobfuscation -- rewrite mixed boolean-arithmetic idioms (fixed
   pattern identities, no solver needed)
3. type hints -- guess a coarse type for integer constants
4. dead code elimination -- ask Z3 whether a branch condition can ever hold
   (only this pass needs z3; the other passes run without it)

Usage::

    engine = V8AsmSymbolic()
    result = engine.optimize(decompiler_output)
    result = engine.constant_fold("r1 = 0x10 + 0x20")
"""
import ast
import operator
import re
from typing import Any, Dict, List, Optional, Tuple


_MAX_EXPR_LENGTH = 200

_BINARY_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
}
_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
}
_COMPARE_OPS = {
    "==": operator.eq,
    "!=": operator.ne,
    ">=": operator.ge,
    "<=": operator.le,
    ">": operator.gt,
    "<": operator.lt,
}
_ARITH_OPS = {
    "+": operator.add,
    "-": operator.sub,
    "*": operator.mul,
    "&": operator.and_,
    "|": operator.or_,
    "^": operator.xor,
    "<<": operator.lshift,
    ">>": operator.rshift,
}

_IDENTIFIER = r"[a-zA-Z_]\w*"
_KEYWORDS = {
    "true", "false", "null", "undefined", "let", "var", "const",
    "function", "return", "if", "else", "for", "while", "do",
}
_NUMBER_LITERAL = r"-?(?:0[xX][0-9a-fA-F]+|\d+)"


def _safe_int_eval(expr: str) -> Optional[int]:
    """Evaluate a JS-style integer arithmetic expression without ``eval``.

    Only integer literals, unary ``+ - ~``, binary ``+ - * // % << >> & | ^``
    and parentheses are accepted. Anything else returns ``None``.
    """
    if len(expr) > _MAX_EXPR_LENGTH:
        return None
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        return None

    def walk(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _BINARY_OPS:
            return _BINARY_OPS[type(node.op)](walk(node.left), walk(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
            return _UNARY_OPS[type(node.op)](walk(node.operand))
        raise ValueError("unsupported expression node")

    try:
        value = walk(tree)
    except (ValueError, TypeError, ZeroDivisionError, OverflowError):
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


class V8AsmSymbolic:
    """Symbolic optimization engine for v8asm decompiler output.

    Z3 is optional. Without it, constant folding, MBA rewriting and type
    hints still work; dead code elimination is skipped.
    """

    def __init__(self):
        self._z3_available = False
        self._z3 = None
        self._stats = {
            "const_folds": 0,
            "mba_simplified": 0,
            "types_inferred": 0,
            "dead_code_eliminated": 0,
            "exprs_rewritten": 0,
        }
        self._init_z3()

    def _init_z3(self):
        try:
            import z3
            self._z3 = z3
            self._z3_available = True
        except ImportError:
            self._z3 = None
            self._z3_available = False

    # -- public API --------------------------------------------------------

    def optimize(self, pseudo_js: str, level: str = "full") -> Dict[str, Any]:
        """Run the requested passes over pseudo JavaScript.

        Args:
            pseudo_js: text produced by the v8asm decompiler
            level: ``"fold"`` constant folding only, ``"mba"`` folding plus MBA
                rewriting, ``"full"`` all passes (dead code elimination only
                when z3 is installed)

        Returns:
            {"optimized": str, "changes": [...], "stats": {...}}
        """
        if not pseudo_js or not pseudo_js.strip():
            return {"optimized": pseudo_js or "", "changes": [], "stats": dict(self._stats)}

        lines = pseudo_js.split("\n")
        changes: List[str] = []
        result_lines = list(lines)

        result_lines, fold_changes = self._pass_const_fold(result_lines)
        changes.extend(fold_changes)

        if level in ("mba", "full"):
            result_lines, mba_changes = self._pass_mba_deobfuscate(result_lines)
            changes.extend(mba_changes)

        if level == "full" and self._z3_available:
            result_lines, dce_changes = self._pass_dead_code(result_lines)
            changes.extend(dce_changes)

        return {
            "optimized": "\n".join(result_lines),
            "changes": changes,
            "stats": dict(self._stats),
        }

    def constant_fold(self, expression: str) -> str:
        """Fold constant expressions in a text snippet.

        Args:
            expression: text with assignments and arithmetic

        Returns:
            The folded text.
        """
        result_lines, _ = self._pass_const_fold(expression.split("\n"))
        return "\n".join(result_lines)

    def deobfuscate_mba(self, code: str) -> str:
        """Rewrite mixed boolean-arithmetic idioms in ``code``."""
        result_lines, _ = self._pass_mba_deobfuscate(code.split("\n"))
        return "\n".join(result_lines)

    def infer_types(self, values: Dict[str, int]) -> Dict[str, str]:
        """Guess a coarse type for each constant value (pointer/int/enum/char).

        Args:
            values: {variable name: integer value}

        Returns:
            {variable name: inferred type}
        """
        types = {}
        for name, val in values.items():
            types[name] = self._infer_single_type(val)
        self._stats["types_inferred"] += len(values)
        return types

    def dead_code_eliminate(self, conditions: List[str]) -> Dict[str, Any]:
        """Check whether a list of conditions can be satisfied together.

        Args:
            conditions: e.g. ``["x > 5", "x < 10"]``

        Returns:
            {"satisfiable": bool, "model": dict, "dead": [...]}
        """
        result = {"satisfiable": True, "model": {}, "dead": []}
        if not self._z3_available or not conditions:
            return result

        z3 = self._z3
        solver = z3.Solver()
        ctx = {}

        for expr in conditions:
            try:
                parsed = self._parse_to_z3(expr, ctx)
                if parsed is not None:
                    solver.add(parsed)
            except Exception:
                pass

        sat = solver.check()
        result["satisfiable"] = sat == z3.sat
        if sat == z3.sat:
            model = solver.model()
            result["model"] = {
                str(d): str(model[d]) for d in model.decls()
            }
        else:
            result["dead"] = conditions

        return result

    def get_stats(self) -> dict:
        return dict(self._stats)

    # -- optimization passes ----------------------------------------------

    def _pass_const_fold(self, lines: List[str]) -> Tuple[List[str], List[str]]:
        """Evaluate constant expressions and substitute known constant values."""
        changes: List[str] = []
        if not lines:
            return lines, changes

        result = list(lines)
        assign_re = re.compile(
            r"^(?:let\s+)?(" + _IDENTIFIER + r")\s*=\s*([^;]+);?\s*$"
        )

        # Pass 1: fold RHS expressions made only of constants.
        for i, line in enumerate(result):
            stripped = line.strip()
            m = assign_re.match(stripped)
            if not m:
                continue
            var_name = m.group(1)
            expr = m.group(2).strip()
            folded = self._try_eval_const(expr)
            if folded is not None:
                indent = line[:len(line) - len(line.lstrip())]
                result[i] = f"{indent}let {var_name} = {folded};"
                changes.append(f"const_fold: {expr} -> {folded} at line {i}")
                self._stats["const_folds"] += 1

        # Pass 2: substitute numeric constants into later lines.
        const_values: Dict[str, str] = {}
        const_re = re.compile(
            r"^(?:let\s+)?(" + _IDENTIFIER + r")\s*=\s*(" + _NUMBER_LITERAL + r");?\s*$"
        )
        for i, line in enumerate(result):
            stripped = line.strip()
            m = const_re.match(stripped)
            if m:
                try:
                    const_values[m.group(1)] = str(int(m.group(2), 0))
                except ValueError:
                    pass
                continue
            if not const_values:
                continue
            new_line = line
            replaced: List[str] = []
            for var, value in const_values.items():
                if var in _KEYWORDS:
                    continue
                if re.match(r"^\s*(?:let\s+)?" + re.escape(var) + r"\s*=", new_line):
                    continue
                updated = re.sub(r"\b" + re.escape(var) + r"\b", value, new_line)
                if updated != new_line:
                    new_line = updated
                    replaced.append(f"{var}={value}")
            if new_line != line:
                result[i] = new_line
                for item in replaced:
                    changes.append(f"propagate: {item} at line {i}")
                self._stats["const_folds"] += len(replaced)

        return result, changes

    def _pass_mba_deobfuscate(self, lines: List[str]) -> Tuple[List[str], List[str]]:
        """Rewrite known mixed boolean-arithmetic identities."""
        changes: List[str] = []
        result = list(lines)

        # (x << n) + (x >> (32-n)) -> x ROL n
        # (x ^ y) + 2*(x & y) -> x + y
        # (x + y) - (x & y) -> x | y
        # ~(~x + y) -> x - y
        pattern_rules = [
            (r"\(([a-zA-Z_]\w*)\s*<<\s*(\d+)\)\s*\+\s*\(\1\s*>>\s*(\d+)\)",
             lambda m: f"{m.group(1)} ROL {m.group(2)}" if int(m.group(2)) + int(m.group(3)) == 32
             else m.group(0)),
            (r"\(([a-zA-Z_]\w*)\s*\^\s*([a-zA-Z_]\w*)\)\s*\+\s*2\s*\*\s*\(\1\s*&\s*\2\)",
             lambda m: f"{m.group(1)} + {m.group(2)}"),
            (r"\(([a-zA-Z_]\w*)\s*\+\s*([a-zA-Z_]\w*)\)\s*-\s*\(\1\s*&\s*\2\)",
             lambda m: f"{m.group(1)} | {m.group(2)}"),
            (r"~\(~([a-zA-Z_]\w*)\s*\+\s*([a-zA-Z_]\w*)\)",
             lambda m: f"{m.group(1)} - {m.group(2)}"),
        ]

        for i, line in enumerate(result):
            if "=" not in line and "return" not in line:
                continue
            for pattern, replacer in pattern_rules:
                m = re.search(pattern, line)
                if m:
                    replacement = replacer(m)
                    if replacement != m.group(0):
                        result[i] = result[i].replace(m.group(0), replacement)
                        changes.append(f"mba: {m.group(0).strip()} -> {replacement} at line {i}")
                        self._stats["mba_simplified"] += 1

        return result, changes

    def _pass_dead_code(self, lines: List[str]) -> Tuple[List[str], List[str]]:
        """Annotate ``if`` conditions that are never true or always true (z3)."""
        changes: List[str] = []
        if not self._z3_available:
            return lines, changes

        z3 = self._z3
        result = list(lines)

        for i, line in enumerate(result):
            stripped = line.strip()
            m = re.match(r"if\s*\((.+)\)\s*\{?\s*$", stripped)
            if not m:
                continue
            condition = m.group(1).strip()
            solver = z3.Solver()
            ctx = {}
            parsed = self._parse_to_z3(condition, ctx)
            if parsed is None:
                continue
            solver.add(parsed)
            sat = solver.check()
            indent = line[:len(line) - len(line.lstrip())]
            if sat == z3.unsat:
                result[i] = f"{indent}// DEAD CODE: if ({condition}) {{"
                changes.append(f"dce: if({condition}) is UNSAT at line {i}")
                self._stats["dead_code_eliminated"] += 1
            elif sat == z3.sat:
                solver = z3.Solver()
                solver.add(z3.Not(parsed))
                if solver.check() == z3.unsat:
                    result[i] = f"{indent}// ALWAYS TRUE: if ({condition}) {{"
                    changes.append(f"dce: if({condition}) is ALWAYS TRUE at line {i}")
                    self._stats["dead_code_eliminated"] += 1

        return result, changes

    # -- helpers -----------------------------------------------------------

    def _try_eval_const(self, expr: str) -> Optional[str]:
        """Evaluate an all-constant expression; return hex text or ``None``."""
        expr = expr.strip().rstrip(";")
        if re.match(r"^-?\d+$", expr):
            return None  # already a plain number
        value = _safe_int_eval(expr)
        if value is None:
            return None
        if value < 0:
            return f"-{hex(-value)}"
        return hex(value)

    def _infer_single_type(self, val: int) -> str:
        """Guess a coarse type for a constant.

        Order matters: printable characters, small integers and 32-bit
        negative values are checked before pointer ranges, otherwise those
        branches would never be reached.
        """
        if val == 0:
            return "null_ptr"
        if 0x20 <= val < 0x7F:
            return "char"
        if 0 < val < 0x100:
            return "int"
        if 0xFFFF8000 < val <= 0xFFFFFFFF:
            return "negative_int"
        if val < 0x10000:
            return "enum_flag"
        if val < 0x100000000:
            if val % 0x1000 == 0:
                return "pointer_aligned"
            return "pointer"
        if val > 0x7FFFFFFFFFFFFFFF:
            return "high_addr"
        return "pointer_64"

    def _parse_to_z3(self, expr: str, ctx: Dict[str, Any]):
        """Convert a small JS-like expression into a z3 bit-vector AST.

        Supported: integer literals, identifiers (32-bit bit-vectors),
        comparisons, and the binary operators ``+ - * & | ^ << >>``.
        """
        if not self._z3_available:
            return None
        z3 = self._z3

        expr = expr.strip()
        m = re.match(r"^(-?\d+)$", expr)
        if m:
            return z3.BitVecVal(int(m.group(1)), 32)

        m = re.match(r"^(" + _IDENTIFIER + r")$", expr)
        if m:
            name = m.group(1)
            if name not in ctx:
                ctx[name] = z3.BitVec(name, 32)
            return ctx[name]

        for op, z3_op in _COMPARE_OPS.items():
            parts = expr.split(f" {op} ", 1)
            if len(parts) == 2:
                left = self._parse_to_z3(parts[0].strip(), ctx)
                right = self._parse_to_z3(parts[1].strip(), ctx)
                if left is not None and right is not None:
                    return z3_op(left, right)
                return None

        for op, z3_op in _ARITH_OPS.items():
            if op in expr:
                parts = expr.split(f" {op} ", 1)
                if len(parts) == 2:
                    left = self._parse_to_z3(parts[0].strip(), ctx)
                    right = self._parse_to_z3(parts[1].strip(), ctx)
                    if left is not None and right is not None:
                        return z3_op(left, right)

        return None


_instance: Optional[V8AsmSymbolic] = None


def get_symbolic() -> V8AsmSymbolic:
    global _instance
    if _instance is None:
        _instance = V8AsmSymbolic()
    return _instance
