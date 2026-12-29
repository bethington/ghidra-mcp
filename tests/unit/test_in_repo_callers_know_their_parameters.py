"""Calls the bridge, the repo's tools and the conformance corpus make name declared parameters.

The server refuses a parameter a tool does not have. Before it did, two resources asked
``/get_ui_cursor`` for a named program, which it does not take, and served whichever program
was focused. ``test_integration_call_contract.py`` covers the integration tests; this covers
the code that ships and
the corpus, where ``get_functions(limit=10)`` went on passing after ``limit`` was removed.

Pure AST. It sees an endpoint and a parameter dict written as literals in one call, or in one
``(path, {params})`` pair, plus ``_read_async(path, name=...)``. A dict built up in a variable
is out of its reach.
"""

from __future__ import annotations

import ast
from pathlib import Path

import yaml

from tests.offline.fake_ghidra import load_contract

ROOT = Path(__file__).resolve().parents[2]


def _declared() -> dict[str, set[str]]:
    """Accepted parameter names by path, with aliases, plus dry_run on POST routes."""
    names: dict[str, set[str]] = {}
    for spec in load_contract().values():
        if spec.params is None:
            continue
        known = names.setdefault(spec.path, set())
        known.update(spec.params, spec.aliases)
        if spec.method == "POST":
            known.add("dry_run")
    return names


def _keys(node: ast.AST) -> set[str]:
    if not isinstance(node, ast.Dict):
        return set()
    return {k.value for k in node.keys if isinstance(k, ast.Constant)}


def _calls(tree: ast.AST, paths) -> list[tuple[int, str, set[str]]]:
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            parts, keywords = node.args, node.keywords
            reader = isinstance(node.func, ast.Name) and node.func.id in ("_read", "_read_async")
        elif isinstance(node, ast.Tuple):
            parts, keywords, reader = node.elts, [], False
        else:
            continue
        path = next((p.value for p in parts if isinstance(p, ast.Constant) and p.value in paths), None)
        if path is None:
            continue
        sent = set().union(*(_keys(n) for n in [*parts, *(k.value for k in keywords)]))
        if reader:
            sent |= {k.arg for k in keywords if k.arg}
        found.append((node.lineno, path, sent))
    return found


def test_every_call_names_declared_parameters():
    declared = _declared()
    unknown, seen = [], 0
    for folder in ("python/bridge_mcp_ghidra", "tools"):
        for file in sorted((ROOT / folder).rglob("*.py")):
            for line, path, sent in _calls(ast.parse(file.read_text(encoding="utf-8")), declared):
                seen += bool(sent)
                if sent - declared[path]:
                    unknown.append(f"{file.relative_to(ROOT).as_posix()}:{line} {path} {sorted(sent - declared[path])}")
    assert seen >= 40, f"saw only {seen} calls with parameters; the scan has gone blind"
    assert unknown == []


def test_every_conformance_step_names_declared_parameters():
    declared = {path.strip("/").replace("/", "_"): names for path, names in _declared().items()}
    unknown, seen = [], 0
    for file in sorted((ROOT / "tests" / "conformance" / "corpus").glob("*.yaml")):
        cases = [c for v in yaml.safe_load(file.read_text(encoding="utf-8")).values() if isinstance(v, list) for c in v]
        steps = [s for c in cases for s in (c, *c.get("setup", []), *c.get("steps", []), *c.get("teardown", []))]
        for step in steps:
            args, known = set(step.get("args") or {}), declared.get(step.get("tool"))
            if known is None:
                continue
            seen += bool(args)
            if args - known:
                unknown.append(f"{file.name}: {step['tool']} {sorted(args - known)}")
    assert seen >= 120, f"saw only {seen} steps with arguments; the scan has gone blind"
    assert unknown == []
