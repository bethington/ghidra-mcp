"""Calls the bridge, the repo's tools and the conformance corpus make name declared parameters.

The server refuses a parameter a tool does not have. Before it did, two resources asked
``/get_ui_cursor`` for a named program, which it does not take, and served whichever program
was focused. ``test_integration_call_contract.py`` covers the integration tests; this covers
the code that ships and
the corpus, where ``get_functions(limit=10)`` went on passing after ``limit`` was removed.

The scan is pure AST. It sees an endpoint and a parameter dict written as literals in one call, or in one
``(path, {params})`` pair, plus ``_read_async(path, name=...)``. A dict built up in a variable
is out of its reach. The release gate's YAML regression builds its requests that way, and so do
the bridge's lookups after a write, so both are run against a recorder instead.
"""

from __future__ import annotations

import ast
import asyncio
import sys
from pathlib import Path

import pytest
import yaml

from tests.offline.fake_ghidra import load_contract

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))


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


def test_the_release_yaml_regression_sends_declared_parameters(monkeypatch):
    from tools.setup import ghidra

    sent = []

    def record(repo_root, mcp_url, path, *, params=None, data=None, **_):
        sent.append((path, {**(params or {}), **(data or {})}))
        return 200, {"analyzing": False}

    monkeypatch.setattr(ghidra, "_mcp_request", record)
    with pytest.raises(RuntimeError, match="regression failed"):  # the recorder has no real answers
        ghidra.run_benchmark_yaml_regression(ROOT, "http://recorder")

    declared = _declared()
    unknown = {(path, name) for path, names in sent for name in set(names) - declared.get(path, set(names))}
    assert len(sent) >= 40, f"recorded only {len(sent)} requests"
    assert unknown == set()


def test_the_lookups_after_a_write_send_declared_parameters(monkeypatch):
    """A refusal here is only logged, so callers' cached resources would silently go stale."""
    from bridge_mcp_ghidra import dispatch, invalidation

    sent = []

    def record(path, params=None, **_):
        sent.append((path, dict(params or {})))
        return "{}"

    monkeypatch.setattr(dispatch, "dispatch_get", record)
    for tier in invalidation.InvalidationTier:
        for target in ({"address": "0x1000"}, {"name": "Foo"}, {"type_name": "Foo", "field_name": "x"}):
            asyncio.run(invalidation.resolve_blast_radius("/probe", tier, {"program": "a.dll", **target}))

    declared = _declared()
    unknown = {(path, name) for path, names in sent for name in set(names) - declared[path]}
    assert {path for path, _ in sent} == {"/get_functions", "/find_type_users"}
    assert unknown == set()
