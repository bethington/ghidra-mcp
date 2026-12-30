"""How a live case is written, and how a write case is checked."""
from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Any
from unittest.mock import ANY

from tests.live.harness import PROGRAM
from tests.live.state import capture, diff


@dataclass
class Read:
    """A read tool, arguments that make it do its job, and facts its answer must contain.

    ``has`` maps a dotted path in the JSON answer to its exact value; ``text`` lists
    substrings. A read with neither would only prove that the tool answered.
    """
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    has: dict[str, Any] = field(default_factory=dict)
    text: tuple[str, ...] = ()
    program: bool = True           # send program=; a few tools do not take one
    name: str = ""


@dataclass
class Write:
    """A write tool, and EVERYTHING that differs in the program afterwards.

    ``changes`` maps a state key (see state.py), or an fnmatch pattern for a family of keys,
    to ``(before, after)`` or ``ANY``. A change it does not list fails the case, and so does
    a listed change that did not happen.
    """
    tool: str
    args: dict[str, Any]
    changes: dict[str, Any]
    setup: tuple[tuple[str, dict[str, Any]], ...] = ()
    dry_run: bool = True           # False: the tool must REFUSE dry_run
    name: str = ""


def case_id(case) -> str:
    return f"{case.tool}-{case.name}" if case.name else case.tool


def dig(body: Any, path: str) -> Any:
    for part in path.split("."):
        body = body[int(part)] if isinstance(body, list) else body[part]
    return body


def assert_changes(actual: dict[str, tuple[Any, Any]], expected: dict[str, Any]) -> None:
    unmet = dict(expected)
    unexpected = {}
    for key, change in actual.items():
        pattern = key if key in expected else next(
            (p for p in expected if fnmatchcase(key, p)), None)
        if pattern is None or change != expected[pattern]:
            unexpected[key] = change
        else:
            unmet.pop(pattern, None)
    lines = [f"  {k}: {b!r} -> {a!r}" for k, (b, a) in unexpected.items()]
    assert not lines, "changed, but not as this case says:\n" + "\n".join(lines)
    assert not unmet, f"did not change: {sorted(unmet)}"


def check_write(server, case: Write) -> None:
    for tool, args in case.setup:
        server.ok(tool, program=PROGRAM, **args)
    before = capture(server, PROGRAM)

    rehearsal = server.call(case.tool, program=PROGRAM, dry_run=True, **case.args)
    if case.dry_run:
        assert not rehearsal.is_error, f"dry_run failed: {rehearsal.text[:400]}"
    else:
        assert rehearsal.is_error, f"dry_run should be refused: {rehearsal.text[:400]}"
    assert_changes(diff(before, capture(server, PROGRAM)), {})

    server.ok(case.tool, program=PROGRAM, **case.args)
    assert_changes(diff(before, capture(server, PROGRAM)), case.changes)


__all__ = ["ANY", "Read", "Write", "assert_changes", "case_id", "check_write", "dig"]
