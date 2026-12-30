"""Which headless tools the live tier proves, and why each of the others is not proved.

``proved()`` reads the test sources: a tool counts when a ``Read``/``Write`` case names it or a
test calls it through ``server.ok(...)``, which fails unless the tool succeeds. A refusal test
does not count, and neither does a ``Write`` that expects no change: it shows that the tool did
no harm, not that it did its job. ``tests/unit/test_live_coverage.py`` holds ``UNPROVED`` to be exactly the rest,
so a new tool fails the unit tests until it has a live case, and an entry that gains one must
be removed.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CATALOG = HERE.parent / "endpoints.json"

NEEDS_SHARED_SERVER = "needs a Ghidra Server; only its refusal without one is tested"
NEEDS_ARCHIVE = "needs the re-kb archive service (GHIDRA_MCP_ARCHIVE_URL)"
NO_CHANGE = "runs and changes nothing else; its own effect is not proved: "
NEEDS_SCRIPTS = "off unless GHIDRA_MCP_ALLOW_SCRIPTS is set; the refusal is tested"

UNPROVED = {
    "archive_ingest_function": NEEDS_ARCHIVE,
    "archive_ingest_program": NEEDS_ARCHIVE,
    "checkin_program": NEEDS_SHARED_SERVER,
    "clear_flow_and_repair": NO_CHANGE + "the benchmark has no broken flow",
    "clear_instruction_flow_override": NO_CHANGE + "the benchmark has no flow override",
    "create_data_type_category": NO_CHANGE + "no tool reads a category back",
    "decompile_tree_refresh": "internal: the bridge calls it, and it is not an MCP tool",
    "detect_crypto_constants": "answers 'Not yet implemented'",
    "disassemble_bytes": NO_CHANGE + "the state has no instructions outside functions",
    "exit_ghidra": "stops the server the other tests use",
    "find_dead_code": "answers 'Not yet implemented'",
    "get_ui_cursor": "the headless server has no cursor",
    "run_ghidra_script": NEEDS_SCRIPTS,
    "run_script_inline": NEEDS_SCRIPTS,
    "server_admin_set_permissions": NEEDS_SHARED_SERVER,
    "server_admin_terminate_all_checkouts": NEEDS_SHARED_SERVER,
    "server_admin_terminate_checkout": NEEDS_SHARED_SERVER,
    "server_admin_users": NEEDS_SHARED_SERVER,
    "server_authenticate": NEEDS_SHARED_SERVER,
    "server_connect": NEEDS_SHARED_SERVER,
    "server_disconnect": NEEDS_SHARED_SERVER,
    "server_repositories": NEEDS_SHARED_SERVER,
    "server_repository_create": NEEDS_SHARED_SERVER,
    "server_repository_file": NEEDS_SHARED_SERVER,
    "server_repository_files": NEEDS_SHARED_SERVER,
    "server_version_control_add": NEEDS_SHARED_SERVER,
    "server_version_control_checkout": NEEDS_SHARED_SERVER,
    "server_version_control_undo_checkout": NEEDS_SHARED_SERVER,
    "server_version_history": NEEDS_SHARED_SERVER,
    "switch_program": "the headless server has no current program to switch",
}


def headless_tools() -> set[str]:
    endpoints = json.loads(CATALOG.read_text(encoding="utf-8"))["endpoints"]
    return {e["path"].lstrip("/").replace("/", "_") for e in endpoints if "headless" in e["servers"]}


def called_name(node: ast.Call) -> str:
    return getattr(node.func, "attr", getattr(node.func, "id", ""))


def proved() -> set[str]:
    tools = set()
    for source in sorted(HERE.glob("test_*.py")):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and node.args):
                continue
            first = node.args[0]
            changes = node.args[2] if called_name(node) == "Write" else None
            if isinstance(changes, ast.Dict) and not changes.keys:
                continue
            if called_name(node) in ("Read", "Write", "ok") and isinstance(first, ast.Constant):
                tools.add(first.value)
    return tools
