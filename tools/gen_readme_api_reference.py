"""Render the README's API Reference section from tests/endpoints.json.

The endpoint catalog is the single source of truth for the MCP tool inventory.
This module renders the tool listing between the BEGIN/END markers in
README.md so the section can be regenerated instead of hand-edited:

    python -m tools.gen_readme_api_reference           # check (exit 1 on drift)
    python -m tools.gen_readme_api_reference --write   # rewrite README section

tests/unit/test_project_consistency.py calls render_api_reference() and fails
when the README drifts from the catalog, so `@McpTool` additions that pass
EndpointsJsonParityTest also force a README refresh.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENDPOINTS_JSON = PROJECT_ROOT / "tests" / "endpoints.json"
README = PROJECT_ROOT / "README.md"

BEGIN_MARKER = "<!-- BEGIN GENERATED API REFERENCE (tools/gen_readme_api_reference.py) -->"
END_MARKER = "<!-- END GENERATED API REFERENCE -->"

# Tool group -> (README heading, blurb). The catalog's `category` IS the tool group
# the bridge lazy-loads by (see load_tool_group), so these headings name real,
# loadable groups. Order here is presentation order; groups missing from this map
# are appended alphabetically with a generic heading so a new group can never be
# silently dropped.
CATEGORY_SECTIONS: dict[str, tuple[str, str]] = {
    "program": ("Program & Session Management", ""),
    "project": ("Project Organization", ""),
    "headless": (
        "Headless Project & Program Lifecycle",
        "Available on the standalone headless server (`GhidraMCPHeadlessServer`).",
    ),
    "listing": ("Listing & Enumeration", ""),
    "getter": ("Current GUI Context", ""),
    "function": ("Functions: Decompile, Rename, Prototypes & Variables", ""),
    "symbol": ("Symbols, Labels & Globals", ""),
    "xref": ("Cross-References & Call Graphs", ""),
    "datatype": ("Data Types & Structures", ""),
    "comment": ("Comments", ""),
    "analysis": ("Analysis", ""),
    "malware": ("Malware & Anti-Analysis", ""),
    "documentation": ("Cross-Binary Documentation & Archive", ""),
    "utility": ("Health, Schema & Tool Control", ""),
    "emulation": ("Emulation", ""),
    "server": ("Ghidra Server & Version Control", ""),
    "debugger": (
        "Debugger (Ghidra TraceRmi)",
        "When the bridge's opt-in WinDbg debugger proxies are enabled"
        " (`GHIDRA_DEBUGGER_URL` or `GHIDRA_DEBUGGER_TOOLS=1`), a TraceRmi tool"
        " below that shares a proxy's name gets a `_2` suffix"
        " (e.g. `debugger_status_2`), so both stay reachable.",
    ),
    "system": ("System", ""),
}

# Bridge-level static tools (python/bridge_mcp_ghidra/static_tools.py) are not
# endpoint-backed, so they are not in the catalog; descriptions live here.
# config.MANAGEMENT_TOOL_NAMES is cross-checked at render time so a new static
# tool cannot be silently omitted.
STATIC_TOOL_DESCRIPTIONS: dict[str, str] = {
    "list_instances": "Discover running Ghidra MCP instances (UDS + TCP port scan)",
    "connect_instance": "Connect the bridge to a specific Ghidra instance",
    "list_tool_groups": "List tool groups and their load state",
    "load_tool_group": "Register a tool group's dynamic tools with the MCP client",
    "unload_tool_group": "Unregister a tool group's dynamic tools",
    "check_tools": "Report which tools are currently registered and callable",
    "search_tools": "Search the full tool catalog by keyword",
    "import_file": "Import a binary from disk into the current project and open it",
    "ida_flirt_scan": "Match a Ghidra function export against FLIRT-style signature libraries",
    "ida_analyze_pcode": "Summarize PCode basic blocks: opcodes, call targets and complexity",
    "ida_detect_chains": "Flag CALL targets in a PCode export whose names match suspicious APIs",
    "ida_save_annotation": "Store a JSON annotation for a function address in the netnode database",
    "ida_get_annotation": "Read the stored annotation for a function address",
    "ida_flirt_save_state": "Save a JSON analysis state value in the netnode database",
    "ida_flirt_load_state": "Load a saved analysis state value",
    "ida_add_signatures": "Create or extend a signature library from name-to-hex-pattern entries",
    "ida_import_sigs_from_ghidra": "Build and persist a signature library from a Ghidra function export",
    "ida_z3_optimize": "Rewrite mixed boolean-arithmetic idioms and hint types for large constants",
    "ida_z3_types": "Classify argument values (null, char, enum flag, int, pointer, negative)",
    "ida_z3_path": "Ask Z3 whether path constraints can be satisfied together",
    "ida_bridge_status": "Report signature library stats, netnode store size and z3 availability",
}


def _tool_name(path: str) -> str:
    """Mirror the bridge's sanitize_tool_name for catalog paths (`/a/b` -> `a_b`)."""
    return re.sub(r"[^a-z0-9_]", "_", path.lstrip("/").lower())


def _first_sentence(description: str) -> str:
    sentence = description.split(". ")[0].strip()
    return sentence.rstrip(".")


#: Suffix marking a tool that only one of the two HTTP servers registers.
#: Keyed by the catalog's `servers` array; `["gui", "headless"]` gets nothing,
#: because 212 of 253 tools are on both and marking those would be noise.
SERVER_MARKERS = {
    ("gui",): " **(GUI only)**",
    ("headless",): " **(headless only)**",
}


def _server_marker(endpoint: dict) -> str:
    return SERVER_MARKERS.get(tuple(endpoint.get("servers", ())), "")


def user_visible_endpoints(endpoints: list[dict]) -> list[dict]:
    """Agent-facing inventory: internal HTTP routes stay in the catalog but are not tools."""
    return [e for e in endpoints if not e.get("internal")]


def render_api_reference(endpoints_json: Path = ENDPOINTS_JSON) -> str:
    """Render the generated portion of the README API Reference section."""
    catalog = json.loads(endpoints_json.read_text(encoding="utf-8"))
    endpoints = user_visible_endpoints(catalog["endpoints"])
    total = len(endpoints)

    by_category: dict[str, list[dict]] = {}
    for endpoint in endpoints:
        by_category.setdefault(endpoint["category"], []).append(endpoint)

    ordered = [cat for cat in CATEGORY_SECTIONS if cat in by_category]
    ordered += sorted(set(by_category) - set(CATEGORY_SECTIONS))

    scopes = [tuple(e.get("servers", ())) for e in endpoints]
    both = sum(1 for s in scopes if s == ("gui", "headless"))
    gui_only = sum(1 for s in scopes if s == ("gui",))
    headless_only = sum(1 for s in scopes if s == ("headless",))

    try:
        sys.path.insert(0, str(PROJECT_ROOT / "python"))
        from bridge_mcp_ghidra.config import MANAGEMENT_TOOL_NAMES
    finally:
        sys.path.pop(0)
    static_names = sorted(MANAGEMENT_TOOL_NAMES)

    lines = [
        BEGIN_MARKER,
        "",
        f"{total} MCP tools backed by HTTP endpoints, grouped by catalog category. "
        "Generated from [tests/endpoints.json](tests/endpoints.json) by "
        "`python -m tools.gen_readme_api_reference --write`; the live schema at "
        "`/mcp/schema` is authoritative at runtime. Usage patterns: "
        "[docs/prompts/TOOL_USAGE_GUIDE.md](docs/prompts/TOOL_USAGE_GUIDE.md).",
        "",
        f"{both} of these are served by both the GUI plugin and the standalone "
        f"headless server. The rest are marked **(GUI only)** ({gui_only}) or "
        f"**(headless only)** ({headless_only}) — calling one against the other "
        "server returns a 404, not an error message. See "
        "`python -m tools.audit_server_scope` for how the split is derived.",
    ]

    for category in ordered:
        heading, blurb = CATEGORY_SECTIONS.get(
            category, (f"{category.title()} (uncategorized)", "")
        )
        lines += ["", f"### {heading}", ""]
        if blurb:
            lines += [blurb, ""]
        for endpoint in sorted(by_category[category], key=lambda e: _tool_name(e["path"])):
            lines.append(
                f"- `{_tool_name(endpoint['path'])}` - "
                f"{_first_sentence(endpoint['description'])}{_server_marker(endpoint)}"
            )

    lines += [
        "",
        "### Bridge Static Tools",
        "",
        "Defined in the Python bridge itself (instance discovery, tool-group "
        "management); always available even before a Ghidra connection. The "
        "bridge can also proxy 22 `debugger_*` WinDbg tools to an external "
        "debugger server; they are off by default and register only when "
        "`GHIDRA_DEBUGGER_URL` is set or `GHIDRA_DEBUGGER_TOOLS=1`.",
        "",
    ]
    for name in static_names:
        lines.append(f"- `{name}` - {STATIC_TOOL_DESCRIPTIONS.get(name, name)}")

    lines += ["", END_MARKER]
    return "\n".join(lines)


def readme_section(readme_text: str) -> str:
    """Extract the currently committed generated block from README text."""
    match = re.search(
        re.escape(BEGIN_MARKER) + r".*?" + re.escape(END_MARKER), readme_text, re.S
    )
    if not match:
        raise ValueError(f"README.md is missing the {BEGIN_MARKER} block")
    return match.group(0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--write", action="store_true", help="rewrite the README section in place"
    )
    args = parser.parse_args(argv)

    rendered = render_api_reference()
    readme_text = README.read_text(encoding="utf-8")
    current = readme_section(readme_text)

    if current == rendered:
        print("README API Reference is up to date.")
        return 0
    if args.write:
        # newline="\n": README.md is committed with LF; the platform default
        # would rewrite the whole file as CRLF on Windows.
        README.write_text(
            readme_text.replace(current, rendered), encoding="utf-8", newline="\n"
        )
        print("README API Reference regenerated.")
        return 0
    print(
        "README API Reference is stale. Run:\n"
        "  python -m tools.gen_readme_api_reference --write"
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
