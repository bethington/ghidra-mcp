# Endpoints and the tool inventory

Moved from `CLAUDE.md` (Tool Inventory, Adding New Endpoints).

## Tool Inventory

Do not try to keep the full tool list in this file.

- **Authoritative repo snapshot**: `tests/endpoints.json` (every endpoint, with its category and description)
- **Authoritative runtime schema**: `/mcp/schema` from the running server
- **Usage patterns / operator guide**: `docs/prompts/TOOL_USAGE_GUIDE.md`

For architecture, conventions and implementation guidance, read `AGENTS.md` and `docs/ARCHITECTURE.md`; use the schema and endpoint catalog for the complete tool inventory.

## Adding New Endpoints

1. Add `@McpTool` + `@Param` method in the appropriate service class
2. AnnotationScanner auto-discovers it -- no bridge or registry changes needed
3. Regenerate `tests/endpoints.json`, then re-stamp and re-render what reads it:

   ```text
   mvn test -Dtest=RegenerateEndpointsJson -Dregenerate=true   # Maven only, no Gradle path
   python -m tools.audit_server_scope --write        # the `servers` field
   python -m tools.gen_readme_api_reference --write  # README API Reference
   ```

   Then re-record `tests/conformance/snapshots/mcp_schema.snap`:
   `RecordedSchemaSnapshotTest` compares it with the scanner for every tool, and
   when it fails it writes the current schema to `build/mcp_schema.snap`. Copy
   that over the recording (it is stored CRLF; do not normalise it).

**Which server will serve it is decided by the service class you picked**, not by
the annotation. The GUI plugin and the headless server each build their own
`AnnotationScanner` from a different service list, so a tool on `DebuggerService`,
`PromptPolicyService` or `GuiToolService` is GUI-only and one on `HeadlessManagementService` is
headless-only; everything on the 21 shared services (the 17 in `CoreServices`
plus `ProjectLifecycleService`, `VersionControlService`, `ServerLifecycleService`
and `DocumentationApplyService`) is on both. The catalog
records this per endpoint as `servers: ["gui"|"headless"]`, derived from the two
servers' own wiring -- never hand-flagged. The regenerator takes `category` from
the annotation: it is the tool group the bridge lazy-loads by, not editorial
metadata, so do not hand-edit it in the catalog.

For complex tools needing bridge-side logic (retries, multi-call orchestration), add a static `@mcp.tool()` in `python/bridge_mcp_ghidra/static_tools.py` (or `debugger.py`) and add the name to `MANAGEMENT_TOOL_NAMES` (or `DEBUGGER_TOOL_NAMES`) in `config.py`; `STATIC_TOOL_NAMES` is built from those sets at import time.
