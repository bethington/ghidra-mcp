@AGENTS.md

## Claude Code notes

- `/triage` presents each pending community item with `AskUserQuestion`; Ben's click on
  one option is the per-action approval for that exact text and action. The approval
  record, hash check and audit log are described in `docs/agents/community.md`
  ("Approved-via-triage posting"). Never write an approval record without a real click
  in the current session.
- The local `.claude/` hook `block-community-github-writes.py` denies write-shaped `gh`
  commands as a backstop to the community rules. Never install or edit it yourself.

## Counts pinned by tests

`tests/unit/test_published_counts.py` and `tests/unit/test_project_consistency.py` read
these sentences from this file. Keep them; change a number only to match the catalog.

- 227 MCP tools for binary analysis are advertised to agents.
- Authoritative repo snapshot: `tests/endpoints.json` (228 endpoints, categories,
  descriptions); runtime schema: `/mcp/schema`.
- The optional re-kb archive service has 5 endpoints of its own, outside the catalog
  (`docs/agents/doc-archive.md`).
- The bridge's debugger proxies are 22 tools outside the catalog, off by default
  (`docs/ARCHITECTURE.md`).
