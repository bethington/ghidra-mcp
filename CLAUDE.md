@AGENTS.md

## Claude Code only

- Public text goes out only through `/post`: a fresh reviewer subagent checks every claim
  in the exact body file, then Ben approves that one post in the app's permission prompt
  (`docs/agents/community.md`, "Reviewed posting"). Never write or edit a review record
  as the drafter; a declined prompt is final.
- `/triage` presents each pending community item with `AskUserQuestion`; Ben's click on
  one option approves that one state change (merge, close, reopen, a bodyless review),
  never text ("Approved-via-triage state changes"). Never write an approval record
  without a real click in the current session.
- The local `.claude/` hook `block-community-github-writes.py` enforces part of this as a
  backstop to the community rules. Never install or edit it yourself.

## Counts pinned by tests

`tests/unit/test_published_counts.py` and `tests/unit/test_project_consistency.py` read
these sentences from this file. Keep them; change a number only to match the catalog.

- 229 MCP tools for binary analysis are advertised to agents.
- Authoritative repo snapshot: `tests/endpoints.json` (230 endpoints, categories,
  descriptions); runtime schema: `/mcp/schema`.
- The optional re-kb archive service has 5 endpoints of its own, outside the catalog
  (`docs/agents/doc-archive.md`).
- The bridge's debugger proxies are 22 tools outside the catalog, off by default
  (`docs/ARCHITECTURE.md`).
