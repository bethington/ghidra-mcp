# Working style and repository scope

Moved from `CLAUDE.md` (Boil the ocean, Repository scope) and the old `AGENTS.md`
(Guidelines, Current Priorities). Applies to every agent working in this repo.

## Boil the ocean

The marginal cost of completeness is near zero with AI. Do the whole thing. Do it right. Do it with tests. Do it with documentation. Do it so well that Ben is genuinely impressed — not politely satisfied, actually impressed. Never offer to "table this for later" when the permanent solve is within reach. Never leave a dangling thread when tying it off takes five more minutes. Never present a workaround when the real fix exists. The standard isn't "good enough" — it's "holy shit, that's done." Search before building. Test before shipping. Ship the complete thing. When Ben asks for something, the answer is the finished product, not a plan to build it. Time is not an excuse. Fatigue is not an excuse. Complexity is not an excuse. Boil the ocean.

**Scope of "boil the ocean": code, analysis, and local work — never public or community actions.** It means finish the *engineering*. It does NOT mean act autonomously on the community's behalf. See [community.md](community.md).

## Repository scope — what belongs here

This repo is the **Ghidra MCP server and its bridge**. Concretely, in
scope:

- `src/`, `python/bridge_mcp_ghidra/` — the server and its bridge
- `ghidra_scripts/` — Ghidra scripts that work on **any** binary
- `tests/`, `tools/`, `docs/`

**Out of scope: Diablo II game-side work.** Container/headless probes, mod
tooling, D2Debugger harnesses, renderer experiments and conformance proving
belong in the D2MOO repo (or their own), even when a session here produces them.
Sharing a subject matter is not the same as sharing a codebase.

This is written down because judgement alone did not hold: `scripts/d2probe/`
was committed here on 2026-08-02 after its own README called it out of scope,
on the reasoning that the wrong repo beat no repo. If something needs rescuing
and does not fit the list above, move it to the repo where it belongs. Those
files were removed on 2026-08-11 and now live in D2MOO `tools/d2probe/`. History
was not rewritten, so the directory can still be recovered here:

```text
git log --all --diff-filter=D -1 --format=%H -- scripts/d2probe   # the deleting commit
git checkout <that-sha>^ -- scripts/d2probe                       # restore into a worktree
```

## Guidelines

From the old `AGENTS.md`:

- Run tests before committing: `pytest tests/unit/ -v --no-cov`
- Build with Gradle: `./gradlew buildExtension -PGHIDRA_INSTALL_DIR=<ghidra-install>`
- Follow [CODING_STANDARDS.md](../../CODING_STANDARDS.md); for anything it does not cover, follow existing code style
- Before changing a file, find its row in [docs/TESTING_MATRIX.md](../TESTING_MATRIX.md) and run those tests
- Update CHANGELOG.md for user-facing changes
- Create PRs for review (don't push directly to main)
- Use `python -m tools.setup bump-version --new X.Y.Z` to bump version across all maintained files atomically

## Current Priorities

From the old `AGENTS.md`:

1. Keep the GUI plugin and headless server on one service set (`CoreServices`) and one program model (`ProjectProgramProvider`); the catalog's `servers` field records the deliberate differences
2. Keep `tests/endpoints.json` in sync with Java endpoint registrations
3. Maintain CI/CD pipeline health
4. Community PR reviews
