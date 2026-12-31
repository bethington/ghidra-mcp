# AGENTS.md

## What this is

ghidra-mcp is a Model Context Protocol server that lets AI agents drive Ghidra. A Java
extension (GUI plugin, or a standalone headless server) serves Ghidra's analysis as HTTP
endpoints; a Python bridge speaks MCP to the agent and forwards each tool call. It is a
public repo with external contributors and users. It is not a place for Diablo II
game-side work (see Rules).

- **Version**: 7.3.0 (from `pom.xml`; `bump-version` keeps this line in step)
- **Key feature**: 229 MCP tools for binary analysis; the full catalog is
  `tests/endpoints.json`, the runtime list is `/mcp/schema`

## Layout

- `src/main/java/com/xebyte/` -- `GhidraMCPPlugin.java` (GUI plugin), `core/` (the shared
  HTTP server, `AnnotationScanner`, the `*Service` classes, program providers),
  `headless/` (headless server). Components: `docs/ARCHITECTURE.md`.
- `src/test/java/` -- `com/xebyte/offline/` (scanner, catalog parity, no Ghidra),
  `com/xebyte/core/` (Mockito `*Test` and real-Ghidra `*GhidraTest`).
- `python/bridge_mcp_ghidra/` -- the MCP bridge package (`bridge-mcp-ghidra` console
  script, `python -m bridge_mcp_ghidra`); ships as the `ghidra-mcp-bridge` wheel.
- `pyproject.toml` + `uv.lock` -- uv project; dependencies in PEP 735 groups.
- `tests/` -- `unit/` (Python, no Ghidra), `offline/` (fake server, real bridge),
  `live/` (own headless server, real bridge), `integration/` (live Ghidra), `conformance/` (MCP snapshots), `pester/` (setup script),
  and `endpoints.json`, the endpoint catalog.
- `tools/` -- `setup/` (`python -m tools.setup`: build, deploy, preflight, bump-version),
  catalog audits, `gen_readme_api_reference.py`, `upgrade_project_language.py`.
- `ghidra_scripts/` -- Ghidra scripts that work on any binary.
- `build.gradle`, `pom.xml` -- the two Java build backends, both maintained.
- `docker/` -- headless server and bridge images and compose files.
- `docs/` -- `ARCHITECTURE.md`, `TESTING_MATRIX.md`, `TESTING.md`, `agents/` (detail
  moved out of this file), `prompts/` (RE workflows), `releases/`, `project-management/`.
- `CODING_STANDARDS.md`, `CONTRIBUTING.md`, `CHANGELOG.md` -- rules, PR flow, history.

## Build, test, run

Needs Java 25 (`JAVA_HOME`; Ghidra 12.2 will not build with 21), a local Ghidra 12.2
install, and [uv](https://docs.astral.sh/uv/). **Gradle is the default for local work**
(it reads Ghidra's jars from the install; no Maven needed). **CI builds and gates with
Maven**, so Maven is a peer: three things are Maven-only (catalog regeneration, the
JaCoCo coverage gate, the `headless`/`docker` profiles; `docs/agents/build-deploy.md`).
In Git Bash give Gradle a forward-slash Ghidra path; a backslash path is mangled and
produces about 100 misleading "package does not exist" errors. Below, `G` is the
install, e.g. `F:/ghidra_12.2_PUBLIC`.

    uv run --locked --group test pytest tests/unit/ --no-cov
        # ran 2026-12-18: green, about 100 s (CI's Python job)
    uv run --locked --group test pytest tests/offline/ --no-cov
        # ran 2026-12-18: green (fake plugin + real bridge, no Ghidra)
    ./gradlew buildExtension "-PGHIDRA_INSTALL_DIR=$G"
        # ran 2026-12-18: green -> build/distributions/GhidraMCP-<version>.zip
    ./gradlew test --tests 'com.xebyte.offline.*' "-PGHIDRA_INSTALL_DIR=$G"
        # ran 2026-12-18: green, about 80 s
    ./gradlew test --tests 'com.xebyte.core.*GhidraTest' "-PGHIDRA_INSTALL_DIR=$G"
        # ran 2026-12-18: green, about 2 min (needs the install, not a server)
    GHIDRA_INSTALL_DIR=$G uv run --locked --group test pytest tests/live/ --no-cov
        # ran 2026-12-29: green, about 3 min (after buildExtension; starts its own server)
    npx markdownlint-cli2@0.23.1 --config .markdownlint-cli2.jsonc "**/*.md"
        # ran 2026-12-18: green. CI gate ("Documentation Quality")

Quick compile (not run; `buildExtension` covers it):
`./gradlew compileJava "-PGHIDRA_INSTALL_DIR=$G"`.

    ./gradlew test "-PGHIDRA_INSTALL_DIR=$G"     # (not run: integration classes need live Ghidra)
    mvn -q test -Pcoverage-gate -Dtest='com.xebyte.offline.*Test,com.xebyte.core.*Test'
                                                 # (not run: Maven only; CI's coverage ratchet)
    pytest tests/ -m readonly                    # (not run: live Ghidra on 8089, program open)
    python -m tools.setup preflight --ghidra-path <ghidra>   # (not run: needs a Ghidra install)
    python -m tools.setup deploy --ghidra-path <ghidra>      # (not run: restarts Ghidra)

Deploy (not run: changes the local Ghidra install): `./gradlew deploy
"-PGHIDRA_INSTALL_DIR=$G"` stops Ghidra, installs the extension and patches its config,
but runs no test tier; for `--test release`, build with Gradle, then run
`python -m tools.setup deploy` with `TOOLS_SETUP_BACKEND` **unset**. Run the bridge
(not run): `uv run bridge-mcp-ghidra` (stdio; `--transport streamable-http` for HTTP
clients). The server listens on `127.0.0.1:8089` and a Unix socket. Version bump (not
run): `python -m tools.setup bump-version --new X.Y.Z`. Full detail:
`docs/agents/build-deploy.md`, `docs/agents/testing.md`, `docs/agents/releases.md`.

## Rules

- **Community is read-only by default.** Never close, merge or reopen another person's
  issue or PR without Ben's explicit per-action go-ahead. Public text (comments, reviews,
  PR and issue bodies, release notes), on Ben's own threads too, also needs an independent
  claim review of the exact words and Ben's approval of that one post. Never edit or
  delete anyone's text; draft PRs are hands off; use a contributor's work only by merging
  their PR. Exceptions (dependabot PRs, state changes on Ben's own items) and both
  approval flows: `docs/agents/community.md`.
- **Finish the engineering ("boil the ocean"), never the public actions.** Complete
  fixes with tests and docs; it never licenses acting on the community's behalf.
- **Scope**: the server, the bridge, generic `ghidra_scripts/`, `tests/`, `tools/`,
  `docs/`. Diablo II game-side work (probes, mod tooling, debugger harnesses) belongs in
  its own repo, even when a session here produced it (`docs/agents/workflow.md`).
- Branch from `dev` and open PRs against `dev`; never push straight to `dev` or `main`.
  Update `CHANGELOG.md` for user-facing changes.
- **Before changing a file, find its row in `docs/TESTING_MATRIX.md` and run that row**;
  Unit + Offline is the floor. The rows record the incident behind each guard.
- **`CODING_STANDARDS.md` is the rulebook** (loud failures, no fallback defaults,
  derive-never-restate, one code path per question). A breach is a hard review finding.
- New endpoint: an `@McpTool`/`@Param` method on the right service; the service, not the
  annotation, decides GUI-only, headless-only or both. Then regenerate
  `tests/endpoints.json` (Maven only), stamp `servers`, regenerate the README API
  Reference and re-record `tests/conformance/snapshots/mcp_schema.snap` (stored CRLF;
  do not normalise). Never hand-edit `category` or `servers`
  (`docs/agents/endpoints.md`).
- Counts are derived, never restated: `tests/unit/test_published_counts.py` pins every
  tool/endpoint count in README, `CLAUDE.md`, this file and others to the catalog. Do not
  keep a full tool list in docs.
- Never invent a Gradle form for a Maven-only step: Gradle cannot pass
  `-Dregenerate=true` to the test JVM, so it reports BUILD SUCCESSFUL having regenerated
  nothing.
- Releases follow `docs/releases/RELEASE_CHECKLIST.md`. `deploy --test release` writes
  `docs/releases/live-regression-evidence.json`; commit it. Its source fingerprint makes
  the release workflows refuse to publish after any later source change.
- All endpoints return JSON; commit a transaction for every Ghidra database change;
  prefer batch operations; route naming checks through `NamingConventions`
  (`docs/agents/conventions.md`).
- GUI work from an HTTP thread must hop to Swing (`SwingUtilities.invokeAndWait` or
  `Swing.runNow`); tool bodies run on the request thread under one global lock.
- After any Ghidra version change, check first for programs silently opening read-only;
  pass `program=<full path>` per call instead of `switch_program` for multi-version work.
  These and other traps: `docs/agents/gotchas.md`.
- Real-Ghidra tests build programs with `GhidraTestPrograms.builder(...)`, never
  `new ProgramBuilder(..., this)` (leaks; `TestProgramsAreBuiltHereTest` enforces it).
- Markdown lint is a CI gate. Keep `.markdownlint-cli2.jsonc` under that name and never
  add `continue-on-error` to a gate.

## Where to read more

- `docs/ARCHITECTURE.md` -- components, data flow, diagram, design decisions.
- `docs/agents/workflow.md` -- working style, repository scope, guidelines, priorities.
- `docs/agents/community.md` -- community rules, reviewed posting, `/triage` approvals.
- `docs/agents/build-deploy.md` -- both backends, Maven-only steps, running the bridge.
- `docs/agents/testing.md` -- the four test tiers, commands, catalog drift.
- `docs/agents/releases.md` -- the release floor and the evidence gate.
- `docs/agents/endpoints.md` -- tool inventory and adding endpoints.
- `docs/agents/conventions.md` -- code conventions and convention enforcement.
- `docs/agents/gotchas.md` -- Ghidra upgrade, shared-server and threading traps.
- `docs/agents/doc-archive.md` -- the optional re-kb cross-version doc archive.
- `CODING_STANDARDS.md`, `docs/TESTING_MATRIX.md`, `docs/TESTING.md`, `CONTRIBUTING.md`.
- `docs/prompts/` -- `TOOL_USAGE_GUIDE.md`, `FUNCTION_DOC_WORKFLOW_V5.md`,
  `DATA_TYPE_INVESTIGATION_QUICK.md`, `STRING_LABELING_CONVENTION.md`.
- `tests/offline/README.md`, `tests/live/README.md` -- what each tier proves; adding to it.
- `CHANGELOG.md` -- version history. The four D2-corpus workflows moved to `d2-game-exe`.

## Status and roadmap

Status and roadmap: `projects/ghidra-mcp.md` in Ben's private atlas repo.

When you finish meaningful work here, update that atlas page: Now, Done, Next, and its
`Last reviewed` date. (For Ben's agents only; contributors can ignore this.)
