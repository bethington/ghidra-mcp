# Ghidra MCP - Claude Code Guide

## Overview

MCP server bridging Ghidra reverse engineering with AI tools. 229 MCP tools for binary analysis.

- **Package**: `com.xebyte` | **Version**: 7.2.0 | **Java**: 25 LTS | **Ghidra**: 12.2

## Boil the ocean

The marginal cost of completeness is near zero with AI. Do the whole thing. Do it right. Do it with tests. Do it with documentation. Do it so well that Ben is genuinely impressed — not politely satisfied, actually impressed. Never offer to "table this for later" when the permanent solve is within reach. Never leave a dangling thread when tying it off takes five more minutes. Never present a workaround when the real fix exists. The standard isn't "good enough" — it's "holy shit, that's done." Search before building. Test before shipping. Ship the complete thing. When Ben asks for something, the answer is the finished product, not a plan to build it. Time is not an excuse. Fatigue is not an excuse. Complexity is not an excuse. Boil the ocean.

**Scope of "boil the ocean": code, analysis, and local work — never public or community actions.** It means finish the *engineering*. It does NOT mean act autonomously on the community's behalf. See the next section.

## Community interaction (read-only by default)

This is a public repo with real external contributors. Their issues, PRs, and commits are theirs, not yours to dispose of. Reading is always fine; every write below requires Ben's explicit, per-action approval. There are exactly two ways that approval exists: Ben posts the text himself, or Ben clicks an approval in the `/triage` flow (see "Approved-via-triage posting" below). Absent one of those, you may only *draft*.

- **Never edit, close, comment on, merge, or reopen another person's issue or PR** without Ben's explicit, per-action go-ahead. Never edit anyone's issue/PR/comment *text* — that reads as tampering and is never acceptable.
- **Draft / WIP / "do not merge" means hands off.** Never cherry-pick, merge, or otherwise pull in a draft PR's work. Draft is the contributor's signal that it isn't ready; respect it.
- **To use a contributor's work, merge their PR through the normal flow** (which credits them) — never extract the commit around them or push it to `main` directly.
- **Never post AI-generated text as if it were Ben's own analysis**, and never post a claim about someone else's work without verifying it against the code first.
- When Ben asks for a reply to a contributor, produce a short draft *in his voice* — plain, concrete, never machine-sounding. It is posted only via the two approval paths above.
- **Exception: `dependabot[bot]` PRs.** These are the repo's own configured automation, not community contributions — no person's work is at stake. The agent may comment (e.g. `@dependabot rebase`/`recreate`) and merge these autonomously once CI is green, without per-action go-ahead. This exception is scoped to PRs whose author is literally `dependabot[bot]`; it does not extend to any human contributor, even one proposing a similar dependency bump.
- **Exception: Ben's own PRs and issues** (added 2026-09-18, approved by Ben). This section protects *another person's* work; Ben's own is his, and the agent lands it on his instruction. `gh pr merge|close|comment|review|ready|reopen` and `gh issue close|comment|reopen` need no per-action approval when the target's author resolves to `bethington`. **`edit` is excluded from both**, along with delete/transfer/lock/unlock/pin/unpin: rewriting issue or PR text is never the agent's to do, on anyone's item, and none of those verbs lands work. The author is resolved live and fails closed — an unresolvable author means the normal block stands.
- A local `.claude/` hook (`block-community-github-writes.py`) enforces a slice of this by denying write-shaped `gh` commands (resolving the target's author live to carve out the dependabot and own-work exceptions above, and honoring single-use triage approval records — see below); treat that as a backstop, not the boundary. The boundary is this section. Its behaviour is pinned by `.claude/triage/proposed-hook/test_hook_behaviour.py` (21 cases, run it after any change); the agent never installs the hook itself, because an agent must not rewrite its own guardrail.

### Approved-via-triage posting (added 2026-08-18, approved by Ben)

Ben decided (2026-08-18) to offload public interfacing to the agent **with himself as the per-action decision maker**. The mechanism:

- In a `/triage` session, each pending community item is presented to Ben via `AskUserQuestion` with a recommended response and alternates. **Ben's click on a specific option for a specific item IS the explicit per-action go-ahead** for that exact text and that exact action — nothing more.
- On approval the agent writes a single-use approval record to `.claude/triage/approved/` (target + action kind + SHA-256 of the exact body), then performs the write with `gh` using `--body-file` so the hook can verify the hash. The hook consumes the record; records expire after 60 minutes.
- **The approved text is immutable.** Any edit after the click — even a typo fix — requires re-approval. A hash mismatch means the post does not happen.
- **Scope of a click is one action.** Approval to comment on an issue is not approval to close it; approval on one issue transfers to no other issue. Batch approvals don't exist.
- **Never fabricate, pre-write, or backfill approval records** outside an `AskUserQuestion` answer Ben actually gave in the current session. The record is an audit artifact of a real click, not a mechanism to satisfy the hook.
- Every decision (approve/alt/skip/custom) is appended to `.claude/triage/decision-log.jsonl` for audit.
- Standing exclusions survive this flow: never edit anyone's issue/PR/comment text, never touch draft PRs, never merge around a contributor, and security reports / hostile threads / anything reputational default to "Ben posts personally" unless he explicitly chooses agent-posts for that item.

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

## Architecture

```text
AI Tools <-> MCP Bridge (python/bridge_mcp_ghidra/) <-> McpHttpServer (in the GUI plugin, or the headless server)
```

- **HTTP**: `src/main/java/com/xebyte/core/McpHttpServer.java` -- the one HTTP server for every transport: the Unix socket (`ghidra-<pid>.sock`) and TCP (8089, falling back through the next ports), on both servers, from one `AnnotationScanner` per server. It also owns the identity routes `/mcp/schema`, `/mcp/instance_info`, `/mcp/health` and `/check_connection` (`{status, server_kind, version}`), identical on both servers bar `server_kind`.
- **Plugin**: `src/main/java/com/xebyte/GhidraMCPPlugin.java` -- builds the GUI service set and hands its scanner to `ServerManager`, the JVM-wide singleton that owns the GUI's `McpHttpServer` across every tool window. Menu: Tools > GhidraMCP > Start / Stop / Restart Server, Server Status.
- **Bridge**: `python/bridge_mcp_ghidra/` (package, split into focused modules: `config`, `state`, `server`, `validation`, `transport`, `discovery`, `schema`, `dispatch`, `registry`, `connect` (`connect_instance`'s body), `static_tools`, `debugger`, `cli`) -- dynamic tool registration from `/mcp/schema` + static tools (8 instance/tool-group/import: `list_instances`, `connect_instance`, `list_tool_groups`, `load_tool_group`, `unload_tool_group`, `check_tools`, `search_tools`, `import_file`; + 22 opt-in debugger proxies via `GHIDRA_DEBUGGER_URL`). Ships as the `ghidra-mcp-bridge` wheel; `bridge-mcp-ghidra` console script. Cross-module functions are called module-qualified (e.g. `transport.do_request`, `dispatch.dispatch_get`) and mutable runtime state lives in `state.py`, so each function has one canonical mock-patch target.
- **Service Layer**: `src/main/java/com/xebyte/core/` -- 20 `*Service` classes (~30K lines), `@McpTool`/`@Param` annotated, plus `HeadlessManagementService` in `headless/`. `CoreServices.build(provider, threading)` constructs the 12 every server shares (listing, comment, symbol/label, function, xref/call graph, data type, documentation hash, analysis, malware/security, program/script, emulation, function bundle), once, for the plugin, the headless server and the offline tests. Both servers add `ProjectLifecycleService`, `VersionControlService`, `ServerLifecycleService` and `DocumentationBatchService`; the GUI adds `DebuggerService` (TraceRmi), `PromptPolicyService` and `GuiToolService`; headless adds `HeadlessManagementService`.
- **Program model**: `ProjectProgramProvider` -- the abstract base both `FrontEndProgramProvider` (GUI; adds the CodeBrowser layer, opens with `okToUpgrade=false`) and `HeadlessProgramProvider` (`okToUpgrade=true`) extend. A path-keyed LRU cache over the project (`GHIDRA_MCP_MAX_CACHED_PROGRAMS`, default 8, minimum 2) that opens a program the first time any endpoint names it; `ProjectProgramProvider.match` is the one name resolver.
- **Debugger (Python)**: MOVED 2026-08-11 to `d2-game-exe`. It was a standalone
  HTTP server on port 8099 whose `d2/conventions.py` made it game-side. What
  stays here is the **bridge proxy** — 22 tools in
  `python/bridge_mcp_ghidra/debugger.py` that forward to whatever
  `GHIDRA_DEBUGGER_URL` names. They are OFF BY DEFAULT and register only when
  `GHIDRA_DEBUGGER_URL` is set to a loopback URL or `GHIDRA_DEBUGGER_TOOLS` is
  truthy (`GHIDRA_DEBUGGER_TOOLS=0` wins over a URL); the proxy refuses any
  non-loopback URL, so forward a remote server's port. The host platform plays
  no part.
  The debugger's HTTP surface is now a contract between two repos: a route or
  payload change there breaks these proxies with no single CI run to catch it.
- **Headless**: `src/main/java/com/xebyte/headless/` -- standalone server without GUI. `HeadlessManagementService` carries only the project lifecycle (create/open/close/delete/list projects); GZF/GAR export, import, archive and restore are `ProjectLifecycleService`, on both servers. Opening, importing and checking in programs are shared (`ProgramScriptService` over `ProjectProgramProvider`, which both providers extend). The identity routes (`/check_connection`, `/mcp/health`, `/mcp/instance_info`) are `McpHttpServer`'s own, identical on both servers bar `server_kind`.
- **fun-doc**: MOVED 2026-08-11 to the `d2-game-exe` repository, where it sits
  alongside the binary-reconstruction work it serves. It is no longer part of
  this repo's scope, tests or CI. It still consumes this server's HTTP API, so
  changes to the response envelope or to service endpoints can break it from a
  distance — the single-commit/single-CI relationship that used to catch that
  is gone, and that is the cost of the split.
- **Annotation Scanner**: `AnnotationScanner.java` discovers `@McpTool` methods, generates `/mcp/schema`

Services use constructor injection: `ProgramProvider` + `ThreadingStrategy`.

- FrontEnd mode: `FrontEndProgramProvider` + `DirectThreadingStrategy`
- Headless mode: `HeadlessProgramProvider` + `DirectThreadingStrategy`

Both servers construct `DirectThreadingStrategy` (one global lock, no event-thread
hop). Tool bodies run on the request thread; reads and writes go through
`executeRead`/`executeWrite`. Code that drives windows calls
`SwingUtilities.invokeAndWait` or Ghidra's `Swing.runNow` itself (or via Ghidra
services that already do), as `GuiToolService`, `Workbench` and `DebuggerService` do.

## Tool Inventory

Do not try to keep the full tool list in this file.

- **Authoritative repo snapshot**: `tests/endpoints.json` (230 endpoints, categories, descriptions)
- **Authoritative runtime schema**: `/mcp/schema` from the running server
- **Usage patterns / operator guide**: `docs/prompts/TOOL_USAGE_GUIDE.md`

Use this file for architecture, conventions, and implementation guidance; use the schema and endpoint catalog for the complete tool inventory.

## Build & Deploy

Two backends are supported and both are maintained. **Gradle is the default for
local work** — it reads Ghidra's jars straight out of the installation, needs no
`install-file` step, and is the only backend that works on a machine with no
Maven. **CI still builds and gates with Maven** (`tests.yml`'s *Java Build
(Maven)* job, and the same steps in `release.yml`), so Maven is a peer and not a
fallback: a change that is green under Gradle can still be red in CI for a
Maven-only reason, and the JaCoCo coverage gate is exactly that reason.

**Gradle (default):**

```text
./gradlew buildExtension -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC
./gradlew preflight      -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC
./gradlew verifyVersion  -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC
./gradlew deploy         -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC
./gradlew startGhidra    -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC
```

Registered tasks: `buildExtension`, `prepareGhidraClasspath`, `verifyVersion`,
`preflight`, `deployExtension`, `installUserExtension`, `patchGhidraUserConfig`,
`stopGhidra`, `deploy`, `startGhidra`, `cleanAll`, plus the standard `test`
(pinned by `tests/unit/test_gradle_tasks.py`).

**Git Bash: forward slashes in the path.** `-PGHIDRA_INSTALL_DIR=F:\ghidra_12.2_PUBLIC`
is mangled before Gradle sees it, the property resolves to nothing, and you get
~100 `package ghidra.program.model.address does not exist` errors that read like
a broken checkout rather than a broken argument. PowerShell takes the backslash
form.

**Via the `tools.setup` facade** (same commands, Gradle backend):

```text
$env:TOOLS_SETUP_BACKEND = "gradle"
python -m tools.setup build
python -m tools.setup preflight --ghidra-path F:\ghidra_12.2_PUBLIC
python -m tools.setup deploy    --ghidra-path F:\ghidra_12.2_PUBLIC
```

**`deploy --test <tier>` is the one command that must NOT run under the Gradle
backend.** `build.gradle`'s `deploy` is `stopGhidra` + `deployExtension` +
`installUserExtension` + `patchGhidraUserConfig` and runs no post-deploy tier, so
`cmd_deploy` **refuses** a tier there rather than accepting it and dropping it
(#484). This is not a Maven-binary requirement: the default backend's
`deploy_to_ghidra` never invokes `mvn` — `find_plugin_archive` takes the freshest
`GhidraMCP-<version>.zip` from `build/distributions/` or `target/`, whichever
backend produced it. So with no Maven installed the working combination is:

```text
./gradlew buildExtension -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC   # Gradle builds
python -m tools.setup deploy --ghidra-path F:\ghidra_12.2_PUBLIC --test release
```

The two steps want different backends. Do not export
`TOOLS_SETUP_BACKEND=gradle` for a whole session and then wonder why
`--test release` refuses.

**Maven (peer backend; what CI uses):**

```text
python -m tools.setup ensure-prereqs --ghidra-path F:\ghidra_12.2_PUBLIC
python -m tools.setup build
python -m tools.setup preflight      --ghidra-path F:\ghidra_12.2_PUBLIC
python -m tools.setup deploy         --ghidra-path F:\ghidra_12.2_PUBLIC
```

- Ghidra install: `F:\ghidra_12.2_PUBLIC`
- `ensure-prereqs` / `install-ghidra-deps` exist for Maven's benefit: they
  `install-file` Ghidra's ~19 jars into the local repository. Gradle reads the
  installation directly via `fileTree`, so the Gradle equivalent is
  `prepareGhidraClasspath`, and usually nothing at all.
- `tools.setup` still defaults to Maven (`TOOLS_SETUP_BACKEND` unset). That
  default is what makes `deploy --test` work; for everything else set the
  variable or call `./gradlew` directly.
- Deploy handles: extension install, FrontEndTool.xml patching, Ghidra restart
- Migration plan: `docs/project-management/GRADLE_MIGRATION_CHECKLIST.md`

### Maven-only today — no Gradle path exists

Three things still require Maven. Do not invent a Gradle form for them.

1. **Regenerating the endpoint catalog** —
   `mvn test -Dtest=RegenerateEndpointsJson -Dregenerate=true`.
   Gradle *can* select the class (`--tests 'com.xebyte.offline.RegenerateEndpointsJson'`)
   but **cannot pass the flag that arms it**. `-Dregenerate=true` sets a property
   on the Gradle *daemon* JVM; `build.gradle`'s `test { }` block forwards only
   `net.bytebuddy.experimental` and `project.basedir` into the forked test JVM.
   Measured 2026-09-18: the `Gradle Test Executor` command line carries no
   `-Dregenerate`, `System.getProperty("regenerate")` returns null, the test
   returns early, `tests/endpoints.json` is untouched — and the run reports
   **BUILD SUCCESSFUL**. That silent success is the failure mode to watch for,
   and it is why this is written down rather than left to be rediscovered.
2. **The Java coverage gate** — `mvn -q test -Pcoverage-gate -Dtest='com.xebyte.offline.*Test,com.xebyte.core.*Test'`.
   JaCoCo is configured in `pom.xml` only; `build.gradle` declares no JaCoCo
   plugin. This is the concrete way a Gradle-green change goes red in CI.
3. **The `headless` and `docker` build profiles** —
   `mvn clean package -P headless -DskipTests` and `-P docker`. Both are
   `pom.xml` profiles; `build.gradle` registers no equivalent task, and
   `buildExtension` produces the GUI extension zip, not the headless assembly
   or the container image.

Everything else — build, offline tier, real-Ghidra tier, deploy, preflight,
version verification, `cleanAll` — has a working Gradle form, named above.
`EndpointsJsonParityTest` is **not** in this list: it is an ordinary offline
test and `./gradlew test --tests 'com.xebyte.offline.*'` runs it. Only the
*remedy* it prints when it fails is Maven-only.

## Releases

Use `docs/releases/RELEASE_CHECKLIST.md` as the canonical release runbook. Do
not duplicate the whole checklist here; keep this file light enough to fit in
agent context.

Release floor before tagging or publishing:

```text
python -m tools.setup verify-version                    # no backend, no Maven needed
./gradlew buildExtension -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC
pytest tests/unit/ -v --no-cov
python -m tools.setup deploy --ghidra-path F:\ghidra_12.2_PUBLIC --test release
git add docs/releases/live-regression-evidence.json   # the tier writes it; commit it
```

**That fourth command must run with `TOOLS_SETUP_BACKEND` unset or `maven`** —
see "Build & Deploy": the Gradle backend's `deploy` runs no tier and refuses
one. It does not need the `mvn` binary; it deploys whatever archive the second
step produced.

Run UI-touching deploy/regression only after confirming the current Ghidra UI
state when modal dialogs may be present.

**That last `--test release` is load-bearing in CI, not just locally.** A
passing run writes `docs/releases/live-regression-evidence.json`, and
`release.yml` / `pre-release.yml` refuse to publish without it. It records a
**source fingerprint**, not a timestamp: touch `src/main/java`, the bridge,
`tools/setup`, the benchmark fixture, the catalog, `pom.xml` or `build.gradle`
afterwards and the release fails until the tier is re-run; touch the CHANGELOG
and it does not. The tier cannot run in CI because no self-hosted runner is
registered, deliberately (a fork PR would run a stranger's code on this
machine). Why the gate is evidence rather than a CI job: the `release.yml` row
of [docs/TESTING_MATRIX.md](docs/TESTING_MATRIX.md).

## Running the MCP Server

```bash
uv run bridge-mcp-ghidra                                  # stdio (recommended for AI tools)
uv run bridge-mcp-ghidra --transport streamable-http      # HTTP (web clients, MCP Inspector)
uv run bridge-mcp-ghidra --transport sse                  # SSE (deprecated compat only)
uv run python -m bridge_mcp_ghidra             # equivalent module form
```

The debugger server is not part of this repo (it moved to `d2-game-exe`). The
22 bridge proxy tools are off by default; to use them, run a debugger server
and opt in:

```bash
export GHIDRA_DEBUGGER_URL=http://127.0.0.1:8099   # explicit URL => tools register
export GHIDRA_DEBUGGER_TOOLS=1                     # or force them on at the default URL
# neither set (or GHIDRA_DEBUGGER_TOOLS=0) => the 22 tools are not registered
```

The bridge is a package under `python/bridge_mcp_ghidra/` and ships as a wheel
(`ghidra_mcp_bridge`); installs expose the `bridge-mcp-ghidra` console script.

Ghidra HTTP endpoint: `http://127.0.0.1:8089`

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
`AnnotationScanner` from a different service list, so a tool on `DebuggerService`
or `PromptPolicyService` is GUI-only and one on `HeadlessManagementService` is
headless-only; everything on the 16 shared services (the 12 in `CoreServices`
plus `ProjectLifecycleService`, `VersionControlService`, `ServerLifecycleService`
and `DocumentationBatchService`) is on both. The catalog
records this per endpoint as `servers: ["gui"|"headless"]`, derived from the two
servers' own wiring -- never hand-flagged. The regenerator takes `category` from
the annotation: it is the tool group the bridge lazy-loads by, not editorial
metadata, so do not hand-edit it in the catalog.

For complex tools needing bridge-side logic (retries, multi-call orchestration), add a static `@mcp.tool()` in `python/bridge_mcp_ghidra/static_tools.py` (or `debugger.py`) and add the name to `MANAGEMENT_TOOL_NAMES` (or `DEBUGGER_TOOL_NAMES`) in `config.py`; `STATIC_TOOL_NAMES` is built from those sets at import time.

## Code Conventions

**[CODING_STANDARDS.md](CODING_STANDARDS.md) is the rulebook** — loud failures and
no fallback defaults, derive-never-restate, one code path per question, guards
that hold against an agent, ratchets in both directions. Each rule names what
enforces it. A review treats a breach as a hard finding. In short:

- All endpoints return JSON
- Transactions must be committed for Ghidra database changes
- Prefer batch operations over individual calls
- `@Param` defaults to `ParamSource.QUERY`, but `AnnotationScanner.resolveParam` falls back to the other source when the declared one does not carry the parameter, so `program` (or any parameter) in a POST JSON body is found too. The declared source wins when both carry it. Before that fallback, a body `program` was silently ignored and writes landed in whichever program was current.

## Convention Enforcement (Opinionated Tooling)

The longer this project was used across many versions and hundreds of thousands of functions, the less reliable prompt-only discipline became. Models drift, improvise, and skip conventions in much the same way people do.

The tools actively enforce RE documentation standards. This is intentional. v5.0 moves conventions into the tool layer so documentation stays readable, reusable, and consistent across both solo large-scale RE workflows and teams.

- **`NamingConventions.java`**: Centralized validation. All naming tools route through this.
- **Struct fields**: Auto-prefixed with correct Hungarian notation on `create_struct`, `add_struct_field`, `modify_struct_field`. The model doesn't need to know the prefix rules -- the tool handles it.
- **Function names**: `rename_function` warns on non-PascalCase, missing verbs, short names. Module prefixes (`UPPERCASE_`) are accepted and validated separately.
- **Globals/Labels**: `rename_symbol` warns if globals lack `g_` prefix or labels aren't snake_case.
- **Plate comments**: `batch_set_comments` warns on missing Algorithm/Parameters/Returns sections.
- **Type changes**: `set_variable_type` rejects `undefined` -> `undefined` (no-op protection).
- **Completeness scoring**: `analyze_function_completeness` returns budgeted scores with log-scaled deductions. Structural deductions are fully forgiven in effective_score.

When building new tools or modifying existing ones, wire validation through `NamingConventions` to maintain consistency.

## Testing

Four tiers by cost and prerequisites:

1. **Unit** (`pytest tests/unit/`) — pure Python, no Ghidra, no side effects. Covers bridge utils, debugger-proxy gating, setup CLI, catalog/schema consistency. About 1,200 tests, roughly a minute.
2. **Offline** — Java scanner/parity + Python regression tests that don't hit Ghidra on 8089. Fast (<10s).
   Plus **`pytest tests/offline/`** (#112): a strict fake of the plugin's HTTP surface
   (`tests/offline/fake_ghidra.py`) that routes from `tests/endpoints.json`, validates
   parameters against the recorded `/mcp/schema`, and serves the conformance snapshots.
   It runs the real bridge end to end over a real socket, and
   `pytest tests/integration/test_readonly_endpoints.py -p tests.offline.replay_plugin`
   runs the read-only integration file with **no Ghidra installed** (55 pass, 16 skip: 12
   documented gaps plus 4 that need a program the recordings do not have). Read `tests/offline/README.md` before adding to it — the fake proves the bridge
   speaks the protocol and that shapes match the recordings; it proves nothing about what
   Ghidra does today, and a test that implies otherwise is worse than no test.
3. **Real-Ghidra** (`src/test/java/com/xebyte/core/*GhidraTest.java`) — builds an actual `ProgramDB` via `GhidraTestPrograms.builder(...)`, never `new ProgramBuilder(..., this)`: `dispose()` only closes a program whose consumer is the builder, and each unclosed one kept ~5 MB in Ghidra's static `AutoAnalysisManager` map until the suite outgrew Gradle's 512 MB test heap (`TestProgramsAreBuiltHereTest` enforces it). Needs a Ghidra **installation** (`GHIDRA_INSTALL_DIR`) but no running server and no project. ~30s.
4. **Integration** (`pytest tests/` + `./gradlew test`, or `mvn test`) — requires live Ghidra on port 8089 with a binary open. Slow and stateful.

### Match change → tests

**Before you change a file, find its row in [docs/TESTING_MATRIX.md](docs/TESTING_MATRIX.md)**
and run everything in that row, with Unit + Offline as the floor. The rows also
record the incident behind each guard and the shortcut that already failed, so
read the row before changing the code it covers. The general rules those rows
add up to are in [CODING_STANDARDS.md](CODING_STANDARDS.md).

### Commands

**Unit (always cheap, run by default):**

```text
pytest tests/unit/ --no-cov
```

**Offline Java (scanner, endpoints.json parity, service validation — 726 tests in 78 classes under Gradle):**

```text
# Gradle (default) — Git Bash needs the forward-slash path
./gradlew test --tests 'com.xebyte.offline.*' "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"
# Maven (peer)
mvn test -Dtest='com.xebyte.offline.*Test'
```

The two select a slightly different set on purpose: Maven's `*Test` filter
excludes the `RegenerateEndpointsJson` helper class, Gradle's
`com.xebyte.offline.*` includes it. It is inert either way — see "Maven-only
today" for why Gradle cannot arm it.

**Whole Java suite (what a pre-push check should run):**

```text
./gradlew test "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"
```

**Real-Ghidra (a Ghidra INSTALL, not a running server — 16 tests in 6 classes, ~30s):**

```text
# Gradle (default) — build.gradle puts the whole installation on the classpath via fileTree
./gradlew test --tests 'com.xebyte.core.*GhidraTest' "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"
# Maven (peer) — the ghidra-runtime-tests profile activates off GHIDRA_INSTALL_DIR being set
mvn test -Dtest='com.xebyte.core.*GhidraTest' -Djacoco.skip=true
```

**Java coverage gate — Maven only** (no JaCoCo in `build.gradle`; this is what
CI runs, so a Gradle-green change can still be red here):

```text
mvn -q test -Pcoverage-gate -Dtest='com.xebyte.offline.*Test,com.xebyte.core.*Test'
```

**Integration (Ghidra running on 8089 with a binary open):**

```text
# Java
./gradlew test "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"   # or: mvn test
# Python — subset by marker
pytest tests/ -m readonly          # safe, no writes
pytest tests/ -m safe_write        # identity writes only
pytest tests/                      # full suite, includes mutating tests
```

### Catalog drift

If `EndpointsJsonParityTest` fails after `@McpTool` edits, regenerate
`tests/endpoints.json` from the scanner (preserves hand-authored descriptions and
hand-registered routes; `category` always comes from the annotation).

**This step needs Maven and there is no Gradle path** — Gradle can select the
class but cannot pass `-Dregenerate=true` into the forked test JVM, so it exits
BUILD SUCCESSFUL having regenerated nothing. See "Maven-only today".

```text
mvn test -Dtest=RegenerateEndpointsJson -Dregenerate=true   # Maven only
python -m tools.audit_server_scope --write         # stamp `servers` on new entries
python -m tools.gen_readme_api_reference --write   # else test_project_consistency red-lines
```

Detecting the drift needs neither backend:

```text
./gradlew test --tests 'com.xebyte.offline.EndpointsJsonParityTest' "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"
python -m tools.audit_endpoint_categories          # category drift, no Maven, no Ghidra
python -m tools.audit_server_scope --check         # `servers` drift
pytest tests/unit/test_published_counts.py         # any published count vs the catalog
```

## Key Gotchas

- **On this machine `java` on PATH is 21 and Ghidra 12.2 needs 25** -- set `JAVA_HOME` to `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot` for Gradle, Maven and `tools.setup`. Ghidra itself reads `java_home.save`.
- **Ghidra 12.2 read-only is NOT a SLEIGH bump** -- x86 stayed at 4.9 while `ProgramDB.DB_VERSION` went 32 -> 33, so `tools/upgrade_project_language.py` does not address it. The README's `analyzeHeadless ... -process` command does. 12.2 also enforces TLS server authentication, so a shared server's certificate must be in the client's trust store before `/server/status` reports `connected`.
- **A Ghidra upgrade can silently make every program read-only** -- a SLEIGH language bump (e.g. x86 4.6 -> 4.7) leaves old programs openable read-only but refuses read-write, and on a shared project that compounds with "not checked out" into one indistinguishable symptom. Fix: `python tools/upgrade_project_language.py` (dry run) then `--apply`. Check this FIRST after any Ghidra version change.
- **Decompiler output is only as correct as the language variant** -- Ghidra's loader GUESSES the variant column, and a wrong guess yields pseudocode that is syntactically perfect and fictional. Every response carrying decompiler C is stamped `language_id` + `variant`; `variant=` is optional on the four C-returning endpoints and a contradicted one is refused (`variant_mismatch`). x86 is never ambiguous (one `x86.sla`), PowerPC/ARM/MIPS often are. The server cannot re-decode: fix a wrong variant with `import_file(language=...)` or Language > Set Language. Full reasoning and measurements: the `LanguageVariants.java` row of [docs/TESTING_MATRIX.md](docs/TESTING_MATRIX.md).
- **Ghidra overwrites FrontEndTool.xml on exit** -- deploy must patch AFTER Ghidra exits
- **Shared server renames not persisted by save_program** -- must checkin to persist
- **Max ~5 shared server programs open at once** -- opening 20+ crashes Ghidra
- **`switch_program` changes the server-wide current program** -- for multi-version work pass `program=<full project path>` on each call instead. Names resolve through `ProjectProgramProvider.match` (exact path, exact name, then a unique substring), so a bare name like `D2Common.dll` that several version folders share is an error listing the candidates, not the first hit
- **Plate comment `\n` creates literal text**, not newlines -- use actual multi-line text
- **GUI operations from HTTP threads** must reach the Swing thread with `SwingUtilities.invokeAndWait()` (or Ghidra's `Swing.runNow`). Both servers run tool bodies on the request thread; reads/writes go through `executeRead`/`executeWrite`. Window-driving code hops itself — see "Architecture"

## Cross-version doc archive (optional re-kb service)

When explicitly configured, documentation is stored in `re_kb.functions` on a user-selected Postgres instance and exposed through a user-selected re-kb FastAPI service. Source: `re-universe/services/re-kb/`. The system has six pieces:

1. **Schema** — `re_kb.functions` augmented with matching keys (`opcode_hash`, `bsim_signature LSHVECTOR`, shape stats), full doc payload (`locals`, `instruction_comments`, `referenced_data_types`, `referenced_globals`, `referenced_labels`, `equates_referenced` JSONB), and metadata. Companion tables: `doc_field_provenance` (per-field decision history), `doc_conflict_queue` (AI judge backlog), `doc_match_log` (lookup audit).
2. **REST API** (5 endpoints) — `POST /v1/doc_archive/upsert`, `POST /v1/doc_archive/match`, `GET /v1/doc_archive/{id}/full`, `GET /v1/doc_archive/conflicts`, `POST /v1/doc_archive/conflicts/{id}/resolve`.
3. **Heuristics** — `app/services/doc_heuristics.py` resolves field-level conflicts (longer plate wins, more typed params wins, etc.) without AI cost. 13 per-field strategies.
4. **MCP tools** — `archive_ingest_function(function, program)`, `archive_ingest_program(program)` in `DocumentationHashService.java`. Build payload from current Ghidra state, POST to archive's upsert endpoint.
5. **Client hooks (external, optional)** — a documentation orchestrator outside this repo can call `/archive_ingest_function` after `save_program` (write side), and query `/v1/doc_archive/match` before spending an LLM call (read side); on a Q5-D gate pass (hash exact OR `BSim ≥0.9 AND score ≥80`) it applies name + plate via the existing MCP tools. No such client ships here.
6. **AI conflict worker** — `re-kb-conflict-worker` docker container, polls `/v1/doc_archive/conflicts`, asks Claude Haiku for structured JSON decisions, POSTs back. Idle when queue empty.

Q1-Q6 design decisions are locked in; design rationale lives in commit history. Migration `003_function_doc_archive.sql` applies to the selected BSim database. Archive exchange is disabled by default; set `GHIDRA_MCP_ARCHIVE_URL` for the Java service to opt in (an external client uses its own setting for the archive URL).

**BSim signature backfill** is a one-shot Ghidra script — `ghidra_scripts/recovery/Backfill_BSimSignatures.java` — run per binary from CodeBrowser to populate the `bsim_signature` column and unlock tier-2 LSH similarity matching. Tier 1 (opcode hash) works without it.

## Documentation

- Coding standards: `CODING_STANDARDS.md`
- Change → tests matrix: `docs/TESTING_MATRIX.md`
- Workflow: `docs/prompts/FUNCTION_DOC_WORKFLOW_V5.md`
- Data types: `docs/prompts/DATA_TYPE_INVESTIGATION_QUICK.md`
- Tool guide: `docs/prompts/TOOL_USAGE_GUIDE.md`
- String labels: `docs/prompts/STRING_LABELING_CONVENTION.md`
- Version history: see `CHANGELOG.md`

The four D2-corpus workflows (`DATA_TYPE_INVESTIGATION_WORKFLOW`,
`BINARY_DOCUMENTATION_ORDER`, `CROSS_VERSION_FUNCTION_MATCHING`,
`CROSS_VERSION_MATCHING_COMPREHENSIVE`) moved to `d2-game-exe` on 2026-08-11 —
they describe documenting a specific corpus, not operating this server.
