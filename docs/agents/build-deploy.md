# Build, deploy and run

Moved from `CLAUDE.md` (Build & Deploy, Maven-only today, Running the MCP Server).
The short form is in `AGENTS.md`, "Build, test, run".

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
