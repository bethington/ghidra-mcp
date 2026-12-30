# Testing

Moved from `CLAUDE.md` (Testing, Match change → tests, Commands, Catalog drift).

## Testing

Five tiers by cost and prerequisites:

1. **Unit** (`pytest tests/unit/`) — pure Python, no Ghidra, no side effects. Covers bridge utils, debugger-proxy gating, setup CLI, catalog/schema consistency. Under two minutes; green on 2026-12-18.
2. **Offline** — Java scanner/parity + Python regression tests that don't hit Ghidra on 8089. Fast (<10s).
   Plus **`pytest tests/offline/`** (#112): a strict fake of the plugin's HTTP surface
   (`tests/offline/fake_ghidra.py`) that routes from `tests/endpoints.json`, validates
   parameters against the recorded `/mcp/schema`, and serves the conformance snapshots.
   It runs the real bridge end to end over a real socket, and
   `pytest tests/integration/test_readonly_endpoints.py -p tests.offline.replay_plugin`
   runs the read-only integration file with **no Ghidra installed** (green on 2026-12-18; the skips are
   documented gaps plus tests that need a program the recordings do not have). Read `tests/offline/README.md` before adding to it — the fake proves the bridge
   speaks the protocol and that shapes match the recordings; it proves nothing about what
   Ghidra does today, and a test that implies otherwise is worse than no test.
3. **Real-Ghidra** (`src/test/java/com/xebyte/core/*GhidraTest.java`) — builds an actual `ProgramDB` via `GhidraTestPrograms.builder(...)`, never `new ProgramBuilder(..., this)`: `dispose()` only closes a program whose consumer is the builder, and each unclosed one kept ~5 MB in Ghidra's static `AutoAnalysisManager` map until the suite outgrew Gradle's 512 MB test heap (`TestProgramsAreBuiltHereTest` enforces it). Needs a Ghidra **installation** (`GHIDRA_INSTALL_DIR`) but no running server and no project. About two minutes under Gradle; green on 2026-12-18.
4. **Live headless** (`pytest tests/live/`) — starts a private headless server from the built jar, calls its tools through the real bridge, and compares the program state it can read before and after each write. Needs `GHIDRA_INSTALL_DIR`, `JAVA_HOME` and a fresh `buildExtension`; no running Ghidra. About three minutes; CI gates on it. Read `tests/live/README.md` before adding a case.
5. **Integration** (`pytest tests/` + `./gradlew test`, or `mvn test`) — requires live Ghidra on port 8089 with a binary open. Slow and stateful.

### Match change → tests

**Before you change a file, find its row in [docs/TESTING_MATRIX.md](../TESTING_MATRIX.md)**
and run everything in that row, with Unit + Offline as the floor. The rows also
record the incident behind each guard and the shortcut that already failed, so
read the row before changing the code it covers. The general rules those rows
add up to are in [CODING_STANDARDS.md](../../CODING_STANDARDS.md).

### Commands

**Unit (always cheap, run by default):**

```text
pytest tests/unit/ --no-cov
```

**Offline Java (scanner, endpoints.json parity, service validation; green under Gradle on 2026-12-18):**

```text
# Gradle (default) — Git Bash needs the forward-slash path
./gradlew test --tests 'com.xebyte.offline.*' "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"
# Maven (peer)
mvn test -Dtest='com.xebyte.offline.*Test'
```

The two select a slightly different set on purpose: Maven's `*Test` filter
excludes the `RegenerateEndpointsJson` helper class, Gradle's
`com.xebyte.offline.*` includes it. It is inert either way — see "Maven-only
today" in [build-deploy.md](build-deploy.md) for why Gradle cannot arm it.

**Whole Java suite (what a pre-push check should run):**

```text
./gradlew test "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"
```

**Real-Ghidra (a Ghidra INSTALL, not a running server; about two minutes):**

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
BUILD SUCCESSFUL having regenerated nothing. See "Maven-only today" in
[build-deploy.md](build-deploy.md).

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
