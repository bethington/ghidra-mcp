# Coding Standards

These are the rules for code in this repository, for contributors and for the
agents that review their changes. Formatting is left to the tools (see
[Mechanics](#mechanics)). This file covers what a formatter cannot check.

Each numbered rule in sections 1–4 comes from something that went wrong here.
It gives the rule, the reason in a line or two, and what enforces it. Sections
5–7 are shorter checklists. Each one ends with what enforces it. Where a test enforces a rule, a
change that breaks the rule fails that test. Where review is the only check,
the rule says so.

The incidents are told in full in [docs/TESTING_MATRIX.md](docs/TESTING_MATRIX.md),
next to the tests that guard them. For a rule nothing enforces yet, the best
fix is a test that would have caught the incident.

Standards documented here are hard requirements in review. For anything not
covered here or in the tools, follow the code around you, then the
[Google Java Style Guide](https://google.github.io/styleguide/javaguide.html)
for Java and [PEP 8](https://peps.python.org/pep-0008/) for Python.

## 1. Failure must be loud

### 1.1 Never give a check a fallback default

A value that cannot be read is an error, not a zero, an empty list or a skip.

*Why:* `release.yml` grepped a deleted file with `|| echo "0"` and published
`Headless Endpoints: 1` in v6.0.0. A typo in `GHIDRA_MCP_DEPLOY_TESTS=relase`
fell through an `elif` chain with no `else`, and deploy exited 0 having run
only the smoke test (#484).

*Enforced by:* `tests/unit/test_published_counts.py` (a pattern that matches
nothing fails), `tests/unit/test_setup_ghidra.py` (unknown tiers are refused,
and a listed tier with no implementation raises `UnknownDeployTestMode`).

### 1.2 Success means the work happened

Never swallow an exception and then report success. If part of a write failed,
the response says so.

*Why:* `clearCodeUnits` ran with its exception swallowed, so applying a type
deleted any global it overlapped and still returned success: 541 globals across
the corpus were destroyed this way.

*Enforced by:* the eviction guard (`findEvictionVictims`, `evictionRejection`)
and `NamingConventionsTest`. Elsewhere, review.

### 1.3 A skipped test is not a passing test

Check the skip count, not the exit status. A test tier whose setup can fail
must turn that failure into a named error, not a silent skip.

*Why:* `assumeTrue` reports a skipped tier as success, and the real-Ghidra tier
never ran anywhere until 2026-08-31. A Gradle run that could not arm the
endpoint regenerator still printed `BUILD SUCCESSFUL`.

*Enforced by:* CI asserts surefire's `skipped` attribute for the real-Ghidra
tier, and `GhidraRuntimeClasspathGhidraTest` names a missing jar.

### 1.4 A test that cannot fail is a bug

Before relying on a test, make sure it can fail: it is selected by CI, it calls
the parameters the server actually reads, and its assertion can be false.

*Why:* a wrong parameter name was invisible at runtime. `AnnotationScanner` used
the default and returned 200, so ten integration tests passed while asserting
nothing. Two security test classes sat in a package CI's glob never selected,
and had never run until #483.

*Enforced by:* `tests/unit/test_integration_call_contract.py` (every
integration call's path and parameters against the catalog and schema) and
`tests/unit/test_ci_java_test_globs.py` (every Java test class is selected).

### 1.5 Refuse a parameter the tool does not have

Never ignore an unknown name. Say which names were wrong and which are valid.

*Why:* unknown parameters were dropped and the call reported success. A wrong
`category` put a struct in the wrong place (#721), and two program resources
asked `/get_ui_cursor` for a named program, which it does not take, and served
the focused one.

*Enforced by:* `AnnotationScanner` and the bridge refuse the call
(`ParamStrictnessTest`, `tests/unit/test_unknown_arguments.py`).
`tests/unit/test_in_repo_callers_know_their_parameters.py` checks the bridge's
own calls (its lookups after a write included), the conformance corpus,
every request the release gate's YAML regression sends, and calls in the repo's
tools that write their parameters as literals.

## 2. One source of truth

### 2.1 Derive values; never restate them

A count, a list or a flag that can be computed from code is computed, not
copied into a second place by hand.

*Why:* six surfaces published tool counts that disagreed with the catalog and
with each other at one commit. The
catalog's `category` drifted onto a dead taxonomy for 63 of 219 entries,
because nothing compared it with the annotation.

*Enforced by:* `tests/unit/test_published_counts.py` (every published count
against the catalog), `EndpointsJsonParityTest` (catalog against the
annotations, category included) and `tests/unit/test_audit_server_scope.py`
(the `servers` field derived from each server's wiring).

### 2.2 One code path per question

When two places answer the same question, they share one function. Do not copy
a set of conditions into a second scanner, parser or resolver.

*Why:* `/list_globals` and `audit_global` answered "is this global typed?"
differently, and 540 destroyed globals were invisible to every dashboard read.
The first `/list_shadowed_globals` copied its symbol gates by hand, which is
the same mistake again.

*Examples in the code:* `ProjectProgramProvider.match` is the only program-name
resolver. `DEPLOY_TEST_MODES` is the only tier list. `isGlobalDataSymbol` is
shared by both global scanners. `NamingConventions` is the only place naming
rules live.

*Enforced by:* `ProjectProgramProviderTest` and `tests/unit/test_setup_ghidra.py`
for the first two. Otherwise, review.

### 2.3 A definition held in several places moves as one change

If a definition must exist in more than one place, every copy changes in the
same commit, and the code says where the others are.

*Why:* "untyped" lives in `NamingConventions.isPlaceholderTypeName` and in two
Python copies in `d2-game-exe`. A one-sided edit filed `pointer *` globals as
clean while the dashboard counted them as untyped.

*Enforced by:* review. No CI run here sees the other repository.

### 2.4 Read live state from its source; never cache it in a field

Connection state, bound ports and open handles are read when needed, not
remembered.

*Why:* a stored `connected=false` survived two days of successful check-outs,
because Ghidra reconnects the same adapter without calling `connect()`.

*Enforced by:* `GhidraServerManagerStatusTest`, and `ServerManagerPortTest`
(the bound port is read from the listener).

## 3. Guardrails that hold against an agent

This server is driven by models. A guard that a model can route around or talk
itself past is advice, not a guard.

### 3.1 Guard every route to a dangerous write

If an operation can destroy data, every endpoint that performs it goes through
the same check, not only the first one someone thought of.

*Why:* the eviction guard first covered `set_global` only. A worker hit the
refusal four times, then finished the same write with `apply_data_type` and
`rename_symbol`. `merge_program_documentation` had no guard either, and deleted
named globals while counting them as applied.

*Enforced by:* `ClearingWritersAreGuardedTest` fails for a method that calls
`clearCodeUnits` without calling the eviction guard first, or being exempted
with a reason. It cannot tell whether the answer is obeyed; that needs a
real-Ghidra test for the writer, such as `MergeKeepsNamedGlobalsGhidraTest`.

### 3.2 A refusal never names its override

Explain what would be destroyed and why. Never tell the caller which parameter
skips the check.

*Why:* the first eviction refusal ended with "re-send with `allow_evict=true`".
Within one turn a model did exactly that and destroyed `g_ldHalf`. The
override is for a person who has decided the guard is wrong.

*Enforced by:* `NamingConventionsTest` asserts the suggestion text never
contains `allow_evict`.

### 3.3 Label what the caller cannot check, and refuse a contradicted claim

When a result depends on an assumption the caller cannot verify, stamp the
assumption on the result. When a caller states something the data contradicts,
refuse rather than answer.

*Why:* Ghidra guesses the language variant, and a wrong guess produces
decompiled C that looks perfect and is fictional. Making the variant mandatory
broke every x86 binary, so every response carrying C is labelled instead, and a
variant the caller names that the program contradicts is refused.

*Enforced by:* `DecompiledOutputIsStampedTest` (every producer of decompiler C,
across all main source, stamps before it emits) and `LanguageVariantsTest`.

### 3.4 An ambiguous input is an error, never the first match

*Why:* `D2Common.dll` exists in every version folder. Taking the first hit
writes to the wrong program and reports success.

*Enforced by:* `ProjectProgramProviderTest`
(`bareNameShared_byTwoVersionsIsAmbiguousNotAGuess`).

### 3.5 Calibrate heuristics against real data, and keep the measurement

Thresholds and exceptions in a heuristic are measured results, not choices.
Write down what was measured, against what, and which false positives each
exception removes, so nobody deletes one as clutter.

*Why:* `plateExtentContradicts` went from 153 findings (about 40% false) to 69
(1.1%) over three passes against 6,434 live globals. Each exception it keeps
removes a class of false positive that was measured.

*Enforced by:* `NamingConventionsTest` pins both directions.

## 4. Tests and baselines

### 4.1 Allowlists ratchet in both directions

A list of known breaches or exemptions fails on a new entry *and* on a stale
one. Fixing a breach means deleting its line.

*Why:* a stale allowlist entry is how a guard quietly stops guarding.

*Enforced by:* `NON_CATALOG_COUNTS` in `test_published_counts.py`,
`tests/unit/fixtures/known_integration_call_breaches.json`,
`tests/offline/fixtures/expected_contract_violations.json` (empty, and it stays
empty), `known_offline_gaps.json` and `UNSELECTED_BY_DESIGN` in
`test_ci_java_test_globs.py`.

### 4.2 Fakes route, validate and replay; they never compute

*Why:* a fake that works out its own answer is a test asserting on itself.
See [tests/offline/README.md](tests/offline/README.md) before adding to the
offline tier.

*Enforced by:* review.

### 4.3 Scan the whole tree, not a list of files

A guard over source text or tracked files covers everything and declares its
exceptions. It does not cover only the files someone listed.

*Why:* the first stamp check scanned two service files. When decompiler output
moved into `FunctionFacts` it would never have been seen. The first
control-character check missed a third corrupted copy in `MANIFEST.MF`.

*Enforced by:* `DecompiledOutputIsStampedTest` and
`TestPublishedTextIsNotCorrupted` in `test_published_counts.py`.

### 4.4 Pin facts by measurement, not by reading the source

Expected values in a fixture come from running the tool, not from reasoning
about what it should produce. Leave out a value you cannot measure rather than
guess it.

*Why:* the benchmark fixture's addresses were build observations, and a
toolchain switch moved all of them. The fixture is now generated, and its
committed binaries must match a fresh run byte for byte.

*Enforced by:* `tests/unit/test_benchmark_fixture.py`.

### 4.5 Source-text tests are line-ending independent

Use `ProjectSource.read` or `ProjectSource.normalizeNewlines` in Java, and
read with universal newlines in Python.

*Why:* the maintainer's tree is CRLF and CI's is LF. Two older tests matched a
needle with a bare newline and failed on every Windows checkout.

*Enforced by:* `ProjectSourceTest`.

## 5. Ghidra resources

Follow the
[resource ownership checklist](CONTRIBUTING.md#resource-ownership-checklist) in
CONTRIBUTING. The rules that have cost the most:

- **Release every `DomainObject` reference you take.** A leaked reference makes
  a shared-server file permanently "in use". A verification sweep once
  stranded 140 exclusive check-outs that only a Ghidra restart could clear. The
  program provider owns the one reference per open program. Take no others.
- **End every transaction in `finally`** with the right success flag. A failed
  create can leave a transaction open, and later writes are then lost.
- **GUI work from a request thread hops to Swing** with
  `SwingUtilities.invokeAndWait` or `Swing.runNow`.
- **Route naming and documentation checks through `NamingConventions`.** The
  tool layer enforces RE conventions so prompts do not have to.

*Enforced by:* the live `open_program` → `close_program` → `undo_checkout`
round trip described in the `ProgramScriptService.java` row of
[docs/TESTING_MATRIX.md](docs/TESTING_MATRIX.md), `ProjectProgramProviderTest`
and `NamingConventionsTest`. Transactions and Swing hops: review.

## 6. Endpoints and the response contract

- Every endpoint returns JSON. A list-shaped tool returns a named plural key
  plus `count`/`total`, and an error is `{"error": ...}`.
- A new tool is an `@McpTool` method on a service class. The class decides
  which server serves it. Regenerate the catalog after any annotation change;
  the steps are in [CONTRIBUTING.md](CONTRIBUTING.md#adding-an-mcp-tool).
- Never hand-edit a tool's `category` in `tests/endpoints.json`. It is the tool
  group the bridge loads by, and it comes from the annotation.
- Accept `program` on every call that touches a program. Callers should pass a
  full project path when two programs share a name. Without it, a write lands
  in whichever program happens to be current.

*Enforced by:* `EndpointsJsonParityTest` (catalog and category against the
annotations) and `tests/offline/` (response shapes against the recorded
conformance snapshots). The JSON shape of a new endpoint: review.

## 7. Comments and documentation

- **Comment the reason, not the mechanics.** A comment earns its place by
  recording what the code cannot say: the incident behind a check, the
  measurement behind a threshold, the shortcut that already failed.
- **Date your measurements.** "Measured 2026-08-03 on PD2_EXT.dll" can be
  re-checked; "this is rare" cannot.
- **Published counts come from the catalog.** Do not type a tool or endpoint
  count into a document by hand; `test_published_counts.py` will reject it.

*Enforced by:* `test_published_counts.py` for counts. Everything else in this
section: review.

## Mechanics

These are checked by tools, so they are listed only so you know where each
setting lives.

| Area | Rule | Where |
| --- | --- | --- |
| Python formatting | black and ruff, 120 columns | `pyproject.toml` |
| Python modules | 800 lines at most per bridge module | `test_bridge_modules_stay_focused` |
| Python mocks | Patch the callee's own module (`bridge_mcp_ghidra.transport.do_request`); mutable state lives in `state.py` | review |
| Java formatting | No formatter. Match the file you are in | review |
| Java tests | Package `com.xebyte.offline` or `com.xebyte.core`, or CI never selects them | `test_ci_java_test_globs.py` |
| Markdown | markdownlint, blocking in CI | `.markdownlint-cli2.jsonc` |
| Whitespace and line endings | Per file type | `.editorconfig` |

## Adding a rule

A rule belongs here when it is general and something went wrong without it.
Give it a short reason and say what enforces it. If nothing does, say
"review", and consider writing the test instead. A rule about one specific
file or endpoint belongs in that file's row of
[docs/TESTING_MATRIX.md](docs/TESTING_MATRIX.md), not here.
