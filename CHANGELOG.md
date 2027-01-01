# Changelog - Ghidra MCP Server

Complete version history for the Ghidra MCP Server project.

---

## Unreleased

### Added — `get_functions(fields="line_map")`: which addresses each line of the C covers (#651)

- A new opt-in field on `/get_functions`, single and bulk: one entry per line of
  `decompiled_code`, `{line_number, address, comment_address, addresses}`. `addresses`
  is every address the line's code covers, sorted; `address` is the lowest.
  `comment_address` is where to put a comment on that line, with `set_comment` and
  `type=pre`; Ghidra may still show it on a nearby line. It is left out when no address
  of the line is inside the function's body, because the C would not show a comment
  there. A line with no code of its own (blank, a brace, a declaration, a rendered
  comment) has `addresses: []` and neither of the other two. A UI can now put an
  addressed Ghidra comment on a line of the pseudocode, and place existing comments on
  the lines they belong to.
- Line numbers come from the same walk as `call_context`'s `line_number`, so the
  two agree. Rendered comment tokens are skipped: a comment carries the address it
  is attached to, and counting it would map the comment line to the statement under it.
- Returned only when `fields=` names it; the full bundle is unchanged. Asking for
  `line_map` alone decompiles, and the bundle carries the `language_id` + `variant`
  stamp, because the lines and addresses belong to that variant's C.
  `DecompiledOutputIsStampedTest` now checks the stamp for `line_map` as it does for
  `decompiled_code`.
- Thanks to @x42en for the proposal and the design.

### Added

- Ten v8asm static tools for V8 code-cache (`.jsc`) files: `v8_disassemble_jsc`,
  `v8_decompile_jsc` and `v8_check_version` run a v8asm checkout pointed to by
  `GHIDRA_MCP_V8ASM_DIR`; `v8_patch_info` and `v8_patch_bytecode` parse, patch and
  re-checksum the header without external tools; `v8_symbolic_optimize` folds
  constants, rewrites mixed boolean-arithmetic idioms and (with z3 installed)
  eliminates dead branches; `v8_analyze_callgraph`, `v8_analyze_obfuscation`,
  `v8_analyze_complexity` and `v8_analyze_full` summarize disassembly text.
- `extract_iocs_with_context` reports Nano (XNO) addresses (`nano_` or legacy `xrb_`) as
  `nano_address` IOCs, with the same +0.4 confidence as `bitcoin_address`.
- CI runs a live headless tier (`tests/live/`) on pull requests: it starts the headless server on
  a real Ghidra, calls its tools through the bridge, and checks that each write makes the changes
  it should and no others. A new headless tool needs a live case or a stated reason.
- `python -m tools.docker_smoke_test` checks that a running headless Docker stack can decompile,
  which a healthy container does not prove. CI builds the stack and runs it on `x86_64` and ARM64.

### Fixed

- `clone_data_type` leaves its source alone. It renamed the source instead of copying it, so the
  original type disappeared and everything that used it moved to the clone, while the tool
  reported success.
- Several optional parameters can be left out. The schema called them required, so clients
  refused the call before it was sent: `add_function_tag` and `apply_documentation` without
  `tag_comments`, `apply_documentation` without `variable_types` or `variable_renames`,
  `batch_rename_function_components` without `parameter_renames` or `local_renames`,
  `list_properties` without `map` (the only way to list the maps), `analysis_status` and
  `set_variables` without `program`, and `analyze_struct_field_usage` without `struct_name`.
- `list_analyzers` and `configure_analyzer` work on a program opened from a project. On the
  headless server, analyzers were listed and found only in the session that had analysed the
  program.
- **Behaviour change:** a call that names a parameter the tool does not have is refused, and
  the error lists the ones it has. It used to be ignored: the call ran without the value and
  usually reported success, so with one program open a misspelled `program` ran on that one. The
  bridge and the server both check, facade mode already did, and tool schemas now say
  `additionalProperties: false`. `dry_run` on a GET route, which never had any effect, is refused
  as well.
- The `ghidra://program/{program}/index` resource describes the program in its URI, and the
  function index takes its total from that program. Both used the focused one, whichever that
  was, and got no answer on headless. The index now has the fields of `get_metadata`: for
  example, `name` is `program_name` and `path` is gone.
- A function can be named by its namespaces, `Class::Method`, in every tool that takes a
  function name or address. It used to fail with "Unknown address space" (#737). The innermost
  namespaces are enough when they identify one function.
- **Behaviour change:** `rename_function` with a qualified `new_name` moves the function into
  that namespace, creating what is missing. It used to store the whole text, `::` included, as
  the function's simple name. `Global::Method` moves a function out of its namespace, and a
  plain name leaves it where it is. A function that already has such a literal name is
  repaired by renaming it to the same qualified name (#737).
- The other tools that name a function treat a qualified name the same way: `create_function`,
  `batch_rename_function_components`, `apply_documentation`, and `set_function_prototype` when
  it names a function that is still called `FUN_<address>`. The first two stored the `::` in
  the simple name, and `set_function_prototype` dropped the namespace (#737).
- `Global::Name` finds a function that is in no namespace.
- `batch_rename_function_components` reports `function_renamed: false` when `function_name` is an
  empty string. It said true.
- On Windows the server no longer takes the loopback traffic of a process that listens on
  `[::]` for IPv4 too, which is what Node opens by default. That port now counts as taken,
  as one held on `0.0.0.0` already did.
- Retyping an import-table slot no longer strips the imported name from every call through it.
  The write replaced the slot's external reference with a plain memory reference, so the calls
  decompiled as `(*(code *)&DAT_00018d20)()`. `set_global`, `apply_data_type`,
  `apply_data_classification` and `clear_data` now refuse with `import_slot` and name the
  imports, `allow_evict` does not override that, and `merge_program_documentation` skips such
  slots. A comment on a slot is still accepted.
- `audit_global`, `audit_globals_in_function` and `analyze_global_completeness` report an import
  slot as `applicable: false`, `reason: import_slot`, instead of listing `untyped`,
  `name_missing_g_prefix` and `missing_plate_comment`, which asked for that write.
- `merge_program_documentation` no longer deletes a named global in the target. An array or
  struct in the source that covered one, or a smaller type inside one, removed its type and data
  and was counted as applied. Source data over a function's code replaced its instructions the same
  way. Those items are now left out and listed in `data_definitions_skipped` with what each would
  have destroyed, as are import slots, which were skipped without a word.
- `merge_program_documentation` no longer clears data and then fails to replace it, and an
  `undefined` item in the source no longer replaces a type that covers its address.
- `merge_program_documentation` with `dry_run=true` now runs the real merge on a temporary copy of
  the target, so its counts and skips are the ones the real run gives and the open program is not
  touched. It refuses while another transaction is open on the target.
- A failed call now shows the reasons in its `errors` list, up to 1,500 characters.
  `set_variables` gives its reasons only there, so agents saw just "the server reported failure".
- Opening many programs no longer discards another client's edits. The server keeps at most
  `GHIDRA_MCP_MAX_CACHED_PROGRAMS` programs open and releases the least recently used one. It
  did so even when that program's edits could not be saved, as with a versioned file that is
  not checked out, and only the Ghidra log said "Unsaved changes LOST". Such a program now
  stays open, above the cap if need be, with a warning in the log. `close_program` with
  `save=false` still discards the edits.
- **Behaviour change:** on the headless server, `close_project`, and `open_project` or
  `create_project` while a project is open, now refuse when an open program has edits that
  cannot be saved, and name it. They used to close the project, lose the edits and report
  success. To discard the edits, call `close_program` with `save=false` first.
- With `GHIDRA_MCP_AUTO_CHECKIN_IDLE_SECONDS` set, a dry run no longer leaves its program checked
  out until the server restarts or the program is really edited. A rolled-back write counted as an edit, Ghidra refused to check in a file with no
  changes, and the server logged "Could not settle checkout" at every sweep. A checkout with no
  saved or unsaved changes is now released. The same applies to one whose edits were already
  checked in with `keep_checked_out`.
- The automatic release of an idle checkout now waits while a transaction is open on the program,
  so it cannot close a program that a script is editing.
- Building the headless Docker image (`docker/Dockerfile`) on non-`x86_64` Linux architectures
  (such as `linux/arm64` on Apple Silicon) now runs Ghidra's `buildNatives` in the builder stage
  so the `decompile`, `sleigh`, `demangler_gnu`, and `lzfse` native binaries exist at runtime.
  Previously the container started and passed health checks, then failed every decompilation with
  `os/linux_arm_64/decompile does not exist`.
- On an architecture Ghidra has no native binaries for, such as `ppc64le` or `s390x`, that build
  now stops at once and names the architecture. On ARM64, a failed `apt-get` stops the build where
  it happened instead of showing up later as a missing C++ toolchain.

---

## v7.3.0 - 2026-12-27 — minor: split reused decompiler variables, crash recovery, and safer struct rewrites

### Added — split a reused decompiler variable

- `split_variable` and `get_variable_instances` add the decompiler's "Split Out As New
  Variable". When the decompiler reuses one name for unrelated values (several merge groups of
  one variable), `get_variable_instances` lists each group with the instructions that define
  and use it, and `split_variable` gives the chosen group its own named, type-locked variable,
  addressed by `instruction_address` and/or `merge_group`. Ghidra's in-memory split alone does
  not persist, so every split is re-decompiled inside the same transaction and refused (and
  rolled back) unless the stored variable still covers exactly the values captured from the
  unsplit decompile. Both tools are in GUI and headless mode.

### Added — unsaved edits survive a Ghidra crash (#741, #743)

- Opening a program no longer deletes the recovery files a Ghidra crash left behind.
  `open_program` gains `recover_unsaved`, which restores the edits without saving them:
  `save_program` keeps them, `close_program` with `save=false` discards them.
- **Behaviour change:** `open_program`, and any tool that opens a program on demand, now
  refuses a program with unsaved changes to recover and says how to keep them. Such a call
  used to succeed and lose the edits.
- Not covered: 16 scripts in `ghidra_scripts/` open other project files themselves and can
  still delete their recovery files.

### Added — struct and type tools accept `category` and `description` (#721, #726)

- `category` is an alias of `category_path` on `create_struct`, `create_enum`, `create_union`,
  `create_function_signature`, `recreate_struct`, `create_data_type_category` and
  `move_data_type_to_category`. It used to be ignored, so the type landed in `/`.
- `recreate_struct` gains `category_path`, which limits the lookup to that category and creates
  a new struct there. `create_struct` and `recreate_struct` accept `description`.
- Both responses report the resulting `path` and `category`; `recreate_struct` also reports
  `mode`: `replaced_in_place`, `created` or `deleted_and_created`.

### Fixed

- `recreate_struct` rewrites an existing struct in place, so types that embed it or point to it
  keep their fields instead of turning into `-BAD-`. An embedded copy that has no room to grow
  is listed under `warnings` (#722, #726).
- `modify_struct_field` with `new_type` removes Ghidra's stale "Type 'X' was deleted" marker and
  keeps the rest of the comment (#723, #726).
- `get_struct_layout` includes each field's `comment` when set, matching `get_type_size` (#724,
  #725), and the struct's `path` and `category` (#726).
- The TCP listener now moves to the next port when another process already listens on
  that port on every address (`*:8089`). On macOS the bind to `127.0.0.1` succeeded
  anyway, so the server silently took the other process's loopback traffic. With an
  exact port (the headless server) it now reports the port as taken instead (#744).

### Repository

- 159 files stored with CRLF line endings are normalised to LF. A branch cut before this
  release merges with `git merge -X renormalize` (#735).

---

## v7.2.0 - 2026-12-14 — minor: localized decompiler overrides, atomic bulk editing, and the mcp 2.x SDK

### Added — localized decompiler overrides (#712)

- Added shared GUI/headless tools to read, set and remove explicit stack-depth
  overrides, read/set per-call-site prototype overrides, and change only a
  function's calling convention without rebuilding its prototype or discarding
  custom storage.
- `adjust_pointer_offset` applies Ghidra's relative-pointer typedef and component
  offset to pointer locals or parameters, including implicit `this`, in GUI and
  headless mode. Enables the decompiler's `ADJ()` form and preserves pointer width
  and storage. Reports when an auto-parameter requires function-wide custom storage;
  rejects conflicting typedefs rather than changing their other uses.

### Added — atomic batches for editing tools, and `clear_data` (#713)

- `rename_function` (`renames`) and `create_function` (`items`) gain batch modes;
  a batch rolls back entirely when any item fails or is rejected by a naming gate.
  Creating a function at an existing entry with a different name renames it
  through `rename_function`'s naming-quality gate.
- `rename_symbol` gains a `renames` batch mode and `kind=namespace|class`, which
  renames the namespace symbol rather than a similarly named structure or function.
  `create_label` gains `namespace` (created if missing) and `primary` (replaces
  user-defined labels at the address) options, in single and bulk mode.
- `apply_data_type` gains an `items` batch mode and an optional `label` created in
  the same transaction; the existing type and eviction safeguards still apply.
- Added `clear_data`, which undefines data without changing memory bytes and clears
  the complete containing item when no size is given. `inspect_memory_content` now
  reports the containing data item's type, size, label, value and offset.
- `batch_set_comments` accepts generic `comments` of any of the five listing kinds
  (`comment_type`), including null/empty clearing and the existing global
  plate-comment checks.

### Fixed — class and namespace rename resolution (#713)

- `rename_symbol(kind=class|namespace)` resolves addressless namespaces through
  direct global lookup and member/ancestor namespaces, restoring class renames that
  previously reported “not found”. Ambiguous bare names still require qualification.

### Fixed — `disassemble_bytes` no longer starts auto-analysis (#685)

- It lays down only the instructions asked for. Before, every instruction went
  to auto-analysis, and under `dry_run=true` the queued analysis outlived the
  rollback and made the next dry run refuse with "another transaction is open".
  A real call no longer lets analysis create a function there; use
  `create_function`.

### Tests and docs

- The recorded `/mcp/schema` snapshot is compared whole against the scanner,
  and nine stale tools were re-recorded (#716).
- Every real-Ghidra test closes its program, so the Gradle suite runs in the
  default test heap; a flaky decompilation-tree teardown is fixed (#717).
- Install steps and stale version pins corrected (#690); the change-to-tests
  table moved to `CODING_STANDARDS.md` (#708).

### Changed — type editing preserves layouts and references

- Type creators accept a category path; struct/union members retain comments,
  validate explicit sizes, and accept array/pointer types. A union member with an
  unknown type fails the call instead of being skipped. Enum creation also accepts
  an array of `{name,value}` objects.
- Function signatures retain named parameters and calling conventions and update
  in place; invalid parameters roll back. Identical typedef creation is a no-op
  and conflicting typedefs are rejected.
- Type resolution honors target ABI sizes and qualified category paths, rejects
  unknown C pointer targets, and preserves placeholders if replacement fails.
- `add_struct_field` now accepts atomic bulk `fields`, rejects defined-field
  overlaps unless `overwrite=true`, and reuses undefined padding. Field removal
  defaults to preserving layout (`shrink=true` explicitly shifts fields).
- Type deletion checks users and applied data (including typedef/pointer
  wrappers and function variables/returns) and refuses unless `force=true`.
- `delete_data_type` accepts a category path (`/Types/State`) and refuses a
  simple name that more than one category holds, listing the candidate paths.
- `search_data_types` gains an optional kind filter and accepts an empty pattern;
  `get_type_size` reports members, signatures and base types.

### Added — structure descriptions

- `set_comment(type="struct", struct_name=..., comment=...)` sets, replaces, or clears a structure's description
  in both GUI and headless mode without changing its layout or field comments.
  `get_struct_layout` now includes the description for read-back.

### Fixed — similar function names no longer block renames

- `rename_function` treats token-subset similarity as an advisory warning even in
  enforce mode. Descriptive names such as `GetNamedMatrixAlignmentTransformFlags`
  are no longer rejected merely because `GetTransform` exists. Other naming-quality
  and Function ID checks remain enforced, as does Ghidra's symbol validation.

### Fixed: `convert_number` accepts negative input and refuses sizes it cannot mask

- A leading minus is read as a two's-complement value at the requested size:
  `convert_number("-8", size=4)` answers `0xFFFFFFF8` instead of
  `Invalid number format: -8`. Hex, binary and octal take the sign too.
- A `size` outside 1 to 8 bytes is refused by name. `size=16` used to answer 0
  for every input, and `size=0` answered `Flags = '0'`.

### Fixed: `list_strings` supports configurable `min_length` (#689)

- Added optional `min_length` query parameter (default `4`, pass `1` for short
  strings or `0` for no length limit; rejects values `< 0`) to `/list_strings`,
  replacing the hardcoded 4-character cutoff in `ServiceUtils.isQualityString`
  with `isQualityString(str, minLength)`.
- Explicit empty-string handling in `ServiceUtils.isQualityString(str, minLength)`
  avoids `0.0 / 0` `NaN` behavior when `min_length=0`, and
  `ServiceUtils.isStringData` now guards against a null `DataType`.
- Updated the `/list_strings` tool description to document `min_length`, the
  >=80% printable ASCII quality filter, and top-level `getDefinedData`
  iteration.

### Changed: the bridge runs on the mcp 2.x Python SDK

`ghidra-mcp-bridge` now requires `mcp>=2.3.0,<3.0.0` (and `mcp-types`, which
it imports by name, with the same bounds). The 1.x pin (`<2.0.0`) is gone:
the bridge is built on `MCPServer` and the low-level server's request-handler
and middleware seams, none of which exist in 1.x, so a 1.x SDK cannot import it.
`uv.lock` pins the floor, and a unit test fails if the lock moves off it, so CI
always runs the oldest SDK a user can install.

What a client sees:

- **Both protocol eras are served.** Handshake-era clients (2025-11-25 and
  earlier) work as before. 2026-07-28 clients negotiate the stateless era
  through `server/discover`; they get change notifications from a
  `subscriptions/listen` stream, which the bridge feeds for tool-list changes,
  resource updates and resource-list changes.
- **Tool errors keep their text.** mcp 2.x hides the message of any exception
  that is not a `ToolError` and replies with "Error executing tool X". The
  bridge's failures (Ghidra's refusals, connection errors, validation messages)
  are the answer the model needs, so every bridge tool reports them as
  `ToolError`s and the text still reaches the client with `isError: true`.
- **The 8 MiB response guard is server middleware.** In 1.x it wrapped the
  write stream handed to the low-level server's `run`. 2.x has no such seam
  for the 2026-07-28 era, so the guard now measures each response as it leaves
  the handler chain, in both eras and on every transport, and replaces an
  oversized one exactly as before. It no longer sees server-initiated
  notifications; the bridge's are a URI or an empty body. The late
  cancellation reply it also suppressed is gone from the SDK itself: 2.x never
  answers a cancelled request.
- **Capabilities match what is served.** `tools.listChanged` and
  `resources.listChanged` are advertised in the handshake era. `subscribe`
  stays off under `--stateless-http`. Empty `prompts`/`resources`
  capabilities are not advertised.
- **Progress heartbeats** use the SDK's request-scoped `report_progress`, so
  they ride the calling request's own stream on streamable HTTP.

Internals: a handshake-era client is tracked by its `Connection`, the one
object that lives as long as the client (2.x creates a new session per
request). The bridge checks that type directly, so a test double cannot pass
for one. A coroutine scheduled onto a loop that has already closed is now
closed instead of leaked. `tests/unit/test_mcp_sdk_contract.py` lists every
private SDK attribute the bridge reads and runs a real in-process client
through both protocol eras, so an SDK minor release that moves one fails CI.

### Fixed: `get_type_size` knows built-in types the program has not used yet

- `get_type_size("int")` on a freshly imported binary answered
  `Data type not found: int`, and so did `char`, `long` and `int *`: the lookup
  searched only the types the program already stores. It now falls back to the
  resolver the type-applying tools use, without storing the type.

### Fixed: headless `--help` names the fallback socket directory (#653)

The help said the server always serves on
`$XDG_RUNTIME_DIR/ghidra-mcp/ghidra-<pid>.sock`. With `XDG_RUNTIME_DIR` unset it
serves from `$TMPDIR/ghidra-mcp-<user>/` instead (then `java.io.tmpdir`, then
`/tmp`), as the resolver and the bridge's discovery always did. The help now
lists both directories; where the socket goes is unchanged.

### Fixed: auto-connect no longer counts an empty tool schema as connected (#640)

A Ghidra that answered `/mcp/schema` with no tools counted as a
successful auto-connect, which stopped the background retry and left
the bridge serving only its static tools. An empty schema now counts
as a failed connect on the UDS, discovered-TCP and configured-URL
paths, so the retry keeps running until the server reports tools.
Facade mode is unchanged: it caches a nonempty schema and registers
nothing by design, and that still counts as connected.

### Fixed: `inspect_memory_content` breaks its rows with a real newline

- `hex_dump` and `ascii_repr` separated their 16-byte rows with the two
  characters backslash and `n`, so a client read `4F \n4E` in the dump and
  could not tell a row break from the bytes `5C 6E`. The rows are now separated
  by a newline. The recorded conformance snapshot is updated to match.

### Fixed — OpenCode MCP connection stability

- Bound serialized MCP responses to 8 MiB, including JSON escaping and UTF-8
  encoding, so large tool results cannot exceed OpenCode's 10 MiB stdio buffer
  and disconnect the bridge. Oversized results return an explicit error without
  truncation or retrying the operation; HTTP response buffering is also bounded.
- Cancel bridge server requests without the SDK 1.28.1's late cancellation
  response, avoiding OpenCode's "unknown message ID" warnings while preserving
  cancellation and request cleanup. SDK client behavior is unchanged. (With the
  mcp 2.x migration above, the SDK itself no longer answers a cancelled request;
  the stdio test that pins this still passes unchanged.)

## v7.1.0 - 2026-11-18 — minor: Ghidra 12.2 and Java 25, decompiler symbols and equates, function resources, the decompilation tree, and fixes

**220 tools** — 216 served by the GUI plugin, 201 by the headless server, 197 by
both. 219 are advertised as MCP tools; `/decompile_tree_refresh` is an HTTP route
only the bridge calls.

**Requires Ghidra 12.2 and Java 25.** Shared projects need two one-time steps on
12.2 (trust the server's TLS certificate, upgrade programs to the new database
version); see "Ghidra 12.2 and Java 25 are now the supported target" below.

**Compatibility notes.** A few responses changed shape:

- `create_project` returns the `.gpr` path.
- `/list_class_members` reports `total` instead of `total_members`.
- `create_folder` no longer takes `program`.
- `set_variables` rolls back a whole named-only batch on any failure.
- The structure/enum wrong-kind refusals and several error texts are reworded.

Each change is described in its entry below.

### Fixed: recovered variable type persistence (#642)

- Type and rename decompiler-only locals through their recovered symbols in one
  batch, then verify the attached database annotation through the original
  symbol. This avoids a verification decompile for every type write. Batches
  touching only existing storage variables do not decompile at all.
- Contract change: `set_variables` is atomic for named-only batches as well as
  mixed stack/named batches. An unknown name or failed write now rolls back the
  whole batch instead of applying the other entries and reporting an item error.
  Failed batches roll back when the endpoint owns the transaction; errors inside
  an ambient transaction leave the enclosing owner's work intact.
- The no-op guard in `set_variables` still refuses only undefined -> undefined,
  judged against the variable's current type. A defined local can be given an
  `undefinedN` type or an `undefined *`; an intermediate version refused any
  requested type starting with `undefined`, failing the whole batch.
- Resolve the exact C spelling `unsigned long long` as a builtin. Verify the
  exact persisted type, width and signedness instead of relying on LP64
  long/long-long rendering. Reject `code *` unless it resolves to a pointer to a
  function definition (it used to bind to an unrelated `Code` enum).

### Fixed: `connect_instance` failures are MCP tool errors (#652)

A refused `connect_instance` — no instance matching the project, a failed schema
fetch, an invalid URL, a cancelled commit — came back as a successful result
whose text was `{"error": ...}`, so a client branching on `isError` saw the
selection succeed. Every failure now raises, and the client receives
`isError: true` with the same message (the list of available projects is now
part of the message text). The other bridge tools that refused with an error
payload — `list_tool_groups` and `load_tool_group` with nothing connected or an
unknown group, `unload_tool_group` on a default group, and `check_tools` /
`search_tools` with empty input — do the same. Successful results are unchanged.
Reported by @coygeek.

### Fixed: `connect_instance` checks the project on a configured URL (#655)

With `GHIDRA_MCP_URL` set, pinned or not, `connect_instance(project=X)`
connected to that URL without asking which project it had open, reported
`connected: true`, and the next call answered from a different project. The
same happened on the `127.0.0.1:8089` fallback after the port scan found no
match. Before connecting to either, the bridge now reads the server's
`/mcp/instance_info` and connects only if its project matches by the same rule
as local discovery (exact name, else substring), recording that project as the
connected one. A mismatch is refused, and so is a server that cannot say —
unreachable, no `/mcp/instance_info`, or no project open — with a message
naming the URL and what it reported. Discovery order and `GHIDRA_MCP_PIN_URL`
are unchanged. Reported by @coygeek.

### Fixed: `create_project` returns a path that reopens the project (#656)

Reported by @coygeek. `create_project` returned `path` as `parentDir/name`, which
is Ghidra's locator form and names nothing on disk — Ghidra writes the siblings
`name.gpr` and `name.rep` — and `open_project` (and the headless `--project`
option) read any non-`.gpr` path as a directory to scan, so the documented
create → open sequence failed with "No .gpr file found".

- **Response change:** `create_project`'s `path` is now the project's `.gpr` file.
  The response also carries `parent_dir`; `name` is unchanged. The tool
  description now says what Ghidra creates and what `path` is.
- `/mcp/instance_info`'s `project_path` reports the `.gpr` file too, on both
  servers (it printed the same extensionless locator). A transient `ghidra://`
  view has no marker file and keeps its URL.
- The headless `open_project`, `delete_project` and `--project` accept the old
  extensionless value as well, so a caller that saved it keeps working.
- A directory holding more than one `.gpr` is refused with every candidate listed.
  `open_project` used to open whichever one the filesystem listed first;
  `delete_project` never looked inside the directory, but treated the path as a
  locator and deleted any `<dir>.gpr` / `<dir>.rep` beside it. A path that is both a project locator and a directory
  of projects is refused as ambiguous. The resolved project, not just the typed
  path, must sit inside `GHIDRA_MCP_FILE_ROOT`: the locator form names a sibling
  of its own path, so `<root>` itself would otherwise reach `<root>.gpr` outside it.
- `delete_project` given a missing project now errors; it used to report
  success having deleted nothing.

### Fixed: a decompiler that cannot start says so instead of "cancelled" (#654)

`DecompInterface.openProgram` reports a native decompiler that cannot start
(missing natives, an unsupported platform, a source install) by returning
`false`, and that result was ignored. The half-open interface's first decompile
came back cancelled, so `get_functions` reported `decompile_error: "cancelled"`
and `force_decompile` gave no reason at all. `createConfiguredDecompiler` — the
one place a decompiler is created — now disposes the interface and throws
`DecompilerInitException` carrying Ghidra's `getLastMessage()`. The error reads
"Decompiler failed to initialise for <program>: <reason>" in `get_functions`
(`decompile_error`, opened once per request rather than once per entry),
`force_decompile`, `analyze_function_complete` / `analyze_for_documentation`
(which now add `decompile_failed` + `decompile_error` instead of silently
omitting `decompiled_code`), `analyze_function_completeness` (`decompile_error`
beside `decompilation_available: false`), `analyze_dataflow` and
`get_function_pcode`; the retrying decompile path stops after the first such
failure. Reported by @coygeek.

### Fixed: a Unix socket that fails to bind is no longer reported as serving (#657)

`McpHttpServer` assigned its UDS listener before the bind, so a failed bind left
it looking live: the "nothing came up" check never fired, `socketPath()`
returned a path nothing listened on, and the headless server printed
"Serving on <socket>" and stayed up in socket-only mode with no listener. The
listener is now recorded only after it binds (a failed one is cleaned up). A
socket-only start fails as designed; with TCP enabled the server stays up on
TCP, logs a warning naming the socket path and the cause, and reports only the
TCP listener. Reported by @coygeek.

### Fixed: imported global audit applicability (#643)

- Include read-only symbol, memory-block and binding provenance in global audits.
  Exclude only proven synthetic imported linkage placeholders from storage
  completeness; real GOT cells, BSS and defined storage remain auditable.
- Preserve imported identity names without forgiving their storage requirements.
  Per-function audit summaries distinguish non-applicable addresses and blocking
  issues while retaining soft findings in the issue histogram.

### Fixed: `search_byte_patterns` applies the `mask` parameter (#627)

The `mask` argument was accepted but never used, so a masked search quietly
returned the exact matches instead. A supplied mask now applies per byte — `00`,
`??` or `..` leaves the byte free, and any other hex value compares exactly the
bits it sets — replacing the pattern's inline wildcards. A mask of the wrong
length, or a mask byte that is not a hex pair, returns an error instead of being
ignored.

### Fixed — `get_comment` advertised readback contract (#638)

- The `get_comment` tool description, response-contract doc, endpoint catalog,
  schema snapshot and assertion-corpus comment claimed `null` for a never-set
  comment kind and `""` for one explicitly cleared. Clearing through
  `set_comment` removes the comment record, so a cleared kind reads back as
  `null` too; `""` can still appear only for a legacy record whose stored
  text is empty. The advertised contract now matches the readback callers
  actually observe.

### Added — sharing a Ghidra Server between headless and a GUI

- `GHIDRA_MCP_AUTO_CHECKIN_IDLE_SECONDS`: the headless server takes the exclusive checkout on
  open, checks edited programs in after they go idle, undoes the checkout of untouched ones, and
  closes idle read-only copies. Writes to a program someone else holds are refused instead of
  applied to a copy that could never be saved.
- `GHIDRA_MCP_PIN_URL`: keeps the bridge on `GHIDRA_MCP_URL` when a local Ghidra starts.
- `tools/bridge_via_tunnel.py`: runs the bridge against a remote server through a per-session SSH
  tunnel, reading the token over SSH so no client config holds it.
- `PROJECT_PATH` accepts a `ghidra://` URL in the Docker image.

### Fixed — headless connection state after a restart

- `/server/status` reads the live connection instead of a remembered flag. The open project
  shares the server adapter and can reconnect it without `connect()`, so after a host restart the
  status said `connected: false` with a stale error for two days while every checkout succeeded.
- A shared project the server refuses at startup is retried with a capped backoff, until it opens
  or a project is opened by a call. Started together, the Ghidra Server can still be coming up.

### Fixed — headless password expiry

- A password set by `svrAdmin -reset` expires after 24 hours unless the user changes it, which an
  unattended server cannot be prompted to do. It is now stored as permanent on connect.

### Added — facade tool surface (#527)

`--expose facade` (or `GHIDRA_MCP_EXPOSE=facade`) shows only five stable tools —
`ghidra_status`, `ghidra_connect`, `ghidra_search`, `ghidra_describe` and
`ghidra_call` — for clients that cannot handle a changing tool list. `hybrid`
shows both surfaces; `full` stays the default and is unchanged.

- Keep the full tool surface as the default; register the five facade tools only
  for explicit facade/hybrid mode. Preserve the current CLI options and resource
  handlers when selecting a surface.
- Facade calls accept schema parameter aliases and retain parameter descriptions
  in `ghidra_describe`. Calls use the current error, progress, and write-resource
  invalidation hooks.
- Static facade imports refuse unsupported previews before dispatch, retain
  cancellation/socket-abort handling, and report failed imports as MCP errors.

### Fixed: builds and runs on Ghidra 12.2

Ghidra 12.2 needs Java 25 and moved or removed four APIs that GhidraMCP and its
bundled scripts used, so on 12.2 `get_functions`, `get_language_metadata` and
`delete_data_type` failed at runtime and the build did not compile. The Gradle
build now compiles for the Java level the installed Ghidra declares, with any JDK
at least that new, and the source uses only APIs present in both 12.1 and 12.2,
so a Gradle build against 12.1 still works. The released extension targets 12.2
(see below).

### Fixed: `bump-version` keeps line endings and updates `uv.lock`

`python -m tools.setup bump-version` read files with universal newlines and
wrote them back with LF, so a CRLF file (`pyproject.toml`) showed every line
changed for a one-line version edit. It also never touched `uv.lock`, which
records the bridge's own version, so after a bump the lock still named the old
version and `uv lock --check` failed until someone ran `uv lock`. Both are fixed and
covered in `tests/unit/test_version_bump.py`.

### Fixed: `save_program` cannot wedge the HTTP pool waiting for analysis

Before saving, the server waits for pending auto-analysis, and Ghidra's wait has
no timeout: if the analysis tool never runs the wait command, the save blocks
forever, and enough of them occupy all three HTTP threads. The wait is now
bounded at 20 seconds, after which the save goes ahead.

### Changed: Ghidra 12.2 and Java 25 are now the supported target

The Maven build, CI, the release workflows, the Docker image and the docs now pin
Ghidra 12.2 and JDK 25. Existing shared projects need two manual steps on 12.2: the
client must trust the server's TLS certificate, and programs open read-only until
upgraded to the new database version. See the README.

### Fixed: deploy no longer leaves a plugin prompt in the Debugger tool

Deploy marked the extension as known in each tool's config without naming its plugin
class. Ghidra treats that as new plugins and prompts, and the modal blocked the
Debugger tool's auto-start, so `debugger_launch` timed out on a fresh user config.
Deploy now writes the plugin class and upgrades markers left by earlier deploys.

### Security - Docker build verifies the Ghidra download

- `docker/Dockerfile` checks the downloaded Ghidra release zip against
  `GHIDRA_SHA256` (the SHA-256 from the upstream release notes) before
  unpacking it. A tampered or truncated download now fails the build
  instead of installing unverified JARs.

### Added — decompiler symbols, stack locals and equates (#550, #551)

- `get_functions(fields=decompiler_symbols)` returns the decompiler's local
  symbols (parameters, stack locals, SSA/register temporaries) with their name,
  type and storage, reusing the call's decompiler. Metadata-only
  field selections still do not decompile.
- `set_variables` can create stack locals with a `Stack[offset]` entry and
  `{name, type, create: true, replace: false}`. Naming/type checks run before
  replacement; `replace: true` removes overlapping locals, never parameters.
  Empty parameter slots are also protected, and mixed stack/name failures roll
  back the whole batch.
- `list_program_items(kind=equates)` lists definitions and optional references
  using the existing paginated envelope. `set_equate(action=apply|remove|rename)`
  is the single equate tool. All mutations use the shared write lock and transaction;
  negative scalars match, and applying a new name replaces the operand's old
  equate for that value. Invalid selections and safety-cap violations make no
  changes. Every `set_equate` call invalidates every function resource the client
  has read in that program.
- Schema recordings no longer mistake identifier suffixes such as
  `program_status:` for Windows drive prefixes and corrupt escaped JSON.
- The six separate tools proposed during 7.1 development are folded into these
  existing readers/writer surfaces before release; they were not in 7.0.0.
  Original contributions by @sagasm, credited as co-author on the squash commit;
  consolidation and regression fixes follow the maintainer review.

### Fixed — integer and object-array parameters no longer bind lossily

- `int` parameters reject fractional, out-of-range and missing required values
  instead of truncating them or binding 0 (`Integer` and `long` parameters are
  unchanged). An empty value (`?limit=`) still means
  "not given" and uses the parameter's default.
- Object-array parameters reject entries that are not objects instead of
  silently dropping them.
- A malformed value is reported after the program resolves, so a missing program
  is still the first error.

### Fixed — Scorecard push trigger follows the default dev branch

Scorecard's push filter and its test constant still named `main` while the
repository's default branch is `dev`. Pushes to `dev` now trigger Scorecard,
and the existing check against `origin/HEAD` passes on a fresh clone.

### Added — function resources and `/get_change_token`

A function review used to take about five tool calls, and every write forced a re-read.
The bridge now serves functions and decompilation trees as MCP resources:

| URI | Role |
| --- | --- |
| `ghidra://programs` | Discovery root (the sole `resources/list` entry) |
| `ghidra://program/{program}/index` | Program summary |
| `ghidra://program/{program}/functions` | `{name, address}` index (capped) |
| `ghidra://function/{program}/{address}` | The function, rendered as Markdown |
| `ghidra://function/{program}/by-name/{name}` | Resolves the name to its address URI (`canonical_uri`) |
| `ghidra://search/{program}/functions/{pattern}` | Name search |
| `ghidra://program/{program}/changes` | Change token and per-transport delivery caveats |
| `ghidra://decompile-tree/{tree_id}` | A tree's status, config and search hints |

- **URIs are keyed by address, never by name.** Renaming is the common write, and MCP
  has no rename notification, so a name-keyed URI would strand a client's cache.
- **Writes invalidate what they changed.** Every write tool is classified NONE, LOCAL,
  CALLERS, TYPE or UNBOUNDED, and CI fails on an unclassified one; a struct edit asks
  `/find_type_users` which functions to invalidate. NONE covers writes no resource shows,
  `/save_program` above all, which follows nearly every write and would otherwise drop the
  whole cache. `notifications/resources/updated` is sent before the write's response,
  because streamable HTTP drops anything addressed to a request whose response has gone.
  TYPE writes are the exception: `/find_type_users` can take seconds, so their
  notifications follow the response on the session's standalone stream.
  `--stateless-http` refuses `resources/subscribe`, and `--json-response` warns that
  notifications cannot be delivered.
- **`/get_change_token`** returns `<saved time>:<session epoch>:<modification number>`;
  the bridge polls it to catch GUI edits, undo and scripts no write hook sees. Compare it
  whole: the counter alone restarts at every open.
- **Bodies are shaped for the model reading them.** A resource body travels inside a JSON
  string, so a JSON body arrives doubly escaped; the function resource is Markdown
  (10,131 characters against 18,233 for indented JSON on one bundle, with 336 quote and
  backslash characters against 2,746). Locals whose name already says their storage
  (`local_f0`, `uVar7`) are counted rather than listed; the index and search bodies stay
  JSON but compact, without a per-row URI (`ghidra://program/{program}/functions`
  234 KB → 90 KB).

### Added — decompilation tree

A program's decompiled C as a file tree an agent searches with its own Grep, Read and
Glob, so "which functions touch this MMIO page" is one search instead of one tool call per
function. `decompile_tree_create` registers a tree without sweeping it;
`decompile_tree_run(action=start|stop)` queues or cancels the sweep and returns in milliseconds;
`decompile_tree_status` (read-only, so usable in plan mode) and `STATUS.md` on disk report
progress; `decompile_tree_configure`, `decompile_tree_pin_module` and
`decompile_tree_delete` manage it. `/decompile_tree_refresh` is an internal route: it
stays callable over HTTP but is left out of `/mcp/schema` (`@McpTool(internal = true)`),
and the published "MCP tools" count excludes it. `disassemble_missing` is **off by
default**; turning it on makes the next sweep disassemble at function entries that still
lack an instruction (typical PE `.pdata` stubs) and reflow stub bodies — a program write
routed through the server's threading strategy, not filesystem-only.

- **Each function block carries what `get_functions` returns for it**, one greppable
  `// key: value` header line per fact (signature, classification, body range, tags,
  plate and its issues, calls and callers, parameters, locals, labels, comments, xrefs,
  jump targets) and `// refs:`, every data address the function uses, including
  literal-pool values and registers reached as base + offset, so `grep 0x40003c0c`
  finds a register however the C prints it. A real-Ghidra test holds a swept block equal
  to a fresh `get_functions` result field for field. Each block's `// uri:` line names
  the function's `ghidra://function/...` resource, which the bridge serves from the next
  change on.
- **It stays current.** An observer turns program events into dirty functions (a rename
  dirties every function that references the symbol, and the old name is searched for in
  bodies to catch calls through a register or literal pool); a queue splices rebuilt
  blocks, and undo, redo or a storm of changes triggers a full reconcile. A sweep, a
  reconcile and a repair converge: a test holds every route to a fresh sweep, file for
  file. Measured: a callee used 72 times updated everywhere in 1.4 s.
- **Its status is honest.** `clean`, `spliced` (kept current since the sweep), `stale`
  (with the reason) and `in_sync`; `close_program(save=false)` marks it stale and the next
  open reconciles the discarded edits out.
- **It follows the memory map.** No fingerprint covers the map, so a full reconcile
  compares it, address by address, with the map the tree was decompiled against
  (`index/memory-map.txt`). It re-decompiles the functions that reference what changed:
  every reference into a block that moved, appeared or went away, and the data references
  into one whose permissions or initialisation changed (`/set_memory_block`). Renaming,
  splitting or joining a block costs nothing. A new image base (`/set_image_base`) re-keys
  every function, and the same pass replaces each block under its new address. Only a
  change that reaches more than 2000 functions, or a tree written before the map was kept,
  still marks the tree stale for a resweep.
- **It survives a restart.** Stamps compare the program's saved time and a per-open
  session epoch, not the modification counter that restarts at every open; trees are
  re-adopted and reconciled when their program first opens, matched by `program_url`
  so two projects holding `/fw.bin` never share one.
- **It follows a new revision.** A checkout of a newer version reopens the program; a
  reopen on a different saved state reconciles in full, following a different memory map
  too. The input fingerprint now covers locals, the types of data a function
  reads and the members of the types it reaches, so a retype that renames nothing is
  found too.
- **Exclusions** keep library code out: `tag:` (function tags, FID), `partition:` (a
  whole compartment) and `range:` (works on stripped binaries). Narrowing deletes the
  excluded files immediately so Grep cannot lie. Measured full sweeps: a 677-function
  ARM firmware in 4 s, a 3,230-function driver in 18–28 s, `ls` (25,231) in 669 s.

### Added — `/partition_program`, `/find_type_users`

- **`/partition_program`** groups functions into compartments before anything is
  decompiled, by qualified names in strings, MMIO page sets, literal locality and address
  bands, and reports each partition's rule and evidence. On a Windows driver the two
  library compartments, 42% of the binary, were identifiable from their strings alone.
  Read-only; it does not write Ghidra's Program Tree.
- **`/find_type_users`** lists the functions whose decompilation references a data type,
  or one field of it.

### Performance — `get_functions` opens one decompiler per call (#575)

Every decompile in a `get_functions` call -- each target and each caller decompiled for
`call_context` -- used to open and dispose its own `DecompInterface` (~238 ms to open, 5-10 ms
per decompile on an open one), so a 20-function bulk read with call context opened one per
target plus one per (target, caller) pair. The call now opens one decompiler on first use,
reuses it for the whole request in single and bulk mode, and disposes it before returning; a
`fields=` subset that decompiles nothing opens none. Results are kept per entry point for the
request, so a caller shared by several targets is decompiled once. A decompile that does not
complete (timeout, dead process, exception) disposes the interface and the next one reopens,
so one bad function cannot fail the rest of a bulk call. Options and the 12 s per-decompile
timeout are unchanged, and so is every response field. Measured on the real-Ghidra tier
(`RequestScopedDecompilerGhidraTest`, 20 leaf targets + 10 shared callers,
`fields=decompiled_code,call_context`): 14.5 s -> 0.32 s.

### Added — startup project selection

`--project NAME` (or `GHIDRA_MCP_PROJECT`) selects an exact project name before
initial tool discovery, including when several Ghidra instances are running.
The flag overrides the environment, and background retries retain the selector.
Missing or ambiguous matches stay disconnected instead of falling back to another
project. Discovery checks both transports and deduplicates listeners of the same
instance; TCP probes send the configured authentication token. Existing auto-connect
selection is unchanged when no selector is supplied.

### Changed — one parser for bridge boolean values

Bridge boolean env values and flags (`GHIDRA_MCP_LAZY`, `GHIDRA_DEBUGGER_TOOLS`, tool
`dry_run` flags) go through one `parse_bool` helper. Empty or whitespace means unset and
keeps the default everywhere, the rule `GHIDRA_MCP_LAZY` already followed. A value with
surrounding whitespace now parses (`" true "` used to read as false in tool flags). Known
`1/true/yes/on` and `0/false/no/off` spellings are unchanged; each caller still chooses how
an unknown non-empty value behaves (default / error / warn).

### Changed — deploy tiers treat `success: false` / `status: rejected` as failures

`_ensure_mcp_ok` (every post-deploy tier that checks an MCP response) used to fail only on
a truthy `error` field or a body string starting with `"failed"`. Soft failures that arrive
as `{"success": false, ...}` or `{"status": "rejected", ...}` — the same shapes the bridge
already treats as tool errors — were ignored, so a tier could exit green after a refused
write. Those payloads now fail the tier through the shared `tools/mcp_http` client.

### Fixed — one project-path resolver; folder scope and `..` on every site

Caller-supplied project (domain) paths go through `ProjectPaths` (normalize, `file`, `folder`):
leading-slash policy, rejection of `.`/`..` segments, and `project.folder_scope` no longer
depend on which tool handled the path. `/list_project_files` listed every folder and file
whatever the scope; it now lists a folder in the scope or one on the way to it, showing only
the branch toward the scope. Sites that previously skipped scope (GZF import's target folder,
`ProjectProgramProvider` import dest / exact-path open) now refuse out-of-scope paths with the
same text version-control used:
`Path is outside this server's project-folder scope: /…`. Mutating tools that said
`Access denied: path is outside the configured project scope.` use that text too. Missing
files answer `No file at /…` (was `File not found in project: /…` on checkout/checkin).

### Changed — list paging: `limit <= 0` means no limit on four more tools

`/list_function_tags`, `/list_class_members`, `/find_code_gaps`, and `/list_properties`
now page through `ServiceUtils.paged` (property maps via `pagedWindow` so the iterator
still skips/takes). Explicit `limit <= 0` is unbounded (the `@Param` default stays each
tool's own, e.g. 100 for property maps). Responses gain `count`; `/list_class_members`
reports `total` instead of `total_members`. Documented REJECT limits elsewhere are unchanged.

### Changed — exception error texts no longer read `"null"`

Tool catch tails go through `ServiceUtils.fail` / `failureMessage`: when an exception has no
message, the response names the exception class instead of the literal `"null"`.

### Changed — write success envelopes go through `Response.success` (+ extras)

Hand-built `{status:"success", message:…}` maps now use `Response.success` /
`successWithWarnings`. The per-variable fallback inside `/rename_variables` always builds that one envelope;
`warnings` is present only when non-empty. Structured extras still follow
`status`/`message` (some tools previously put `message` last).

### Changed — structure / enum wrong-kind refusals use one quoted form

`/get_struct_layout` and `/get_enum_values` used to say
`Data type is not a structure: X` / `Data type is not an enumeration: X` when the name
resolved to the wrong kind. They now use one quoted form, the one the structure write tools
already used:
`Data type 'X' is not a structure` / `Data type 'X' is not an enumeration`. Not-found text
is unchanged (`Structure not found: X` / `Enumeration not found: X`).

### Changed — the server resolves programs, addresses and functions before a tool runs

Tool parameters are typed as what they name. `AnnotationScanner` reads the caller's string as
before and resolves it per call, so programs opened later are found. A name that resolves to
nothing is answered with the message tools used to return themselves, and the tool never runs.

- **Programs.** About 150 tools take the open `Program` ("No program loaded.", "Program not found: …").
  About 60 compatibility overloads that took a program name, or none, are gone, along with the
  plugin's 20 pass-through wrappers. Three things
  follow from resolving every program the same way: `switch_program` finds a program the way any
  tool does (it used to match only programs already open); `run_ghidra_script` and
  `run_script_inline` report an unknown program before the scripts-allowed check; and
  `create_folder` lost its `program` parameter, which it never read.
- **Addresses.** Most address parameters take an `Address` parsed against that program; a bad
  one is refused with the parse error.
- **Functions.** 30 tools take the `Function` a reference names: its name, its entry address or
  any address inside it ("Function not found: …"). 16 of them (`disassemble_function`,
  `get_function_hash`, the prototype, variable and no-return setters, among others) used to
  demand the exact entry address. Only `delete_function` and `create_function` still want an
  exact entry. Since a caller may pass a name or an interior address, every single-function
  response carries `resolved_function` `{name, address}`, the function the call acted on.

### Fixed — a tree pass's decompiler sees edits made during the pass

The tree decompiles a whole sweep or reconcile pass with one decompiler. The decompile
process caches the function and symbol data it reads and never re-reads it, so a block
decompiled after a mid-pass rename or prototype change could show the old name. That decompiler
now flushes its cache whenever the program changed since it last ran, and only then, so an
unchanged program keeps the speedup. `rename_variables` no longer runs a throwaway decompile
after renaming: it flushed a decompiler nobody else used, so it invalidated nothing.

### Fixed — every program write takes the headless write lock

21 tools opened their own transaction inside `runOnUi` or `executeRead`, or on the request
thread, instead of going through `executeWrite`. On the headless server that skipped the lock
that serializes writes, so comments, labels, bookmarks, memory blocks, the image base, variable
renames and types, prototypes and the documentation merge could interleave with any other write.
They all go through `executeWrite` now, and `WritesTakeTheWriteLockTest` fails on a transaction
opened directly inside an `executeRead` lambda.

- **A tool's own "cannot do that" is a refusal, not an error.** No function there, nothing to
  disassemble: the write rolls back, the caller gets the message, and neither server logs a
  stack trace for it, including when the tool runs inside a dry run.
- **`set_function_prototype` is one unit.** A calling convention that fails to apply rolls the
  prototype back too, instead of leaving it applied under an error response.
- **`rename_variables` keeps what its fallback renamed.** When the batch failed and it retried
  variable by variable, the outer rollback discarded those renames while reporting them done.

### Fixed — batch completeness runs on the request thread

`analyze_function_completeness(addresses=...)` queued each function on the Swing thread
with `invokeLater` and waited up to 90 s for it: the work ran outside the server lock,
froze the GUI while it ran, and a timed-out function kept running there after the call
gave up on it. It now runs on the request thread like the single-function call, bounded by
the decompiler's own timeout. A function that fails is an `{"error": ...}` entry in
`results` as before; the `chunk_timeout:` / `chunk_error:` / `chunk_exception:` prefixes
are gone. `SwingHopsOnlyWhereWindowsAreTest` keeps Swing-thread hops in the classes that
drive windows. Error messages and comments that still named the Swing thread for work that
no longer runs there say what failed instead (`Rename failed: ...`, `Write failed: ...`).

### Changed — tool bodies run on the request thread

`ThreadingStrategy.runOnUi` promised the Swing thread but ran on the caller on both servers,
outside the server lock, and `SwingThreadingStrategy` was never constructed. Both are gone; the
tools that used it (decompile and analysis reads, save and close, script runs and listings,
the rename check, the merge dry run) run directly, as they already did. They stay off the
server-wide lock on purpose: a script run under it would block every other request for up to
its 30-minute timeout. Results come back from `executeRead`/`executeWrite` as return values
instead of through `Atomic*` holders; responses are unchanged.

## v7.0.0 - 2026-10-21 — major: tool consolidation, JSON response contract, MCP conformance suite, an offline test tier, and a release gate that can actually block

**209 tools** — 205 served by the GUI plugin, 190 by the headless server, 186
by both. The advertised surface went from 272 → 251 in the first consolidation
cycle, then 253 after `/list_shadowed_globals` and `/batch_get_comments` (the
7.0.0-rc.1 catalog). After rc.1 it went to 245 once `/get_functions` replaced
nine function readers, 215 after the listing, xref, tag, utility and GUI-cursor
folds, 211 once both servers shared one set of program-operation names
(`/load_program`, `/load_program_from_project`, `/project/info` and headless
`/health` retired), 209 once version control and the CodeBrowser tools
became shared services (`/server/version_control/checkin` and
`/tool/launch_codebrowser` retired), 210 with `/set_memory_block`, and **209**
once `/apply_documentation` replaced `/apply_function_documentation` and
`/batch_apply_documentation` (53 tools removed and 9 added since rc.1, every one
named in
[`MIGRATION_7.0.0_TOOL_CONSOLIDATION.md`](docs/project-management/MIGRATION_7.0.0_TOOL_CONSOLIDATION.md)).
The decompilation tree, `/partition_program`, `/find_type_users` and
`/get_change_token` came after 7.0.0; see Unreleased.

Entries further down were written as each change landed, so they quote the
catalog as it stood then (251, 253, the 235-tool schema recording) and some
describe a state a later 7.0.0 entry changed; those carry a "Superseded later in
7.0.0" note. The figures above are what 7.0.0 shipped.

> **Scope note.** Entries describing `fun-doc/` and `scripts/fid/` were
> removed from this section on 2026-09-18. Both moved to the `d2-game-exe`
> repository on 2026-08-11 and their history belongs there, not in this
> project's changelog. Nothing was lost — it is in this file's git history —
> and the entries that remain naming fun-doc are ones where its move-out is
> the *cause* of a change here (`uv.lock`'s stale dependency group, the
> release workflows' dangling paths, the benchmark fixture that left with it).

### Fixed — native JSON values reach Java Object parameters through MCP ([#598](https://github.com/bethington/ghidra-mcp/pull/598))

The bridge mapped the schema's `any` type to Python `str`, so FastMCP rejected
native objects and arrays before dispatch. `apply_data_classification` could
not receive its required `type_definition` object, and `get_assembly_context`
could not receive an address array. These bindings now preserve native JSON
values; existing string arguments remain accepted. The two parameters are now
advertised to MCP clients with an untyped schema (`{}`); clients with a strict
schema dialect may need to skip those two tools.

### Fixed — parameter aliases take precedence over omitted defaults ([#599](https://github.com/bethington/ghidra-mcp/pull/599))

FastMCP inserted a canonical parameter's default before the bridge folded
aliases, so `get_functions(call_context_window=9)` silently sent
`call_context_lines=3`. Defaults for aliased parameters are now applied after
alias resolution. An explicitly supplied canonical value still wins, and
omitting both spellings keeps the upstream default. Array aliases such as
`apply_documentation(parameters=[...])` no longer lose their value to `"[]"`.

### Fixed — ARRAY classification honors numeric JSON counts ([#600](https://github.com/bethington/ghidra-mcp/pull/600))

`apply_data_classification` handled `count` only as an Integer or string,
but Gson represents JSON numbers as Double. A request with `count: 64`
therefore applied a one-element array and reported success; numeric zero and
negative counts also became one. Numeric counts now use Number conversion
before the existing positive-count validation. String counts still work.

### Added — decompiled C says which language variant produced it ([#509](https://github.com/bethington/ghidra-mcp/pull/509))

Ghidra's language picker has five columns — processor, endian, size, **variant**,
compiler. The first three come off the file header and the loader gets them
right; the variant is the column it *guesses*, and it is the one that changes
what the bytes mean. `PowerPC:BE:32:default` and `PowerPC:BE:64:VLE-32addr` (VLE)
decode the same bytes into different instruction streams, so a VLE image opened
as classic PowerPC decompiles into C that is syntactically perfect and entirely
fictional. The decompiler reports success, the pseudocode reads plausibly, and
nothing in the response said which of eleven dialects produced it.

This server never exposed that choice at all. Now:

- **Every response carrying decompiler C is stamped** with `language_id` and
  `variant` — unconditionally, on every processor. On `get_functions` that is
  any bundle carrying `decompiled_code` or `call_context` (the callers' decompiled
  call sites), and in bulk mode **every entry** carries its own stamp, so a
  bundle lifted out of a bulk response still says what produced it. The stamp is
  applied in `FunctionFacts.build`, the single producer behind `get_functions`,
  so any surface that renders that map inherits it. `force_decompile` and both
  composites are stamped too. A read asking only for metadata
  (`fields=signature,callers`) carries no stamp: the label travels with
  decompiler output, not with every read of a function.
- **A processor whose variants load more than one SLEIGH *decoder* also gets an
  advisory**: `variant_ambiguous`, `variant_candidates`, and a `variant_notice`
  sentence built from that processor's own candidates, saying the loader guessed
  and what to do if the guess is wrong. Absent, not false, on unambiguous
  processors — a field that is always present and almost always false is one
  readers learn to skip.
- **`variant=` is optional on all four C-returning endpoints** — `get_functions`,
  `force_decompile`, `analyze_function_complete`, `analyze_for_documentation` —
  **and checked when supplied.** Naming a variant the program is not loaded
  under is refused (`variant_mismatch`), never answered: the decompiler decodes
  with the language the program was imported under and cannot be asked for
  another, so answering would return one dialect's output under a label the
  caller chose — worse than no answer, because the label makes it look checked.
  On `get_functions` the check runs ahead of the bulk dispatch and of field
  selection, so `functions=` is not an unchecked way around it, and a
  contradicted claim is refused even on a read that asks for no C: every field
  that endpoint returns was decoded under the program's own language. A full
  language id (`PowerPC:BE:64:VLE-32addr`) is accepted as well as a bare variant
  name, and is compared whole, so `PowerPC:BE:64:default` cannot satisfy a 32-bit
  program on a variant-column match. An unknown name is `unknown_variant`.
- **`get_language_metadata` reports `variant_ambiguous`, `variant_enumeration_failed`
  and `available_variants`** (each with `variant`, `language_id`, `description`,
  the `decoder` it loads, and a `loaded` flag). This is where the legal values
  are enumerated.
- **`analyze_function_complete` and `analyze_for_documentation` stamp their
  pseudocode too, and withhold only that field** on a contradicted claim
  (`decompiled_code_withheld` says why). Both return `decompiled_code`, so
  labelling just `get_functions` would have left the same C reachable one tool
  over with nothing on it — the exact shape of the eviction-guard bypass in
  `set_global`. Endpoints that decompile internally to derive a score or a
  field-usage map (`analyze_function_completeness`, `analyze_struct_field_usage`)
  are untouched: they hand back no pseudocode.

**Why a label and not a required parameter.** The first implementation made
`variant=` *mandatory* whenever the processor offered more than one variant row.
Two measurements sank that. It fires on x86 at every width — `default` vs
`System Management Mode` at 32-bit, `default` vs `compat32` at 64-bit — so every
ordinary PE and ELF would have had to answer a question about a mode nothing
loads, on the most-called tool in the catalog. And the confirmation is
unenforceable: a refusal has to enumerate the legal values or it is an outage,
which means it names the answer, and the caller — usually a model — re-sends the
value it was just shown and records a confirmation it never performed. This
repository already learned that shape from the eviction guard, whose refusal text
must never name `allow_evict` because a model read the suggestion and used the
override within one turn; here the override *is* the parameter, so the same fix
was not available. What remains is the half that carries information rather than
ceremony.

**Ambiguity counts decoders, not variant rows.** Measured against Ghidra
12.1.2's `.ldefs` files: of 83 processor/endian/size buckets, 30 hold more than
one variant but only **19 hold more than one `.sla`**, covering **96 of 177
non-deprecated languages** rather than 124. All three x86 buckets are in the
difference (`x86.sla` for `default` and `System Management Mode`; `x86-64.sla`
for `default` and `compat32`), along with MIPS/64, tricore, Z80, Z180, HC05,
HC08 and HCS08. What stays flagged is what is worth flagging: PowerPC/BE/32 (ten
decoders across eleven variants, VLE among them), PowerPC/LE/32, both ARM/32
buckets, PIC-16, PIC-24, MIPS/32, AARCH64, SuperH, 68000, RISCV and Dalvik. The
bucket key is `(processor, endian, getSize())` — `getSize()` is the *address*
size, not the id's middle field, which is why `PowerPC:BE:64:VLE-32addr` (size
32) shares a bucket with `PowerPC:BE:32:default`.

**The honest limit**, stated rather than left to be found: a shared `.sla` is a
proxy for "the loader was not choosing between two decoders", not a proof that
decoding is identical. `x86-16.pspec` sets `addrsize`/`opsize` context defaults
and `mips64micro.pspec` sets `RELP`, so those same-decoder variants really do
decode differently — they are simply modes no PE/ELF loader auto-selects.
Widening the rule to catch them re-admits x86, which is the trade being made;
the unconditional stamp is what covers the gap. `LanguageVariantsTest` pins both
directions so the trade cannot be undone by accident. This is detection by the
reader, not prevention: what would actually prevent a VLE-as-classic-PowerPC
mistake is a coherence heuristic on the loaded program, which is a separate and
much larger feature.

Internal Java callers are not checked: the check sits on the MCP boundary, where
a caller states a belief (`FunctionService.forceDecompileAt` and the internal
`forceDecompile` overloads). Their output is still stamped, and so are the two
unrouted C-returning helpers `decompileFunctionByAddress` and
`batchDecompileFunctions` — the latter now nests its results under `functions`
beside the stamp, because its keys are references the caller chose.

**Tested at three levels.** The decision table is pure and Ghidra-free in
`LanguageVariants`, covered offline by `LanguageVariantsTest` (28 cases). The
measurement is covered by `LanguageVariantDecoderGhidraTest`, which asks Ghidra's
real language table rather than a reading of its `.ldefs`: a release that gave
`System Management Mode` its own `.sla` would put the advisory back on every
32-bit Windows binary, and nothing else would notice. What a caller actually
receives is covered by `DecompileVariantLabellingGhidraTest`, which drives
`get_functions` (single, bulk, `call_context`), `force_decompile`, both
composites and `get_language_metadata` on real x86 and PowerPC programs with the
real decompiler — in CI's real-Ghidra tier, without a deploy. And
`DecompiledOutputIsStampedTest` ratchets, from source, every method in the tree
that obtains decompiler C: a new one fails until someone declares whether it
reaches a caller and, if it does, stamps it. Its first version listed the two
files it knew about, which is exactly how the C moving into `FunctionFacts`
would have walked past it; it now reads every main source file. Live behaviour
is pinned by `tests/integration/test_decompile_variant_labelling.py`
(skips itself against a server built before this) and by three curated
conformance cases on the Benchmark fixture.

### Changed — Diablo II–specific content removed (#562)

This project is a generic Ghidra MCP server; game-specific tooling lives elsewhere.

- **The 22 `debugger_*` proxy tools are off by default.** They used to register on
  every Windows host, pointing at an external debugger server most users do not run,
  and mixed silently with Ghidra's own TraceRmi debugger tools (#554). They now register
  only when `GHIDRA_DEBUGGER_URL` is set or `GHIDRA_DEBUGGER_TOOLS=1`;
  `GHIDRA_DEBUGGER_TOOLS=0` still wins over a set URL.
- **Removed the five `oracle_*` tools** (`bridge_mcp_ghidra/oracle.py`). They proxied an
  in-process oracle inside one specific game build and registered by default on Windows.
- **Plate validation no longer expects a `Source:` file reference.** The check suggested
  a game-specific source path and counted as an issue on every plate in every binary.
- **`ghidra_scripts`:** the `Diablo 2.*` script menus are now `GhidraMCP.*`; five
  game-specific scripts were removed (`ArgumentsRenamer.py`, `Repair_ArgumentsRenamer`,
  `Analyze_DetectAndApplyConventions`, `signfunction.py`, `Export_FunctionsToJSON`);
  `Analyze_FixFunctionParameters` infers only standard x86 calling conventions; a
  hard-coded stop address that truncated eight scripts on any other binary is gone; and
  reports go to `$GHIDRA_MCP_REPORTS_DIR` (default `~/ghidra-mcp-reports`) instead of a
  maintainer's local path.
- Removed `workflows/` and three session-note docs; tool descriptions, docs and
  `.env.template` use generic examples.

### Changed — `apply_documentation` replaces both documentation writers

- **`apply_documentation` is the one tool for writing a function's documentation.**
  It merges `/apply_function_documentation` (a JSON *string* read with a flat regex
  extractor, whose failures to rename, retype or set a convention were only logged) and
  `/batch_apply_documentation` (typed fields, but no labels, offsets or return type). It
  takes the fields `get_function_documentation` exports (`target_address`,
  `function_name`, `parameters`, `comments` and `labels` by `relative_offset`,
  `pre_comment`/`eol_comment`) plus prototype, variable types and renames, and applies
  them through the same services the single tools use, so the naming rules hold and every
  step reports its own result. Pass the fields at the top level for one function or
  `entries=[...]` for many: each entry gets its own result, one failing does not stop the
  rest, and `score` defaults to on for one function and off for many. Exported
  placeholders (`param_N`, `undefined*`) are skipped, so an export applies back without
  reverting anything. It is a shared service and runs on headless too; only `goto` needs
  a window. **Breaking:** `/apply_function_documentation` and
  `/batch_apply_documentation` are gone (see the migration guide).

### Fixed — check-in dry run, firmware memory permissions, shared-project paths

- **`checkin_program(dry_run=true)` reports instead of refusing.** A check-in is not a
  transaction, so the scanner's rolled-back dry run cannot cover it. The tool now takes
  `dry_run` itself and reports `would_save`, `would_close`, the version and
  `modified_since_checkout` without saving, closing or checking in anything. It also moves
  from the `project` group to `server`, beside checkout and undo.
- **`/set_memory_block`** changes an existing block's read/write/execute/volatile flags.
  Firmware loaders often mark flash writable, so the decompiler reads every literal-pool
  word as a variable (`iVar2 = DAT_08016e58;`) instead of the peripheral base it holds.
  On a 339-function firmware, marking flash read-only took those pool reads from 1123 to 4
  and printed the bases as constants or their labels.
- **Shared projects default to `~/ghidra-shared-projects`.** Ghidra 12.1.3's
  `ProjectLocator` rejects a path element starting with `.`, so the old
  `~/.ghidra-mcp/shared-projects` default made every shared-project open fail.
- **Debugger tools resolve `program` like every other tool**, so an unknown or ambiguous
  name is an error naming the candidates instead of falling back to the current program.
- **The bridge keeps loaded tool groups across a Ghidra restart.** It re-registered only
  the default groups, so the next call to a `load_tool_group()`-ed tool returned
  "Unknown tool" mid-task.
- **Catalog parameters are derived, not accumulated.** `RegenerateEndpointsJson` takes
  parameter lists from the annotations (names plus aliases) and from
  `ManualToolDescriptors` for hand-registered routes; the old union kept every name ever
  listed, so a parameter removed from a tool was advertised forever. Catalog descriptions
  that had drifted from their tools are refreshed, and the conformance schema snapshot
  records `destructive`/`read_only` again.
- **91 dead wrapper methods are gone from `GhidraMCPPlugin`** (~790 lines), left behind
  when their routes moved into the shared services.

### Fixed — headless scripts get the project; failed scripts say why

- **A script run by the headless server had no project.** Its state was built with a null
  project, so `getState().getProject().getProjectData()` threw a `NullPointerException` in any
  script that opened another project file. Found live: an agent's label-sync script died on
  that line.
- **A failed script reached the caller as "the server reported failure".** The exception was
  only in `console_output`, which the bridge did not report, so the agent guessed a cause
  ("scripts may not open server files") and abandoned the approach. A failed
  `run_script_inline` / `run_ghidra_script` now carries `error`: the exception and the
  script's own line (`NullPointerException: ... (SyncLabels2.java:15)`), and the bridge quotes
  the end of `console_output` for any failed call that gives no other reason.
- **A script on a program with no memory started at a null location.** The runner built
  `ProgramLocation(program, program.getMinAddress())`, which is null for such a program, and
  Ghidra reports that as an error (a dialog in the GUI). It now runs with no location. Found by
  auditing for the same shape as the missing project: a null handed to Ghidra where the server
  holds, or can check for, the real value. The other constructions, domain-object opens and
  tool-manager lookups came out clean.

### Changed — shared services on both servers (version control, lifecycle, GUI tools, batch docs)

The GUI plugin and headless server still built overlapping logic in the plugin class,
`GhidraServerManager`, and hand-registered routes. The remaining duplication moved into
annotated services both scanners share, and several routes that used to exist on only one
server now register on both.

**Version control** — `VersionControlService` owns checkout, undo, add, and check-in.
The duplicate `/server/version_control/checkin` route is retired; use `/checkin_program`.

**Server lifecycle** — `/server/authenticate` and `/exit_ghidra` are `@McpTool` methods on
`ServerLifecycleService` on both servers instead of GUI-only hand routes.

**GUI tools** — CodeBrowser navigation and running-tool listing live in `GuiToolService`.
`/tool/launch_codebrowser` is retired; open a program with `/open_program` (and optional
CodeBrowser launch via project open options) instead of a separate launch route.

**Batch documentation** — `/batch_apply_documentation` is served by
`DocumentationBatchService` on both servers. (Superseded later in 7.0.0: both
documentation writers became `/apply_documentation` on `DocumentationApplyService`,
and `DocumentationBatchService` is gone.)

**Project archive and GZF/GAR** — export, import, archive, and restore project routes are
served by `ProjectLifecycleService` on the GUI as well as headless (catalog `servers`:
both).

**UI threading** — services that must touch Swing go through
`ThreadingStrategy.runOnUi` (the Swing thread on the GUI, the calling thread headless)
instead of calling `SwingUtilities` directly; the analyst's windows are reached through
`Workbench`. Note that the plugin is still wired with `DirectThreadingStrategy`, not
`SwingThreadingStrategy`, so today `runOnUi` runs on the calling thread on the GUI too;
`Workbench` and `GuiToolService` hop to the Swing thread themselves.

**Ghidra Server repositories** — headless `open_project` accepts `ghidra://` repository
URLs via `SharedProjectLocator` (local `.gpr` paths still use the file-root allow-list on
both servers).

**Dead code** — reference analysis removed unused helpers in `ServiceUtils`,
`XrefCallGraph`, and `DocumentationHashService`; headless POST bodies are bounded
(`SecurityConfig`, `HeadlessPostBodyTest`).

**Every response says which program it acted on.** Of 12 sampled responses, 2 named
their program, so a survey of 17 programs could return seventeen identical readings
without anyone noticing. The scanner now stamps `"program"` on every object payload
whose request resolved one, unless it already carries `program` or `program_name`. HTTP
threads are pooled, so the resolved program is cleared on entry and in `finally`; a
request that resolves nothing never inherits the previous one's label.

**Edits to a file that was not checked out vanished, and every tool said success.** A
versioned file that is not checked out opens as an in-memory copy that saves nowhere.
`open_program` now reports `read_only: true` with the reason, each edit carries the
reason in `warnings`, `save_program` names the cause and the remedy, and
`close_program(save=true)` refuses and asks for `save=false`. A second checkout answers
`already_checked_out` instead of Ghidra's "private file exists", and a checkout reopens
an unedited copy on itself (`reopened`) or reports `reopen_required` for an edited one.

**`dry_run` stays refused on the moved tools.** Version control, project lifecycle,
`/exit_ghidra`, `/server/*` and `/tool/goto_address` are now annotated tools, so they
declare `dryRun = false` like the routes they replace; a rollback cannot undo any of
them.

| retired | use instead |
| --- | --- |
| `/server/version_control/checkin` | `/checkin_program` |
| `/tool/launch_codebrowser` | `/open_project` (project/CodeBrowser launch options) |

Catalog: **209** endpoints — **205** on the GUI plugin, **190** headless, **186** on both,
from 211 / 203 / 189 / 181 (two routes removed, four archive/import routes gained `gui`
in `servers`, and `/batch_apply_documentation` and `/server/authenticate` gained
headless).

### Changed — headless and GUI: one program model, one set of names, one health surface

The GUI had one model of programs; headless had another. Headless kept a map, keyed by bare
filename, of programs someone had explicitly loaded. So on a headless server
with the program sitting in its project:

- `get_metadata(program=/fw/gnutrue)` answered `Program not found`.
- `close_program save=true` released without saving.
- `switch_program` answered success while doing nothing.

**One program model.** Both providers now extend `ProjectProgramProvider`, a
path-keyed LRU cache over the project that opens a program the first time any
endpoint names it. The cache holds at most `GHIDRA_MCP_MAX_CACHED_PROGRAMS`
programs (default 8, minimum 2); set it in a systemd unit's `Environment=` to
change it. The GUI adds only its CodeBrowser layer on top.

Resolution is one matcher on both servers, in this order: exact path, exact
name, the project, and only then a unique name substring. A name two versions
share is an error listing the candidates, never the first hit. `close_program
save=false` now really discards on the GUI too; the cache release used to save
regardless. One `ProgramSaves` helper replaces three save paths that had
drifted apart.

**One name per operation**, served by both servers, with the old names retired
and no aliases:

| kept | retired |
| --- | --- |
| `/open_program` (now POST with a JSON body) | headless `/load_program_from_project` |
| `/import_file` | headless `/load_program` |
| `/get_project_info` | GUI `/project/info` |
| `/checkin_program` | (was headless-only) |

- `/open_program`: when the path is not found, the failure lists the paths the
  project does contain and whether it is bound to a server. A program that could
  only be opened read-only reports `read_only` with the reason. That reason
  matters: a stale SLEIGH language opens read-only, so `success` alone no longer
  means the program is current, and `upgrade_project_language --verify` reads
  the reason.
- `/import_file`: opens a same-named file already in the folder rather than
  failing on the duplicate (`reused_existing`).
- `/checkin_program`: saves, then closes every instance, CodeBrowsers included,
  before checking in.
- `/server/status`: means "is a Ghidra Server connected" on both servers. The
  GUI used to answer `connected: true` for any open project.
- Headless `/exit_ghidra`: saves and reports what it saved, as the GUI's does.

**One health surface.** `McpHttpServer` builds `/check_connection`,
`/mcp/health` and `/mcp/instance_info` for both servers:

- `/check_connection` is JSON: `{status, server_kind, version}`, plus
  `program` when one is current.
- `instance_info` names the kind, version and endpoint count.
- `/health` is retired.
- `VersionInfo` moved to core, so headless stops reporting a hard-coded
  `7.0.0-headless`.
- The doctor tool used to tell the servers apart by sniffing two English
  banners. It now reads `server_kind`, and asks both kinds the same questions.

**Construction.** The shared service set is built once, by `CoreServices`, for
the plugin, the headless server and the offline tests. `HeadlessEndpointHandler`
is gone: about 2,150 lines, of which five small route bodies were live. Two of those
bodies moved to `@McpTool`s:

- `/list_projects` and `/delete_project` now apply the file-root allow-list they
  skipped.
- `/configure_analyzer` now reports an unknown analyzer instead of `success:
  true`, and is served by both servers.

The GUI schema also stopped listing every hand-coded route twice.

### Changed — one HTTP server for every transport

The GUI plugin ran two HTTP stacks, TCP and the Unix socket, each wiring its own services,
so a route could exist on one and not the other: emulation, the debugger, `/prompt_policy`
and the hand-coded GUI routes were missing from the socket the bridge prefers, and the GUI
schema listed every hand-coded route twice. The headless server had no Unix socket.

`McpHttpServer` now serves GUI TCP, GUI UDS, headless TCP and headless UDS from one service
set per server, so both transports of a server give the same answer. Services ask the
`ProgramProvider` instead of checking which provider they were given. The unused transport
abstraction is deleted.

### Changed — one call reads a function: `/get_functions` replaces nine readers

Reviewing a function took five round trips (`decompile_function`,
`get_function_variables`, `get_function_callers`, `get_comment`, `get_function_xrefs`),
each paying for its own lookup, and most for their own decompile. `/get_functions`
returns the whole picture in one call, for one function (`function=`, a name or an
address) or up to 20 (`functions=`, comma-separated).

- **`fields=` picks what comes back, and what it costs.** signature, classification,
  return type, entry point and body range, decompiled code, plate comment (with the
  structural issues `NamingConventions` finds in it), comments of every kind, labels,
  tags, parameters, locals, callers, callees, call context, xrefs, disassembly, jump
  targets and `refs`. Omitted or empty returns everything. A selection that needs no
  decompiled text (callers, parameters, labels, …) does not decompile at all.
- **Decompiled code shows EOL comments** (`// note` above the statement), so a note
  written with `set_comment(type=eol)` appears in the code read back. Scoped to this
  endpoint through a new options hook on `ServiceUtils.createConfiguredDecompiler` /
  `FunctionService.decompileFunctionNoRetry`: `analyze_function_completeness` counts
  comment lines in the shared path's output, and its scores are unchanged.
- **Call context is a window**, `call_context_lines` (3 by default, 1 to 21) centred on
  each call site, with indentation kept, because the guard and the use of the result are
  on the neighbouring lines. It costs no extra decompilation.
- **Storage names the register.** Locals printed the raw varnode address
  (`register:00001200:8`); they now read `RDI:8`, and p-code temporaries omit the field.
- **`refs`** lists the absolute addresses a function uses: data references, the values of
  literal-pool words (`value<word`, with the word they were loaded from), and the memory
  the decompiled code reads and writes, so a register reached as base + offset is listed
  by its own address.
- **Addresses outside the default space are `space:hex`** (`OVL:00001000`) in every field,
  so two functions at one offset in different spaces stay distinct; the default space
  stays bare hex (`AddressKeys`).
- A decompile failure carries its reason (`decompile_error`); `revision` reports the
  program's change token (`ProgramRevision`: saved time, a per-open epoch and the
  modification counter, so it differs across a reopen even when the counter does not).

Removed, each a slice of the same payload:

| Tool | Now |
| --- | --- |
| `decompile_function` | `get_functions(fields=decompiled_code)`; `functions=` for many |
| `get_function_by_address` | `get_functions(fields=signature,entry_point,body_start,body_end)` |
| `get_function_variables` | `get_functions(fields=parameters,locals)` |
| `get_function_xrefs` | `get_functions(fields=xrefs)` |
| `get_function_callers` / `get_function_callees` | `get_functions(fields=callers)` / `(fields=callees)` |
| `get_function_labels` | `get_functions(fields=labels)` |
| `get_function_signature` | `get_functions(fields=signature)` for the prototype |
| `get_function_jump_targets` | `get_functions(fields=jump_targets)` |

The deploy-regression benchmark reads functions through `/get_functions` too. The
structural metrics only `/get_function_signature` returned (`basic_block_count`,
`cyclomatic_complexity`, instruction count, immediate values, string constants) are no
longer asserted; `tests/fixtures/benchmark/regression/__schema__.md` says so per key.

### Changed — one parameter, and one meaning, for "which function" ([#566](https://github.com/bethington/ghidra-mcp/pull/566))

Function-scoped tools spelled the same locator four ways (`address`, `name`,
`function_name`, `function_address`), five carried two of them at once, and two
resolvers disagreed about what a reference meant.

- **One parameter.** Every tool that identifies a function takes `function`, a name or an
  address. The old spellings stay accepted as aliases, published once in `/mcp/schema`
  and `tests/endpoints.json`. Tools that only ever parsed an address now also accept a
  name, through `ServiceUtils.resolveFunctionAddress`; an address behaves exactly as
  before. `audit_globals_in_function` parsed its argument as an address before resolving
  it, so a name was rejected.
- **One rule.** `FunctionRef` had a case-insensitive fallback and
  `ServiceUtils.resolveFunction` did not, so a name in the wrong case worked in the
  call-graph tools and failed in the function tools; neither noticed a name two functions
  share; an address-first order sent a function named `add` or `dead` to whatever sat at
  `0xadd`; and a miss said one of seven things. `ServiceUtils.getFunctionOrError` is now
  the only resolver: an `0x` or `space:offset` value is an address; a bare token that
  exactly names a function is that function; otherwise an address; otherwise a
  case-insensitive name, only when nothing matched exactly. A shared name is an error
  listing the addresses (a non-thunk beats a thunk), and a miss says what was tried.
  `FunctionRef` is gone.
- **Declared once.** `paramType = Param.FUNCTION_REF` marks a name-or-address parameter
  and implies the standard aliases in one order; 25 endpoints had repeated the list by
  hand, in two orders. `batch_rename_function_components` keeps only `address` and
  `function_address`, because its own `function_name` parameter is the new name.
- **The bridge leaves names alone.** It normalises only `paramType = address`; a name
  passed where an address was also accepted used to reach the server as `0x<name>`.
- Also: `batch_rename_function_components` looked the return type up by exact path, so
  `int` or `char*` was skipped while the call reported success; it now refuses an unknown
  type before writing anything.

### Changed — fewer listing, xref, tag, and utility tools

Further consolidation on the same 7.0.0 line: one search tool, one program
listing tool, bulk xrefs as a parameter, tags carried on function reads, fifteen
small tools folded into siblings, version identity on `/mcp/health`, and one GUI
cursor tool.

- **`/find_functions`** replaces five listing/search tools (`list_functions`,
  `list_functions_enhanced`, `search_functions`, `search_functions_enhanced`,
  `search_functions_by_tag`). Tag filters and name patterns share one surface;
  results include each function's `tags` when present.
- **`/list_program_items`** with `kind=` replaces eight list-* endpoints (classes,
  methods, namespaces, imports, exports, segments, data items, external
  locations).
- **`/get_xrefs_to`** accepts `addresses=` (comma-separated) for the old bulk xref
  scan; `get_bulk_xrefs` is gone.
- **Function tags** are a field on `/get_functions` (`fields=tags`) and a filter on
  `/find_functions` (`tag=`); `get_function_tags`, `search_functions_by_tag`, and
  `create_function_tag` as a standalone attach path are removed (definitions still
  via `list_function_tags` / `add_function_tag`).
- **Fifteen tools** folded into siblings (struct/type helpers, `find_data_types`,
  comment/hash bulk modes, debugger step kinds, program options/properties) — see
  `docs/project-management/MIGRATION_7.0.0_TOOL_CONSOLIDATION.md` "Folds after the
  consolidation".
- **`/get_version` is gone.** `/check_connection` returns
  `{status, server_kind, version}` on both servers, and `/mcp/health` carries the
  nested `version` block plus pool and memory detail. (This pass first moved the
  version onto `/mcp/health` and headless `/health`; the server-model change
  above then retired `/health` and gave both servers the same identity routes.)
- **`/get_ui_cursor`** (`type=address|function|selection|program|all`) replaces the
  four `get_current_*` tools; headless reports unavailable facets with reasons instead
  of faking a GUI cursor.

| Removed | Use instead |
| --- | --- |
| `list_functions`, `list_functions_enhanced`, `search_functions`, `search_functions_enhanced`, `search_functions_by_tag` | `find_functions` (`tag=` for the last) |
| `list_classes`, `list_methods`, `list_namespaces`, `list_imports`, `list_exports`, `list_segments`, `list_data_items`, `list_external_locations` | `list_program_items(kind=…)` |
| `get_bulk_xrefs` | `get_xrefs_to(addresses=…)` |
| `get_function_tags` | `get_functions(fields=tags)` |
| `create_function_tag` | `add_function_tag` (attaching creates the tag; `tag_comments` describes a new one) |
| `get_version` | `check_connection` (read `.version`) |
| `get_current_address`, `get_current_function`, `get_current_selection`, `get_current_program_info` | `get_ui_cursor(type=…)` |
| `batch_get_comments` | `get_comment(addresses=…)` |
| `create_array_type`, `create_pointer_type`, `create_typedef` | `create_derived_type(kind=…)` |
| `embed_struct_field`, `modify_struct_field_type` | `modify_struct_field` |
| `get_bulk_function_hashes` | `get_function_hash` (omit `function` for all) |
| `list_data_types`, `list_data_type_categories`, `search_data_types` | `find_data_types` |
| `list_option_groups` | `get_program_options` |
| `list_property_maps` | `list_properties` |
| `debugger/step_into`, `debugger/step_over`, `debugger/step_out` | `debugger/step(kind=…)` |

`apply_function_documentation` and `batch_apply_documentation` were left out of
this pass; a later 7.0.0 change merged them into `apply_documentation` (see
"`apply_documentation` replaces both documentation writers" above).

### Fixed — writes that lost work or reported success for what did not happen ([#569](https://github.com/bethington/ghidra-mcp/pull/569))

- **A nested write no longer rolls back the enclosing transaction.** Ghidra nests by
  counting entries on one transaction, so an inner `commit=false` aborted everything the
  outer owner had done. Endpoints nest by design (`apply_function_documentation` drives the
  rename and comment paths) and every script runs inside the script manager's transaction;
  a probe script that rolled back its own write discarded a rename, two comments and a
  struct made before it. All write sites go through `WriteTx`, which joins an open
  transaction instead of nesting one. `dry_run` inside an open transaction is refused,
  since it cannot undo only its own part.
- **A failed transaction end no longer leaks the headless write lock.** An exception from
  `endTransaction` skipped the unlock, so every later write that takes the lock
  (`rename_function`, `batch_rename_function_components`, …) waited forever.
- **`dry_run` is refused where a rollback cannot undo the effect.** It is implemented as a
  rolled-back program transaction, but was offered to every write tool:
  `checkin_program(dry_run=true)` checked in for real. `@McpTool(dryRun = false)` marks the
  tools whose effect is elsewhere (35 when this landed; the tools later moved into
  shared services declare it too) (save, close, open, check-in, project and file
  operations, scripts, analysis, the debugger, archive posts); the scanner refuses before
  anything runs.
- **Headless saves before it closes.** Closing a modified program on shutdown or project
  switch discarded its edits; it now saves to the local working copy first (check-in stays
  explicit), and the shutdown hook runs before Ghidra disposes its databases, so the save
  has something to write to.
- **`import_program(overwrite=true)` deleted the new import.** `setName` returns the renamed
  file and the old handle names the path the import then takes; deleting through it removed
  the import, kept the backup, and reported success.
- **Opening or saving an unedited program no longer writes it.** `open_program` stored the
  "do not ask to analyze" flag on every open and `save_program` saved with nothing to save,
  so a checked-out file with no edits read `modified_since_checkout=true`. `save_program`
  reports `saved: false`; `save_all_programs` lists them as `unchanged`.
- **Clearing a comment removes it** instead of storing an empty record that the decompiler
  rendered as a bare `//` line.
- **`exit_ghidra` exits Ghidra.** It saved and closed every tool but left the front end
  and the JVM running, with the servers stopped.
- **Emulation, the debugger and `/prompt_policy` are served on the Unix socket**, which the
  bridge prefers; they were only on the plugin's TCP server.
- **`rename_symbol` takes `strict_mode`** (`enforce`/`warn`/`off`) per call, like
  `rename_function`, so a deliberate name outside the convention (a datasheet register
  name) can be applied; a refusal names the override.

### Changed — the bridge follows the MCP protocol where it used to approximate it ([#553](https://github.com/bethington/ghidra-mcp/pull/553))

Measured against the spec and against what real clients do with each field.

- **Failures set `isError`.** Every failure — `{"error": ...}`, a naming refusal
  (`{"status": "rejected", ...}`), a failed load (`{"success": false, ...}`), a
  transport error — used to come back as an ordinary result, so a client
  branching on `isError` saw every call succeed. Detection stops at the top level:
  a per-entry error inside a bulk result is still a successful call. A refusal
  quotes the server's message and suggestion, not just its code.
- **Every tool declares `readOnlyHint` / `destructiveHint`.** `@McpTool` gained
  `access = ToolAccess.READ_ONLY | WRITE | DESTRUCTIVE`; the scanner publishes it
  in `/mcp/schema` and the bridge maps it onto the tool annotations, as do the
  static, debugger and oracle tools. Declared per tool, never inferred from the
  HTTP method: `/switch_program`, `/save_program` and `/open_program` were GETs
  that mutate. Without it, Claude Code prompted for every tool in plan mode and
  would not run any of them concurrently.
- **No false capabilities.** The blanket `outputSchema {"result": string}` is
  gone, and `prompts` / `resources` are no longer advertised while empty.
- **Progress while a call is in flight.** A call whose client sent a
  `progressToken` gets a notification every 5 seconds, sent with the request id
  so a POST-only streamable-http client actually receives it.
- **Transport fixes.** A bare `OPTIONS /mcp` is answered `204` with the real
  `Allow` list (#399), and session-less requests no longer each leave a session
  behind: 50 bare `OPTIONS` plus 50 session-less pings used to leave 100
  permanent sessions; they now leave none.
- **New, opt-in:** `GHIDRA_MCP_INBOUND_TOKEN` requires `Authorization: Bearer`
  on the HTTP transports (a non-loopback bind without it warns);
  `--json-response` and `--stateless-http` expose the SDK's two
  streamable-http modes; `--tools-page-size N` pages `tools/list`.
- Also: `run_script_inline` no longer poisons its script directory with a
  failed caller-named class that Ghidra replayed onto every later script's
  output, and refuses to overwrite a hand-written script of the same name; an
  offline test fails when an annotated service is missing from the test
  `ServiceFactory`, so a service can no longer sit outside the parity checks
  unnoticed.

### Added

- **Transport-aware doctor mode** for `tools/ghidra_server_health_check.py`.
  `--mode health` remains the original single `/check_connection` probe.
  Opt-in `--mode doctor` adds bounded, read-only checks for plugin connection,
  GUI versus headless health routing, `/mcp/schema`, and an optional MCP
  `/mcp` or `/sse` `OPTIONS` probe. It does not start a session, call a tool,
  or mutate Ghidra/project state. Health-route selection is checked against
  the `servers` field in `tests/endpoints.json`.

### Fixed — `/delete_function` threw `ConcurrentModificationException` on any tagged function, and dry-run made it worse

`FunctionManagerDB.doRemoveFunction` iterates a function's own tag set while
removing tags from it — a Ghidra internal, not ours to patch — so
`deleteFunctionAtAddress` calling `removeFunction` on a tagged function threw
`ConcurrentModificationException` every time (`HashMap$KeyIterator.next` <-
`FunctionManagerDB.doRemoveFunction` <- `FunctionSymbol.delete` <-
`FunctionManagerDB.removeFunction`). Found while clearing tagged funclet
functions out of a live project; the previous workaround was two calls —
`/remove_function_tag` with every tag, then `/delete_function`. It now
detaches the function's tags itself, via the same `func.removeTag(name)` call
`/remove_function_tag` already uses, before calling `removeFunction`, so
Ghidra's internal loop has nothing left to iterate. The response now reports
`detached_tags`.

A second, independent `ConcurrentModificationException` hit every `dry_run`
delete, tagged or not, even after the fix above. `AnnotationScanner`'s
dry-run wrapper opened its transaction directly via `program.startTransaction`
on the calling (HTTP) thread, while the wrapped write's own
`threadingStrategy.executeWrite` dispatched the real work to a *different*
thread — the Swing EDT in GUI mode, via a separate
`SwingUtilities.invokeAndWait` — nesting a transaction opened by one thread
inside one opened by another. The dry-run wrapper, including the transaction
it opens, now runs entirely through `threadingStrategy.executeWrite`, so it
lands on the same thread the wrapped write's own nested `executeWrite` call
detects (`SwingUtilities.isEventDispatchThread()`) and reuses in place, with
no second dispatch. `AnnotationScanner` gained a `ThreadingStrategy`
constructor parameter for this; the two varargs constructors kept for
existing callers and offline test fixtures default to a same-thread fallback,
so no existing call site needed to change.

Covered by `FunctionServiceDeleteFunctionTest` (tagged and untagged deletes)
and `AnnotationScannerOfflineTest`'s
`testDryRunDeleteFunctionOpensItsTransactionOnlyInsideTheThreadingStrategy`,
both of which fail against the previous behaviour — the former with a real
`ConcurrentModificationException` from a live-view tag set, the latter via a
mocked `Program.startTransaction` that throws if called outside
`executeWrite`.

### Added — two endpoints, after the consolidation pass

Both landed in the 7.0.0 cycle after the 272 → 251 consolidation, which is why
rc.1 shipped 253 rather than 251. `/batch_get_comments` was folded into
`get_comment(addresses=…)` after rc.1; `/list_shadowed_globals` remains.

- **`/list_shadowed_globals`** (GET, `listing`) — named global DATA symbols
  that have no type of their own because a larger unit starting earlier covers
  them. It exists because **`/list_globals` structurally cannot show this
  population**: it resolves the *containing* data unit, so a swallowed global
  reports the eater's type and renders as perfectly typed in every panel.
  Corpus-wide, 539 of 540 such globals were invisible to every dashboard read,
  each hard-capped at 79 by the untyped ceiling and unable to band
  COMPLETE_80. Each record names the container that swallowed it, so the
  answer is not just "this is untyped" but "this is what ate it". Its symbol
  gates are *shared* with `listGlobals`, not copied — two views of "the
  globals in this binary" disagreeing on their denominator is the exact bug
  class it was built to expose.
- **`/batch_get_comments`** (GET, `comment`) — the read-side counterpart to
  `batch_set_comments`: all five comment kinds at many addresses in one call,
  same per-address shape as `get_comment`. `only_with_comments=true` omits
  addresses with no comment at all, which is the common case for a corpus
  sweep where most functions are undocumented and only the documented subset
  is interesting.

### Added — the MCP bridge ships as a container

See "the MCP bridge is now part of the Docker stack" below
([#522](https://github.com/bethington/ghidra-mcp/pull/522)): `docker compose
up -d --build` now brings up `ghidra-mcp` on `:8089` **and** `ghidra-mcp-
bridge` on `:8081` speaking MCP over streamable-http at `/mcp`.
`docker/Dockerfile.bridge` existed and worked before this; nothing referenced
it, so the stack came up with a REST server and no MCP endpoint at all. A
Dockerfile nothing builds is a file, not a deployment.

### Housekeeping

- **One published tool count, derived from the catalog
  ([#525](https://github.com/bethington/ghidra-mcp/pull/525)).** Six surfaces
  disagreed with `tests/endpoints.json` and with each other — 272, 267, 251,
  243, 225/175/183/196. All now derive from the catalog, and each says *which*
  count it is (`extension.properties` and `@PluginInfo` describe the GUI
  extension, so they carry the GUI plugin's count — 239 then, 205 now — not the
  catalog's). `tests/unit/test_published_counts.py`
  pins every one of them with no fallback: an unmatched marker fails rather
  than passing quietly. It also caught a **control character shipping since
  v5.17.0** — a bulk count bump had rewritten `Provides 256 MCP tools for` as
  `Provides 267<SOH> for` in `extension.properties` and `AGENTS.md`, so Ghidra's
  *Install Extensions* dialog rendered a SOH byte and a sentence with no noun.
- **Gradle is the documented default
  ([#528](https://github.com/bethington/ghidra-mcp/pull/528)).** Every runbook
  led with Maven. Gradle now leads, with the three genuinely Maven-only
  commands named as such: the `RegenerateEndpointsJson` catalog regenerator
  (Gradle cannot pass `-Dregenerate` into the forked test JVM — it exits BUILD
  SUCCESSFUL having regenerated nothing), the JaCoCo coverage gate, and the
  `headless`/`docker` build profiles. CI still builds and gates with Maven, so
  it is a peer, not a fallback.
- **Every removed tool is proved to have a successor
  ([#526](https://github.com/bethington/ghidra-mcp/pull/526)).**
  `tests/unit/test_migration_guide_successors.py` reads
  `MIGRATION_7.0.0_TOOL_CONSOLIDATION.md` and checks all 23 removals against
  the shipped catalog. 7.0.0 has no aliases, so that guide is the only
  migration path there is. `tests/unit/test_migration_guide_coverage.py` later
  extended this to every tool removed since 6.0.0, against a frozen 6.0.0
  catalog fixture, because the post-rc.1 passes had removed dozens of tools
  the guide did not name.
- **Dependency and action bumps** carried by Dependabot: `gradle-wrapper`
  9.6.1 → 9.7.1, `actions/setup-java` 5.6.0 → 6.0.0, `astral-sh/setup-uv`
  9.0.0 → 10.0.1, `github/codeql-action`, `DavidAnson/markdownlint-
  cli2-action`, `maven-surefire-plugin`, `maven-compiler-plugin`, `docker-
  maven-plugin`, and the `mcp` requirement. `.github/dependabot.yml` groups
  the codeql-action bumps and drops the removed fun-doc ecosystem
  ([#461](https://github.com/bethington/ghidra-mcp/pull/461)).
- **JetBrains is credited** in the README for the Open Source development
  licence ([#487](https://github.com/bethington/ghidra-mcp/issues/487)), and
  two images nothing referenced were deleted.

### Fixed — `preflight` aborted on a missing Maven it never uses

`python -m tools.setup preflight` — the command CONTRIBUTING.md hands a
**Python-only** contributor to "check what you have", in a section that says
"Python-only changes need Java and Ghidra for nothing at all" — exited 1 on a
machine with no Maven, printing one line and checking nothing else:

```text
$ python -m tools.setup preflight
Unable to locate Maven. Install mvn or configure M2_HOME/USERPROFILE tools path.
$ echo $?
1
```

`cmd_preflight` resolved Maven via `find_maven_command()` before anything else,
whichever backend was selected. Nothing downstream needed it: `preflight` never
invokes `mvn`, `collect_preflight_issues` is Maven-free, and Gradle — the
backend the docs lead with since
[#528](https://github.com/bethington/ghidra-mcp/pull/528) — needs it for
nothing. So the first command a new contributor runs hard-failed for a reason
that did not apply to them, and the fix in #528 was to document the rough edge
rather than remove it.

Maven is now a **report line**, not a gate. Absent, it prints
`Maven: not found (the Gradle backend does not need it)` plus the list of
commands that do need it, and preflight continues through uv, the MCP spawn
check, Java, the versions and the full Ghidra sweep. Present but running Java
below 21 — the same class of problem — is likewise a warning, not an abort.

**The hard failure stays where Maven is genuinely required**: `run_maven`
(`build`, `clean`, `run-tests` under the Maven backend) and
`install_ghidra_dependencies` (`ensure-prereqs`, `install-ghidra-deps`) both
still call `find_maven_command()` and still refuse to start without it, with
the same message. `find_maven_command()` keeps raising; the new
`locate_maven_command()` is its non-raising counterpart, for callers that only
report.

Those refusals now read as refusals. Preflight names `build` as a command that
needs Maven, and running it produced a Python **traceback** ending in
`FileNotFoundError` — the message was there, but it looked like a crash in the
tool rather than a "you need Maven for this". `find_maven_command()` raises
`MavenNotFoundError` (a `FileNotFoundError` subclass, so every existing handler
still catches it) and `tools.setup`'s entry point turns it into two lines and
exit 1, naming the subcommand and the Gradle route.

Pinned by `tests/unit/test_setup_cli.py` (preflight exits 0 with Maven
unresolvable, names what actually needs Maven, writes nothing to stderr, and
warns without failing on an old-Java Maven; plus the resolver's own raising and
non-raising paths) and `tests/unit/test_setup_ghidra.py`
(`collect_preflight_issues` stays Maven-free with no Maven on disk;
`install_ghidra_dependencies` still raises). CONTRIBUTING.md's "known rough
edge" paragraph is replaced by what the command now does.

### Fixed — `docker/Dockerfile` could not build, and no gate could see it

The documented Docker deployment did not work. `docker compose up --build` died
in the server image:

```text
[ERROR] Failed to execute goal on project GhidraMCP: Could not resolve dependencies
[ERROR] dependency: ghidra:Graph:jar:12.1.2 (test)
[ERROR]     Could not find artifact ghidra:Graph:jar:12.1.2 in central
```

Ghidra is not on Maven Central, so four files hand-maintain a list of
`mvn install:install-file` calls that stamp jars out of a Ghidra installation:
`tests.yml`, `release.yml`, `pre-release.yml` and `docker/Dockerfile`. Four
copies of one list, none derived from `pom.xml`, which is what actually decides
what the build needs.

`ghidra:Graph` was added as a dependency and three of the four were updated.
`docker/Dockerfile` installed 15 jars against the pom's 16.

**CI stayed green throughout, because nothing in CI builds the Docker image.**
The only possible signal was a person running the documented command — which is
the worst place to find out, and exactly why the check added here is offline and
costs nothing.

`tests/unit/test_ghidra_jar_install_lists.py` asserts every installer list
*covers* `pom.xml`'s `ghidra:*` dependencies. Coverage rather than equality on
purpose: the CI workflows also install `PDB` and `FunctionID`, which the pom
does not declare, and an extra jar is harmless while a missing one is a build
that cannot resolve.

With the one missing line added, `docker compose up -d --build` was run for real
and both containers reported healthy. Recorded because the previous entry could
only promise it:

```text
Container ghidra-mcp          Healthy
Container ghidra-mcp-bridge   Started

ghidra-mcp-bridge   Up (healthy)
ghidra-mcp          Up (healthy)   0.0.0.0:18089->8089/tcp, 0.0.0.0:18081->8081/tcp
```

The topology behaved as designed, and the container's own logs say why it works:

```text
Auto-connected via TCP to http://127.0.0.1:8089, registered 83 tools
MCP endpoint: http://0.0.0.0:8081/mcp
```

- the bridge's `NetworkMode` is `container:38e338c76504…`, which is the
  `ghidra-mcp` container's id — the namespace really is shared, which is what
  makes `127.0.0.1:8089` mean Ghidra;
- the bridge's own published ports are `map[]` — it publishes nothing, and both
  host ports are on the `ghidra-mcp` service;
- a real MCP client over the published port got `initialize` (protocol
  `2025-11-25`), `tools/list` with **91 tools** (83 registered from the headless
  server's schema plus the 8 static bridge tools), and
  `tools/call list_open_programs` → `{"programs":[],"count":0}` — a true answer
  for a container with nothing imported yet, not an error;
- `GHIDRA_MCP_AUTH_TOKEN` is enforced end to end: **401** with no token, **200**
  with the compose token, **401** with a wrong one.

Host ports were remapped to 18089/18081 for that run only, because a live Ghidra
already owned 8089 on the machine; container-side ports, and therefore
everything above, are exactly as shipped.

### Fixed — the release gate failed on a missing `dbgeng.dll` it could have worked around

The `release` deploy tier passed five of its six steps and then raised:

```text
RuntimeError: /debugger/launch failed: Debugger launch timed out after 90s
waiting for a Trace RMI connection.
```

`run_release_regression_tests` catches `DebuggerLiveTestSkipped` but not a hard
`RuntimeError`, so the deploy exited non-zero and
`record_release_regression_evidence` never ran — for a deploy that was otherwise
fine. Two independent defects, both fixed here.

**`windbg_dir` on `/debugger/launch` (new parameter).** `pybag.__init__` does
`ctypes.windll.LoadLibrary(os.path.join(dbgdir, 'dbgeng.dll'))` against a
hard-coded Windows Kits path. That path only exists when the Debugging Tools
for Windows SDK feature is installed — on a stock machine
`Windows Kits\10\Debuggers\x64` holds `dbgcore`/`dbghelp`/`srcsrv`/`symsrv`
and no `windbg.exe` or `cdb.exe` — so the import raises `FileNotFoundError`,
the back-end dies before it can connect, and Ghidra reports only a Trace RMI
timeout. Windows itself ships a perfectly usable `dbgeng.dll` in `System32`,
and `local-dbgeng.bat` declares `::@env WINDBG_DIR:dir=""` precisely so it can
be pointed there — but `DebuggerService.configureLauncher` wired only
`OPT_TARGET_ARGS`, `CWD`/`OPT_CWD`/`OPT_TARGET_DIR` and `OPT_PYTHON_EXE`, so
there was **no way to supply the override over HTTP at all**.
`_resolve_windbg_dir` now resolves `WINDBG_DIR` from the environment, then
`.env`, then `C:\Windows\System32` — and only returns a directory that
actually contains the DLL, so a machine with a genuinely absent backend falls
through to the skip classifier instead of being handed a path that fails one
layer down. Measured: with the override the live test **runs** rather than
skipping — `Debugger live test passed: launched BenchmarkDebug.exe and read
trace state.`

**The skip classifier could not see its own commonest case.** Every entry in
`_DEBUGGER_LAUNCH_SKIP_HINTS` matches a failure that *names* its cause
(`"ghidratrace"`, `"could not load dbgeng"`, `"dbgeng.dll"`). The dominant
real-world failure names nothing: the launcher is a separate process, so an
import error in `local-dbgeng.py` goes to the launcher terminal and Ghidra sees
silence, then emits a timeout that helpfully lists the three possible causes
and matches none of the hints written to catch them. A machine with no debugger
backend therefore failed the release gate hard — the exact environmental case
the classifier exists to tolerate. `"waiting for a trace rmi connection"` is
now a hint.

Operator note: the launcher Python is resolved by `_resolve_debugger_python`,
which falls back to `shutil.which("python")`. On Windows that is frequently the
Microsoft Store build, which has neither `ghidratrace` nor `pybag` — set
`GHIDRA_DEBUGGER_PYTHON` in `.env` to an interpreter provisioned from Ghidra's
own shipped wheels (`Ghidra/Debug/Debugger-agent-dbgeng/pypkg/dist` and
`Ghidra/Debug/Debugger-rmi-trace/pypkg/dist`), so the versions match the
install exactly.

### Fixed — four GUI endpoints were exempt from the offline tier's parameter checking

The recorded `/mcp/schema` snapshot held **235** tools; the GUI server serves
**239**. `tests/offline/fake_ghidra.py` sets `EndpointSpec.params = None` for an
endpoint the recording does not cover and skips parameter validation entirely,
so the offline tier routed calls to `/move_file`, `/move_folder`,
`/list_shadowed_globals` and `/batch_get_comments` and validated **no
parameter** of them — the exact blind spot [#112]'s tier was built to close,
since `AnnotationScanner` silently uses the default for an unknown parameter
name and returns 200.

[#532](https://github.com/bethington/ghidra-mcp/pull/532) pinned the set as
`SCHEMA_RECORDING_PREDATES` so it could not grow silently, but could not fix
it: re-recording needs a live Ghidra with the current JAR deployed, and
teaching the fake to synthesise a contract would be the fake asserting on
itself. Re-recorded at the 2026-09-18 deploy — 239 tools, all four present,
`SCHEMA_RECORDING_PREDATES` now **empty** and asserted in both directions. The
14 endpoints still uncovered are the headless-only project-management surface,
which a GUI recording legitimately never advertises.

No contract breach surfaced: `expected_contract_violations.json` and
`known_integration_call_breaches.json` both stay empty. That is a weaker result
than it reads — only `/list_shadowed_globals` is called by any test today, so
the other three gained a contract nothing yet exercises. What changed is that a
future call to any of them is checked.

Re-recording turned up two bugs that had to be fixed first, both of which made
the snapshot unrecordable rather than merely stale:

- **The conformance runner would record an MCP-level error as a golden.**
  [#440](https://github.com/bethington/ghidra-mcp/issues/440) made lazy tool
  loading the default, so the bridge advertised CORE_GROUPS only — 118 of 239
  tools — and `mcp_schema` was not among them. `--update-snapshots` overwrote
  the committed 7,119-line `mcp_schema.snap` with the single line
  `Unknown tool: mcp_schema` and reported `new=1`, as if it had recorded a
  response. The existing guard could not see it: that one tests for a JSON
  `{"error": ...}` body, and a transport error is not JSON. `_handle_snapshot`
  now refuses any `isError` result outright — `expect_error_payload` opts into
  a refusal *body*, not a call that never reached the tool.
- **`bridge_transport` now passes `--no-lazy`.** The corpus is a statement
  about the *server's* surface; scoping it to whichever groups a client happens
  to load by default makes it a statement about the client instead. Without the
  flag, every case for a tool outside CORE_GROUPS dies on `Unknown tool`.

Also here:

- **`--only PATTERN` on the conformance runner.** `--update-snapshots` was
  all-or-nothing, so re-recording one golden meant accepting whatever the other
  118 returned in the same pass — 118 unreviewed rewrites to fix 1, which is
  why the schema snapshot simply went stale instead. A pattern matching nothing
  is fatal, never a quiet zero-case run: `--only mcp_scheme --update-snapshots`
  would otherwise exit 0 having recorded nothing.
- **The offline tier's tool count is derived, not typed.** `235` was hardcoded
  in two assertions in `test_bridge_end_to_end.py` and went stale the moment
  the snapshot was re-recorded. Both now read the count from the snapshot,
  which is what they actually mean — "the bridge parsed every tool the server
  served", and "lazy mode parsed fewer". The absolute size of the surface is
  pinned by `tools.audit_server_scope --release-counts` and the catalog parity
  tests, which is where a change to it should be reviewed.
- **Published aliases and the annotation parser are pinned to agree.**
  [#470](https://github.com/bethington/ghidra-mcp/pull/470) made
  `ParamDescriptor` emit `aliases`, and this is the first recording that
  carries them — 6 routes, identical to what `tests/offline/param_aliases.py`
  reconstructs from the Java source. Two sources of one fact is how this repo
  has been bitten repeatedly, so the agreement is now asserted rather than
  assumed; it is also what will prove the parser can be retired without losing
  aliases on the way out.

### Fixed — a release could publish with the live regression never having run

`release.yml` and `pre-release.yml` gated publishing on:

```text
needs.release-regression.result == 'success' || needs.release-regression.result == 'skipped'
```

On a **tag push** that job is *always* skipped — its own `if` requires
`workflow_dispatch`. So `skipped` was the only value a tagged release ever
produced, and the gate that is supposed to stop a broken release from shipping
had never once blocked one. It could not.

It cannot be fixed by running the tier in CI, and that is a decision rather than
an oversight. The regression needs a live Ghidra GUI on Windows, so it targets
`runs-on: [self-hosted, Windows]`, and **zero self-hosted runners are
registered** — on a public repository, labelling a fork PR would run a
stranger's code on the maintainer's machine.

So the gate is **recorded local evidence**. A passing
`deploy --test release` writes `docs/releases/live-regression-evidence.json`,
the maintainer commits it, and both publishing workflows refuse to publish
without one that covers the release being cut.

**It records a source fingerprint, not a timestamp.** A timestamp says a
regression ran; it does not say it ran against the code being shipped. The
fingerprint is a SHA-256 over the git blob id of every tracked file under
`src/main/java`, `python/bridge_mcp_ghidra`, `tools/setup`,
`tests/fixtures/benchmark`, `tests/endpoints.json`, `pom.xml` and
`build.gradle`. Change any of them after the tier ran and the release fails
until it is re-run.

Three details that decide whether this works in practice:

- **Line endings are normalised here, not delegated to git.** The maintainer's
  Windows checkout has `core.autocrlf=true` — `pom.xml`, `build.gradle` and
  `tests/endpoints.json` really do sit on disk as CRLF there — and the release
  runner checks out LF. Hash the bytes as they sit and the two never match, on
  every single release, and the gate gets switched off within a week. The first
  cut delegated this to `git hash-object`, which applies git's own
  normalisation — usually. **Measured:** in this repository a CRLF working-tree
  file hashes to its stored LF blob, but in a fresh clone with the same
  `core.autocrlf=true` it hashes the CRLF bytes instead. "Works on this machine
  today" is not a property to hang a release gate on, so files containing a NUL
  byte (the fixture's PE images) are hashed raw and everything else has its
  CRLF pairs collapsed first. Content comes from the **working tree**, so an
  uncommitted edit moves the fingerprint, describing the tree that was tested,
  not the last commit.
- **The scope is deliberately narrow.** A CHANGELOG line written after the run —
  including the entry describing the release itself — must not invalidate hours
  of live testing. A gate people route around is not a gate.
- **No fallback of any kind.** No `|| true`, no default, no
  `continue-on-error`, and a test asserts their absence. `release.yml` published
  "Headless Endpoints: 1" in v6.0.0 because a grep of a deleted file was
  softened with `|| echo "0"` and a suppressed read error became a plausible
  number.

A real self-hosted run still counts as its own evidence: the step is
conditioned on `needs.release-regression.result != 'success'`, so if a runner is
ever registered nothing here gets in the way.

`tests/unit/test_release_evidence.py` covers the fingerprint (stable, moves on
source change, sees uncommitted edits, ignores docs, ignores the evidence file
itself, refuses an empty source set, line-ending independent), the verifier
(missing, wrong version, wrong tier, failed result, malformed JSON, a fingerprint
recorded over a different path set), and both workflows — including that the
verification step exists at all, which fails against the previous `release.yml`
and `pre-release.yml` with the reason spelled out.

### Fixed — Scorecard ran on `dev`, where it can only fail

`scorecard-action` refuses to run on anything but the repository's **default
branch**. It validates that itself and exits with
`validating options: only the default branch main is supported` — not a
warning, not skippable.

`scorecard.yml`'s push trigger said `dev`. The default branch is `main`. So
every push to `dev` started a run that could only fail, in about 13 seconds:
all 8 of the most recent Scorecard runs were that, including every commit of
the v7.0.0 merge queue.

What made it durable is that the **scheduled** runs follow the default branch
automatically and kept passing, so the badge stayed green and the push failures
read as noise rather than as a misconfiguration.

This line has now been wrong in both directions — it said `main` while the
default was `dev` (3 failures, 2026-08), then `dev` after the default moved
back. So it is asserted rather than commented:
`tests/unit/test_ci_workflow_triggers.py` pins the trigger against a
`DEFAULT_BRANCH` constant, and cross-checks that constant against git's own
`origin/HEAD` wherever it resolves — so the constant cannot quietly go stale
either. That file previously excluded Scorecard on the reasoning that it is
"intentionally main-only"; the intent was right and the mechanism was
misunderstood — it is a constraint the action enforces, not a preference.

### Added — the MCP bridge is now part of the Docker stack

`docker/Dockerfile.bridge` existed and worked; nothing referenced it, so
`docker compose up` brought up a Ghidra REST server and no MCP endpoint at all.
A Dockerfile nothing builds is a file, not a deployment.

`docker compose up -d --build` now starts two containers: `ghidra-mcp` on
`:8089` (the plugin's plain HTTP API) and `ghidra-mcp-bridge` on `:8081`
(MCP over streamable-http, at `/mcp`).

Three constraints shape that wiring, and none of them is visible in the YAML:

- **The bridge shares the Ghidra container's network namespace**
  (`network_mode: "service:ghidra-mcp"`). `validate_server_url()` refuses any
  Ghidra URL whose host is not loopback, so `http://ghidra-mcp:8089` — the
  obvious Compose spelling — is rejected before a socket is opened. That rule
  is not incidental: the bridge speaks plain HTTP with no TLS and forwards a
  bearer token, so it is deliberately not allowed to send either across a
  network. Sharing the namespace is what makes `127.0.0.1:8089` mean Ghidra.
- **The bridge's port is published on the `ghidra-mcp` service.** A container
  in another container's namespace has no network stack to publish from, and
  `docker compose config` does not catch a `ports:` entry on such a service —
  it validates cleanly and fails at `up`.
- **`GHIDRA_MCP_AUTH_TOKEN` is required, not optional.** `entrypoint.sh` binds
  `0.0.0.0` and `SecurityConfig.requireAuthForNonLoopbackBind` refuses that
  bind without a token, so an unset token was never a weaker deployment — it
  was a container that starts and dies. Both services now take it as
  `${GHIDRA_MCP_AUTH_TOKEN:?...}`, which turns that into one line at the prompt.
  The same token is what MCP clients must send as `Authorization: Bearer` once
  [#438](https://github.com/bethington/ghidra-mcp/pull/438) lands: the bridge
  binds `0.0.0.0` (a published port cannot reach a loopback bind) while holding
  a credential for Ghidra, and an unauthenticated bridge in that position is a
  confused deputy.

`docker-compose.multi.yml` deliberately gets **no** bridge, and now says why:
`network_mode: "service:X"` names one container and cannot target a scaled
service, and `nginx.conf` balances with `least_conn` and no session affinity —
so a bridge in front of it would hand consecutive MCP tool calls to different
Ghidra instances holding different projects, with a `decompile` and the
`rename` after it not talking about the same program. That needs a topology
decision, not a copied service block.

`tests/unit/test_docker_compose_bridge.py` pins every one of these, and asserts
the configured `GHIDRA_MCP_URL` against the **real** `validate_server_url()`
rather than a restatement of its rule. It needs no Docker daemon, which is the
point — the daemon is exactly what CI does not have.

**Verified, and what was not.** The bridge was driven end to end with the real
MCP client SDK over the exact command line `Dockerfile.bridge`'s `CMD` runs
(`--transport streamable-http --mcp-host 0.0.0.0 --mcp-port <port>`), against a
Ghidra reached over loopback: a real `initialize` (protocol `2025-11-25`), a
real `tools/list` (**117 tools**), and a real `tools/call list_functions`
returning 464 functions — with the strict offline fake reporting **zero**
contract violations. The Dockerfile's own build steps were reproduced from only
the files it copies, producing a working `bridge-mcp-ghidra` console script.

What is **not** verified: `docker compose up` itself. Docker Desktop on the
machine this was written on cannot start — it dies in
`initializing Ingest server` on an orphaned `sailor-ingest.sock` that cannot be
renamed or deleted — so the image build, the shared namespace and the published
port have not been exercised against a live engine. The compose file is
validated by `docker compose config`, and the invariants are pinned by tests,
but a first `docker compose up` on a working engine is still owed.

### Fixed — a typo in `GHIDRA_MCP_DEPLOY_TESTS` silently skipped every deploy test ([#484](https://github.com/bethington/ghidra-mcp/issues/484))

`--test relase` was rejected by argparse. `GHIDRA_MCP_DEPLOY_TESTS=relase` in a
local `.env` was not: it resolved to `['relase']`, the dispatching `elif` chain
in `run_deploy_tests` had no `else`, so the loop matched nothing and deploy
exited **0** having run only the smoke test. Two routes into one function, and
the silent one is the route a release cut reads from — `deploy --test release`
is CLAUDE.md's fourth release-floor command.

Reproduced at `0cf545b1` before changing anything:

```text
resolve_deploy_test_modes -> ['relase']
run_deploy_tests(['relase']) completed, steps actually run: ['smoke']
```

and after:

```text
resolve_deploy_test_modes RAISED UnknownDeployTestMode:
unknown deploy test tier(s) ['relase'] from GHIDRA_MCP_DEPLOY_TESTS in ...\.env.
Valid tiers: benchmark-read, benchmark-write, debugger-live, endpoint-catalog,
multi-program, negative-contract, release, selected-contract.
```

`tools/setup/ghidra.py` now holds `DEPLOY_TEST_MODES`, the **only** tier list.
`--test` takes its argparse `choices` from it and the `.env` value is validated
against it, so the two routes cannot drift again. A second copy is what drifted
in the first place, so the fix is one list rather than two validations.

Both directions are closed:

- An unknown tier is **refused, not ignored**, naming the bad value, where it
  came from, the valid tiers, and `off` for "run none".
- A tier listed in `DEPLOY_TEST_MODES` with no dispatch branch raises too. That
  is the same silence one step later — a tier that passes validation, matches
  nothing, and reports a pass for an implementation that does not exist.

Resolution happens first in `cmd_deploy`, before anything is built, copied or
restarted, so a typo costs a second instead of surfacing after a build, a Ghidra
restart and a deploy.

**The Gradle backend had the same hole through a different door.** `cmd_deploy`
passed `--test` straight to `run_gradle(["deploy"])`, and `build.gradle`'s
`deploy` task is `stopGhidra` + `deployExtension` + `installUserExtension` +
`patchGhidraUserConfig` — it runs no post-deploy tier and has no way to. So
`TOOLS_SETUP_BACKEND=gradle python -m tools.setup deploy --test release`
accepted the tier, ran none of it, and exited 0, on a backend CLAUDE.md
documents as supported. It now refuses and names the Maven backend. Naming a
tier and not running it is the failure mode; the message is not the fix, the
refusal is.

### Fixed — 14 offline security tests had never run in CI ([#483](https://github.com/bethington/ghidra-mcp/issues/483))

CI does not run `mvn test`. It runs a filtered build:

```text
mvn -q test -Pcoverage-gate -Dtest='com.xebyte.offline.*Test,com.xebyte.core.*Test'
```

Surefire's `*` does not cross the package separator, so `GarArchiveRestoreTest`
(9 tests) and `GzfExportImportTest` (5 tests) — both in package `com.xebyte`, and
renamed later in 7.0.0 to `ProjectArchiveTest` and `ProjectGzfTest` —
were never selected. They are the path-traversal and exact-name guards added in
PR #264: the ones that pin that a caller cannot escape `parent_dir`, cannot
smuggle a traversal `project_name`, and that `exportProgramToGzf` resolves a
program by an **exact** name rather than a substring. They compiled, they were
committed, and from #264 until now not one of their assertions had executed.

Measured rather than assumed: the surefire reports published by CI run
`35343488609` at `0cf545b1` name **59 executed classes**, and neither of those
two is among them.

Both classes moved to `com.xebyte.offline`, beside `HeadlessPathsTest` (later `SafePathsTest`), which
tests the same #264 surface from the package CI already selects. The offline
Java tier goes from 535 to **549 tests across 56 classes**, all green.

**The move is not the deliverable.** `tests/unit/test_ci_java_test_globs.py`
is: it enumerates every Java class that declares tests, models Surefire's glob
semantics over the fully-qualified name, and fails when a class is not selected
by any `-Dtest` pattern in any workflow. An unselected test cannot fail, so this
gap is invisible to CI by construction — it needs an offline check, not a
convention. Exemptions are explicit and carry a reason (the three live-server
integration classes, and the `RegenerateEndpointsJson` catalog tool), and the
list is a ratchet in both directions: an entry naming a class that no longer
exists fails too, so the exemption cannot outlive what it excuses.

Two details the guard had to get right, both found by it failing:

- **Detection is by content, not filename.** A class named `FooTests` is
  selected by no glob in this repository, and a `*Test.java` scan would agree
  with the glob rather than check it.
- **It has to span two JUnit generations.** The first cut scanned for `@Test`
  and reported that `AppTest`, `EndpointRegistrationTest` and
  `GhidraMCPPluginTest` did not exist. All three are alive and are JUnit 3 —
  `extends TestCase`, bare `testXxx()` methods, no annotations at all. A scan
  that sees only annotations declares the older half of this suite to be
  not-tests, which is the same blind spot it exists to catch.

It also pins that the offline glob is character-identical in `tests.yml`,
`release.yml` and `pre-release.yml`. Those three are copies of one command, and
a release gate quietly running a narrower set than the PR gate is the same bug
one level up.

### Fixed — `set_variable_storage` reported storage instead of setting it ([#446](https://github.com/bethington/ghidra-mcp/issues/446))

`/set_variable_storage` was a no-op. It looked the variable up, read its
*current* storage, logged the request, and returned HTTP 200 with
`"status": "unsupported"`. Nothing was ever written. The stated reason was
wrong: `Variable.setDataType(type, storage, force, source)` together with
`Function.setCustomVariableStorage(boolean)` has been public Ghidra API for many
versions.

Returning success for a write that never happened is worse than refusing it,
because the caller cannot tell the difference — and this is the one case where
the caller has no alternative. An argument layout that assigns registers in a
fixed ordered run (`R0`+`R2`, a lone `R28` — a NEC V60 target in the report)
cannot be expressed by **any** calling convention, so adding one to the `.cspec`
does not help. Custom storage is the only route.

The endpoint now:

- parses the shapes Ghidra itself prints, so storage read back from
  `get_function_variables` can be handed straight in: `EAX`, `EAX:4`,
  `R0:4,R2:4` (one value split across registers) and `Stack[-0x10]:4`. Size
  defaults to the variable's data-type length.
- switches the function to custom variable storage when the target is a
  **parameter**, whose storage is otherwise re-derived from the `.cspec`, and
  reports that as `custom_storage_enabled` because it pins every other
  parameter too.
- **reads the storage back off the variable** and compares it to what was asked
  for, instead of echoing the request. Echoing is what let the stub look like it
  worked.
- returns genuine errors — unknown register (naming the language), a size larger
  than the register, an unparseable offset, an overlap that did not take.
- leaves nothing behind when it refuses: the spec is parsed *before* the
  function-wide storage mode is touched, and any failure after that point puts
  the mode back. A mistyped register name previously answered
  `Unknown register 'R99'` having already detached the function's whole
  parameter list from its calling convention.

Reported by drojaazu. Covered by `VariableStorageWriteTest`.

### Fixed — lazy tool loading is now the default, unbreaking the Gemini API ([#440](https://github.com/bethington/ghidra-mcp/issues/440))

Eager loading put every endpoint into a single `tools/list`. For Gemini that is
not merely expensive, it is over a hard limit: the API compiles function
declarations into a constrained-decoding state machine and rejects the whole
request before any tool is ever called.

```text
400 INVALID_ARGUMENT
The specified schema produces a constraint that has too many states for serving
```

So the old default did not degrade those clients, it broke them outright, and no
client-side configuration could work around a server that only ever offered the
full set. The bridge now loads `listing,function,program` (57 endpoints at the
time, plus the 8 static tools) on connect and registers the rest on demand. This is also the
concrete half of the "too many tools for agents" complaint in
[#307](https://github.com/bethington/ghidra-mcp/issues/307) /
[#245](https://github.com/bethington/ghidra-mcp/issues/245) /
[#267](https://github.com/bethington/ghidra-mcp/issues/267): the capability is
unchanged, only what is advertised by default.

Eager only ever existed for clients that ignore `tools/list_changed` and would
therefore never see a later `load_tool_group()` registration. **Those clients
keep an escape hatch, by either route:**

```bash
uv run bridge-mcp-ghidra --no-lazy   # when you control the command line
export GHIDRA_MCP_LAZY=0             # when you don't (Docker, uvx, some client configs)
```

`GHIDRA_MCP_LAZY` is new here — `--no-lazy` alone is not an escape hatch for a
container `ENTRYPOINT` or a client config that gives the user no way to add a
flag. An explicit flag beats the variable; an unrecognised value is ignored with
a warning rather than guessed at. Startup logs which mode is in effect.

### Fixed — `program` in a POST body was silently ignored, sending writes to the wrong program

`@Param.source()` defaults to `ParamSource.QUERY`. On a POST tool that declares
its other parameters as `BODY`, any parameter left at that default was looked
for in the query string only — so a caller following this project's own "POST
params go in the body" convention had it dropped. **192 `program` declarations
across 103 POST tools** have that shape.

For `program` the consequence was not a missing argument but a wrong target:
resolution fell through to `getProgramOrError(provider, "")`, i.e. the *current*
program. A `set_bookmark`, `set_comment` or rename addressed to one program
landed in whichever program happened to be active, and the response said
`success` — with no `program` field to reveal where it actually went.

Observed in the field: **16,442 bookmarks describing one DLL were written into
another**, across two separate publishing runs, without a single error. The
callers were correct; every one named its target program in the body.

`resolveParam` now falls back to the other source when the declared one does not
carry the parameter at all. The declared source still wins when it has a value,
so the Python bridge's synthesized query params are unaffected. This generalises
what `isDryRunRequested` already did by hand for `dry_run` — same root cause,
found earlier, where a query-only check meant a dry run performed a real write.
`resolveProgramForDryRun` was reading `query.get("program")` only and is fixed
the same way.

Covered by `AnnotationScannerParamSourceTest`, which fails against the previous
behaviour (`expected:<D2Common.dll> but was:<null>`).

### Dead parameters: nine advertised switches that did nothing (breaking, schema)

A parameter-documentation sweep found nine parameters the server published in
`/mcp/schema` and never read. An inert parameter is worse than a missing one: a
missing parameter is absent from the schema, so a model never reaches for it,
whereas an inert one looks like a real control — the model sets it, the call
succeeds, and the model then reasons about a result it believes it configured.
Each was independently re-verified against the source before being touched.

**Wired up** (the endpoint now does what it always claimed):

| Endpoint | Parameter | Now |
| --- | --- | --- |
| `/run_ghidra_script` | `capture_output` | `false` omits `console_output` and reports `output_captured: false`. A **failed** script keeps its output either way, so the flag can never lose an error. |
| `/rename_variables` | `force_individual` | `true` dispatches straight to the per-variable path instead of running the batch path anyway. `GhidraMCPPlugin.batchApplyDocumentation` had been passing `true` and silently getting batch mode. |
| `/server/version_control/add` | `keepCheckedOut` | Passed through to `DomainFile.addToVersionControl` instead of a hardcoded `false`, and echoed as `keep_checked_out`. GUI mode only at the time — the headless route was a repository-verification stub; later in 7.0.0 both servers add for real through `VersionControlService`. |

**Removed** (nothing implemented them, and implementing them means designing a
feature, not flipping a flag). These change the published tool surface, so
clients that generate signatures from `/mcp/schema` will see the parameters
disappear; passing them is now ignored rather than accepted-and-ignored:

| Endpoint | Parameter | Why removed |
| --- | --- | --- |
| `/analyze_data_region` | `include_assembly_patterns` | The endpoint scans data bytes and has no assembly-pattern section to include. `/get_assembly_context` is the tool that does this. |
| `/detect_array_bounds` | `analyze_loop_bounds`, `analyze_indexing` | The body is one fixed xref scan. Neither name toggles anything that exists; both would be new analyses. |
| `/get_assembly_context` | `include_patterns` | Patterns are always detected and returned. It was also **required** (no default), so callers had to supply a value for an inert field — the conformance corpus skipped the tool for exactly that reason. |
| `/server/connect` | `host`, `port` | Vestigial. GUI mode reports the already-open project; headless mode connects with the host/port `GhidraServerManager` reads from `GHIDRA_SERVER_HOST`/`GHIDRA_SERVER_PORT` into `final` fields at construction, and `connect()` takes no arguments. The tool description now says where the values actually come from. |

**Related fix.** Wiring `force_individual` exposed a live bug in the path it
routes to. `batchRenameVariablesIndividual` decided success by comparing
`renameVariableInFunction(...).toJson()` to the bare string `"Variable
renamed"` — a test written against the pre-`Response` raw-text contract that has
not matched since. Every successful rename was therefore counted as a failure
and its success payload filed under `errors`, while `success` was hardcoded
`true`. It now inspects the `Response`, reports `success` based on the actual
failure count, and propagates the Hungarian-notation warnings it used to drop.
This path is also the automatic fallback when a batch rename throws, so the
miscounting was reachable without the new flag.

**Regression cover.** `DeadParameterTest` (offline) fails on any `@McpTool`
parameter whose identifier is never referenced in the method that declares it.
It carries a short, reason-annotated allowlist of five parameters that are still
inert — `/list_data_items_by_xrefs#format` (a documented no-op kept for
compatibility) plus four that are a genuine backlog — and a companion test that
fails when an allowlist entry is finally wired up, so the list cannot outlive
its own justification.

### Parameter coercion fixes

- Omitted nullable `Boolean` parameters whose annotation uses `defaultValue = ""`
  now resolve to `null` for both query-string and JSON-body inputs. Previously,
  the empty string was coerced to `false`, silently activating tri-state filters
  such as `has_custom_name`, `is_thunk`, and `is_external`.

### Tool consolidation (breaking) — 272 → 251 tools

Redundant tools were folded into "one-or-many" survivors. **No capability was
removed**: every operation the deleted tools performed is reachable through the
survivor. Because 7.0.0 is the breaking boundary, this is a clean break with no
backward-compatibility aliases. Full rationale and the behavior evidence behind
each merge are in
[`docs/project-management/TOOL_AUDIT_AND_CONSOLIDATION.md`](docs/project-management/archive/TOOL_AUDIT_AND_CONSOLIDATION.md);
the old→new call-site contract is in
[`docs/project-management/MIGRATION_7.0.0_TOOL_CONSOLIDATION.md`](docs/project-management/MIGRATION_7.0.0_TOOL_CONSOLIDATION.md).

**Comments (−4).** `set_plate_comment`, `set_decompiler_comment`,
`set_disassembly_comment` → `set_comment(address, comment, type=plate|pre|eol|post|repeatable)`;
`get_plate_comment` → `get_comment` (returns every kind at once). The survivors
work at **any** address — the removed tools were function-only, so plate
comments on data globals no longer need the `batch_set_comments` workaround.
`set_comment(type=plate)` also flushes the decompiler cache and surfaces
plate-structure warnings, matching the old `set_plate_comment` behavior.

**Single/batch → variadic (−8).** Each survivor now takes one item **or** a
bulk collection:

| Removed | Survivor | Bulk form |
| --- | --- | --- |
| `batch_add_function_tags` | `add_function_tag` | `assignments=[{function,tags}]` |
| `batch_remove_function_tags` | `remove_function_tag` | `assignments=[{function,tags}]` |
| `batch_create_labels` | `create_label` | `labels=[{address,name}]` |
| `batch_delete_labels` | `delete_label` | `labels=[{address,name}]` |
| `batch_decompile` | `decompile_function` | `functions="a,b,c"` |
| `batch_analyze_completeness` | `analyze_function_completeness` | `addresses="0x..,0x.."` |
| `rename_variable` | `rename_variables` | `variable_renames=[...]` |
| `batch_set_variable_types` | `set_variables` | `variables=[{name,type}]` |

Note the verb change on completeness scoring: the bulk path is now a **GET**
with a comma-separated `addresses` query parameter (it was a POST with a JSON
array), which also puts it on the concurrent read path instead of the
serialized write path.

**True duplicates (−4).** `get_data_type_size` → `get_type_size` (a strict
superset: adds alignment + path); `validate_data_type_exists` →
`validate_data_type` with `address` now optional;
`rename_function_by_address` → `rename_function`, whose `old_name` accepts a
name **or** an address. `mcp_health` was evaluated and **kept** — it is a
diagnostics endpoint (pool stats, uptime, memory), not a duplicate of
`check_connection`'s liveness probe.

**Semantic unifications (−6).** `set_local_variable_type` /
`set_parameter_type` / `set_decompiler_variable_type` → `set_variable_type`
(applies at the decompiler high-variable layer, which covers both locals and
parameters). `rename_data` / `rename_global_variable` / `rename_label` /
`rename_or_label` / `rename_external_location` → `rename_symbol(target,
new_name, kind=auto|data|global|label|external)`; `auto` routes an address to
rename-or-create-label and a name to a global. Pass `kind` explicitly when you
need a specific symbol kind's validator — e.g. `kind="data"` for the hard
name-quality rejection that `rename_data` applied.

**Bug fixes shipped with the merges.**

- `GHIDRA_MCP_ALLOWED_HOSTS` now extends Host/Origin validation for loopback
  HTTP binds as well as wildcard binds. Containers can therefore address a
  bridge through a host-routing alias while the listener remains bound to
  `127.0.0.1`; defaults and DNS-rebinding protection remain unchanged.
- `validate_data_type_exists` returned a false negative for every bare type
  name (`int`, `DWORD`, `char *`) because it required a full category path. The
  survivor reuses `get_type_size`'s resolver.
- `remove_struct_field` / `modify_struct_field` rejected the field name you
  passed to `create_struct`, because struct fields are auto-prefixed with
  Hungarian notation on creation (`b` → `cB`). They now resolve by the original
  pre-prefix stem as a fallback.
- `get_function_labels` accepts an address as well as a name, and reports a
  clear error when the parameter is missing.

**Internal callers migrated.** The Python bridge's per-endpoint timeout table,
the deploy smoke tests in `tools/setup`, the bundled `DocumentFunctionWithClaude`
script, the integration/offline test suites, and the operator docs all now call
the survivors. Out-of-repo consumers of this server's HTTP API have to migrate
themselves; there are no aliases.

### Response contract (breaking) — every tool returns JSON

Endpoints that answered in prose now answer in JSON. `CLAUDE.md` had claimed
"all endpoints return JSON" for years, but it was never enforced: by 6.0.0
**33 of 86** list-shaped and getter tools still returned newline-joined text,
and errors were bare English sentences.

Six staged passes reshaped them — the 13 `list_*` tools, then the getters,
then decompile/disassemble, then the standard envelopes, then 61
validation/status returns, and finally the last 55 `Response.text` prose sites.
List-shaped tools now return a named plural key plus `count`/`total`; errors are
`{"error": ...}`.

**What breaks.** Anything parsing stdout as English. Concretely:

- `"<name> at <address>"` lines from `/list_functions`, `/list_globals`,
  `/list_segments` are now records — read them through an envelope helper, not
  a `split("\n")`.
- `/decompile_function` in single mode returned bare C text; it now returns
  `{name: code, ...}` in both modes.
- `/get_function_by_address`, `/get_current_program_info` and friends return a
  record, not `"Program Name: <x>"` prose.
- An error is no longer distinguishable by "does the string look like a
  sentence" — check for the `error` key.

Every in-repo caller (the bridge, `tools/setup`, the scripts, the deploy gate,
the tests) is migrated. `tests/performance/test_response_contract_callers.py`
guards against a caller that reads a reshaped endpoint without unwrapping it —
added after two rounds of the sweep each missed sites the previous one had not.
(That guard lived under `tests/performance/` and left with fun-doc in `10960f76`;
it is not in 7.0.0.)

One shape bug this exposed and fixed: parameters can now declare that an empty
string is *meaningful*, rather than treating empty as absent. Clearing a comment
did not work end to end before that.

### Every schema parameter now describes itself

`/mcp/schema` used to advertise **294 parameters with no description at all** —
239 of the 674 `@Param` declarations on `@McpTool` methods, plus all 55
parameters of the hand-registered routes in `ManualToolDescriptors`. The bridge
builds each tool's `inputSchema` from that schema, so those reached the model as
a bare name and a type, and it had to guess formats the server already knew:
whether an address wants a `0x` prefix, whether a count is bytes or elements,
what a boolean does in its *false* state. That guessing is the expensive half of
a large tool surface, and nothing failed while it went on — the annotation
compiled, the endpoint worked, the schema was just quieter than it should be.

All 294 are now written against what the code actually does with the value, and
`ParamDescriptionCoverageTest` (offline) fails the build if a new one appears.

The descriptions record behaviour that was previously only discoverable by
experiment, for example:

- **Paging is not uniform.** Endpoints going through `ServiceUtils.paged` treat
  `limit <= 0` as "no limit"; `search_strings`, `list_functions_enhanced`,
  `list_external_locations`, `search_functions_enhanced` and `find_code_gaps`
  slice by hand, so `limit=0` returns an **empty** page there. `list_class_members`
  is neither — it clamps `limit` to a minimum of 1, so `0` returns one member.
- **Units.** `create_array_type.length` is elements; `resize_struct.new_size`,
  `create_memory_block.size`, `add_struct_field.offset`, `max_scan_bytes` and
  `field_offset` are bytes; `search_strings.min_length` is characters of decoded
  text.
- **Silent no-ops.** `batch_rename_function_components.return_type` is resolved
  by exact data-type-manager *path*, not the recursive resolver, and a failed
  lookup is skipped without error while the call still reports success.
- **Five parameters are accepted and never read** by the method that declares
  them: `analyze_data_region.include_assembly_patterns`,
  `detect_array_bounds.analyze_loop_bounds`, `detect_array_bounds.analyze_indexing`,
  `get_assembly_context.include_patterns`, and
  `run_ghidra_script.capture_output`. (Superseded later in 7.0.0: `capture_output`
  is wired and the other four are removed — see "Dead parameters".) Each is now described as such rather than
  as a switch that does something.

One existing description was wrong rather than missing and is corrected:
`search_strings.encoding` claimed to be a "String encoding filter (omit for all
encodings)". It never filtered — the value is echoed into each match's
`encoding` field, substituting the literal `ascii` when blank.

### `create_memory_block` accepts byte contents (#404)

The tool could only ever produce an *empty* block, so laying down a known region
— a patch stub, a decrypted overlay, an MMIO map with a real signature in it —
took a `create_memory_block` call followed by a byte-writing tool that does not
exist in this server. Reported by @antoniovazquezblanco.

Five new body parameters:

| Param | Meaning |
| --- | --- |
| `bytes_hex` | contents as hex (`"deadbeef"`, `"de ad be ef"`, `"0xdeadbeef"`) |
| `bytes_base64` | contents as standard base64, for large or fully binary payloads |
| `initialized` | create an initialized block with no supplied contents |
| `fill_byte` | value (0-255) for every byte past the supplied contents |
| `overlay` | create the block in a new overlay address space |

Both encodings are offered because `EmulationService`'s memory-region contract
already accepts both for the same job; they are mutually exclusive and named
`bytes_*` rather than the bare `hex`/`data` that collide with `read_memory`'s
differently-shaped response fields.

The behavior that matters:

- **Supplying contents forces `initialized=true`** — an uninitialized block has
  nowhere to put bytes. The default is still an uninitialized block, so every
  pre-existing call behaves exactly as before.
- **Contents longer than `size` is an error, never a truncation.** Silently
  dropping bytes the caller sent would produce a block that reports success and
  contains the wrong program. Contents *shorter* than `size` pad with
  `fill_byte` and report `padded_bytes` — "a 4 KB region whose first 16 bytes
  are this header" is the common real request, and making the caller hand-build
  kilobytes of zero digits to express it would be hostile. Omitting `size`
  entirely sizes the block to the contents.
- **Nothing is written on a bad request.** Decoding and size reconciliation both
  run before the transaction opens, so a malformed payload cannot leave a
  half-created block behind. The creation itself is a single Ghidra call that
  creates *and* fills, so there is no window where an empty block exists; any
  failure still leaves `endTransaction(tx, false)` to roll the whole thing back.
- **Caps, not OOMs.** Contents are limited to 16 MB (matching `read_memory`, and
  fitting inside the 64 MB request-body cap in either encoding) and the limit is
  checked against the *encoded* length, before any array is allocated. An
  initialized block is capped at 256 MB because those bytes are real database
  storage written on the Swing thread; uninitialized blocks stay uncapped, which
  is the pre-existing behavior and the reason a multi-gigabyte MMIO aperture
  still works.
- **`overlay=true` skips the overlap check**, because shadowing existing memory
  is the entire point of an overlay; the response reports the generated space in
  `address_space`.

The response gained `initialized`, `overlay`, `address_space`, `bytes_written`,
`padded_bytes` and `fill_byte`.

### Tool catalog: `category` is the tool group, and 63 entries named the wrong one

`tests/endpoints.json` records a `category` per endpoint and CLAUDE.md points at
it as the authoritative tool inventory. That field is not a label — it is the
**tool group** the bridge lazy-loads by (`list_tool_groups`, `load_tool_group`,
`check_tools`, `search_tools`, and `CORE_GROUPS`). But the bridge never reads the
catalog: it groups on the `category` field of `/mcp/schema`, which the plugin
generates from `@McpTool` / `@McpToolGroup`. Nothing compared the two, so they
drifted freely — **63 of 219 annotation-scanned entries disagreed**.

The catalog had been left on a pre-tool-group *verb* taxonomy. Forty-one entries
carried a category naming a group that does not exist at runtime at all —
`getter` (14, as a verb sense), `utility` (10), `search` (6), `rename` (5),
`decompile` (4), `script` (2) — so `load_tool_group("decompile")` could never
resolve. The other 22 named a real group that does not own the tool
(`analysis` 16, plus `listing`/`comment`/`datatype` 2 each, e.g. `set_bookmark`
filed under `comment` when it lives in `ProgramScriptService`/`program`).
`malware` had **zero** catalog entries while holding five real tools.

**User-visible effect, now corrected.** With lazy tool-group loading becoming the
default, "which group is this tool in" decides whether a tool is available on
connect. `CORE_GROUPS` is `{listing, function, program}`. The catalog placed
**27 tools** in non-default groups that the annotations — i.e. the runtime — put
in default ones, so the published catalog understated what is available without a
`load_tool_group` call. The drift was entirely one-directional: **no** tool the
catalog called default was actually non-default, so nothing that read the catalog
was told a tool was available when it was not. The 27:

`batch_rename_function_components`, `clear_instruction_flow_override`,
`convert_number`, `create_function`, `create_memory_block`, `decompile_function`,
`delete_bookmark`, `delete_function`, `disassemble_bytes`, `disassemble_function`,
`force_decompile`, `get_entry_points`, `get_external_location`,
`get_function_by_address`, `get_function_count`, `get_function_variables`,
`get_metadata`, `read_memory`, `rename_function`, `rename_variables`,
`run_ghidra_script`, `run_script_inline`, `search_functions`, `search_strings`,
`set_bookmark`, `set_function_prototype`, `set_variable_storage`.

The annotations were right in all 63 cases and none were changed. Verified
against `tests/conformance/snapshots/mcp_schema.snap` — a capture of a live
server's `/mcp/schema` — which agrees with the annotations on **all 235** tools
it contains and needed no refresh.

- **The catalog now follows the annotations.** `RegenerateEndpointsJson` no
  longer preserves the catalog's `category` the way it preserves hand-authored
  descriptions. Preserving it is what made the drift permanent: every
  regeneration copied the stale value forward. To move a tool between groups,
  change `@McpTool.category` or the class's `@McpToolGroup`; the catalog follows.
- **The catalog's top-level `categories` map** was the last place the dead verb
  taxonomy was still documented as real. Rewritten to the 18 groups actually in
  use, adding the previously undescribed `documentation`, `function`, `headless`,
  `debugger`, `malware`, `symbol`, `system` and `xref`.
- **Three new guards in `EndpointsJsonParityTest`** so this cannot drift again:
  catalog category vs. scanned category; catalog category vs.
  `ManualToolDescriptors` (the runtime group for hand-registered routes); and the
  `categories` map covering exactly the categories in use, with nothing stale.
- **`tools/audit_endpoint_categories.py`** reproduces the finding without Maven,
  a JVM or Ghidra by parsing the Java sources directly, mirroring
  `AnnotationScanner`'s resolution rule. Run it with `--json` for the raw diff.
  Its independent count agreed exactly with the regenerator's (`updated from
  scanner: 63`).
- **`PromptPolicyService` was missing from the offline `ServiceFactory`**, so
  `/prompt_policy` — live, registered by `GhidraMCPPlugin`, and present in
  `/mcp/schema` — sat outside every offline parity test. Added; the scanned
  surface those tests cover is now 219, not 218.
- README's API Reference is regenerated from the corrected catalog: its sections
  are now the real loadable groups, so the four dead headings (Search,
  Decompilation & Disassembly, Renaming & Labels, Scripting) are gone and
  Malware & Anti-Analysis and Symbols, Labels & Globals appear.
- `.gitignore`'s blanket `audit_*.py` one-off rule would have silently swallowed
  the reproducer. `tools/` is now negated too.

### MCP-protocol conformance suite

`tests/conformance/` drives the server through a real MCP client rather than raw
HTTP, so it exercises the path an AI tool actually takes. Three tiers: curated
read assertions (meaning, not just reachability), write round-trips, and the
debugger corpus.

It is the reason most of the fixes below are known at all. Reachability testing
had been passing on tools that returned the wrong thing — one baseline case
asserted `nonempty` against `"Search pattern is required"`, so it passed while
testing nothing.

### CI: the Python coverage ratchet, paid off instead of lowered

The unit-test coverage gate had been red-lining pull requests that touch no
Python at all — #442 is two `.md` files and reported Build Status=FAILURE, and 6
of 8 open dependabot PRs were red for the same reason. The whole contributor
queue looked stalled on review when it was blocked on a number.

Nothing had got less tested. Commit `6f7e7e8` dissolved `scripts/` into
`tools/`, and `tools/` is a coverage source while `scripts/` was not, so 533
uncovered statements entered the DENOMINATOR in a single commit —
`upgrade_project_language.py` (530 stmts / 343 missed),
`build_reference_index.py` (147/147) and `ghidra_server_health_check.py`
(43/43). The measured total fell to 57%, the floor was 58, and the gate sat on a
knife-edge. Dropping it to 55 unblocked the queue but left the debt.

The debt is now paid rather than hidden: those three operator scripts are
**covered, not scoped out**. No module was added to `[tool.coverage.run] omit`.

| Module | Before | After |
| --- | --- | --- |
| `tools/upgrade_project_language.py` | 35% (343 missed) | **99%** (1 missed) |
| `tools/build_reference_index.py` | 0% (147 missed) | **99%** (1 missed) |
| `tools/ghidra_server_health_check.py` | 0% (43 missed) | **98%** (1 missed) |
| **total** | **57.24%** | **69.22%** |

The one missed line in each is the `sys.exit(main())` under
`if __name__ == "__main__"`, which cannot execute under import.

Three new suites, ~150 tests, pinning behaviour rather than touching lines —
`tests/unit/test_ghidra_server_health_check.py`,
`tests/unit/test_build_reference_index.py` and
`tests/unit/test_upgrade_project_language_main.py`. They cover the traps these
scripts were built around: the 24h refusal on a repeat whole-project `--apply`
(the tool is not idempotent and must not be used as its own verification), the
MSYS `--folder` mangling that turns a run into a silent no-op, the reconciliation
that catches a planned program which was never attempted, the checkout-leak
bookkeeping, "saved" being distinct from "committed" on a shared project, the
`bsim` password reaching each child on stdin and never argv, and `add_binary`
verifying its ARTIFACT because `analyzeHeadless` exits 0 when a script throws.

`--cov-fail-under` goes **55 → 67** (raised to 70 later in 7.0.0) against a measured 69.22% — a ~2 point
margin, deliberately not the ~0.5 point knife-edge that caused the outage. The
comment block in `.github/workflows/tests.yml` now records the whole history so
the number is not re-derived from scratch next time.

### Parameter aliases: published, and reachable — `/mcp/schema`, `/rename_symbol`

Two defects in what the server told clients about itself. Neither changed
behaviour for a caller who was already using a canonical spelling.

**`/mcp/schema` never published `@Param` aliases.** `AnnotationScanner` resolves
the canonical name and then each declared alias, for both query and body values,
so the server genuinely serves every spelling — but `ParamDescriptor.toJson` had
no `aliases` field, so the schema advertised only the canonical one. Anything
reasoning about "is this a parameter the server accepts?" from the schema alone
called a valid spelling unknown: `/get_function_labels` accepting `address=` was
reported as a contract breach when `address` is a declared, working alias. The
recorded schema snapshot shows the gap — 235 tools, **zero** parameters carrying
aliases. `ParamDescriptor` now carries them and emits `"aliases": [...]`, omitted
entirely when a parameter declares none, so the ~200 tools without aliases
produce byte-identical schema. Six `@McpTool` routes and eleven spellings are
affected: `/get_function_labels`, `/rename_function`, `/rename_symbol`,
`/set_function_no_return`, `/set_function_this_type`, `/set_variable_type`.

**The bridge could not use an alias even once the schema named it.** FastMCP
validates arguments against the signature `registry._build_tool_function` builds,
using a pydantic model whose `extra` policy is `ignore`. Measured: an alias
argument against an optional canonical was **silently discarded** and the request
went out without the value; against a *required* canonical the call was
**rejected client-side** with a validation error, for a spelling the server would
have served. The bridge now declares each alias as an optional parameter and
folds it onto the canonical name before dispatch, in the same order Java
resolves — canonical first, then each alias in declaration order. A required
parameter that has aliases is no longer required in the signature (the alias may
be the value); the check moved into the handler, which names every accepted
spelling when none arrives. Address sanitisation applies to the folded value.

**`/rename_symbol` bound one request value to two parameters.** `old_name` was
declared both as a parameter in its own right *and* as an alias of `target`,
because the two tools it replaced disagree about the name:
`rename_global_variable(old_name, new_name)` meant "the symbol to rename", while
`rename_label(address, old_name, new_name)` meant "which label at that address".
A body carrying only `old_name` filled in `target` **and** `oldName` from the one
value, and no schema can describe that. `target` now declares only `address` and
`function_address`; `old_name` is a parameter and nothing else. The
`rename_global_variable` call shape keeps working through an explicit fallback
that resolves in exactly the order the alias list produced. **A caller sending
both is unchanged**: `target` names the symbol, `old_name` stays the `kind=label`
selector, and it is never used as the target while a target is present. Callers
sending only `old_name`, only `target`, or only `address`/`function_address` are
all unchanged too. A new offline guard fails the build if any tool ever again
declares an alias that collides with another parameter's canonical name.

Note for consumers: `tests/conformance/snapshots/mcp_schema.snap` predates this
and will need refreshing against a deployed build before it reflects the aliases.
(Done later in 7.0.0: the shipped snapshot carries them.)

### Setup: `preflight` resolves the launcher your MCP client has to spawn (#441)

A client started from a **systemd user service** or a GUI/desktop launcher
inherits *that launcher's* PATH, which routinely lacks `~/.local/bin` and
`~/.cargo/bin`. The documented `"command": "uv"` then dies with
`spawn uv ENOENT` at process-spawn time — before any bridge code runs, so
nothing appears in any log. `python -m tools.setup preflight` now resolves `uv`
and the `bridge-mcp-ghidra` console script with `shutil.which`, prints the
absolute path when found, prints **every PATH entry it searched** (plus PATHEXT
on Windows) when a required launcher is missing, and emits a ready-to-paste
client-config snippet with the absolute path already substituted in.

The check is deliberately **advisory and self-limiting**: it resolves against
the PATH of the shell running preflight, not the client's, and its output says
so in as many words. Implying otherwise would send people looking in the wrong
place when the spawn still fails, which is worse than not checking at all. A
missing console script never fails preflight — `uv run` does not install one.

Every client-config example in the repo (`README.md` quick start, the macOS
Cursor/Claude config, the Autohand invocation, and `.mcp.json.example`)
now uses an absolute `command` path, and a new troubleshooting entry covers
`spawn uv ENOENT` directly. Reported by @Arshad-Kamal on Fedora.

### Docs: minimal read-only tool allowlist

For clients that gate tools through a narrow allowlist, `README.md` now
documents a **closed** four-tool read-only set — `get_metadata`,
`find_functions`, `get_entry_points`, `get_functions` — plus the ordered
next additions. The point is that an allowlist without a discovery tool is
self-defeating: the agent cannot enumerate functions through MCP, so it falls
back to `curl`-ing the HTTP API directly and the allowlist buys nothing.
`find_functions` is the addition that closes the loop over the three tools
suggested in #441 (`get_metadata`, `get_entry_points` and `decompile_function`,
the last since folded into `get_functions`).

The section also notes that tool **groups** come from the `category` on the
Java `@McpTool` annotation as published at `/mcp/schema`. (When this was
written the catalog's `category` column disagreed for 63 endpoints; the
category fix above made it follow the annotations.)

#### A refusal is not a golden

That class was wider than one case. **20 of 124 committed goldens were bodies
consisting of nothing but `{"error": ...}`** — the server's correct refusal of a
call whose *arguments* were wrong, recorded by `--record` as the expected
result. Each of those cases then passed forever while asserting that the
endpoint stays broken, because nothing in either assertion layer could see it:

- `assert: is_error: false` checks the MCP **protocol** flag `isError`. A tool
  that returns an error *body* did not raise a protocol error, so the flag is
  false and the assertion passes.
- `assert: nonempty: true` passes because an error string is not empty.
- The snapshot then matched its own recorded refusal on every later run.

Three changes, so this cannot recur:

- **`search_instructions` fixed.** The case supplied `function`, `limit` and
  `program` but neither `mnemonic` nor `operand_pattern`, and the endpoint
  requires at least one — a cross-parameter constraint the schema has no way to
  express, so the synthesizer could not have known. Verified against a live
  server that supplying `mnemonic` returns matches: the endpoint was never
  broken, the case was. The false golden is deleted rather than re-recorded,
  because a golden must come from the benchmark fixture in a known state.
- **`TOOL_ARG_OVERRIDES`** in `tests/conformance/cases.py` — a per-tool argument
  override applied after name-keyed synthesis. `--generate` overwrites
  `generated_baseline.yaml` wholesale, so a fix hand-edited into the YAML alone
  would be silently reverted by the next regeneration; the override is the half
  that survives.
- **The runner refuses to record a bare error payload** as a golden, and reports
  that refusal as a case *failure* rather than a snapshot tally. A case whose
  point genuinely is the refusal opts in with `expect_error_payload: true`.

`tests/unit/test_conformance_snapshots.py` covers all of it offline, and carries
the remaining 19 as an enumerated debt list with a per-entry diagnosis. The list
can only shrink: a new error golden fails, and so does an entry that has been
fixed but not removed. Their root causes are two — one parameter name meaning
different things in different tools (`pattern` is a type name for
`search_data_types` and a hex byte string for `search_byte_patterns`;
`source_type` is a Ghidra `SourceType`, not a data type), and a synthesized
address that is real but wrong for that particular tool.

### Offline HTTP tier — the integration suite without Ghidra (#112)

`tests/offline/fake_ghidra.py` is a strict fake of the plugin's HTTP surface.
It routes from `tests/endpoints.json` (253 endpoints), checks every parameter
against the recorded `/mcp/schema` (235 tools, each carrying its declared
`source`), and serves payloads from the 119 committed conformance snapshots.
Two commands now run on any machine with Python and nothing else:

```bash
pytest tests/offline/                                        # 37 tests
pytest tests/integration/test_readonly_endpoints.py \
       -p tests.offline.replay_plugin                        # 61 pass, 11 skip
```

The second one is the read-only integration file — the one that previously
needed a live Ghidra on :8089 with a binary open — running with no Ghidra at
all. Both are wired into CI as `Offline HTTP Tier (no Ghidra)` and gate
`build-status`. The job needs no Ghidra download, so it runs in parallel with
`java-build` and adds nothing to the workflow's critical path.

It is deliberately a *strict* fake, not a response replayer. A replayer can
only say yes: it hands back the recorded body whatever it is asked, so a caller
using the wrong method, an invented endpoint, or a query parameter in the JSON
body still gets 200. This one refuses. `@Param(value = "program")` defaults to
`ParamSource.QUERY`, and a `program` sent in the body is ignored by the plugin,
which then writes to whatever program is *current* — so that case is now a 400
at the wire instead of a silently successful wrong-binary write. (Superseded
later in 7.0.0: the plugin now finds a body `program` too; the fake's 400 stays
as a convention check.) Verified by
injection: dropping the `source` field in `schema._parse_schema` leaves all 560
unit tests green and fails the offline tier.

Its first run found ten contract breaches in the read-only suite, each a call
the endpoint catalog does not support and each returning 200 against a live
server, so the test passed while asserting nothing —
`/list_functions` sent `limit`/`offset` although `ListingService` documents it
as "no pagination"; `/search_functions_enhanced` sent `pattern` where the
declared name is `name_pattern`; `/analyze_function_completeness` and
`/get_function_labels` sent `address` where the declared selectors are
`function_address` and `name`; `/get_full_call_graph` sent an undeclared
`max_depth`; `/search_functions_by_name`, `/get_decompiled_code`,
`/get_disassembly` and `/list_ghidra_scripts` are not endpoints at all; and
`/disassemble_bytes` was called with GET where the catalog declares POST. They
are recorded in `tests/offline/fixtures/expected_contract_violations.json` as a
ratchet asserted exactly in both directions.

Also surfaced: `tests/conformance/snapshots/search_instructions.snap` is a
recorded *error* response, not a successful one.

### Read-only suite contract breaches — all ten fixed, and made unrepeatable

The ten breaches above are fixed and the violation baseline is now **empty**.
Nine were broken tests; one was never a breach at all.

Parameter names corrected to the declared spelling
(`search_functions_enhanced` → `name_pattern`,
`analyze_function_completeness` → `function_address`), and the corrected tests
gained the assertion the wrong name had made impossible — that the filter
actually filters and the limit actually bounds. Pagination moved to the
endpoint that has it: `/list_functions` declares only `program`, so the two
"pagination" tests now exercise `/list_functions_enhanced`, and four other
calls simply stopped sending a `limit` the server drops.
`/search_functions_by_name` → `/search_functions`;
`/list_ghidra_scripts` → `/list_scripts`, rewritten to cover its `filter`
parameter, since the unfiltered call was already covered.
`/get_decompiled_code` and `/get_disassembly` were deleted: they are aliases
for `/decompile_function` and `/disassemble_function`, which the tests
immediately above them already cover, so the tests were duplicates that could
only ever 404.

**`/disassemble_bytes` left the read-only tier rather than being corrected in
place.** Calling it properly is a POST that creates instructions inside a
transaction, so "fixing" the call would have turned a permanent no-op into a
listing mutation in the suite whose whole contract is that it never writes.

**`/get_function_labels` sending `address` was NOT a breach.** `@Param(value =
"name")` there declares `aliases = {"function", "address", "function_address"}`
and `AnnotationScanner` honours every one at dispatch — but
`ParamDescriptor.toJson` did not emit them (fixed later in 7.0.0), so `/mcp/schema` advertised only the
canonical name and any consumer reasoning from the schema calls a valid alias
unknown. `tests/offline/param_aliases.py` reads the annotations directly to
close that gap for the offline tier; the test still moved to the canonical
`name`, which is what the annotation itself says new callers should prefer.

**The guard.** `tests/unit/test_integration_call_contract.py` AST-scans every
file in `tests/integration/` and checks each HTTP call's path, method and
parameter names against `tests/endpoints.json` and the recorded `/mcp/schema`.
It needs no server, no fixtures and no Ghidra, so it runs in the unit tier CI
always executes — across all 15 integration files, not just the one the
offline tier replays. Verified to go red on each breach shape: a nonexistent
endpoint, a wrong parameter name, and a GET on a POST route.
`tests/unit/fixtures/known_integration_call_breaches.json` recorded the 29
breaches that already existed in the *other* integration files, ratcheted in
both directions, and the read-only suite is asserted to hold zero.

### The other nine files — 29 breaches to zero, and the check's own blind spots

The baseline is now **empty across the whole tier** and must stay empty.

Of the 29, **26 were real**. The shapes were the same as the read-only ten:
parameters that do not exist (`/set_function_prototype` sent `address` where
the selector is `function_address`; `/batch_set_comments` the reverse;
`/rename_function` sent `address`, which is not among `old_name`'s aliases;
`/apply_function_documentation` sent `address` + `documentation` when it
declares only `json_body`), and routes that do not exist
(`/batch_rename_variables`, renamed to `/rename_variables` before 5.0;
`/run_script`, which is `/run_ghidra_script`). Every corrected assertion was
mutation-tested: 19 flip PASS → FAIL when their expectation is changed, and 20
are red against the offline fake for a stated fixture reason.

**`/build_function_hash_index` and `/lookup_function_by_hash` were deleted.**
They describe a persistent hash index and a reverse hash → function lookup this
server does not have, and both tests accepted 404. What exists is
`/get_function_hash` + `/get_bulk_function_hashes`, so the replacements ask the
surviving surface the same questions: that bulk hashing works, and that a
function's own hash is the one the bulk listing reports for it.

**The `method_not_allowed` shape is not a 404.** `GhidraMCPPlugin` registers
one HTTP context per path and never checks the method, so a GET on a
POST-declared endpoint reaches the handler with an *empty* body and every
`ParamSource.BODY` parameter silently takes its default. That is why fourteen
GET calls on five POST endpoints all returned 200 while doing nothing. Each of
those five (`/analyze_data_region`, `/detect_array_bounds`,
`/get_assembly_context`, `/analyze_struct_field_usage`,
`/get_field_access_context`) opens no transaction — they are POST because their
payloads are structured, not because they write — so correcting the calls did
not move any test into a mutating tier.

**Three of the 29 were the check's own false positives**, and three more
breaches were invisible to it. `by_path.get("/set_global")` is a dict lookup
over the endpoint catalog, not a GET; it was reported as `method_not_allowed`
against POST endpoints no test ever called with GET. Meanwhile `_PARAM_KWARGS`
omitted `json_data=`, which is the keyword `http_client.post` actually takes,
so every JSON body in the tier was unexamined; the `f"{server_url}/path"` call
form was not parsed at all; and `tests/conftest.py` was outside the scanned
directory even though it supplies the tier's shared fixtures — two of which
(`sample_address`, `sample_function`) made the same bad `/list_functions` call,
inherited by every test that asks for them. All are fixed, and an unclassified
receiver or base URL now fails `test_every_receiver_is_classified` by name
rather than being silently dropped.

**Boundary, stated in the code and in `tests/offline/README.md`:** this proves
the bridge speaks the protocol and that response shapes match what Ghidra
really returned when the snapshots were recorded. It proves nothing about
whether Ghidra does the right thing today, and it never will — the payloads are
frozen. An endpoint with no recording returns a body stamped
`"_fake": "synthesized"` so an assertion against one cannot look like evidence.

### The GUI and headless servers do not serve the same routes, and now the catalog says so

> **Superseded later in 7.0.0.** The counts and route lists below are from when
> this landed. 7.0.0 ships 209 endpoints: 186 on both servers, 19 GUI-only, 4
> headless-only. `/check_connection`, `/mcp/health` and `/mcp/instance_info` are
> served the same way by both servers, `/health` is retired, and `list_instances`
> finds headless servers.

`tests/endpoints.json` records a `servers` array per endpoint — `["gui"]`,
`["headless"]`, or both. **212 of 253 endpoints are on both servers; 27 are
GUI-only and 14 are headless-only.** Calling one against the wrong server
returns a 404, not a message, which is the first thing a headless user hits.

The split is **derived, never declared**. Each server builds its own
`AnnotationScanner` from a different service list and hand-registers a different
set of legacy routes, so the scope of a tool is a property of the wiring, not of
the tool. `tools/audit_server_scope.py` reads both servers' sources — the
`new AnnotationScanner(...)` argument list and the
`ManualToolDescriptors.addAll(...)` path list — resolves each argument to its
declared type, and stamps the catalog. Adding a service to one server moves every
one of its endpoints with no per-tool edit. This follows the rule the category
fix established: the scanner always wins, because a hand-maintained flag drifts.
`tests/unit/test_audit_server_scope.py` fails when the catalog and the sources
disagree, and when a new endpoint is left unstamped.

What the split turns out to be:

- **GUI-only (27):** the 18 `/debugger/*` tools (Ghidra TraceRmi needs a live
  `PluginTool`), `/prompt_policy`, and 8 hand-registered routes — `/tool/*`,
  `/project/info`, `/mcp/health`, `/server/authenticate`,
  `/get_current_selection`, `/batch_apply_documentation`.
- **Headless-only (14):** `HeadlessManagementService`'s program/project
  lifecycle (`/load_program`, `/create_project`, `/import_program`,
  `/export_program`, `/archive_project`, `/restore_project`, …) plus `/health`,
  `/list_projects`, `/delete_project`, `/configure_analyzer`.
- The 11 shared services take a `ThreadingStrategy` precisely so one `@McpTool`
  serves both modes, which is why nothing here needed a per-tool annotation.

Consequences at the time, for headless users (both fixed later in 7.0.0):

- **`/mcp/health` and `/mcp/instance_info` are GUI-only.** The headless
  equivalent of the first is `/health`; the second has no headless equivalent at
  all. `/check_connection` is the only liveness probe both servers answer.
- **The bridge's instance discovery is therefore GUI-only.**
  `python/bridge_mcp_ghidra/discovery.py` probes `/mcp/instance_info` over both
  UDS and TCP, so `list_instances` cannot see a headless server by design, not by
  accident. Point the bridge at a headless server explicitly.

The README's API Reference now marks each **(GUI only)** / **(headless only)**
tool, and its Production Status table carried 249 / 196 / 195 against a real
253 / 239 / 226 — three numbers the existing consistency test could not see,
because its regex wants `<N> MCP tools` and that table writes the count after the
label. Now pinned.

### Release notes stop publishing "Headless Endpoints: 1"

`.github/workflows/release.yml` derived its GUI and headless counts by grepping
`src/main/java/com/xebyte/core/EndpointRegistry.java` — a file deleted on
2026-07-25. A `|| echo "0"` fallback turned the missing file into a plausible
zero, so v6.0.0 shipped **GUI Endpoints: 35** (a `createContext` line count, two
of which were comment lines) and **Headless Endpoints: 1** (the `safeContext`
helper's single call site), next to a tool count that was correct. Both now come
from the catalog via `python -m tools.audit_server_scope --release-counts`, which
raises rather than defaulting if the catalog is unreadable or unstamped — the
fallback default is what made two releases publish a wrong number quietly.

### The real-Ghidra test tier now actually runs

`src/test/java/com/xebyte/core/*GhidraTest.java` builds a real `ProgramDB` through
`ghidra.program.database.ProgramBuilder` and exercises actual disassembly and
flow-override repair. It had **never run anywhere**, in either direction:

- with `GHIDRA_INSTALL_DIR` set, all 7 tests died in `@Before` with
  `NoClassDefFoundError: org/apache/logging/log4j/LogManager`;
- with it unset, the `@BeforeClass` `assumeTrue` skipped every one of them — and
  that is the branch CI took, so the suite was green while testing nothing.

The cause is that the `ghidra:*` module jars are installed with
`mvn install:install-file`, which records **no transitive dependencies at all**.
Ghidra bundles the libraries that loading a SLEIGH language needs, but nothing
put them on Maven's test classpath. `ApplicationConfiguration.setInitializeLogging(false)`
does not help: `DefaultLanguageService`'s static initializer resolves `LogManager`
before any configuration flag is consulted.

The chain is 12 jars deep and was measured by leave-one-out — log4j-api/core,
guava (+failureaccess), commons-lang3, commons-collections4, antlr-runtime,
isorelax/msv/relaxngDatatype/xsdlib (RELAX NG validation of the language-definition
XML), and javahelp — plus `ghidra:Graph`, which every workflow already installed
but the pom never declared. Every one of those except failureaccess is
load-bearing: removing it turns 7 passing tests into 7 errors.

- **pom.xml** gains a `ghidra-runtime-tests` profile, activated by the presence of
  `GHIDRA_INSTALL_DIR` — exactly the condition the tier's own `assumeTrue` gates on
  — that adds those jars from the installation itself. This is the Maven equivalent
  of what `build.gradle` already did with `fileTree`, which is why the Gradle
  backend was green throughout and only Maven was broken.
- **CI** now runs the tier in its own step with `GHIDRA_INSTALL_DIR` set. Ghidra is
  already downloaded and unzipped for the jar install, so the marginal cost is the
  test time alone (~34 s measured on Linux with Ghidra on local disk). The offline
  step deliberately keeps the variable unset so the coverage ratchet goes on
  measuring the same tier it always measured.
- The CI step asserts on the **surefire skip counts**, not just on exit status. A
  green `mvn test` is not proof the tier ran — `assumeTrue` reports skips as
  success, which is precisely how this stayed dead.
- `GhidraRuntimeClasspathGhidraTest` guards the classpath itself, reading the jar
  list out of pom.xml rather than restating it. The filenames are version-stamped,
  so a Ghidra upgrade renames them, and a missing classpath element is silently
  ignored by the JVM — it would otherwise resurface as an opaque
  `NoClassDefFoundError` in whichever test builds a `Program` first.

### Fixed

- **The headless Docker image builds on current Ubuntu Noble-based Temurin
  images while preserving access to existing data and project volumes.**
  Container user creation reclaims UID and GID 1000 from the base image and
  assigns them explicitly to `ghidra`, retaining the numeric ownership expected
  by persisted volumes.
- **`ensure-prereqs` no longer requires `pip` inside a uv-managed environment.**
  The optional Ghidra `ghidratrace` wheel is installed with `uv pip --python`,
  so the debugger dependency sync works after `uv sync` removes unmanaged pip.
- **`close_program` and auto-analysis could freeze the MCP server.** Both paths
  now stay responsive.
- **`debugger_launch`** failed for reasons that had been misattributed to the
  debuggee; the real causes are resolved and the debugger tier closes 18/18,
  unblocking the five dynamic-address tools.
- **Program saves that race Ghidra's own auto-analysis transaction** now retry
  instead of failing the write.
- **`import_file`'s auto-analyze raced its own dependency flag.**
- **`list_data_types`' category filter was mandatory in practice**, though
  documented optional.
- **`get_comment` silently omitted comment kinds** — it now emits all five.
- **`move_file` / `move_folder` were unreachable outside one mode.**
- **`list_project_files`, `create_folder`, and `delete_file` failed in headless mode with `"requires GUI mode"`.**
  Now routed through the open project to operate across GUI, FrontEnd, and headless modes alike.
  Headless `delete_file` closes the program it deletes by **exact** path: the first cut
  went through `close_program`'s substring matcher, which would also close (and, headless,
  discard the unsaved edits of) any open program whose path merely contained the target.
- **`rename_function` now refuses to overwrite a Function ID name** unless
  `strict_mode=warn`. See below for why.
- **A non-loopback HTTP bridge approved a browser's preflight and then refused
  the request it had just authorized (#399, #307).** Adding `CORSMiddleware`
  stopped the bare `OPTIONS /mcp` → `405 Method Not Allowed` that made the
  bridge unusable from Open WebUI and MCP Inspector, but the Origin header is
  read by **two** gates, not one: `CORSMiddleware` answers the preflight, and
  the SDK's `TransportSecurityMiddleware` re-checks Host and Origin on the
  actual request inside the transport app. Their allowlists were maintained
  side by side in different syntaxes and had drifted — the CORS regex was
  `^https?://host(:\d+)?$` (either scheme, port optional) while the rebinding
  list held only `http://host:*` (http only, port required). So a bridge behind
  a TLS-terminating proxy answered the preflight `200` with a full
  `Access-Control-Allow-*` grant and then answered the POST `421 Misdirected
  Request` (proxy on :443 forwards a **portless** Host) or `403 Forbidden`
  (**https** Origin). That reads as a network fault rather than a policy one,
  and it is invisible to any test that asserts on the preflight alone. Both
  gates are now derived from one `_policy_hosts()` set, so they cannot disagree;
  `GHIDRA_MCP_ALLOWED_HOSTS` widens both together, and it is now honored for an
  explicit remote bind instead of only a wildcard one. Loopback behaviour is
  unchanged (rebinding protection stays off there, native clients send no
  Origin), strangers are still refused by both gates, and `mcp-session-id` stays
  in `expose_headers` *and* is accompanied by `Access-Control-Allow-Origin` on
  the real response — without that header a browser discards the session id even
  though it was exposed.
- **`disassemble_function` returned one instruction for a whole function** when
  Ghidra's stored body was degenerate, and said nothing about it. See below.

A change that was **reverted after deploy**: suppressing the PDB analyzer fixed
a contract issue but broke real analysis. Both the revert and the re-baselined
snapshots are in the history rather than squashed away.

### `uv.lock` refreshed — the stale `fun-doc` group is gone

`uv.lock` still carried a `[package.dev-dependencies] fun-doc` group that
`pyproject.toml` stopped declaring when fun-doc moved to the `d2-game-exe`
repository on 2026-08-11. A lock that disagrees with its manifest is not a
tidiness problem: **`uv run` re-locks before it runs**, so every plain
`uv run …` in this repo silently rewrote `uv.lock` with a 653-line deletion.
Four separate maintainer sessions hit that, each noticing and reverting it by
hand; CI hits it too (`tests.yml` runs `uv run`, not `uv run --frozen`), which
means the committed lock was never the thing CI installed. The failure mode
being avoided is a 653-line unexplained lock diff riding along inside an
unrelated PR.

The refresh is `uv lock` against the current `pyproject.toml` and is a pure
subtraction: **103 → 80 locked packages, 23 removed, 0 added, and not one
resolved version changed.** The 23 are exactly the closure of the dead
`fun-doc` group and nothing else — the 6 it declared (`claude-agent-sdk`,
`flask`, `flask-socketio`, `openai`, `psycopg`, `sqlalchemy`) plus the 17
reachable only through them: `bidict`, `blinker`, `distro`, `greenlet`,
`itsdangerous`, `jinja2`, `jiter`, `markupsafe`, `psycopg-binary`,
`python-engineio`, `python-socketio`, `simple-websocket`, `sniffio`, `tqdm`,
`tzdata`, `werkzeug`, `wsproto`. `sniffio` looks like it should have survived
on `anyio`'s account, but anyio 4.14 no longer depends on it.

`python-dotenv` was **kept** despite being declared by `fun-doc`: it is also a
transitive dependency of `pydantic-settings`, which `mcp` requires. Dropping a
package because one of its two parents died is the mistake this refresh was
most at risk of making.

The only non-deletion in the diff is a marker tightening: `pybag`'s
dependencies (`capstone`, `pywin32`, `win32more`) now carry
`sys_platform == 'win32'`, inherited from `pybag`'s own marker in the
`debugger` group. Nothing in `mcp`, `pytest`, `coverage` or the `test` group
moved, so the coverage gate and the 3.10–3.13 matrix resolve exactly as before
— verified by locking on each of the four interpreters.

### Fixed: the offline test suite failed for anyone who cloned with Git for Windows' defaults

`HardeningWiringTest` and `RunGhidraScriptProgramPropagationTest` failed on a
**clean checkout** — 2 failures out of 444 — for contributors whose Git had
`core.autocrlf=true`, which is what the Git for Windows installer configures by
default. Both tests located a method by `indexOf` on a string literal
containing `"\n"`; such a clone materialises the LF-stored sources as CRLF, so
the literal could not match and the tests reported `Could not locate 3-arg
runGhidraScript`. That message reads like a real code regression, and it was
believed to be one: two independent outside contributors (#447, #448) reported
it as pre-existing breakage and shipped their pull requests without a green
suite, one stating he had not run the tests as a result.

- Source-reading tests now go through a new test helper,
  `com.xebyte.offline.ProjectSource`, which **normalises line endings to LF**
  and **locates the project root from the compiled test classes** rather than
  from the JVM's working directory. Applied to `HardeningWiringTest`,
  `RunGhidraScriptProgramPropagationTest`, `EndpointsJsonParityTest`,
  `ManualToolDescriptorsParityTest` and `FunctionServiceThisTypeTest` — the
  last three carried the same latent fragility and had simply not been
  triggered yet.
- The two method-signature lookups are now whitespace-tolerant regexes instead
  of literals pinning an exact newline and indent, so a reformat of the
  declaration no longer breaks them either.
- `HardeningWiringTest` gains a **behavioural** check that the
  `runGhidraScript` sink refuses before resolving the requested program
  (passing a deliberately nonexistent program name); the source-ordering
  assertion stays as the backstop for developers who have
  `GHIDRA_MCP_ALLOW_SCRIPTS` set.
- New `ProjectSourceTest` pins the helper's behaviour and fails the build if
  any test reintroduces a working-directory-relative repo path.
- Maven and Gradle now both pass `-Dproject.basedir` to the test JVM.

Verified green from two working directories on both backends, including a
fresh `core.autocrlf=true` clone — the exact checkout that previously failed
2/444 now passes 451/451.

Note for maintainers: 93 of the repo's 197 Java files are stored **CRLF in the
index** and there is no `.gitattributes`, so a file's on-disk line ending is
not something a test may assume. Normalising the index would touch ~300 files
and is deliberately left as a separate, coordinated change.

### Contributor-facing process documentation

`CONTRIBUTING.md` rewritten from the repository rather than from open-source
boilerplate: both build backends, the tier-by-tier testing table stating which
tiers need a live Ghidra on port 8089 and which need nothing, the CI job list
with which jobs gate and which are advisory, the change-to-test map, and the
gotchas that have measurably cost someone time. Every command in it was run
before it was written down. It replaces a guide that documented an `examples/`
directory, a `CONTRIBUTORS.md`, a `TOOL_REFERENCE.md` and a
`DOCUMENTATION_INDEX.md` that do not exist, told contributors to register HTTP
routes by hand with `httpServer.createContext` (routes have been annotation-
discovered for several major versions), and said PRs merge to `main` when the
default branch is `dev`.

The single most important addition is not a command: **a first-time
contributor's workflow runs need maintainer approval before any CI runs at
all**, so a PR showing no checks is waiting on the maintainer. Five outside pull
requests sat three weeks with zero CI results for exactly this reason, and
nothing told either side what the wait was. Also recorded: a PR can be red for a
reason unrelated to its content, which happened when the coverage floor sat one
point above measured coverage and failed a two-file Markdown change.

`ROADMAP.md` rebuilt from open issues, open PRs and `CHANGELOG.md` into six
themes, each with what is done, what is in flight, and what is not started —
plus an explicit **Not planned** section, which is the part that lets someone
stop waiting. It carries no dates, deliberately.

Issue forms (`.github/ISSUE_TEMPLATE/`) and a pull request template now ask up
front for the four things that otherwise cost a round trip on every report:
Ghidra version, plugin/bridge version, MCP client and transport, and the exact
command with its exact output.

### The release gate works again: a benchmark fixture that lives here

The deploy-regression gate was non-functional for three weeks. When `fun-doc/`
moved to the `d2-game-exe` repository on 2026-08-10 it took `Benchmark.dll` with
it, and six of the eight `--test` tiers — `release`, `benchmark-read`,
`benchmark-write`, `multi-program`, `debugger-live`, `negative-contract` — raised
in `reset_benchmark_fixture()` before running a single assertion. `release` is
the release-regression workflow's default tier, the gate the release checklist
names, and the fourth command in CLAUDE.md's release floor. The two tiers that
still worked, `endpoint-catalog` and `selected-contract`, never touch a program:
they check that endpoints are *registered*.

**The fixture is now generated rather than compiled.**
`tests/fixtures/benchmark/make_fixture.py` emits both PE32 images directly, with
a small x86 assembler and a small PE writer, and no toolchain at all. The old
one was built by a pinned, licensed MSVC 6 / VS2003 tree that lived outside git
with gitignored outputs — so it could not survive a directory move, could not be
rebuilt by anyone without the media, and had already moved every function
address once when the toolchain changed under it while the C sources stood
still. Its own baseline recorded that: both toolchains linked at the same base
and reported the same linker version, so the PE headers could not tell them
apart and `build_manifest.json` was the only witness.

Generating closes that trap rather than documenting it. The images are
byte-identical on any machine with a Python interpreter, the addresses in
`regression/*.yaml` are chosen by code under review instead of observed from a
build, and `tests/unit/test_benchmark_fixture.py` fails **offline, in CI, in
seconds** if the baseline and the binary ever disagree about one — where before
the only symptom was a red deploy on release day.

**The fixture proves itself without Ghidra.** `BenchmarkDebug.exe` is a real
CRT-less 32-bit console program. Run bare it exits with the CRC-16/CCITT of its
banner; run with `@` it `LoadLibraryA`s `Benchmark.dll`, resolves `calc_crc16`
through the generated export directory and exits with the result. Both return
`0x5db7`, which is what that CRC is in Python. A pass means the Windows loader
accepted both images, bound the `KERNEL32` imports, ran `DllMain` and executed
the generated machine code correctly. The regression numbers are measured too,
by `analyzeHeadless` in a throwaway project;`cyclomatic_complexity` is
deliberately absent from the baseline because it was not measured, and a guessed
assertion inside a release gate is worse than no assertion.

Three defects surfaced while wiring it back up:

- **`negative-contract` was missing from `BENCHMARK_DEPLOY_TEST_MODES`** although
  `run_deploy_tests` resets the fixture for it like every other entry. That set
  is what enables the prompt policy before the imports and cleans up restored
  CodeBrowser tools afterwards, so `--test negative-contract` imported two
  binaries with neither.
- **`run_benchmark_yaml_regression` printed "skipping" and returned success**
  when it found no baselines. Its assertions are the only part of the release
  tier that checks an *answer* rather than checking that an endpoint answered;
  everything else the tier does is liveness. A silent skip there is precisely
  the failure the gate exists to prevent, so it now raises.
- **The regression schema documented two fields the runner has never read** — a
  `data:` block and `program.symbol_count_min` — and the shipped baseline used
  `symbol_count_min: 700`. An assertion the runner cannot see is worse than a
  missing one, because the file reads as covering something it does not.

`debugger-live` is restored **in part, and labelled as such**: its debuggee is
back and runnable, but the tier still needs a Ghidra GUI, a dbgeng backend and
`ghidratrace`, and none of that was verified here. The `release` tier's pass
line now names the debugger outcome (`ran` / `SKIPPED (<reason>)`) instead of
printing an unqualified "passed" over a step that quietly did not run.

### Release workflows: stale references left by the `fun-doc` move-out

> **Superseded later in 7.0.0** by the generated benchmark fixture ("The release
> gate works again", above): all eight deploy tiers run from this repository
> again, and the guard and checklist changes below no longer apply.

Auditing every workflow that runs on a tag or a release event, ahead of cutting
v7.0.0, found references to files that left the repository weeks earlier.

- **`release-regression.yml` built a fixture from a directory that no longer
  exists.** The `Build Benchmark.dll` step ran
  `uv run python fun-doc\benchmark\build.py`; `fun-doc/` moved to the
  `d2-game-exe` repository on 2026-08-10 (commit `10960f76`). The step is
  removed, with a comment recording what it did.
- **Removing that step is not the whole fix, and pretending otherwise would
  have been worse.** The fixture itself moved, not just its build script, so
  every deploy tier that calls `reset_benchmark_fixture()` — `release`,
  `benchmark-read`, `benchmark-write`, `multi-program`, `debugger-live`,
  `negative-contract` — cannot run here at all. `release` is the workflow's
  own default tier and the gate the release checklist named. A guard now fails
  in seconds with that explanation instead of after a full build, Ghidra
  restart and deploy. Only `endpoint-catalog` and `selected-contract` still
  run from this repository; choosing the replacement release gate is an open
  maintainer decision, deliberately not guessed at here.
- **`RELEASE_CHECKLIST.md` and `docs/TESTING.md` documented the unrunnable
  path as routine.** Both now say so at the point of use, and the checklist
  no longer asks the maintainer to enable `run_live_regression`, which
  dispatches the same dead tier.
- **The release checklist's offline Java step omitted its prerequisite.** On a
  clean machine `mvn test -Dtest='com.xebyte.offline.*Test'` fails to resolve
  dependencies before running anything; `install-ghidra-deps` is now listed
  ahead of it, along with the `endpoints.json` regeneration pair.
- **`.github/workflows/README.md` documented `build.yml`**, deleted on
  2026-06-08 when build was consolidated into `tests.yml`. Replaced with the
  workflows that actually exist.
- **`pre-release.yml` reported installing 15 Ghidra JARs while installing 18.**

### `disassemble_function`: a degenerate body is not a one-instruction function

Ghidra's boundary analysis records `body_end == body_start` on a measured
fraction of real binaries. `disassemble_function` bounded its listing by that
stored body, so it emitted exactly **one** instruction and returned the ordinary
`{instructions, count}` envelope. Measured 2026-08-11 against Game.exe: 8 of 24
launcher functions, 7 of them answering with a single instruction —
`IsFieldSeparator` is 44 bytes and came back as `MOV EAX,[0x0040cf30]`,
`count: 1`.

The damage is not the missing instructions, it is that **a truncated listing is
shaped exactly like a complete one**. A caller cannot distinguish "the function
ends here" from "I stopped looking", so it reasons about a fragment as though it
were the whole function. The same defect is already known to have corrupted
reconstruction manifests, where a degenerate extent of 1 scored a vacuous
one-byte "match".

The listing is now re-bounded by the **tighter** of the next function's entry
point and the end of the memory block that contains the entry point, trailing
`NOP`/`INT3` alignment fill is trimmed, and the response gains three fields so
the caller knows why this disagrees with the function's stored extent:

| Field | Meaning |
| --- | --- |
| `body_degenerate` | `true` — the stored body cannot be the whole function |
| `bounded_by` | `next_function` \| `memory_block` \| `function_body` |
| `warning` | why the stored extent, including any byte-for-byte comparison built on it, is unreliable here |

**The healthy path is untouched**: a function with a sound body returns exactly
the `{instructions, count}` envelope it always did, with no added fields, and a
test pins that. Bodies of a single address are only flagged when they fail to
reach the end of their *own first instruction* — a genuine one-byte function
(an empty `__cdecl` compiles to a bare `RET`) is correct and is left alone. The
memory-block clamp is what stops the last function in a block being bounded by
a "next function" that lives in a different block, or in a different address
space entirely, where `Address.compareTo` orders by space id and the bound would
be meaningless.

An empty stored body also used to reach the listing loop as a null `end` and
fail the call with `Error disassembling function: null`; it now takes the same
re-bounded path.

### CI: the Markdown lint gate had never linted anything

`.github/workflows/tests.yml` passed `config: '.markdownlintrc'` to
`markdownlint-cli2-action`. `.markdownlintrc` is a markdownlint-cli **v1**
filename and markdownlint-cli2 refuses it, so every run aborted before opening
a single Markdown file:

```text
markdownlint-cli2 v0.23.1 (markdownlint v0.41.1)
##[error]Failed due to error: Error: Unable to use configuration file
'/home/runner/work/ghidra-mcp/ghidra-mcp/.markdownlintrc'; Configuration file
should be one of the supported names (e.g., '.markdownlint-cli2.jsonc') ...
```

`continue-on-error: true` then turned that abort into a green check —
run `33332052889` logged the error above and still concluded `success`. The
documentation quality gate was decorative for its whole life.

- **The config is now `.markdownlint-cli2.jsonc`**, a name the tool accepts,
  with every rule choice carrying a comment explaining it. `.markdownlintrc`
  is deleted so it cannot silently become the wrong source of truth again.
- **`continue-on-error` is gone.** The job stays advisory by being absent from
  `build-status`'s `needs` — a Markdown violation now shows a real red X and
  blocks nothing. Softening a finding and hiding a broken tool were the same
  switch, which is why it went. (Changed later in 7.0.0: `markdown-lint` now
  gates `build-status`, and `TestMarkdownLintConfig` asserts that it does.)
- **2,598 violations across 91 files → 0.** Fixed, not suppressed: 2,483 by
  `--fix` (blank lines around headings/lists/fences/tables, table pipe
  spacing, trailing punctuation in headings, bare URLs), and 115 by hand,
  including a language tag on 112 code fences that no tool can infer.
- **Three rules are off, each because its auto-fix corrupted this repo's
  prose.** MD037 (spaces in emphasis) turned `UnitAny* not int*` into
  `UnitAny*not int*` and `g_ prefix` into `g_prefix` — RE documentation is
  full of C pointer syntax and Hungarian prefixes, and all 11 hits were false
  positives. MD029 (ordered-list prefix) renumbered a 1..13 backlog that runs
  through four headings into four lists that each restart at 1, in a document
  whose prose refers to items by number. MD036 (emphasis as heading) wanted to
  promote bolded lead-ins such as CONTRIBUTING's closing thank-you into real
  headings. MD060 is pinned to `compact` rather than the default `consistent`,
  which otherwise infers a different expectation per file.
- **`markdownlint --fix` is not safe unsupervised**, and this is the evidence:
  besides MD037, it inserted blank-line blockquote markers at column 0 inside
  an indented blockquote in README, terminating the list item that contained
  it and breaking the numbering of the install steps. Both were caught by
  diffing every file with whitespace collapsed, not by re-running the linter.
- **`tests/unit/test_project_consistency.py::TestMarkdownLintConfig`** pins
  the failure: the configured path must exist, must be a name
  markdownlint-cli2 accepts, must parse, must justify every disabled rule in a
  comment, and the job must not carry `continue-on-error` or gate
  `build-status`. Each assertion was verified to fail when its condition is
  violated.

### `rename_function` refuses to bury a Function ID identification

`analyze_function_completeness` measures whether documentation is *present*. It
cannot measure whether it is *true*: a function can score COMPLETE_90 under a
subsystem name that is simply wrong, because it is statically-linked library
code that a documentation pass renamed.

Ghidra's Function ID analyzer already knows better, and it records what it knew
in a `Function ID Analyzer` **bookmark** — which survives a rename. So the
identification is not merely detectable after the fact, it is *recoverable*, and
the server can refuse to lose it in the first place.

`NamingConventions` gains `FID_BOOKMARK_CATEGORY`, a parser for the library name
inside that bookmark comment, and `overridesFidName`, the predicate for whether a
proposed name would bury an identification.
`FunctionService.rename_function` gates on it and **rejects** the rename, naming
the library function it would have hidden. `strict_mode=warn` is the deliberate
override, for the case where a human has decided the FID match is wrong.

Two abstentions keep it from being a blanket "FID names are frozen" rule. The
gate fires only when the proposed name carries a **module prefix** — renaming
within the library's own naming scheme is not an override — and never when the
recorded FID name is **mangled** (`?`-prefixed), because demangling it is an
improvement.

The bookmark category string is `"Function ID Analyzer"`, not `"Function ID"`.
A filter on the shorter string matches nothing, silently, which is why it is a
named constant rather than a literal at the call site.

A corpus-scale documentation audit built on these bookmarks, and the linter that
drove it, live in the `d2-game-exe` repository along with the rest of the
Diablo II reconstruction work. Only the server-side gate is recorded here.

### `analyze_global_completeness`: an untyped global can never band COMPLETE_80

**A global with no type could reach exactly 80.0 and band `COMPLETE_80`.** The
core axis budget is name(25) + comment(25) + type(20) + bytes(15) = 85, so an
untyped global that was perfect on every *other* core axis landed on precisely
the lowest band floor. It was then counted as documented by the `Complete`
property map, by any downstream `effective_score >= Target` gate, and by every
dashboard rollup — for a value whose width and interpretation are still unknown.
The type is the one axis you cannot read around: a good name and a good plate
comment describe what the bytes *mean*, not how many of them there are or how to
interpret them.

`scoreGlobalCompletenessAt` now clamps both `score` and `effective_score` to
`GLOBAL_UNTYPED_CEILING` (79.0) whenever the `untyped` issue is present — no
defined data, or an `undefined*` type, the same bar `set_global` already enforces
at write time. It is applied as a **ceiling on the finished score, not another
deduction**, so a poor untyped global keeps its lower score rather than being
inflated. The response carries `score_ceiling` / `score_ceiling_reason` so a
caller can see why it stopped at 79 instead of guessing.

Clamping the score rather than only suppressing the band is deliberate: the band
is not the only consumer. Downstream passes tally `at_target` off
`effective_score` directly, so a band-only fix would have left untyped globals
counted at Target while showing no band.

Covered by `com.xebyte.offline.GlobalCompletenessTypeGateTest`, which sweeps the
whole 0-100 range and asserts no gated score bands.

## v6.0.0 - 2026-07-25 (major: security hardening with a breaking default, program storage tools, provider resilience)

> **⚠️ Breaking change.** The HTTP servers now reject cross-origin browser
> requests and non-loopback `Host` headers when running without
> `GHIDRA_MCP_AUTH_TOKEN` (see the anti-CSRF / DNS-rebinding guard below). A
> browser-based client on loopback without a token now receives `403`. The MCP
> bridge / CLI (loopback `Host`, no `Origin`) is unaffected. Set
> `GHIDRA_MCP_AUTH_TOKEN` to restore cross-origin/remote access. This
> backward-incompatible default is why this release is a major version bump.

### Security (pre-release hardening)

- **Authenticated non-loopback MCP bridge.** When the bridge has
  `GHIDRA_MCP_AUTH_TOKEN` and exposes its HTTP/SSE transport beyond loopback,
  clients must present the same bearer token. This prevents the bridge from
  acting as an unauthenticated confused deputy for its protected Ghidra server.

- **Anti-CSRF / DNS-rebinding guard on the HTTP servers.** Loopback binding
  does not stop a web page the operator visits from issuing a cross-origin
  `fetch()` to `127.0.0.1` (responses are `text/plain` and bodies parse as JSON
  regardless of Content-Type, so it is a CORS "simple request" with no
  preflight), nor a DNS-rebinding attacker from pointing a hostname at loopback.
  The TCP plugin (`safeHandler`) and headless server (`safeContext`) now reject
  requests whose `Origin` is cross-site or whose `Host` is non-loopback, via
  `SecurityConfig.rejectCrossOriginRequest`. **Behavior change:** a
  browser-based client on loopback without a token now receives `403` unless
  `GHIDRA_MCP_AUTH_TOKEN` is set (which disables the guard — the token becomes
  the control and the operator may then bind a non-loopback address).
  Non-browser clients (the MCP bridge: loopback `Host`, no `Origin`) are
  unaffected.
- **UDS transport now honors `GHIDRA_MCP_AUTH_TOKEN`.** The Unix-domain-socket
  server enforced no auth, so a configured token silently did not apply there.
  It is now checked at the single dispatch choke point in `UdsHttpServer`,
  covering every context including GUI-registered ones. Health endpoints stay
  exempt.
- **Destructive project ops honor `GHIDRA_MCP_PROJECT_FOLDER`.** `delete_file`
  and `create_folder` now enforce the project-scope containment guard that
  previously gated only reads.
- **Script-execution gate moved onto the sink.** The 3-arg `runGhidraScript`
  now enforces `GHIDRA_MCP_ALLOW_SCRIPTS` itself, and the dead, ungated
  `/run_script` route was removed from `EndpointRegistry` so it cannot be
  re-wired into an ungated code-execution endpoint.
- **fun-doc dashboard: anti-CSRF/rebinding guard.** The Flask dashboard rejects
  cross-origin and non-loopback-`Host` requests (`FUN_DOC_DASHBOARD_ORIGINS`
  widens the allow-list; `FUN_DOC_DASHBOARD_TOKEN` provides a bearer escape
  hatch for programmatic/remote API clients behind an authenticating proxy).
- **Credential leaks closed.** The DB DSN is password-masked before logging in
  `db/migrate.py` and `scripts/v58_smoke.py`; the `storage` block (which may
  hold a Postgres URL with a password) is stripped from `GET /api/queue/config`
  and the `queue_changed` socket broadcast. Ghidra symbol/type names are now
  HTML-escaped in the dashboard's pipeline view (stored-XSS when RE'ing
  untrusted binaries).
- **Docker: runs as a non-root `ghidra` user**, and the builder no longer
  disables TLS verification when downloading Ghidra.
- **Defense-in-depth hardening.** Request bodies are capped at 64 MiB on every
  transport (TCP, headless, UDS) so a lying/absent `Content-Length` cannot force
  an unbounded allocation. Top-level uncaught-exception handlers now log the
  detail server-side and return a generic message instead of echoing exception
  text (path / class-name disclosure) — deliberate per-endpoint validation
  errors are unchanged. The headless filesystem endpoints (`create_project`,
  `export_program`, `import_program`, `archive_project`) now honor
  `GHIDRA_MCP_FILE_ROOT` containment like `load_program` already did. The bridge
  refuses to proxy to a non-loopback `GHIDRA_DEBUGGER_URL`.

- **Known / accepted (documented, not changed):** the OpenD2 conformance *port
  pipeline* compiles and runs LLM-authored C by design — it is operator-gated,
  localhost-only, and never enabled by default; run it only against trusted
  input. An internal RFC-1918 host (`10.0.10.30`) remains in pre-scrub git
  history (no credential — the password was already masked); the working tree is
  clean. `/server/authenticate` receives the Ghidra *server* password as a
  request field over the loopback/token-gated channel.

### Added

- **`clear_flow_and_repair` (1 new endpoint).** Wraps Ghidra's
  `ClearFlowAndRepairCmd` so flow damaged by a wrongly-applied no-return
  marking can be repaired without a full re-analysis. Companion to the thunk
  no-return synchronization below; closes #384. Tool count 270 → 271.

- **`analyze_global_completeness` (1 new endpoint).** The data-address analog
  of `analyze_function_completeness`: scores a global's documentation on a
  budgeted 0-100 scale across six axes (name, plate comment, real type,
  formatted bytes — core; enum/equate and struct membership — advanced and
  forgiven in `effective_score`), and drives the `Complete` property-map band
  plus DOC_DRAFT-at-target. Tool count 269 → 270.

- **`rename_data_type` (1 new endpoint).** Renames a struct, union, enum, or
  typedef in place, preserving every existing application of it. The only
  previous route was clone → re-apply → delete the original, which silently
  dropped those applications. Rejects built-in types and reports a same-named
  sibling in the destination category rather than letting Ghidra auto-uniquify
  to `Foo.conflict`. Closes #401 (follow-up to #93). Tool count 271 → 272.

- **`GHIDRA_MCP_AUTH_TOKEN` for the Python bridge.** The bridge now forwards
  the shared-secret token on every request, so a plugin started with auth
  enabled is reachable from `bridge-mcp-ghidra` instead of rejecting it.
  Closes #358.

- **Program-option and property-map storage tools (11 new endpoints).** Closes
  the two gaps in Ghidra's per-program / per-address storage surface that had no
  MCP coverage.
  - *Program options / metadata* (was partial — only `list_analyzers` read
    boolean analysis flags): `list_option_groups`, `get_program_options`,
    `set_program_option`, `remove_program_option`. Read and write any typed
    option in any group (Program Information, Analyzers, Decompiler, …). Setters
    support string/int/long/double/float/boolean, infer the type from an
    existing option, and create custom options on demand.
  - *Property maps* (was unsupported): `list_property_maps`,
    `create_property_map`, `delete_property_map`, `set_property`, `get_property`,
    `remove_property`, `list_properties`. Typed per-address key→value stores
    (int/long/string/void) — the clean home for arbitrary structured per-function
    data (store JSON in a string map). Object maps are read-only (they require a
    registered `Saveable` type).
  - All wired through `ProgramScriptService` (category `program`), transaction-
    wrapped via `ThreadingStrategy`, and covered by
    `tests/integration/test_program_storage_endpoints.py`. Endpoint catalog and
    tool count updated (256 → 267).
- **Any-address comment tools: `/get_comment` + `/set_comment` (2 new
  endpoints).** Read and write any of Ghidra's five comment types (plate, pre,
  post, EOL, repeatable) at any address — data, instructions, or undefined
  bytes — where the existing comment tools were function-scoped. Assess-globals
  requires a comment on every documented global; these are the tools that make
  that enforceable. Tool count 267 → 269.

- **Autohand Code MCP setup documentation.** The stdio quick start now includes
  the `autohand mcp add` command for launching the bridge from a cloned checkout.
- **Coverage gates and baselines across all test tiers.**
  - CI unit job now runs with coverage and a `--cov-fail-under=46` ratchet
    (baseline 53%); the offline fun-doc job adds `--cov=fun-doc` with a floor of
    26 (baseline 29%). Both upload to Codecov. The floor is a ratchet — it sits
    a few points below the measured baseline to absorb platform/version skew;
    raise it as coverage improves, never lower it.
  - JaCoCo wired into Maven (`jacoco-maven-plugin` 0.8.13, report on every
    `mvn test`, `-Djacoco.skip=true` to disable) — first-ever Java coverage
    baseline (6.5% line, offline tier). CI uploads the report artifact.
  - New `python-tests-windows` CI job runs the unit suite on windows-latest so
    both halves of every `os.name == "nt"` branch (AF_UNIX gating, drive sweep)
    execute on each PR; wired into `build-status`.

### Fixed

- **Headless mode couldn't run Java Ghidra scripts.** `run_ghidra_script`
  rejected `.java` scripts under the headless server because the Java script
  provider was never initialized. Closes #368.

- **Deploy no longer holds the Ghidra process.** `tools.setup deploy` launched
  Ghidra as a child and waited on it, so the deploy command never returned
  while the GUI stayed open. The launcher is now detached.

- **fun-doc: walled or dead providers no longer burn the queue.** Two live
  failures on 2026-07-24. (1) A quota-walled worker re-attempted the *same*
  function until its budget ran out and reported every attempt as
  `completed`: `quota_paused` had no branch in the worker result ladder (it
  fell through to a catch-all that counts as completed), and the pause —
  installed by the provider subprocess that made the walled call — was
  invisible to the dashboard's manager because it only read the pause file
  at construction. Reads now re-read on an (mtime, size) change, and a walled
  attempt consumes no budget and parks the worker until the wall clears.
  (2) A provider that fails terminally (dead credentials, retired client
  tier — Google retired Gemini Code Assist for individuals that day, making
  every call an `IneligibleTierError`) had no halt at all and converted the
  whole queue into `failed` runs one function at a time. Terminal failures
  are now detected, pause the provider, and stop the worker with
  `exit_reason=provider_unavailable`.

- **Browser MCP clients (MCP Inspector) couldn't connect over the HTTP
  transports — CORS preflight got 405.** The stock SDK apps behind
  `mcp.run()` carry no CORS middleware, so the `OPTIONS` preflight every
  browser sends before a cross-origin POST was rejected with
  405 Method Not Allowed, and even successful responses never exposed
  `mcp-session-id` to scripts. The bridge now builds the Starlette app
  itself for `streamable-http`/`sse` and wraps it in `CORSMiddleware`:
  preflights are answered, `mcp-session-id`/`mcp-protocol-version` are
  exposed, and allowed origins mirror the Host-header policy (loopback on
  any port always; plus the bind host, the machine's own hostnames on
  wildcard binds, and `GHIDRA_MCP_ALLOWED_HOSTS` entries). Foreign origins
  still get no CORS approval, and the SDK's DNS-rebinding protection is
  unchanged. Regression coverage in `tests/unit/test_bridge_cli.py`
  (origin-regex matrix + a real preflight driven through the wrapped app).

- **`ensure-prereqs` now self-heals stale cached Ghidra jars.**
  `install_ghidra_dependencies` skipped an m2 dependency whenever a jar with the
  matching version string was already cached — but Ghidra re-releases (and dev
  builds) rebuild jars while keeping the same version, so a stale jar stayed
  cached forever. A stale test-scoped `DB.jar` cached this way broke the entire
  offline Java suite (`DomainObjectAdapterDB` → `db.util.ErrorHandler` "cannot be
  resolved" at test setUp) with no obvious cause. The installer now compares the
  cached jar's SHA-256 against the install's jar and refreshes on drift, so
  `python -m tools.setup ensure-prereqs` makes the offline suite runnable from a
  clean checkout. Covered by `tests/unit/test_setup_ghidra.py`.

- **Thunk no-return metadata repair.** `set_function_no_return` now synchronizes the requested flag across every thunk hop and its terminal target instead of relying on Ghidra's asymmetric delegated setter/local getter behavior. Successful responses include verified `function_no_return` and `terminal_no_return` values, allowing later flow repair to restore valid call fallthrough.
- **Outbound archive and BSim defaults now fail closed.** Removed the
  maintainer-specific private archive/database address from runtime code,
  examples, and documentation. Cross-version archive exchange is disabled
  unless its URL is explicitly configured, and headless BSim scripts now
  require a database URL instead of silently selecting a destination.
- **WOW64 exception-filter gaps found in review of #366/#367.** #366 and #367
  shipped with no test coverage of `_on_exception`, `_our_bp_addrs`, or the
  fast path, and their design docs assumed contradictory models of how a
  planted breakpoint's INT3 is delivered on WOW64 (first-chance EXCEPTION vs.
  the separate BREAKPOINT event) with no live run confirming either. Added
  `TestOnExceptionFilter`/`TestDetachClearsBreakpointBookkeeping` in
  `tests/unit/test_debugger_engine.py` pinning the fast path, WX86 code
  handling, ret_catch recognition, and fault capture, so a future change
  can't silently regress either PR's fix. Also fixed two real bugs the
  contradiction surfaced: (1) `_on_exception`'s address match now queries
  dbgeng's *live* breakpoint list (`_live_bp_addrs()`) instead of the
  `_our_bp_addrs` shadow set, which went stale the moment a oneshot
  breakpoint fired (dbgeng auto-drops the object with no
  `remove_breakpoint()` call to clean up the shadow entry) — a later real
  exception at the reused address would otherwise be misclassified as ours
  and hidden from the target; (2) `detach()` now clears
  `_our_bp_addrs`/`_bp_id_to_addr`/`_call_guard`/`_stepping`, which
  previously survived a detach and could misclassify the next attached
  process's exceptions. **Live-verified end to end on genuine WOW64
  (2026-07-05)**: compiled a synthetic, disposable x86 process (confirmed
  PE machine type 0x14C) looping on `kernel32!SleepEx`. Passive path:
  `go_wait` reported repeated genuine hits under the merged filter even
  without registering `events.breakpoint()` — dbgeng halts execution at a
  recognized breakpoint independent of the interest mask, so the fast path
  does not swallow ordinary passive-capture breakpoints. Guarded-call path:
  with the thread stopped at that hit, `call_function` (defaulted
  `ret_catch`) returned cleanly (`returned_to == ret_catch`, not faulted),
  and passive capture kept working afterward with no run-control poisoning.
  See the docstring on `_on_exception` and the `reference-debugger-sim-runs`
  memory.
- **Bridge connection collapse under concurrent slow requests.** Dynamic Ghidra
  tools now offload blocking HTTP work from the FastMCP event loop, while a
  bounded request semaphore replaces the process-wide serialization lock.
  Bridge timeouts now outlive Ghidra's requested execution timeout, and network
  failures distinguish safe pre-send reconnects from unknown outcomes so an
  in-flight decompilation or write is never blindly duplicated.
- **fun-doc storage bootstrap race.** `_get_storage_repo()` was an unlocked
  check-then-build singleton and `db/migrate.py` recorded schema versions
  with a bare INSERT, so two threads bootstrapping the same fresh SQLite
  (worker/watchdog + main) could die with `UNIQUE constraint failed:
  schema_versions.version`. Now double-check-locked, with
  `INSERT OR IGNORE` / `ON CONFLICT DO NOTHING` version recording. `migrate()`
  is additionally serialized with a module-level lock: the PRAGMA-based
  `ADD COLUMN` skip can't win a cross-connection TOCTOU race (two threads both
  read an empty schema and race the same `ALTER TABLE ADD COLUMN`, the loser
  dying with "duplicate column name"), so the lock lets the second caller
  observe the first's committed schema and no-op. 3 race-regression tests in
  `test_migrate_sqlite_idempotent.py`.
- **libclang/clang version mismatch.** The `clang` bindings (21.x) had outrun
  the `libclang` DLL wheel (18.1.1, the newest published on PyPI), breaking
  `benchmark/extract_truth.py` with `clang_getOffsetOfBase not found`. Both are
  now pinned to LLVM 18.1.x (`clang>=18.1.8,<19`, `libclang>=18.1.1,<19`); the
  3 erroring extract-truth tests pass.
- **Windows cross-drive UDS discovery + AF_UNIX fallback.** On Windows the
  plugin's socket-dir fallback (`/tmp`, drive-relative) resolved against the
  JVM's working drive (e.g. `F:\tmp` when Ghidra runs from F:) while the bridge
  scanned its own drive's `\tmp`, so `list_instances` always reported "No
  running Ghidra instances" and the bridge never auto-connected after a Ghidra
  restart. Three-part fix:
  - Plugin: `ServerManager.getSocketDir()` now falls back to `java.io.tmpdir`
    (honors `%TEMP%`) before the literal `/tmp`, giving both sides an absolute,
    agreed-on location.
  - Bridge: `get_socket_dir_candidates()` sweeps every mounted drive root for
    `<drive>:\tmp\ghidra-mcp-<user>` (backward compat with older JARs).
  - Bridge: on Windows CPython, which doesn't expose `socket.AF_UNIX`
    (python/cpython#77589), discovery enriches socket-file hits with
    project/programs/url fetched over the plugin's TCP listener (joined by PID),
    and `connect_instance` / startup auto-connect / post-restart reconnect all
    route the connection over that TCP url instead of failing the UDS handshake.
  - Tests: real-socket transport tests (`test_transport_network.py`) and bridge
    CLI / DNS-rebinding tests (`test_bridge_cli.py`), plus
    `ServerManagerSocketDirTest.java` for the plugin fallback.

### Changed

- **Bridge restructured into a package + uv-native packaging.** The historical
  single-file `bridge_mcp_ghidra.py` (~2,270 lines) is split into a focused-module
  package under `python/bridge_mcp_ghidra/` (`config`, `state`, `server`,
  `validation`, `transport`, `discovery`, `schema`, `dispatch`, `registry`,
  `static_tools`, `debugger`, `cli`). Behavior is unchanged; cross-module calls
  are module-qualified and mutable runtime state lives in `state.py`.
- **uv is now the Python toolchain.** A root `pyproject.toml` + `uv.lock` define
  the shippable `ghidra-mcp-bridge` wheel (console script `bridge-mcp-ghidra`)
  and PEP 735 dependency groups (`test`, `debugger`, `fun-doc`, `dev`). The
  `requirements*.txt` files and `pytest.ini` were removed (folded into
  `pyproject.toml`); `tools.setup` installs deps via `uv sync` and deploys the
  built wheel.
- **fun-doc: OpenD2 conformance port pipeline** (`fun-doc/port_pipeline.py`) —
  a document → port → prove workflow that classifies a documented function,
  mints emulation vectors, writes a C draft, and runs it against an isolated
  conformance harness. Surfaced in the dashboard's Conformance tab. Internal
  curation subsystem; not exposed as MCP tools. (#381, #363)
- **CI builds and attaches a wheel.** Release / pre-release workflows build the
  bridge wheel with `uv build` and publish `ghidra_mcp_bridge-X.Y.Z-py3-none-any.whl`
  as the GitHub Release asset instead of the raw bridge script. Test/lint jobs run
  through uv.
- **Run the bridge with** `uv run bridge-mcp-ghidra` or `python -m bridge_mcp_ghidra`
  (the old `python bridge_mcp_ghidra.py` invocation is gone).

---

## v5.15.0 - 2026-07-02 (minor: headless GZF/GAR round-trip + debugger write primitives)

Minor release adding headless program/project archive endpoints (with two
rounds of path-safety hardening), Docker Jython support for Ghidra 12.1, and
live-process memory/register write primitives to the standalone debugger.

### Added

- **Headless GZF program and GAR project round-trip endpoints.** `POST
  /export_program` and `POST /import_program` pack/unpack a single Ghidra Zip
  File (`.gzf`) without a full project tarball, for both in-memory and
  project-based programs. `POST /archive_project` and `POST /restore_project`
  do the same for a whole Ghidra project as a `.gar` archive. All four accept
  overwrite protection and work from headless scripts and CI without a GUI.
- **`saveAllOpenPrograms` reports the total open program count** and surfaces
  a specific error when a program isn't attached to a writable project (a
  transient `DomainFileProxy`), instead of a generic save failure.
- **The `ANALYZED` flag is persisted after `/run_analysis`** via
  `GhidraProgramUtilities.markProgramAnalyzed(program)` inside the write
  transaction, so a re-opened program isn't silently re-prompted for analysis
  in the GUI.
- **Docker: the Jython extension is auto-unpacked for Ghidra 12.1+** during
  image build, restoring Jython script support in the containerized runtime.
- **Debugger: `write_memory` and `write_registers` primitives.** New
  `POST /debugger/write_memory` and `POST /debugger/write_registers` on the
  standalone debugger server let a caller drive controlled execution of a
  code fragment (set EIP + input registers/stack, then step) — enabling
  emulation-style capture of inlined arithmetic that has no standalone
  function to emulate statically (e.g. D2's to-hit / damage macros). Both
  require the target stopped; Ghidra-address translation reuses the existing
  mapper. Not yet exposed as MCP tools — callable directly against the
  debugger server's HTTP API.

### Fixed

- **Headless GZF/GAR endpoints reject path traversal.** Caller-supplied
  names (`output_name` on `/export_program` + `/archive_project`,
  `project_name` on `/restore_project`) are validated to be plain filenames
  (no `/`, `\`, or `..`), and the resolved output path is canonicalised and
  confirmed to stay inside its target directory via `HeadlessPaths`, the
  single validation choke point (covered offline by `HeadlessPathsTest`).
- **`/import_program` validates the caller-supplied `target_name`** before
  the project tree is touched, and the import-folder resolver rejects
  `.`/`..` path segments.
- **`/export_program` refuses to guess on an ambiguous bare name**, failing
  loud with a listed match count instead of silently packing the first hit
  from a folder walk, and resolves the live program to pack by exact (then
  case-insensitive) name instead of fuzzy substring match.
- **`/restore_project` verifies the project actually materialised on disk**
  after `RestoreTask` returns, instead of trusting headless GUI auto-open to
  have succeeded silently.
- **`/import_program` overwrite is no longer destructive on failure.** The
  existing `DomainFile` is renamed aside to a `.bak-<ts>` backup and only
  deleted after the new file is created; a failed import restores the
  original. Overwriting a program currently loaded in memory is rejected up
  front with a structured error.
- **File-loaded programs are materialised into the project** so
  `/save_all_programs` and `/export_program` work on them — `loadProgramFromFile`
  now passes the active project to `AutoImporter` and saves the result,
  turning a transient `DomainFileProxy` into a real `DomainFile`. Reloading
  the same name reopens the existing file instead of throwing
  `DuplicateNameException`.
- **`tests/endpoints.json` `total_endpoints` reconciled to 255**, matching
  the endpoint array length and the offline scanner/parity suite
  (`EndpointsJsonParityTest`), which had drifted stale after merging catalog
  changes from multiple branches.

---

## v5.14.2 - 2026-06-27 (patch: TCP fallback + PIC/GOT fixes)

Patch release fixing Windows UDS/TCP fallback regression and decompiler output accuracy for PIC binaries.

### Added

- **Parameter aliases for API naming consistency** (Issue #210): endpoints now accept alternative
  parameter names alongside their canonical names, enabling a standardized API while maintaining
  backward compatibility. Example: `/rename_data` accepts both `new_name` (canonical) and `newName`
  (legacy camelCase), with only `new_name` advertised in `/mcp/schema` to guide new callers toward
  consistent naming. Canonical names: `function_address` for function operations, `address` for
  data operations, `new_name` / `old_name` for rename operations (snake_case). Legacy names like
  `newName`, `oldName`, `function_address` (in data contexts) are recognized at runtime but not
  in schema, with optional deprecation logging per alias hit (configurable). Non-breaking change:
  all existing API calls continue to work unchanged.
  
  **Comprehensive Audit & Standardization Complete (v5.14.1)**:
  - Audited all 251 endpoints across 14 service classes (~20K lines)
  - 99%+ parameter naming compliance achieved (most services already compliant)
  - FunctionService standardized: `/rename_variable`, `/set_local_variable_type`,
    `/set_parameter_type`, `/set_function_this_type`, `/mark_no_return`
  - All remaining services verified 100% compliant with snake_case standard
  - Parameter resolution: canonical name first, then aliases in order, full backward compatibility
  - Zero breaking changes: legacy camelCase parameters continue to work at runtime
  - Verification: 259/260 offline tests passing, 397/400 Python unit tests passing

- **Strict program routing in the bridge** (`GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS`): set the env
  var to `1` and the bridge refuses any program-scoped call that omits a program selector,
  returning a clear error instead of letting the call ride the server's shared "current
  program" (the one `switch_program` and the active GUI tab move). Catches a forgotten selector
  as a loud failure on the first bad call instead of a silent write to the wrong binary. Covers
  every selector that picks an open program: plain `program=` plus the cross-program tools'
  `source_program`/`target_program` and `program_a`/`program_b` (which the server otherwise
  resolves to the current program when left empty). Useful when several programs are open at
  once, especially when more than one client shares a server. Off by default: with the variable
  unset the bridge sends calls unchanged. Tools with no program selector (`open_program` and
  `close_program` take `path`/`name`) are unaffected.

### Fixed

- **TCP fallback for projectless Windows UDS discovery** (#344): the headless server's UDS socket
  discovery on Windows was attempting a fallback to TCP only after the entire UDS socket dir scan
  had exhausted the system temp path and project paths, leaving many users with live instances
  unreachable until the UDS dir expanded. Discovery now checks UDS *and* TCP in parallel on first
  attempt, listing both protocol results and letting the caller choose, so a UDP-only Ghidra
  instance is immediately visible alongside any UDS instances. Fixes discovery hangs on clean
  Windows systems where UDS dirs are sparse.
- **PIC/GOT-indirected named globals rendered as `DAT_`** (#319): `decompile_function` and every
  other decompiler-backed operation constructed a bare `new DecompInterface()` and never applied
  `DecompileOptions`. A fresh `DecompileOptions` leaves *"Respect Read-Only Flags"* OFF (the C++
  decompiler-core default), so a read-only GOT/relocation slot stayed an opaque `DAT_<addr>`
  constant instead of being folded to the named global it points at (e.g. `param_1 * 9.0 *
  DAT_001e9ebc` rather than `... * ModSlashThickness`). This silently misled ports on PIC binaries
  (observed on an ARM32 target). All 11 decompiler construction sites in `FunctionService` and
  `DataTypeService` now route through a shared `ServiceUtils.createConfiguredDecompiler(program)`
  factory that applies `DecompileOptions.grabFromProgram(program)` before `openProgram`, exactly
  matching the Ghidra GUI / analysis decompiler. `force_decompile`, which was previously
  byte-identical to the broken output (a cache refresh with the same bare options), now also
  resolves the named global. 251 tools.
- **fun-doc selector blacklist flags now persist through SQL** (H22):
  `recovery_pass_done`, `decompile_timeout`, and `not_a_function` were set on
  the in-memory func dict but dropped by `_state_func_to_row`, so the selector
  re-picked pathological functions forever (forced-recovery giants, 60s
  decompile timeouts, data-not-code addresses). Migration `0004_selector_flags`
  adds the columns with backfill from `decompile_timeout_at` / `last_result`.
- **fun-doc `refresh_candidate_scores` writes to the SQL backend** (H23): the
  save block called `_atomic_write_state` which targets the legacy `state.json`
  the runtime no longer reads, so dashboard "Refresh Top N" and adaptive-refresh
  computed fresh scores into a dead file. Now routes through
  `_update_function_via_repo`, and clears blacklist flags with explicit
  `False`/`None` so the cleared values reach the columns.
- **fun-doc globals worker uses the subprocess watchdog** (H24):
  `process_global` called `_invoke_provider_direct` (no subprocess isolation,
  no deadline+terminate guard), so a single hung provider call stalled the
  continuous-mode globals worker indefinitely. Now routes through
  `invoke_claude` → `_invoke_provider_with_watchdog`, matching the function
  worker. Also brings the globals-worker `last_heartbeat_at` writes under
  `self._lock`.
- **fun-doc worker watchdog no longer self-heartbeats** (H25): `_watchdog_loop`
  wrote `last_heartbeat_at = now` on every tick, so `stale_sec` was always
  ≈`HEARTBEAT_INTERVAL_SEC` and the stall-kill path was unreachable for any
  worker that was ever healthy — the same failure mode as the 2026-04-24
  four-deadlocked-workers incident the watchdog was added for. The heartbeat
  write now lives in the worker loop (and the quota-pause wait loop); the
  watchdog only observes.
- **`migrate_state_to_sql.py` is idempotent for the `runs` table** (H26): the
  runs loader issued plain INSERTs into a table with only an autoincrement PK,
  so re-running the migration doubled every row. Now refuses with exit code 2
  unless `--truncate-runs` is passed, which wipes-then-reloads.
- **`test_worker_watchdog.py` fixture isolates from the real backend**: the
  `fast_watchdog_env` fixture reloaded `web` without isolating the storage
  repo, so module import resolved the live SQL backend and crashed on
  environmental data before any test ran.

---

## v5.13.1 - 2026-06-08 (patch: launch-noise fix + class-member listing)

Patch release.

### Fixed

- **Module.manifest launch error** (#265): the shipped `Module.manifest` used
  `GHIDRA_MODULE_NAME=` / `GHIDRA_MODULE_DESC=` lines, which aren't valid Ghidra
  module-manifest syntax, so Ghidra logged `Module manifest file error on line 2 of file:
  .../Extensions/GhidraMCP/Module.manifest` on every launch. Emptied it to match Ghidra's
  Skeleton extension template (the name/description/version already come from
  `extension.properties`).

### Added

- **`/list_class_members`** (#275): list the member functions of a C++ class. A function
  counts as a member if it lives in the class's namespace (e.g. after `set_function_this_type`
  re-parents it) or its implicit `this` parameter types as `<class> *`; each result reports how
  it matched (`namespace` / `this_type` / `both`). Replaces the manual "search `__thiscall`
  functions, then read each signature" workflow. 249 tools.

---

## v5.13.0 - 2026-06-08 (audit hardening: correctness, resilience, test coverage)

Minor release packaging a large project-audit hardening pass — service-layer threading and
transaction correctness, clearer address/variable error handling, a bounded on-demand program
cache that ends the long-run Ghidra out-of-memory stalls, graceful offline/provider handling in
the fun-doc dashboard, CI gates, and ~77 new offline tests. ~248 tools.

### Fixed

- **Service-layer threading/transactions** (#276): `DataTypeService` and `AnalysisService`
  mutations now route through the injected `ThreadingStrategy` (EDT marshaling in GUI mode, the
  global write lock in headless) instead of hand-rolled `invokeAndWait` + `startTransaction`. Fixes
  off-EDT GUI writes (`create_enum`, `apply_data_type`, `run_analysis`) and the headless
  write-lock bypass.
- **`recreate_struct` no longer loses data on partial failure** (#276): it captures a restorable
  copy of the original type before the destructive delete and re-adds it if the re-create fails.
- **Address parsing** (#278): a multi-address string (`addr1;addr2;...`) in a single `address`
  field now fails fast with a clear hint pointing at the comment-list arrays, instead of the old
  misleading "try `<space>:<hex>`" suggestion that produced a contradictory "Unknown address
  space" loop. A bad offset under a valid space now reports the offset, not the space.
- **`set_local_variable_type`** (#279): when a decompiler default name (`uVarN`/`puVarN`) is
  missing and none remain, the error explains the variables were renamed / are register-resident
  and points to `set_variables`, instead of repeating an unrecoverable failure.
- **fun-doc resilience**: workers back off and poll for recovery on `ghidra_offline` instead of
  spinning the queue and parking functions (#284); the on-demand program cache is now LRU-bounded
  (`GHIDRA_MCP_MAX_CACHED_PROGRAMS`, default 8) so long multi-binary runs no longer exhaust
  Ghidra's memory and drop it offline for hours (#286).
- **Security hardening** (#276): GUI `/import_file` now enforces `GHIDRA_MCP_FILE_ROOT`;
  non-idempotent bridge POSTs are no longer blindly retried (double-apply safety); `provider_pause`
  writes use an interprocess lock + Windows `PermissionError` retry; the dashboard's SocketIO CORS
  is scoped to the localhost origin instead of `*`.
- **Catalog accuracy** (#280): removed 4 stale `tests/endpoints.json` entries (old names of
  renamed tools) and corrected the advertised tool count (252 → 248).

### Changed

- **fun-doc provider timeout** default lowered 900s → 300s (#286); a hung/slow provider call now
  frees a worker in 5 min instead of 15–25 (complex/massive functions still get +300/+600).
- **fun-doc `ghidra_http.jsonl`** logs errors/timeouts only by default (#285), with
  `FUN_DOC_HTTP_LOG_VERBOSE=1` to record every call — cutting the ~1 GB success-event bulk.
- **pytest coverage** now measures the real Python (`bridge_mcp_ghidra` / `tools` / `debugger`)
  instead of the Java-only `src/` tree.

### Added

- **~77 offline tests**: validation + graceful-degradation suites for every previously-untested
  service (#281, #282), address-parser regressions, the variable-type recovery hint, the
  program-cache eviction logic, and a behavioral `set_function_this_type` integration test.
- **CI**: a `python-offline-regression` job runs the fun-doc offline tier on PRs; the
  release/pre-release paths are gated on offline tests before building; `ServiceUtilsAddressTest`
  moved into the offline tier; a reverse catalog-parity check catches orphaned `endpoints.json`
  entries.
- **Docs/tooling**: a Ghidra 12.1 deprecation backlog, a structural/tech-debt backlog, and a
  server health-check script.

The following entries were already on `main` since 5.12.0 and ship in this release:

### Security

- **`/load_program` now enforces the `GHIDRA_MCP_FILE_ROOT` allow-list.**
  The endpoint accepts an absolute filesystem path; when
  `GHIDRA_MCP_FILE_ROOT` is configured the path is canonicalized through
  `SecurityConfig.resolveWithinFileRoot(...)` (resolving symlinks and
  `..`) and rejected with `Access denied` when it escapes the root,
  before any disk access. The rejection message is generic (the
  configured root is logged server-side, not echoed to the caller, to
  avoid disclosing the filesystem layout). Previously the allow-list
  helper existed but was never wired to this endpoint, so an operator
  who set the root expecting path-traversal protection could still
  have the agent read any file on disk. With no root configured the
  behavior is unchanged.

- **Headless GZF/GAR endpoints reject path traversal.** Caller-supplied
  names (`output_name` on `/export_program` + `/archive_project`,
  `project_name` on `/restore_project`) are validated to be plain
  filenames — no `/`, `\`, or `..` — and the resolved output path is
  canonicalised and confirmed to stay inside its target directory. The
  default `.gzf` / `.gar` name is derived from the program/project
  basename so a project path like `/Vanilla/1.13d/D2Common.dll` can no
  longer leak separators into the written filename. `..` is rejected
  segment-by-segment (catching leading, middle, and trailing `..`
  segments such as `a/..`, not only the `../` prefix), and the
  containment check compares canonical paths element-wise via
  `java.nio.file.Path.startsWith` instead of a string prefix (so a
  sibling like `exports-evil` is no longer accepted under `exports`).
  New helper `HeadlessPaths` is the single validation choke point;
  covered offline by `HeadlessPathsTest`.

- **`/import_program` validates the caller-supplied `target_name`.** The
  optional program name is now checked as a plain filename (rejecting
  `/`, `\`, and `..` segments) before the project tree is touched, and
  the import-folder resolver rejects `.`/`..` path segments, closing a
  traversal vector that could place or overwrite a program outside the
  intended folder. Covered offline by `GzfExportImportTest`.

<!-- markdownlint-disable-next-line MD024 --><!-- repeats on purpose: carried over from 5.12.0, see lead-in above -->
### Added

- **`/load_program` accepts optional `language` and `compiler_spec`.**
  Raw firmware blobs with no recognizable header (e.g. ARM Cortex-M
  `.mem` dumps) can now be imported as raw binary with an explicit
  processor by passing `language` (e.g. `ARM:LE:32:Cortex`) and
  optionally `compiler_spec`; when `language` is omitted the loader
  auto-detects the format as before. Both values are trimmed before
  the `LanguageID` / `CompilerSpecID` lookup so doc-copied inputs like
  `" ARM:LE:32:Cortex "` resolve instead of failing the lookup. The
  success response now also echoes the resolved `language`.

<!-- markdownlint-disable-next-line MD024 --><!-- repeats on purpose: carried over from 5.12.0, see lead-in above -->
### Fixed

- **Headless: `/export_program` refuses to guess on an ambiguous bare
  name.** When a program name is given without a folder and the same
  filename exists in several project folders, the resolver now fails
  with an explicit "ambiguous" error listing how many matches were found
  and asking for a full project path, instead of silently packing the
  first match found by the folder walk. An exact / leading-slash path
  still resolves directly.

- **Headless: `/restore_project` verifies the project materialised on
  disk.** `HeadlessArchiveBridge.restore` no longer relies on Ghidra's
  headless GUI auto-open step being swallowed; after `RestoreTask`
  returns it asserts the project marker / directory exists and fails
  loud with an `IOException` otherwise, so a corrupt or partially
  extracted archive is reported instead of returning a false success.
  Offline validation branches covered by `GarArchiveRestoreTest`.

- **`tests/endpoints.json` total reconciled to 252.** Merging the
  upstream removal of 4 stale catalog entries with the 4 new headless
  GZF/GAR endpoints left `total_endpoints` at the pre-merge `256` while
  the array held 252, breaking `EndpointsJsonParityTest`. The field and
  the tool-count references in the docs are back in sync at 252.

- **Headless: `/export_program` resolves the live program by an exact
  name.** GZF export now looks the open program up by an exact (then
  case-insensitive) match instead of the fuzzy substring lookup, so a
  request for `Common.dll` can no longer pack a different open program
  such as `D2Common.dll`. Program idempotency on re-open is scoped to
  the project root rather than a recursive name search, avoiding
  reopening a same-named file from an unintended folder. Covered offline
  by `GzfExportImportTest`.

- **Headless: file-loaded programs are materialised into the project so
  `/save_all_programs` and `/export_program` work.** `loadProgramFromFile`
  and `loadProgramFromFileWithLanguage` now pass the active project to
  `AutoImporter` and call `save(monitor)` on the result, turning the
  transient `DomainFileProxy` into a real `DomainFile`. A same-named
  re-load reopens the existing file (idempotent) instead of throwing
  `DuplicateNameException`. With no project open the loader degrades to
  the previous in-memory behaviour.

- **Headless: the ANALYZED flag is persisted after `/run_analysis`.**
  `GhidraProgramUtilities.markProgramAnalyzed(program)` is invoked inside
  the write transaction so a re-opened program is not re-analyzed from
  scratch.

- **`/import_program` overwrite is no longer destructive on failure.**
  With `overwrite=true` the existing `DomainFile` is renamed aside to a
  `.bak-<ts>` backup and only deleted after the new file is created.
  If the import fails (corrupt `.gzf`, I/O error) the original is renamed
  back, so a failed overwrite never loses the prior program. An explicit
  pre-check rejects overwriting a program that is currently loaded in
  memory with a structured error before the project tree is touched,
  instead of relying on a `FileInUseException` mid-rename.

- **Headless: `/run_ghidra_script` and `/run_script_inline` crashed
  with `NullPointerException`** at
  `JavaScriptProvider.getScriptInstance()` because
  `GhidraScriptUtil.bundleHost` is never initialized outside the GUI
  (in GUI mode `GhidraScriptMgrPlugin` does it). The headless server
  now calls `GhidraScriptUtil.acquireBundleHostReference()` at startup
  and `releaseBundleHostReference()` at shutdown when
  `GHIDRA_MCP_ALLOW_SCRIPTS` is enabled (via
  `SecurityConfig.areScriptsAllowed()`), then ensures the user script
  directory is registered as an enabled `GhidraSourceBundle` so
  `JavaScriptProvider.loadClass()` can resolve compiled scripts.
  Gated on the existing opt-in flag to keep the ~hundreds-of-ms Felix
  OSGi startup cost off the default path.

- **Docker runtime image switched from `eclipse-temurin:21-jre` to
  `eclipse-temurin:21-jdk`.** Ghidra's `GhidraScript` OSGi loader
  invokes `javax.tools.ToolProvider.getSystemJavaCompiler()` to
  compile `.java` scripts on the fly; that returns `null` on a JRE,
  surfacing as `AssertException: Can't find java compiler` for any
  Java script run inside the container.

- **`ProgramScriptService` now surfaces OSGi build/activate output**
  when script execution fails. The `StringWriter` capturing
  `JavaScriptProvider.activateAll()` output is appended to the error
  response under `--- BUILD/ACTIVATE OUTPUT ---`, so Felix compile
  errors are visible to the caller instead of being silently dropped.
  The capturing `PrintWriter` is flushed before the buffer is read so
  the surfaced text is complete, and the output is bounded to its last
  16 KB (with a truncation notice) so a verbose compiler failure can't
  blow up the response payload.

- **Headless script init no longer registers a placeholder bundle when
  the user script directory can't be created.** `acquireBundleHostReference()`
  registers `GhidraScriptUtil.USER_SCRIPTS_DIR` itself, so a local temp-dir
  fallback wouldn't change the path it registers and the missing canonical
  directory would still become a `GhidraPlaceholderBundle`. The server now
  ensures the canonical user script directory is a real, writable directory
  (creating it if needed) and short-circuits BundleHost acquisition entirely
  when it isn't (script execution stays disabled, the server keeps running)
  instead of acquiring on a missing path and crashing later with
  `ClassCastException: GhidraPlaceholderBundle cannot be cast to
  GhidraSourceBundle`.

---

## v5.12.0 - 2026-05-23 (community-driven tools: /get_current_selection + GUI /open_project)

Minor release. Two new endpoints filed/scoped by community feedback
(@I-Knight-I on #153, plus an internal "open project without launching
a CodeBrowser" workflow request), plus a quiet headless parity fix
that surfaced while writing the parity test. 245 tools.

### Added

- **`/get_current_selection`** (GUI-only). Closes the "where am I?"
  tool family alongside `/get_current_address` and
  `/get_current_function`. Returns the CodeBrowser listing's current
  selection as `{program, is_empty, ranges, min_address, max_address,
  num_addresses}`. Reads from `CodeViewerService.getCurrentSelection()`
  — the canonical Ghidra API for the listing's highlight state. Like
  its siblings, returns "Code viewer service not available" when no
  CodeBrowser is up, so AI clients see one consistent error shape for
  the whole family. Filed by @I-Knight-I on issue #153.
- **GUI plugin `/open_project`** with optional `headless=true` (default
  true) and optional `program` body params. The headless server has
  had `/open_project` since v4.x; the GUI plugin previously had no
  programmatic way to point Ghidra at a different project. The new
  route closes (saves) the active project, opens the requested one
  via `ProjectManager.openProject(locator, ...)`, calls
  `AppInfo.setActiveProject`, and — only when `headless=false` and
  `program` is set — auto-launches a CodeBrowser for that DomainFile.
  Same project already active is a no-op success (`already_open: true`)
  so accidental re-opens don't blow away CodeBrowser state. All
  FrontEnd mutations run on the EDT via `SwingUtilities.invokeAndWait`.

### Fixed

- **Headless server now registers `/server/admin/terminate_all_checkouts`**
  for GUI parity. The GUI plugin has registered this route since v5.6
  but the headless server didn't, causing
  `test_manual_gui_headless_shared_endpoints_do_not_drift` to fail on
  CI when /get_current_selection was added (the parity test enumerates
  all `server.createContext` and `safeContext` registrations). Also
  accepts `checkout_id` as an alias for `checkoutId` on
  `/server/admin/terminate_checkout` to match the cataloged param name.

### Tests

- **OpenProjectGuiEndpointTest** (4 source-level invariants) — route
  registration, helper signature, EDT marshaling, `AppInfo.setActiveProject`
  call, and the catalog `params` drift guard.
- **GetCurrentSelectionEndpointTest** (3 source-level invariants) —
  route registration, helper uses `CodeViewerService.getCurrentSelection()`,
  catalog entry exists with empty `params: []`.

### Notes

`/open_project` is shared between the GUI and headless servers. The
catalog entry now lists `path`, `headless`, and `program`; the
headless server's `@McpTool` annotation still consumes only `path`
(headless mode has no CodeBrowser to launch), and
`EndpointsJsonParityTest` tolerates extra catalog params over what's
scanned. The shared path appears in neither `gui_only_expected` nor
`headless_only_expected` because the annotation also lives in the
`headless/` package and the parity check subtracts the annotated set.

---

## v5.11.4 - 2026-05-22 (automatic ghidratrace install for debugger launcher)

Targeted patch release. One real change: the deploy flow now keeps
the launcher Python's `ghidratrace` wheel aligned with the installed
Ghidra version, so the `VersionMismatchError: Front-end 12.1,
back-end 12.0` that surfaced three times in this release cycle
cannot recur on the next Ghidra version bump. 244 tools, no
functional API changes.

### Fixed

- **Auto-install matching `ghidratrace` into the launcher Python.**
  When Ghidra upgrades major/minor (e.g., 12.0.4 → 12.1), the
  `ghidratrace` wheel bundled at
  `<ghidra>/Ghidra/Debug/Debugger-rmi-trace/pypkg/dist/` bumps with
  it. The TraceRmi launcher imports `ghidratrace` from whichever
  Python `GHIDRA_DEBUGGER_PYTHON` (in `.env`) points at — and any
  stale `ghidratrace` pip-installed in that Python from the previous
  Ghidra version silently shadows the bundled source via
  `sys.path.append()`'s end-of-path insertion. New helper
  `install_ghidratrace_for_debugger()` resolves that exact Python
  (env var → dotenv → `shutil.which("python")`), upgrades protobuf
  to `>=6.31.0` (the `ghidratrace.setuputils` floor), then
  `pip install --force-reinstall`s the bundled wheel. Wired into
  `install_ghidra_dependencies` so `tools.setup ensure-prereqs` and
  `install-ghidra-deps` cover it on every run. Best-effort: a pip
  failure here does NOT block the main JAR-install dependency
  setup (most users don't run the live debugger).
- **CI tests-on-Linux unblock for debugger-live unit tests.** The
  monkeypatched-Windows tests hit the function's `finally:` clause,
  which called `_terminate_processes_by_name` → `subprocess.run
  (["taskkill", ...])` → `FileNotFoundError` on the Linux runner.
  The error escaped the test and pytest crashed during
  failure-report formatting with `cannot instantiate WindowsPath
  on your system`. Stub the terminator in the two affected tests
  so the body's outcome surfaces cleanly.

### Added

- **5 new unit tests for `install_ghidratrace_for_debugger`**:
  env-var precedence, dotenv fallback, no-op when no wheel is
  bundled (older Ghidra installs without the wheel layout),
  dry-run does not invoke pip, and live invocation passes
  `--force-reinstall` + the bundled wheel path.

### Notes

This is the third occurrence of the
`VersionMismatchError: Front-end 12.1, back-end 12.0` symptom in
this release cycle. The first two were patched out-of-band by
manually installing `ghidratrace` into a Python — but both manual
fixes hit the wrong interpreter (`C:\Python313` and the project
venv) because `GHIDRA_DEBUGGER_PYTHON` actually pointed at a
third Python (Microsoft Store 3.12) where a stale 12.0 wheel was
still pip-installed. The new helper resolves the launcher Python
via the same precedence the live test uses, so the install can
never miss again.

---

## v5.11.3 - 2026-05-22 (deploy + audit hardening, contributor recognition)

Patch release closing four small papercuts: a recurring deploy bug
re-observed in the v5.11.2 cut, a release-test environmental flake,
a year-running audit false positive, and a long-overdue contributor
credit. 244 tools, no functional API changes.

### Fixed

- **#217 — deploy no longer over-patches sibling Ghidra user dirs.**
  `patch_ghidra_user_configs` globbed `*/FrontEndTool.xml` and
  `*/tools/*.tcd` under the entire user-config base, stamping the
  new plugin's INCLUDE into every Ghidra version's user dir
  (12.0.4, 11.4.2, …) even when targeting 12.1. Observed twice in
  this release cycle's deploy logs. Function now takes an explicit
  `target_user_dir`; `deploy_to_ghidra` passes the result of
  `resolve_ghidra_user_dir(ghidra_path)`. The no-arg form is kept
  for back-compat with direct callers + existing tests.
- **Release-tier deploy: debugger-live test now skips on missing
  prerequisites** instead of failing the whole `--test release`
  gate. New `DebuggerLiveTestSkipped` sentinel exception covers
  non-Windows hosts, absent `BenchmarkDebug.exe`, and known-
  environmental launch errors (no WDK, ghidratrace version
  mismatch, dbgeng backend missing — all observed in this
  session's deploys on dev machines).
- **Audit watcher: `bridge_counter_stall` false-positive fixed.**
  The rule polls `/api/_diag_bridge` for tool_call / tool_result /
  model_text counters, but the endpoint didn't exist — the fetcher
  caught the 404, returned `{}`, and every counter read as 0
  indefinitely. Result: 24 identical fires between 2026-04-25 and
  2026-05-21, exactly one per signature per day at the 30-min stall
  threshold the rule was configured for. Dashboard now exposes the
  endpoint with real counters wired off the bus; stale registry +
  queue archived during the cut so phase-3 work starts clean.

### Added

- **README — `@huehuehuehueing` recognized in Core Contributors** for
  address-space prefix support (PR #84, closes #65 — added the
  `<space>:<hex>` syntax to address parsing across every endpoint)
  and the optional `program` parameter + required-param schema
  fixes (PR #92). The `mem:1000` / `code:ff00` syntax mentioned in
  half the endpoint docstrings is their work.
- **9 new offline tests**: 4 pin the #217 target-only patching
  contract, 5 cover the debugger-live skip classification.
- **4 new performance tests** for the `/api/_diag_bridge` endpoint:
  endpoint exists + correct payload shape, counters increment on
  matching bus events, unrelated events don't bump the counters,
  monotonic-increment guarantee.

### Changed

- **README Discussions badge** swapped from
  `shields.io/github/discussions/...` (rendering "unable to select
  next GitHub token from pool" due to a shields.io rate-limit
  issue) to a static "discussions → join" badge. Same destination
  link; just doesn't depend on shields.io's discussions endpoint
  staying up.

---

## v5.11.2 - 2026-05-22 (customizable convention enforcement)

Feature release introducing per-project customization of the v5.0
convention-enforcement layer. The enforcement that used to be
"hardcoded constants in `NamingConventions.java`" is now driven by a
`ConventionConfig` object loaded from
`<ghidra-project>/.ghidra-mcp/conventions.json`. Defaults reproduce
exactly the pre-v5.11.2 hardcoded behavior, so projects with no config
file see zero behavior change.

### Added

- **`.ghidra-mcp/conventions.json` per-project config** — five sections
  (`strict_mode`, `function_naming`, `hungarian`, `global_naming`,
  `plate_comments`) covering every previously-hardcoded knob: verb
  whitelist add/remove, verb tier overrides (1/2/3), weak-noun
  add/remove, function-name min length, struct-field auto-Hungarian
  toggle, `g_` prefix requirement toggle, descriptor min length, plate-
  comment validation toggle, required-section list, first-line word
  count. See [`docs/prompts/CUSTOMIZING_CONVENTIONS.md`](docs/prompts/CUSTOMIZING_CONVENTIONS.md)
  for the full schema + a worked non-Hungarian C++ example.
- **Per-call `strict_mode` parameter** on the five enforcement
  endpoints (`rename_function_by_address`, `apply_data_type`,
  `set_global`, `rename_or_label`, `rename_global_variable`). Values:
  `enforce` / `warn` / `off`. Default null = "use the project/global
  setting" so existing callers don't change behavior. Plumbed via a
  thread-local override on `NamingPolicy` and the
  `scopedRequestMode(...)` AutoCloseable helper so the override clears
  even if the body throws.
- **Plate-comment validation gate** — `checkGlobalPlateComment()`
  previously always-rejected; now consults the active
  `plate_comments.validate` flag. This closes the longstanding gap
  flagged in the v5.6.0 design (the strict-mode toggle was wired
  everywhere else but bypassed plate-comment).
- **Project doc**: [`CUSTOMIZING_CONVENTIONS.md`](docs/prompts/CUSTOMIZING_CONVENTIONS.md)
  with schema reference, three-layer precedence table, and a worked
  example for non-Hungarian C++ projects.

### Changed

- `NamingPolicy` now holds a full `ConventionConfig` rather than a
  bare boolean. The existing
  `setStrictNamingEnforcement(boolean, source)` setter still works —
  it flips just the mode bit and preserves all other config sections.
- `NamingConventions.getVerbTier()`, `isWeakNoun()`,
  `countSpecifierTokens()`, `validateFunctionName()`,
  `validatePlateCommentStructure()`, `checkGlobalPlateComment()`, and
  `checkGlobalNameQuality()` now consult the active config. With no
  config file present, all behavior is unchanged.
- The five enforcement endpoints' MCP signatures grow one optional
  `strict_mode` body parameter (`tests/endpoints.json` regenerated).

### Backward compatibility

Every change is additive. No config file = identical behavior to
v5.11.1. The legacy `Strict Naming Enforcement` Ghidra Tool Option
still works and still wins over the config file's `strict_mode` field,
so the GUI-toggle workflow keeps working.

### Also included

- **fun-doc workers now surface `no_eligible_candidates` on exit** —
  previously a worker that spawned on a binary with nothing left to do
  (everything at-or-above `good_enough_score`, library-code-skipped,
  retry-budget-exhausted) silently exited with status "finished" and 0
  progress, indistinguishable from a real failure. The dashboard now
  renders "finished — no eligible candidates" with 5 regression tests
  pinning the contract.

### Tests

27 new offline Java tests in `ConventionConfigTest` covering defaults,
JSON parsing of each section, file loading, weak-noun / verb-tier /
plate-comment / global-naming config consumption, and per-call
override lifecycle (thread-local scoping + cleanup-on-throw). 5 new
Python tests in `test_worker_exit_reason.py` for the worker exit
reason. `tests/endpoints.json` regenerated to capture the new params.

---

## v5.11.1 - 2026-05-21 (deploy hardening, coverage, attribution)

Patch release bundling the post-v5.11.0 deploy hardening and test
coverage backfill discovered while shipping Ghidra 12.1 support. 244
tools, no functional API changes.

### Fixed

- **Plugin: `endpoint_count` no longer drifts from `/mcp/schema`** —
  The version banner's `endpoint_count` field was a hardcoded constant
  (177) while the AnnotationScanner had grown to register 196. The
  plugin now sets `VersionInfo.setEndpointCount(scanner.getEndpoints()
  .size())` after registration so `/get_version` reflects ground truth.
  Verified by a new integration smoke test that pins schema == version
  banner count.
- **Deploy: warn when an old Ghidra install is still running** —
  Process detection was lumping install-path matching with enumeration;
  a Ghidra running from a *different* install path was silently
  invisible, then intercepted post-start smoke checks bound to MCP port
  8089. Split into `_enumerate_*` (every Ghidra) → `_find_matching_*` /
  `_find_mismatched_*` partitions; deploy now logs PIDs + command lines
  for mismatched Ghidras before continuing. (`d8cb60e`)
- **Tests: `test_set_global_rejects_bad_name` was broken on the day it
  landed** — used `DAT_1234` as the bad-name fixture, but per design
  auto-generated globals are intentionally exempt from
  `checkGlobalNameQuality` (renaming back to a Ghidra default is the
  documented "revert" affordance). Replaced with a plain non-`g_`-
  prefixed identifier so the test actually exercises the
  `missing_g_prefix` path it describes.

### Added

- **16 new unit + integration tests** covering deploy-setup paths that
  had no coverage before: open-form `<PACKAGE NAME="Utility">`
  patching, `patch_frontend_tool_config` idempotency,
  `mark_extension_known_in_tool_config` (4 cases),
  `patch_ghidra_user_configs` (5 cases including dry-run, missing base,
  stale tcd cleanup, idempotency), and the DEV+PUBLIC user-config dir
  coexistence scenario behind the v5.10→v5.11 deploy snag (#217).
- **Integration smoke tests for MCP readiness**: plugin version matches
  `pom.xml` (catches stale-jar deploys), `/mcp/schema` meets the v5.x
  150-tool floor, `endpoint_count` agreement, and `ghidra_version`
  well-formedness.
- **Synthetic `_OLD_PUBLIC` / `_NEW_PUBLIC` markers** in process-
  detection tests so an auto-linter cannot silently rewrite "old
  version" to "new version" and erase the test invariant.

### Licensing

- **`LICENSE` copyright line filled in** with both upstream (LaurieWired)
  and current-project (Ben Ethington + contributors) attribution.
  Previously the Apache 2.0 placeholder `Copyright [yyyy] [name of
  copyright owner]` had been left as-is — inherited from upstream.
- **New `NOTICE` file** documenting the upstream origin (LaurieWired/
  GhidraMCP, August 2025) and the Apache-2.0 attribution.
- **README acknowledgment** of the upstream project alongside existing
  contributor credits.

These are housekeeping items to make the repo's attribution
self-contained, independent of the GitHub fork pointer, before the
fork is converted to a standalone repository.

---

## v5.11.0 - 2026-05-21 (Ghidra 12.1 + community fixes)

Minor release rolling up Ghidra 12.1 support (#211), bridge tool-
registration resilience (#212), the bridge auto-analysis crash fix
(#209), fun-doc's wrong-param bug (#207), the gemini-cli-sdk
reconciliation (#201), the headless server-binding diagnostics
(#119), and the dashboard name-source column (#204 follow-up).
244 tools.

**Ghidra 12.1 upgrade note** — this release retargets the project at
Ghidra 12.1. Users on 12.0.4 should upgrade their Ghidra install;
shared-server setups need Ghidra Server 12.1 (or 12.0.5+ where the
compatibility matrix permits). Jython is optional in 12.1; install
the Jython extension from File → Install Extensions if you run
`.py` Ghidra scripts.

### Fixed

- **#211 — Ghidra 12.1 compatibility** (@firefart). Updated the
  project Ghidra dependency version, CI/release/Docker download
  metadata, setup defaults, examples, and compatibility tests from
  Ghidra 12.0.4 to the latest official Ghidra 12.1 release. Added
  12.1-specific shared-server guidance, Jython-extension documentation,
  preflight messaging for configured shared servers, and a clearer
  `.py` script-provider error when Jython is not installed.

- **#212 — bridge tool registration aborted on one malformed schema
  entry** (@killerra, PR #214 by @synthol). Dynamic registration now
  skips only the failing tool, keeps loading later valid tools during
  both connect-time registration and lazy group loading, and writes a
  compact stderr diagnostic with the bad tool name and exception.

- **#207 — fun-doc called Ghidra endpoints with wrong parameter
  names** (@dalen). Audited every `ghidra_get`/`ghidra_post` call in
  `fun_doc.py` against the endpoint catalog. Three real bugs + one
  latent, all in fun-doc's internal helper paths (archive-apply,
  library-code stamp) that fail silently:
  - `/rename_function_by_address` was sent `address` (endpoint wants
    `function_address`) with the body params in the query string —
    every archive-hit rename silently no-op'd.
  - `/batch_set_comments` (archive-apply) used a dead
    `items=[{address,type,text}]` payload shape — plate write no-op'd.
  - `/batch_set_comments` (library-code stamp) sent `function_address`
    where the param is `address` — the generic plate never landed.
  - `/get_function_variables` address-fallback passed the address as
    `function_name` instead of using the `address` param.
  `fix-prototype.md` prompt example corrected
  (`set_function_prototype` → `function_address` + `prototype`). New
  `test_fundoc_endpoint_param_parity.py` AST-checks every fun-doc call
  against `endpoints.json` so param drift is a CI failure. The
  API-wide param inconsistency (`address` vs `function_address` etc.)
  is tracked separately in #210.

- **#209 — bridge auto-analysis crashed on un-analyzed programs**
  (@s-b-repo). `runAutoAnalysisAndPersistFlags` ran
  `AutoAnalysisManager.startAnalysis` with no open DB transaction, so
  `FunctionStartAnalyzer` threw `db.NoTransactionException` on any
  program not already fully analyzed. Wrapped the analysis sequence in
  `startTransaction`/`endTransaction`, matching the sibling
  `set_image_base` and `HeadlessProgramProvider.runAnalysis` paths.

- **#201 — Gemini worker SDK** (@dalen). The working SDK now ships
  from GitHub (`bethington/gemini-agent-sdk`) and is vendored into
  `fun-doc/vendored/gemini_agent_sdk/`, so the Gemini provider works
  with no install step. Renamed from `gemini-cli-sdk` (distribution
  *and* import package) to de-conflict with the unrelated PyPI
  `gemini-cli-sdk` — the import-name collision was the root cause of
  the original `ImportError`.

- **`/search_instructions` always echoes filter values** — Gson
  dropped null map values, so `mnemonic_filter`/`operand_filter` were
  silently absent from the response when the filter was empty. They
  are now always present as plain strings (empty = no filter).

### Added

- **#119 — structured diagnostics for `/load_program_from_project`**
  (@j4s0n, @t0xk). Failure responses now carry a `diagnostics` block
  (`project_server_bound`, `available_program_paths`, `suggestion`)
  and `/get_project_info` surfaces server-binding state, so the
  "checked out but can't open" failure mode is self-diagnosing.

- **Dashboard name-source column** (#204 follow-up) — the All
  Functions table shows each row's `name_source` and flags
  propagation rows the selector will skip.

---

## v5.10.0 - 2026-05-15 (operations + propagation provenance + community features)

Minor release rolling up a community feature (#172), two operational
hardening passes (log rotation, storage loud-fail), and the
propagation-provenance gate (#204) that closes the v5.9.x worker
token-leak on cross-version hash-propagated CRT/STL. Plus the
legacy-CLI archive and the AUR README link from the post-v5.9.1
hygiene sweep.

243 → 244 tools. Schema migration `0003_name_source.sql` applied
automatically on first dashboard start.

### Added

- **`/search_instructions`** — operand-pattern instruction search. Complement to
  `/search_byte_patterns` (byte-level): this matches after Ghidra has parsed
  instructions, so callers can search for `mov` + `[ecx+0xD0]` without knowing
  the encoding. Mnemonic match is case-insensitive exact; operand pattern is
  case-insensitive substring on the joined operand string. Optional
  `function=` scope restricts to a single function's body. Closes the gap
  raised in #172.
- **fun-doc — log rotation** (`fun-doc/log_rotation.py`) — single
  `write_jsonl_rotating()` helper that wraps the three operational JSONL logs
  (`ghidra_http.jsonl`, `runs.jsonl`, `events.jsonl`). Default 200 MB per file
  × 5 backups = ~1.2 GB hard cap per log series, tunable via
  `FUN_DOC_LOG_MAX_BYTES` / `FUN_DOC_LOG_BACKUPS` env vars. Pre-rotation the
  `ghidra_http.jsonl` log was unbounded and hit 1.03 GB in three weeks on the
  user's main workspace.
- **fun-doc — name-source provenance (#204)** — three new columns on
  `functions_workflow`:
  - `name_source` TEXT — `'scan'` (default) / `'manual'` / `'propagation'` /
    `'pdb'` / `'archive'`
  - `name_source_binary` TEXT — when source = propagation, the binary the name
    came from
  - `name_confidence` REAL — 0.0–1.0 archive/BSim-gate signal (nullable)

  The selector now skips functions where `name_source = 'propagation'` and
  `name_confidence < 0.5` (env-tunable via
  `FUN_DOC_PROPAGATION_CONFIDENCE_THRESHOLD`), unless pinned. Closes the
  v5.9.x failure mode where cross-version hash propagation gave plausible
  D2-style names (`DATATBLS_*`, `ROOM_*`, `CLIENT_*`, `NET_*`, `GAME_*`) to
  statically-linked CRT/STL/iostream code — ~10M input tokens burned on the
  top 7 such misidentifications in BH.dll's last 24h before the gate landed.
  Existing rows default to `name_source = 'scan'`; mark propagated names
  retroactively with `python -m scripts.backfill_name_source --program X
  --name-pattern '^(DATATBLS|ROOM|CLIENT|NET|GAME)_' --source-binary Y
  --apply`.

  Migration: `0003_name_source.sql` (Postgres) + `0003_name_source.sqlite.sql`
  (SQLite). Auto-applied by `db.migrate` runner on first dashboard start.

### Changed

- **fun-doc — storage backend open failures now loud-fail** (post-v5.9.1
  follow-up). The v5.9.1 import-time guard caught "sqlalchemy missing";
  this commit extends the guard so post-import failures (Postgres
  unreachable, bad URL, schema migration broken, SQLite path unwritable)
  also `sys.exit(1)` with an actionable diagnostic instead of silently
  falling back to legacy `state.json`. The test-fixture override path
  (`_storage_repo_failed = True`) is preserved so
  `test_state_atomicity.py`'s legacy-fallback regression coverage stays
  intact.
- **fun-doc — `_append_run_log` no longer serializes behind `_state_lock`.**
  The log-rotation rewire moved file-I/O ownership to per-path RLocks in
  `log_rotation.py`. Storage writes that previously queued behind a long
  run-log append now run independently.
- **CHANGELOG/tool counts** — endpoint count goes from 243 to 244 with
  `/search_instructions`. Docs (README, CLAUDE.md, AGENTS.md) get the
  bump at next release tag via `tools.setup bump-version`.

### Removed

- **`tools/scan_undocumented_functions.py`,
  `tools/scan_functions_mcp.py`, `tools/document_function.py`** —
  archived to `docs/archive/legacy-tools/` with a README mapping each
  to its `fun-doc/` replacement. They predated `fun-doc/` by ~7 months
  and were last touched on 2025-10-10; everything they did is now
  better-handled by the worker + dashboard. Files still work against
  the stable v5.9.1 HTTP API; they're unmaintained going forward.

---

## v5.9.1 - 2026-05-14 (community fixes + fun-doc reliability)

Patch release rolling up four community fixes (#200, #201, #202, #205)
plus three internal reliability fixes that landed during v5.9.0 worker
review. No new endpoints over v5.9.0; existing `/disassemble_bytes`
gains an instruction-text payload (back-compat preserved). 243 tools.

### Fixed

- **#200 / #202**: Disabling **Strict Naming Enforcement** now also
  preserves agent-provided struct field names. `create_struct`,
  `add_struct_field`, and `modify_struct_field` no longer auto-add
  Hungarian prefixes when the built-in naming convention is disabled.
  Community fix from @1ndahaus3. (PR #202)

- **fun-doc — silent state.json fallback when sqlalchemy is missing**:
  if `sqlalchemy` wasn't importable, `fun_doc.py` quietly fell back to
  legacy `state.json` and accumulated worker output that never reached
  `state.db`. Hit the same user twice on v5.9.0 release day after
  launching the dashboard from `C:\Python313\python.exe` (no
  sqlalchemy installed) instead of the project venv. New loud-fail
  guard at startup imports sqlalchemy early and `sys.exit(1)`s with
  the actual `sys.executable` path and the venv + pip-install fix
  commands. (PRs #203, cherry-pick 3657e77)

- **fun-doc — library-code detector missed `_Setgloballocale` /
  `_Atexit` / TLS callbacks**: a real v5.9.0 case where the worker
  explicitly wrote `"Source: Visual Studio 2019 Release (msvcp*.dll)"`
  in its plate but still burned 92K tokens because the detector
  didn't catch `_Setgloballocale`. Added `_Atexit`,
  `_Setgloballocale`, `_Getcoll`, `_Getfac`, `_Getfmt`,
  `__dyn_tls_init`, `__dyn_tls_dtor`, `__tlregdtor` to
  `HARD_CALLEE_NAMES`. Detector unit suite 19 → 21 cases. (PR #203)

- **fun-doc — migration script dropped library_code fields**:
  `scripts/migrate_state_to_sql.py` was silently discarding
  `library_code`, `library_code_at`, and `library_code_reasons` when
  folding `state.json` back into `state.db`. Surfaced when the user's
  state.json had 65 functions correctly flagged but state.db showed
  zero after migration. Added the fields to `_DIRECT_FIELDS` and
  `_RENAMED_FIELDS`. (PR #203)

- **fun-doc — block-reason empty on 1431 runs**:
  `_log_run_once(result)` on the main worker output-parsing branch
  was discarding the reason text the model wrote after recognized
  markers (`BLOCKED:`, `NEEDS REDO:`, rate-limit phrases). New
  `_extract_marker_reason()` helper pulls the first non-empty line
  after the marker and plumbs `result_reason` through to the run
  log. Other early-exit paths already passed explicit `reason=`
  strings. (PR #203)

- **tests — autouse fixture was wiping the developer's live
  `fun-doc/state.db`**: `tests/performance/conftest.py` was
  unconditionally `unlink()`ing `state.db` before and after every
  test. Correct in clean-repo / CI contexts but in a developer
  environment this destroyed the 124 MB user database. Real
  incident: 65 library_code flags + 36k+ runs lost; recovered only
  by re-running the migrator against `state.json`. New
  `_safe_clean_state_db()` checks file size and refuses to delete
  anything over 512 KB (fresh bootstrap is ~50-150 KB). Tests that
  genuinely need a fresh DB should construct one under `tmp_path`.
  (commit e031c3c, also in PR #203)

- **#201 — friendlier error when `gemini-cli-sdk` import fails**
  (@dalen): the published `gemini-cli-sdk` 0.1.0 on PyPI lacks the
  `GeminiCli` class fun_doc.py uses (working version lives in a
  local source tree that hasn't been republished). The bare
  `ImportError` was unactionable. New error message quotes the
  actual import error, explains the situation, links to issue #201,
  lists three working alternative providers
  (minimax / claude / codex), and mentions the pin-to-source
  workaround. Doesn't fix the root cause — that requires republishing
  the SDK to PyPI — but stops new users from filing the same issue.
  (PR #206)

### Added

- **#205 — instruction text in `/disassemble_bytes`** (@larrynz): the
  endpoint already disassembled a byte range but returned only a
  success summary. Callers building custom processor definitions had
  no way to read back what Ghidra actually produced without a follow-
  up `/disassemble_function` call. Two new optional POST params:
  - `include_instructions` (default `true`) — include the
    disassembled instruction list in the response.
  - `max_instructions` (default `1000`) — cap on returned
    instructions; the response sets `truncated=true` and
    `instructions_total` when exceeded.

  Each instruction entry has `address`, `mnemonic`, `operands`
  (joined like the GUI listing), `length`, and `bytes` (lowercase
  hex). Walks the listing via `InstructionIterator` over the address
  set the disassembly was just applied to, after the transaction
  succeeds — exactly what Ghidra parsed, no second pass needed.
  Back-compat: two helper overloads on the public
  `disassembleBytes(...)` signature so `HeadlessEndpointHandler` /
  `EndpointRegistry` callers keep working unchanged. (PR #206)

---

## v5.9.0 - 2026-05-12 (community fixes + P-code endpoints + library-code detector)

Bundles three community-reported bug fixes (#170, #175, #192) plus an
internal fun-doc improvement (library-code auto-classification). Net
result: cleaner multi-instance discovery, fewer surprise port collisions,
new endpoints for downstream P-code tooling, and no more LLM tokens wasted
on statically-linked CRT.

### Fixed

- **#170**: macOS bridge spawned by Claude Desktop couldn't find Ghidra
  instances. Root cause: Claude Desktop spawned the bridge without
  forwarding `$TMPDIR`, so the bridge fell back to `/tmp/ghidra-mcp-<user>`
  while the plugin (with `$TMPDIR` set to a `/var/folders/<2>/<rand>/T/`
  path) wrote its socket elsewhere. Fix: `bridge_mcp_ghidra.py` now scans
  every plausible socket directory (`XDG_RUNTIME_DIR`, `/run/user/<uid>`,
  `$TMPDIR`, `/var/folders/*/*/T/...`, `/private/var/folders/*/*/T/...`,
  `/tmp`, `%TEMP%`) via `get_socket_dir_candidates()` and deduplicates by
  absolute path. Backwards-compatible: `get_socket_dir()` still returns
  the primary candidate. (PR #195)

- **#175**: On Windows, two Ghidra instances couldn't run simultaneously
  because both tried to bind TCP `8089` and the second failed with
  "Address already in use: bind". Two-part fix:
  1. **UDS enabled by default on all platforms** (Win10 1803+ has
     `AF_UNIX`; older Windows falls through to the TCP path). Per-PID
     socket file names mean no port competition for UDS users.
  2. **TCP port-range fallback** in `GhidraMCPPlugin`: when the
     configured port is taken, the plugin scans the next 15 ports and
     binds the first that's free. The actual bound port is surfaced via
     `/mcp/instance_info → tcp_port` (now served on both UDS and TCP
     transports), and the bridge's new `_scan_tcp_for_project()` walks
     `8089..8104` probing for the matching project. Project-mismatch
     refusal: the bridge no longer silently connects to a wrong-project
     instance — if UDS finds instances but none match the requested
     project, it returns a clear error rather than guessing a TCP port.
     (PR #196)

### Added

- **#192 — decompiler P-code endpoints** for downstream tooling that needs
  the raw graph rather than the C decompile (P-code emulators, alternative
  decompilers, ML pipelines):
  - `/get_function_pcode?function_address=...&granularity={basic|high}`:
    dumps HighFunction P-code. `basic` returns the basic-block iter only
    (PcodeOps in program order, lighter payload). `high` (default) adds
    the full HighFunction PcodeOp graph from `hf.getPcodeOps()`. Each op
    carries mnemonic, opcode, varnode inputs/output with space/offset/size
    and SSA flags (`is_register`, `is_constant`, `is_unique`, `is_addrtied`,
    `is_hash`, `is_persistent`, `merge_group`). Basic blocks carry start/
    stop addresses via the shared `ServiceUtils.addressToJson` helper.
  - `/get_language_metadata?include_registers=true&include_default_symbols=true`:
    SLEIGH-level program facts — language ID, processor, endian, size,
    variant, default space, default data space, program counter, full
    address-space list, register list (with parent/child relations,
    description, aliases, bit length), default symbol set (with
    end_offset, byte_size, is_entry/is_primary/is_volatile flags).

  Endpoint count: 241 → 243. (PR #197)

- **PDB import helper** (`scripts/ghidra/ImportMSDLPDB.java`): user-
  installable Ghidra script that reads the program's `PdbInformation`
  (GUID / age) and kicks the PDB Universal Analyzer to fetch + apply
  matching symbols from Microsoft's symbol server. Authoritative names
  for everything MSVCRT / VC-runtime / MFC. Skip-with-reason JSON when
  the binary has no PDB metadata. Install per
  `scripts/ghidra/README.md`.

- **Library-code auto-classification (fun-doc)**: heuristic detector at
  `fun-doc/library_code_detector.py` runs after decompile and before LLM
  invocation. Trips on canonical CRT names (`??2@YAPAXI@Z`, `_strtoi64@4`,
  `std::_*`) or CRT-only callees (`__SEH_prolog4`, `_Xinvalid_argument`,
  `_CxxThrowException`). Detected functions get a generic plate stamped
  and `library_code=True` set on the workflow row, excluding them from
  future selector picks until refresh. Motivating case: 729K tokens
  burned on `ParseSignedShort @ 10052ba0` in BH.dll — code that doesn't
  exist in BH source. Conservative tuning: `/GS` stack-cookie helpers are
  SOFT signals (they appear in user code too) so a single `__security_check_cookie`
  hit doesn't trip the gate. New `skip_library_code` config flag (default
  `True`) for disable. Storage migration `0002_library_code.sql` adds
  three columns; 19-case detector unit suite + 3 selector regression
  tests. (PR #198)

### Test coverage notes

- **Bridge size cap** bumped from 2100 → 2250 lines to absorb the multi-
  candidate socket-dir scan + TCP port-range scanner. The cap is a soft
  signal per its docstring; both contributions pull weight (real bug
  fixes with docstrings + unit coverage).
- **New unit/integration test files:**
  - `tests/unit/test_bridge_utils.py` — `TestGetSocketDirCandidates`
    (3 cases), `TestDiscoverInstancesMultiDir` (2 cases), `TestTcpPortScan`
    (7 cases), plus three macOS-layout tests using `Path.exists`/`Path.glob`
    mocks.
  - `src/test/java/com/xebyte/offline/ServerManagerPortTest.java` —
    3-case Java unit suite for `boundTcpPort` (default value, persistence,
    volatile thread-visibility).
  - `tests/integration/test_readonly_endpoints.py` — new readonly tests
    for `/mcp/instance_info` (TCP), `/get_function_pcode` (basic + high
    granularity), and `/get_language_metadata` (with/without heavy
    sections).
  - `tests/performance/test_library_code_detector.py` — 19-case detector
    unit suite.

---

## v5.8.0 - 2026-05-11 (fun-doc SQL storage migration — PR1)

Major release: fun-doc's per-function workflow state moves out of `state.json`
(~106 MB single file, swapped per-binary by hand) into a SQL-backed
repository abstraction. The default backend is SQLite at
`fun-doc/state.db`; users with a Postgres instance can point
`FUN_DOC_DB_URL=postgresql://...` to use it instead. Schema applies
to `fun_doc.*` (Postgres) or the equivalent tables (SQLite). No
endpoint changes — endpoint count unchanged at 241.

This is **PR1** of the storage migration. **PR2** (v5.9.0) adds the
re-kb FastAPI gateway so users running the re-universe Docker stack
can have fun-doc state served from a shared remote service rather
than a local file. PR2 is not in this release.

### Added — storage abstraction (`fun-doc/storage/`)

- **`storage/__init__.py`** — backend factory. Reads `FUN_DOC_DB_URL`
  env var; SQLite (`sqlite:`) and Postgres (`postgresql:`) URLs are
  both supported. Default when unset: SQLite at `fun-doc/state.db`.
- **`storage/models.py`** — SQLAlchemy Core schema for
  `functions_workflow`, `runs`, `inventory`, `global_inventory`,
  `sessions`, `meta`. Hot fields (`run_count`, `audit_count`,
  `escalation_count`, `last_run_at`, etc.) denormalized onto
  `functions_workflow` rows so dashboard reads stay O(1).
- **`storage/repository.py`** — CRUD layer. Single source of truth for
  function-state reads/writes, run-row inserts, inventory rollups.
- **`storage/slow_query_log.py`** — structured logging for queries
  above the 100 ms threshold; logger name `fun_doc.storage.slow_query`.

### Added — schema migrations

- **`fun-doc/db/migrate.py`** — schema runner; idempotent.
- **`fun-doc/db/migrations/0001_initial.sql`** — Postgres schema.
- **`fun-doc/db/migrations/0001_initial.sqlite.sql`** — SQLite mirror
  (`BIGSERIAL` → `INTEGER PRIMARY KEY AUTOINCREMENT`, `TIMESTAMPTZ` →
  `TEXT` ISO-8601).

### Added — migration tooling

- **`fun-doc/scripts/migrate_state_to_sql.py`** — one-shot import:
  `state.json` + `runs.jsonl` + `inventory.json` +
  `global_inventory.json` → SQL store. Idempotent; safe to re-run.
- **`fun-doc/scripts/verify_migration.py`** — zero-diff verifier
  comparing SQL row counts and field values against the JSON sources.
  Required pre-merge gate per the locked plan.

### Added — pre-release smoke runbook

- **`fun-doc/scripts/v58_smoke.py`** — single-command driver for the
  migrate → pre-verify → worker spawn → check → post-verify cycle.
  Subcommands: `prep`, `check`, `verify`, `post-verify`, `reset`.
  Default backend: SQLite at `C:/tmp/v58-smoke.db` (disposable).
  Caches pre-smoke counts to a snapshot for post-verify diffing.

### Added — tier-2 doc-quality regression (`fun-doc/benchmark/bh/`)

- **`fun-doc/benchmark/bh/grade.py`** — grades fun-doc's BH.dll
  documentation against the upstream
  [Project-Diablo-2/BH](https://github.com/Project-Diablo-2/BH)
  source (Apache 2.0, license-compatible) as the ground-truth oracle.
  Pulls each mapped function's current name, plate, signature, and
  variables from a live Ghidra MCP server; scores against the truth;
  emits per-function table + corpus aggregate + JSON for trend
  tracking. `--compare` flag diffs two runs for regression-spotting.
- **`fun-doc/benchmark/bh/mapping.yaml`** — 14 entries: 9 BH.dll
  exports + 5 string-anchored internal-function placeholders.
- **`fun-doc/benchmark/bh/runs/2026-05-10-baseline.json`** — baseline
  corpus score 0.442 across 6 resolvable exports.
- **`fun-doc/benchmark/bh/runs/2026-05-11-post-smoke.json`** — post-smoke
  score 0.442 (no regression).

### Changed

- **fun-doc workers** read function state through `storage.repository`
  instead of parsing `state.json` directly. The persistence-layer
  swap is transparent to users — `load_state()` and `save_state()`
  in `fun_doc.py` keep the same shapes; the backend changes underneath.
- **Dashboard** (`fun-doc/web.py`) reads from the repository for all
  function-listing, sessions, inventory, and stats endpoints. Same
  rendered output; sub-100 ms per query on warmed indexes.
- **`fun-doc/inventory_scorer.py`** rolls up to the repository instead
  of writing `inventory.json` directly.
- **`runs.jsonl`** is preserved as an append-only audit log for
  back-compat and external tooling; the canonical source of truth is
  now the SQL `runs` table.

### Fixed (caught during smoke)

- **`_invoke_provider_direct` minimax branch wraps through
  `_wrap_result()`** so an early-exit return-None (missing API key,
  missing `openai` package, etc.) yields a clean `(None, meta)` tuple
  instead of crashing the caller's `text, meta = result` unpack with
  TypeError. Same latent bug existed on v5.7.2; cherry-picked here.

### Known follow-ups (not v5.8.0 blockers)

- **Globals worker run-write path is JSON-only** — `process_global`
  appends to `runs.jsonl` but doesn't call `repo.record_run()`. Affects
  globals worker only; function workers are wired correctly.
- **`runs.model` persists as `'unknown'`** — model name lookup
  during the run-row insert isn't capturing the live model. Cosmetic
  data-fidelity issue.
- **`functions_workflow.run_count` denorm doesn't tick** on completed
  runs. Denorm callback wiring incomplete.
- **`/api/stats` slow** (~30 s on 61k function dataset). Aggregation
  needs profiling.
- **`tools/setup` doesn't auto-install the new SQLAlchemy + psycopg
  dependencies** — users may need a manual `pip install -r
  fun-doc/requirements.txt` after pulling.

### Migration path

For existing fun-doc users:

```bash
# 1. After updating to v5.8.0, install new deps:
pip install -r fun-doc/requirements.txt

# 2. Run the one-shot migration (idempotent; preserves state.json):
python fun-doc/scripts/migrate_state_to_sql.py \
    --state fun-doc/state.json \
    --runs fun-doc/logs/runs.jsonl \
    --inventory fun-doc/inventory.json \
    --global-inventory fun-doc/global_inventory.json

# 3. Verify zero-diff:
python fun-doc/scripts/verify_migration.py [same args]

# 4. Restart the dashboard. fun-doc/state.db (SQLite) is the new
#    canonical store. state.json stays put as a back-compat copy.
```

For users with Postgres:

```bash
export FUN_DOC_DB_URL='postgresql://user:pass@host:5432/dbname'
# then run the same migrate + verify + restart sequence
```

### Verification

- Tier-0: 295 unit tests + 29 storage abstraction tests (SQLite +
  cross-backend) pass; 17 PG-specific tests skip without Docker.
- Tier-1 (mechanical smoke): post-migrate verifier zero-diff,
  function-worker SQL write path confirmed end-to-end on BH.dll
  (`ParseSignedShort @ 10052ba0`, score 0→37, atomic
  `functions_workflow` + `runs` row update).
- Tier-2 (BH grader): corpus score 0.442, identical to baseline —
  no doc-quality regression.

---

## v5.7.2 - 2026-05-10 (critical bridge fix + Linux/Nix compat + toggle extension)

Patch release bundling one critical bridge fix that affected all v5.7.0/v5.7.1
users, two Linux/Nix setup compatibility fixes, and an extension of the
v5.7.1 naming-enforcement toggle to cover global name-quality gates. No
endpoint count change (still 241).

### Fixed

- **Bridge `_fetch_and_register_schema()` raised "duplicate parameter name:
  'dry_run'" on startup, preventing tool registration.** Affected every
  v5.7.0/v5.7.1 user whose Ghidra plugin exposed any endpoint that already
  declared `dry_run` in its `@McpTool` schema (e.g.
  `archive_ingest_function`, `archive_ingest_program`); the bridge was
  unconditionally adding a synthetic `dry_run` parameter to every POST
  endpoint, colliding with the schema-declared one. The bridge now skips
  the synthetic injection when a schema-declared `dry_run` is present and
  preserves the schema's declared `source` (`query` vs `body`). Includes
  regression tests for synthetic, schema-declared-query, and
  schema-declared-body variants. Closes
  [#187](https://github.com/bethington/ghidra-mcp/issues/187) (community —
  @synthol, [#193](https://github.com/bethington/ghidra-mcp/pull/193)).

- **`tools.setup` pip discovery failed on Nix-managed Python
  environments.** Setup invoked pip as `python -m pip` everywhere, but on
  Nix the active interpreter can't import pip even though `pip` exists on
  PATH. Reported by @Molkars
  ([#190](https://github.com/bethington/ghidra-mcp/issues/190)), confirmed
  by @letsjustfixit on Debian. New `pip_command(python_executable)` helper
  probes `python -m pip` first (safer, venv-aware) and falls back to a
  bare `pip` on PATH only when the module form fails; result is cached per
  interpreter. Six new unit tests cover the matrix (Windows/Mac happy
  path, Nix fallback, neither-form-works, caching, isolation across
  interpreters, integration with `install_requirements_file`). Closes
  [#190](https://github.com/bethington/ghidra-mcp/issues/190).

- **`tools.setup deploy` failed on Linux because
  `find_ghidra_executable` preferred `ghidraRun.bat` first.** Ghidra
  release zips ship both `ghidraRun` (shell script) and `ghidraRun.bat`
  (Windows batch) regardless of host OS, so `is_file()` returned the
  Windows batch on Linux too; `subprocess.Popen` then tried to exec
  `cmd.exe` and failed with `FileNotFoundError`. Candidate order is now
  platform-aware. Reported and diagnosed by @Molkars
  ([#191](https://github.com/bethington/ghidra-mcp/issues/191)). Closes
  [#191](https://github.com/bethington/ghidra-mcp/issues/191).

### Changed

- **Strict Naming Enforcement now covers global name-quality gates.**
  The existing Ghidra Tool Option remains strict by default, but when
  disabled it now downgrades the hard name-quality rejects in
  `rename_data`, `rename_global_variable`, `set_global`, and the
  `apply_data_type` prefix/type guard to warnings, matching
  `rename_function_by_address`'s behavior since v5.7.1. The legacy
  **Strict Function Name Enforcement** Tool Option value is migrated
  automatically. No endpoint schema changes. Community —
  @Hummer12007, [#188](https://github.com/bethington/ghidra-mcp/pull/188).

### Tests

- Bridge soft-line-count cap raised from 2000 → 2100 to absorb the
  `#187` fix's added conditional logic plus prior legitimate growth.
  The cap remains a signal against gratuitous bloat — bump deliberately
  on future trips, not reflexively (commit
  [a0afe77](https://github.com/bethington/ghidra-mcp/commit/a0afe77)).

## v5.7.1 - 2026-05-08 (community contributions + post-release triage)

Patch release bundling five community-contributed PRs that landed on `main`
in the 48 hours after v5.7.0 shipped, plus three post-release bug fixes
diagnosed by users on the issue tracker. No breaking changes; endpoint
count grows 231 → 241.

### Added

- **Function tags** (community — chompie1337, [#179](https://github.com/bethington/ghidra-mcp/pull/179))
  — 10 new MCP endpoints for tagging functions with program-wide labels:
  `add_function_tag`, `remove_function_tag`, `get_function_tags`,
  `search_functions_by_tag`, `create_function_tag`, `delete_function_tag`,
  `set_function_tag_comment`, `list_function_tags`,
  `batch_add_function_tags`, `batch_remove_function_tags`. Tags
  auto-create on first use, are stored in the Ghidra DB so they persist
  across save/checkin, and cover the "carve curated subsets across
  long analysis sessions" pattern (e.g. `crypto`, `parser`, `reviewed`).
  See `docs/prompts/TOOL_USAGE_GUIDE.md` for the sweep-and-curate worked
  example.
- **`isThunk` / `isExternal` filters in `search_functions_enhanced`**
  (community — c8rri3r, [#178](https://github.com/bethington/ghidra-mcp/pull/178))
  — every result now carries `isThunk` and `isExternal` boolean fields,
  and the endpoint accepts `is_thunk=true|false` and
  `is_external=true|false` query parameters for filtering. Closes
  [#177](https://github.com/bethington/ghidra-mcp/issues/177).
- **GUI-configurable function-name enforcement** (community — Hummer12007,
  [#171](https://github.com/bethington/ghidra-mcp/pull/171)) — the
  **Strict Function Name Enforcement** Ghidra Tool Option controls
  whether `rename_function_by_address` hard-rejects names that fail the
  verb-tier or token-subset gates. The default remains strict. When
  disabled, the rename proceeds while returning the same issues as
  warnings. No endpoint schema change is required.

### Fixed

- **Headless server crashes on startup with "cannot add context to list"**
  ([#180](https://github.com/bethington/ghidra-mcp/issues/180), originally
  diagnosed by @MMOStars). `/create_folder` and `/delete_file` were
  registered both via `@McpTool` annotations on `ProgramScriptService`
  and manually in `GhidraMCPHeadlessServer.registerEndpoints()`,
  tripping `HttpServerImpl.createContext` with
  `IllegalArgumentException`. Removed the duplicate manual
  registrations; updated `countEndpoints()` -2.
- **Address-space name lowercasing breaks 8051 and other uppercase-space
  architectures** ([#184](https://github.com/bethington/ghidra-mcp/issues/184),
  reported by @Artem-B). `bridge_mcp_ghidra.py::sanitize_address` was
  lowercasing the space-name component (`CODE:123` → `code:123`), but
  Ghidra's `AddressFactory` is case-sensitive and 8051 declares
  `RAM`/`CODE`/`INTMEM`/`EXTMEM` uppercase. Fix: pass the space name
  through unchanged. Three regression tests added covering the 8051
  spaces. Two unrelated pre-existing test scaffolding bugs cleaned up
  in the same commit (camelCase param key, missing mock kwarg) — test
  file goes 18 → 21 passing tests.
- **Docker build can't resolve Ghidra Maven artifacts**
  ([#183](https://github.com/bethington/ghidra-mcp/issues/183), reported
  by @RocketMaDev). `Dockerfile` `GHIDRA_VERSION` ARG defaulted to
  `12.0.3` from the v5.6.0 era but `pom.xml` bumped to `12.0.4` in
  v5.7.0. The build downloaded 12.0.3 and stamped JARs as
  `ghidra:*:12.0.3`, then Maven failed to resolve `ghidra:*:12.0.4`.
  Bumped to `12.0.4` + `GHIDRA_DATE=20260303` and added a comment
  marking this as a release-time sync point with `pom.xml`.
- **Maven `OSError` on Windows when `M2_HOME` is set** (community —
  deckbsd, [#176](https://github.com/bethington/ghidra-mcp/pull/176)).
  `tools/setup/maven.py::candidate_maven_commands` was always adding
  both `<M2_HOME>/bin/mvn` (shell script) and `<M2_HOME>/bin/mvn.cmd`
  (Windows wrapper) as candidates. On Windows the shell script
  triggered an `OSError` when the discovery code tried to exec it.
  Now adds only the platform-appropriate executable.

### Changed

- Endpoint catalog: 231 → 241 endpoints. Tool-count references in
  `README.md`, `CLAUDE.md`, `AGENTS.md`, `docs/NAMING_CONVENTIONS.md`,
  `MANIFEST.MF`, and `extension.properties` updated to match.

---

## v5.7.0 - 2026-05-05 (globals quality, scope guard, archive integration)

Release headline is bringing global variables up to the same documentation
bar as functions: a four-axis "properly documented" standard
(name + type + bytes formatted + plate comment) enforced at three layers
(prompt + scorer + validator), three new MCP endpoints replacing the
fragile 4-tool fix chain with a single atomic write, and a binary-wide
bulk auditor mirroring the function inventory scorer pattern.

Three additional themes added during release prep:

- **Project-folder scope guard** — opt-in two-layer guard preventing
  multi-version reverse-engineering from accidentally writing to the
  wrong binary. Layer 1 fun-doc Python validation, Layer 2 Ghidra Java
  `FrontEndProgramProvider` + `SecurityConfig.isPathInProjectScope`.
  Off by default (env var `GHIDRA_MCP_PROJECT_FOLDER`); general users
  see no behavior change.
- **Cross-version doc archive integration** — fun-doc now mirrors
  documented functions to a re-kb FastAPI service and reads from it
  before invoking the LLM. On Q5-D gate pass (hash-exact OR BSim≥0.9
  AND score≥80) it applies the archived name + plate via existing
  MCP tools and skips the LLM. Two new MCP tools
  (`archive_ingest_function`, `archive_ingest_program`).
- **state.json truncation hardening** — root-caused and fixed an
  incident where a duplicate `load_state()` in `web.py` raced a writer
  for >3 retries, returned an empty stub, and saved that stub over
  the real ~110 MB state.json. Now delegates to `fun_doc.load_state`
  (5 retries → `.bak` fallback → raise) and uses `_atomic_write_state`
  with a guardrail refusing to overwrite a populated state with an
  empty-functions dict.

### Added

#### MCP endpoints

- **`audit_global`** — read-only inspector. Returns address, name, type,
  length, plate comment, xref count, and a structured `issues` list
  (`generic_name`, `untyped`, `unformatted_bytes_length_mismatch`,
  `unformatted_bytes_should_be_string`, `missing_plate_comment`,
  `plate_comment_too_short`).
- **`audit_globals_in_function`** — per-function bulk auditor. Walks
  the function's instructions, collects unique data-reference targets,
  audits each via the shared `auditGlobalAt` helper, and returns
  `{function, globals: [...], summary: {total, fully_documented,
  with_issues, issue_histogram}}`. The killer per-function pre-flight
  tool — one MCP call instead of N.
- **`set_global`** — atomic single-transaction write that applies type,
  optional `array_length`, name, and plate comment as a unit. Pre-flight
  validation rejects on naming/type/format failures with a structured
  error (`status: "rejected"`, `error`, `issue`, `suggestion`). No
  partial writes — either everything applies or nothing does. Replaces
  the four-tool chain (`apply_data_type` → `rename_data` →
  `batch_set_comments` → `create_label`).

#### Per-function scorer deductions

Four new categories surface bad globals in the work queue at scoring
time, capped at -20 aggregate per function:

- `untyped_global` -8 — referenced global has `undefined*` type.
- `unformatted_global_bytes` -5 — wrong byte layout (length mismatch
  or string-as-char).
- `generic_global_name` -5 — auto-generated remnant or fails
  `checkGlobalNameQuality`.
- `missing_global_plate_comment` -3 — empty or `<4-word` first line.

#### Binary-wide bulk scorer

- **`fun-doc/global_scorer.py`** — opt-in idle-time daemon that walks
  every binary in the Ghidra project tree, audits every global symbol,
  and tallies per-binary `total_documentable` / `fully_documented`
  counts. Mirrors `inventory_scorer.py`'s architecture: single-thread,
  cooperative pause when doc workers run, session-only blacklist after
  3 strikes, persisted to `fun-doc/global_inventory.json`. Most-globals-
  with-issues-first ordering, reverse-alpha tiebreak.
- **Dashboard "Global Inventory" panel** — per-binary table with coverage
  bar, fully_documented / total / with_issues counts, percent, status,
  last scan, and a Retry button on blacklisted rows. Live updates via
  `global_inventory_status` WebSocket event.
- **New endpoints** — `GET /api/global_inventory/status`,
  `POST /api/global_inventory/toggle`,
  `POST /api/global_inventory/clear_blacklist`.
- **`global_inventory_enabled`** added to `DEFAULT_QUEUE_CONFIG` (default
  False; opt-in via the dashboard toggle).

#### Naming + plate-comment helpers

- **`NamingConventions.checkGlobalNameQuality(name, type)`** — structured
  global-name validator. Enforces `g_` prefix + Hungarian matching type +
  ≥2-char descriptor + reject auto-generated remnants (`g_DAT_*`,
  `g_PTR_*`, `g_FUN_*`, `g_LAB_*`, `g_SUB_*`, `g_<prefix>_<hex>`).
  Conservative placeholders (`g_dwField1D0`, `g_pUnk20`) are accepted
  per CLAUDE.md's underclaim convention.
- **`NamingConventions.isAutoGeneratedGlobalName`** — recognizer for
  Ghidra's auto-generated global symbols.
- **`NamingConventions.checkGlobalPlateComment`** — shared helper used
  by both `audit_global` and `set_global` so they apply the same
  ≥4-word first-line rule.
- **`DataTypeService.auditGlobalAt`** — public static helper; the
  shared per-global audit routine called by `audit_global`,
  `audit_globals_in_function`, and the new scorer deductions.

#### Prompt

- **`prompts/step-globals.md`** — new step module loaded by FULL and
  recovery prompt builders. Documents the four-axis bar, the
  Hungarian-vs-type table, the canonical `audit_globals_in_function` →
  `set_global` workflow, and how to handle structured rejections.
- **`prompts/hungarian-table.md`** — canonical single-source-of-truth
  Hungarian prefix → type table, referenced by all the other globals
  prompts (`step-globals.md`, `worker-globals.md`, `fix-hungarian.md`)
  instead of being restated in each.
- **`prompts/worker-globals.md`** — globals worker prompt covering the
  Q1–Q12 design (process_global pre-audit short-circuit, completed/
  no_change/regressed classification, runs.jsonl row shape with
  `mode="globals"`).

#### Globals worker

- **`process_global`** in `fun_doc.py` — single-function globals
  documentation entrypoint. Pre-audit short-circuits when the global
  is already fully_documented; classifies completed/no_change/regressed
  based on issue-list deltas; writes `runs.jsonl` rows with
  `mode="globals"` for dashboard tracking.
- **`run_globals_worker_pass`** — count-capped worker loop with
  continuous-mode binary rotation and stop_flag interruption.
- **`WorkerManager` mode dispatch** — recognizes `mode="globals"`,
  requires a `binary` parameter, and rejects a second launch on the
  same binary (Q11 per-binary lock prevents concurrent writes).

#### Project-folder scope guard

- **`SecurityConfig.isPathInProjectScope(domainFilePath)`** — collision-
  safe equals-or-startsWith path matcher (a path "P/A" inside scope
  "/P" must NOT match scope "/PA"). Reads `GHIDRA_MCP_PROJECT_FOLDER`
  env var; null/unset disables the guard so general users see no
  behavior change.
- **`FrontEndProgramProvider.getProgram(name)`** — wraps existing
  resolution with a scope check, returning a clear error if the
  resolved DomainFile is outside the configured project folder.
- **`scripts/launch-ghidra-scoped.ps1`** — convenience wrapper that
  sets `$env:GHIDRA_MCP_PROJECT_FOLDER` then launches `ghidraRun.bat`.

#### Cross-version doc archive integration

- **`archive_ingest_function(address, program)`** — MCP tool in
  `DocumentationHashService.java`. Builds the archive payload from the
  current Ghidra state (locals, instruction comments, referenced data
  types/globals/labels, equates, opcode hash, BSim signature when
  available) and POSTs to the re-kb FastAPI service's
  `/v1/doc_archive/upsert` endpoint.
- **`archive_ingest_program(program)`** — bulk variant; iterates every
  documented function in the program.
- **fun-doc write hook** — after `save_program` in `process_function`,
  pushes the freshly-documented function to the archive.
- **fun-doc read hook** — before invoking the LLM, checks
  `/v1/doc_archive/match`. On Q5-D gate pass (hash-exact OR BSim≥0.9
  AND score≥80) applies the archived name + plate via existing MCP
  tools and skips the LLM. Bus events `archive_pushed`,
  `archive_lookup`, `archive_applied`, `archive_apply_failed`,
  `archive_push_failed` for dashboard visibility.
- Archive exchange is disabled by default. Set `RE_KB_ARCHIVE_URL` to opt
  fun-doc into the read and write hooks.

### Changed

- **`rename_data` / `rename_global_variable` validator gates** — hard-
  reject names failing `checkGlobalNameQuality` with structured errors:
  `{"status": "rejected", "error": "name_quality", "issue": ...,
  "rejected_name": ..., "current_type": ..., "message": ...,
  "suggestion": ...}`. Function unchanged on rejection. The model
  retries informed by the error rather than ignoring soft warnings.
- **`set_global` array bounds validation** — added pre-flight rejection
  for `array_length < 0` (`invalid_array_length`), `array_length > 0`
  with empty `type_name` (`array_length_requires_type`), zero-length
  element types (`invalid_element_size`), and overflow / sane-cap
  exceedance (`array_too_large`, 16 MiB cap). Previously these slipped
  through with misleading "success" responses or silent overflow.
- **`web.py` state I/O hardening** — `load_state()` now delegates to
  `fun_doc.load_state` (5 retries → `.bak` fallback → raise on corrupt),
  and `_save_state_inline()` uses `_atomic_write_state` with a guardrail
  refusing to overwrite a populated state.json with an empty-functions
  stub. Eliminates the silent-truncation race that nuked ~110 MB of
  state during the 2026-05-03 incident.

### Fixed

Three commits targeting silent-failure modes the production log audit
surfaced; pairs with the v5.7.0 globals work since the same patterns
were biting the globals worker:

- **`set_variables` empty-map success** — now returns success (not
  error) when the variables map is empty; matches `batch_set_comments`
  semantics and lets prompts pass `{}` to mean "no-op." (`8a6b58d`)
- **`set_local_variable_type` SSA-churn awareness** — type changes that
  trigger re-decompilation surface a churn-aware error directing the
  worker to call `get_function_variables` and retry via `set_variables`,
  rather than failing opaquely. (`c9b1381`)
- **Chained-rename worker redirect** — workers that previously chained
  `rename_data` → `apply_data_type` → `batch_set_comments` are pushed
  to use `set_global` instead, eliminating partial-application risk.
  (`3f8e904`)
- **`set_global` / `rename_or_label` / `rename_global_variable` name
  idempotency** — same name on re-run is a no-op success, not a
  `DuplicateNameException`. (`16840c8`)
- **Three high-impact silent-error patterns** from prod log audit
  hardened across the worker tools. (`56808c9`)

### Tests

- **17 new offline JUnit tests** for `NamingConventions.checkGlobalNameQuality` + `checkGlobalPlateComment` (53 total — was 47, +6 plate-comment).
- **19 new offline Python tests** for `global_scorer.py` (ordering,
  blacklist, pause-gate, persistence shape, threaded-class behavior).
- **18 new live integration tests** in `tests/integration/test_global_endpoints.py`
  exercising every rejection code, the no-partial-application contract
  on `set_global`, the per-function bulk auditor's response shape, and
  endpoint-catalog parity. Auto-skip with a clear "deploy first"
  message when the live plugin doesn't have the new endpoints.
- **`docs/releases/v5.7.0-VERIFY.md`** — manual verification checklist
  walking the rejection table by hand for spot-checks.

The fragile 4-tool fix chain still works for non-global data items;
globals are encouraged to use `set_global` exclusively via the prompt.
The validator + bulk scorer + per-function deductions provide three
independent ways for sloppy globals to surface in the worker's
attention.

---

## v5.6.0 - 2026-04-25 (release regression + fun-doc workflow)

Release covering deploy/regression safety, live benchmark coverage, debugger
endpoint validation, and a substantial fun-doc workflow upgrade: per-worker
config freezing, quota-aware provider pause/resume, a continuously-running
background inventory scorer, and verb-tier function-name quality
enforcement at the rename layer.

### Added

#### Deploy / regression / debugger

- **Live deploy release regression** — deploy can opt into benchmark-backed
  read/write, multi-program, negative-contract, and debugger-live regression
  tiers via `--test ...` or local `GHIDRA_MCP_DEPLOY_TESTS`.
- **Benchmark debugger fixture** — `fun-doc/benchmark` now builds
  `BenchmarkDebug.exe` alongside `Benchmark.dll` so debugger MCP endpoints
  can be exercised against a real launched process.
- **Scoped prompt policy endpoint** — `/prompt_policy` temporarily handles a
  narrow allow-list of known Ghidra automation dialogs during
  deploy/regression runs while leaving normal interactive prompts
  untouched.

#### fun-doc workflow

- **Worker config snapshot** — workers freeze the dashboard's policy fields
  (`good_enough_score`, `audit_provider`, `audit_min_delta`,
  `complexity_handoff_provider`, `complexity_handoff_max`, per-provider
  `provider_max_turns` + `provider_models`) at start and read from the
  snapshot for the rest of their life. Mid-run live-config edits no longer
  affect a running worker — restart-to-change semantics. Snapshot is
  persisted to `events.jsonl` via a `worker.started` event so post-hoc log
  analysis can join run records to the exact config under which they ran.
  Dashboard shows a per-worker config sub-line and fires a toast when
  saving the queue config diverges from any running worker's snapshot.
- **Provider model + max-turns defaults backfill** — `priority_queue.json`
  now backfills missing per-provider entries from a module-level
  `DEFAULT_PROVIDER_MODELS` (gemini, claude, codex, minimax). Fresh
  installs and partial configs get fully populated dashboard inputs
  without manual setup.
- **Background inventory scorer** — opt-in daemon that fills missing
  `analyze_function_completeness` scores across every binary in the Ghidra
  project tree. Idle-time backfill (yields when any doc worker is active),
  most-missing-first ordering with reverse-alpha tiebreak, single-thread,
  cooperative pause at chunk boundaries, session blacklist after 3
  strikes, dedicated `fun-doc/inventory.json` persistence. Dashboard
  widget plus an Inventory panel with sortable per-binary table (coverage
  bar, scored, total, missing, %, status, last scan).
- **Quota-aware provider pause/resume** — when a provider returns a quota-
  wall error (gemini's "exhausted your capacity", claude's "credit balance
  is too low", codex's "insufficient_quota", minimax's quota messages),
  fun-doc parses the reset duration, installs a per-(provider, model)
  pause in `fun-doc/provider_pauses.json`, and parks every worker on that
  model until the timer fires. Soft rate limits (<5 min) stay in retry
  logic; hard walls (≥5 min) install a pause. Dashboard surfaces a
  `quota_paused` worker state with a live wake-time countdown. Manual
  override via `POST /api/provider_pauses/clear`.
- **Function-block visual** — per-function worker output is wrapped in a
  three-sided gold bracket (top + left + bottom, open right). Header is
  the function's start name; footer is the post-rescore name (so renames
  are visible). Body indented; blank lines stripped within a block; one
  blank line of breathing room between blocks. Worker abandon mid-function
  emits a synthetic `(interrupted)` footer so headers never go orphaned.
- **Three-column worker grid** — dashboard now shows 3 worker panes per
  row instead of 2, fitting ~50% more workers without scrolling.

#### Naming-quality enforcement

- **Verb-tier function-name quality** — `NamingConventions` gains Tier 1 /
  Tier 2 / Tier 3 verb classification, a weak-noun denylist, PascalCase
  tokenization, and a `checkFunctionNameQuality` API returning structured
  rejection (`vague_verb`, `weak_noun_only`, `missing_specifier`). Tier 3
  verbs (`Process`, `Handle`, `Manage`, …) require ≥2 specifier tokens
  after the verb; weak nouns (`Data`, `Info`, `Stuff`, …) don't count as
  specifiers.
- **Token-subset duplicate detection** —
  `NamingConventions.findTokenSubsetCollision` flags function-name
  collisions where one name's tokens are a strict subset of another's
  within the same module-prefix scope (e.g., `SendStateUpdate` ⊂
  `SendStateUpdateCommand`).
- **Three new completeness deductions** — `low_name_quality` (-8),
  `name_collision` (-10), `missing_module_prefix` (-5; fires when name has
  no `UPPERCASE_` prefix and ≥3 callees share one). Surfaces existing bad
  legacy names in the work queue with point pressure to fix them.

#### New endpoints

- `GET /api/inventory/status`, `POST /api/inventory/toggle`,
  `POST /api/inventory/clear_blacklist` — background scorer surface.
- `GET /api/provider_pauses`, `POST /api/provider_pauses/clear` —
  quota-pause surface.

### Changed

- **Deploy lifecycle** — deploy now saves all open programs, attempts
  graceful Ghidra exit, force-kills matching leftovers when needed,
  installs the extension, starts Ghidra, waits for MCP/project readiness,
  and runs schema smoke checks.
- **Benchmark project reset** — benchmark tiers reset `/testing/benchmark`
  in the active project, import both benchmark binaries, auto-analyze
  them, and clear restored benchmark tool state before startup.
- **`rename_function_by_address` validator gate** — hard-rejects names
  failing the verb-tier rules or token-subset uniqueness with a structured
  error: `{"status": "rejected", "error": …, "issue": …,
  "rejected_name": …, "conflicts_with": …, "message": …, "suggestion": …}`.
  Function is unchanged on rejection; the model retries with a better
  name. Auto-generated names are exempt. `step-prototype.md` documents the
  verb tiers, weak-noun list, a worked-example pass/fail table, and a
  rejection round-trip guide.
- **Complexity-handoff fall-through** — when handoff can't fire (no
  provider configured, cap reached, or target walled), the worker now
  continues with primary instead of skipping the function. Removes a
  silent `consecutive_fails` increment on healthy functions for
  config/transient reasons.
- **Worker title color treatment** — provider/id token in the worker pane
  header is now white (`text-primary`); the active function name is gold
  (`accent-gold`) so the eye lands on what you're tracking.
- **Audit / handoff under quota wall** — when the target provider+model is
  walled, audits log `audit_outcome: quota_paused` and skip; handoffs
  pre-empt and stick with primary. No `consecutive_fails` bump.

### Fixed

- **`list_functions_enhanced` thunk parity** — `isThunk` now uses the same
  `AnalysisService.classifyFunction` path as
  `analyze_function_completeness`, so single-jump thunk heuristics agree
  across both tools. Thanks to PR #165 by c8rri3r.
- **`create_struct` tool guidance** — MCP schema/catalog descriptions now
  spell out the expected `fields` JSON array format, optional decimal
  `offset`, accepted alternate field keys, and valid type sources so agents
  stop trying C-like struct strings or CSV bodies.
- **Gemini quota errors silently swallowed** — `_invoke_gemini`'s retry-
  exhaust path now propagates `provider_error` / `provider_error_type`
  into the run record so the dashboard and `runs.jsonl` show the actual
  message ("exhausted your capacity, quota will reset after Xh") instead
  of `output: null` / `error: null`.
- **State lock reentrancy** — `_state_lock` switched from `Lock` to
  `RLock` so `load_state` can be called from within a `with _state_lock:`
  block without deadlocking.

### Tests

- 28 offline tests for the inventory scorer (ordering, blacklist,
  pause-gate, scored definition, JSON shape stability).
- 34 offline tests for the provider-pause module (parser, per-provider
  detectors, threshold, manager round-trip, callback semantics).
- 13 offline tests for the worker config snapshot (shape, freeze
  guarantees, fall-through, conditional banner).
- 31 offline tests for `NamingConventions` (tokenize, verb tiers,
  specifier counting, all rejection codes, token-subset collision in
  both directions, module-prefix scoping, exact-match exemption).
- Updated `test_provider_selection.py` to cover the new
  `DEFAULT_PROVIDER_MODELS` backfill behavior.

## v5.5.0 - 2026-04-23 (maintenance)

Maintenance release focused on cleanup and release readiness after the
v5.4.1 security hardening work.

### Fixed

- **`FunctionService` decompiler lifetime handling** — closes owned
  `DecompInterface` instances on all relevant success, early-return, and
  exception paths to avoid leaking decompiler subprocesses during
  decompilation and variable-update workflows.
- **Claude/CAPI tool-name compatibility in the Python bridge** —
  `bridge_mcp_ghidra.py` now enforces the stricter `^[a-zA-Z0-9_-]{1,64}$`
  constraint when sanitizing and collision-suffixing tool names, matching
  client expectations instead of emitting overlong names.
- **Bundled Ghidra script resource ownership** — script-side
  `DecompInterface` usage now follows scoped `try/finally` disposal in the
  affected batch, export, survey, and audit helpers.
- **Claude subprocess lifetime in bundled scripts** — the Claude-invoking
  scripts now drain and close readers with try-with-resources and use
  bounded `waitFor(timeout, TimeUnit.SECONDS)` handling with terminate/kill
  fallback instead of unbounded waits.

- **fun-doc logging diagnostics** - provider watchdog workers now inherit
  per-run debug context, early exits are recorded in `runs.jsonl`, Ghidra
  HTTP failures write structured diagnostics, and debug analyzers count
  normalized provider error statuses.

### Docs

- **Release metadata refreshed to `5.5.0`** across Maven, plugin/headless
  fallbacks, manifest metadata, endpoint catalog, operator docs, and the
  release index.
- **`CONTRIBUTING.md`** — added a concise resource-ownership checklist for
  services and bundled scripts, covering disposable helpers,
  transactions, child-process lifecycle, and timeout expectations.

## v5.4.1 - 2026-04-18 (security)

Security + operational-readiness release on top of v5.4.0. Addresses the
findings from a full production-readiness audit: unauthenticated HTTP
surface, ungated RCE-class endpoints, silent `--bind 0.0.0.0`, broken CI
after the debugger merge, stale metadata, and an empty v5.4.0 release
page.

### Breaking change

- **`/run_script_inline` and `/run_ghidra_script` are now off by default.**
  These endpoints execute arbitrary Java against the running Ghidra
  process. Set `GHIDRA_MCP_ALLOW_SCRIPTS=1` (or `true`/`yes`) to restore
  v5.4.0 behavior. Error message surfaced to callers names the env var
  and explains why.

### Security — opt-in hardening (default = pre-v5.4.1 localhost behavior)

New [`com.xebyte.core.SecurityConfig`](src/main/java/com/xebyte/core/SecurityConfig.java)
— read-once, thread-safe snapshot of three env vars:

- **`GHIDRA_MCP_AUTH_TOKEN`** — when set, every HTTP request must carry
  `Authorization: Bearer <token>`. Constant-time byte comparison resists
  timing attacks. `/mcp/health`, `/health`, `/check_connection` are
  always-exempt read-only pings. Enforced in the GUI plugin's
  `safeHandler()` wrapper and the new headless
  `safeContext(path, handler)` registration helper (replaces bare
  `server.createContext` at all 32 sites).
- **`GHIDRA_MCP_ALLOW_SCRIPTS`** — see Breaking change above.
- **`GHIDRA_MCP_FILE_ROOT`** — when set, filesystem-path endpoints
  canonicalize input and require it to fall under the configured root.
  Mechanism + helper (`SecurityConfig.resolveWithinFileRoot()`) shipped
  in this release; per-endpoint wiring for `/import_file`,
  `/delete_file`, `/open_project`, etc. follows in v5.4.2.

### Security — bind hardening

- Headless `startServer()` now calls
  `SecurityConfig.requireAuthForNonLoopbackBind(bindAddress)` before
  binding. Non-loopback binds (`0.0.0.0`, explicit external IP) now
  refuse to start unless `GHIDRA_MCP_AUTH_TOKEN` is configured. Error
  message names the env var.

### CI

- **All four workflows now install the three Ghidra Debugger JARs**
  (`Debugger-api`, `Framework-TraceModeling`, `Debugger-rmi-trace`) —
  every build on main since the v5.4.0 debugger merge had been failing
  because these weren't in the `mvn install:install-file` blocks.
  Release workflow re-ran successfully after the fix; v5.4.0 release
  page now has attached artifacts (was empty at tag time).
- **Offline Java tests run in CI.** The 11 annotation-scanner + catalog
  parity tests (~3 s) were previously only run on developer machines;
  they now gate every push/PR on `main` and `develop`. Integration
  tests (which require live Ghidra on port 8089) remain excluded.

### Fixed

- **Python debugger startup + target query flow on Windows** — the
  debugger backend now validates `WINDBG_DIR` before importing `pybag`,
  falls back to a Microsoft Store WinDbg cache when the Windows Kits
  debugger directory is incomplete, stops double-waiting after
  `AttachProcess`, parses `pybag` module tuples correctly, and reads
  x64 register sets (`RAX`-`R15`/`RIP`) instead of returning empty
  register output on 64-bit targets.
- **WOW64 register context** — when attached to 32-bit processes under
  WOW64, debugger register reads now switch dbgeng's effective
  processor to x86 so the API returns `EAX`/`ECX`/`ESP`/`EIP` instead of
  the host-side 64-bit `R*` context. The same x86 view is used for
  stack-context reads that depend on those registers.

### Docs

- **`CHANGELOG.md`** — v5.4.0 entry backfilled (was missing at tag
  time). This v5.4.1 entry.
- **`README.md`** — version badge `5.3.2 → 5.4.0 → 5.4.1`, tool-count
  references refreshed to 219 (5+ occurrences), new `## 🔒 Security`
  section documenting the three env vars with a worked LAN-exposure
  example and a migration note for the script-gate breaking change,
  Dynamic Analysis features subsection covering emulation + debugger,
  GUI/headless endpoint counts corrected.
- **`CLAUDE.md`** — version + tool count, Architecture section updated
  for `EmulationService`, `DebuggerService`, `debugger/` Python
  package on port 8099 via `GHIDRA_DEBUGGER_URL`, and
  `HeadlessManagementService`.
- **`tests/endpoints.json`** — `version` field `5.2.0 → 5.4.1` (had
  been stale since v5.3).
- **`src/main/resources/META-INF/MANIFEST.MF`** — `Plugin-Version`
  `4.4.0 → 5.4.1` (very stale).
- **`src/main/resources/extension.properties`** — tool count
  `199 → 219`; dynamic-analysis capabilities noted.
- **`GhidraMCPHeadlessServer.java`** — `VERSION` string
  `5.3.2-headless → 5.4.1-headless`.

### Hygiene

- **Deprecated-API warning suppressed** in
  `HeadlessEndpointHandler.batchSetComments` — Ghidra 12's deprecated
  `Listing.setComment(Address, int, String)` + `CodeUnit` int
  constants. Silences the "Some input files use or override a
  deprecated API" warning that appeared on every clean build.
- **`requirements.txt:8`** — bumped `requests` floor to `>=2.32.0`
  per CVE-2024-35195 (certificate-verification bypass).
- **`.playwright-mcp/`** added to `.gitignore` — Playwright MCP
  scratch directory was appearing in `git status` after every browser
  test.
- **Per-function escalation + audit tracking (fun-doc)** — when a
  worker auto-escalates mid-function to a stronger provider, or when
  the post-function audit pass runs, the function record is now
  stamped with `escalation_count` / `last_escalated` /
  `last_escalation_from` / `last_escalation_to` /  `audit_count` /
  `last_audited` / `last_audit_provider` / `last_audit_delta`.
  `/api/stats` surfaces two new counters (`audited`, `escalated`).

### Known gaps (follow-ups to v5.4.2)

- **Per-endpoint file-path root check.** The `SecurityConfig`
  mechanism is ready, but individual endpoints (`/import_file`,
  `/delete_file`, `/open_project`, `/load_program`, etc.) still
  accept raw paths. Wire-up in next patch.
- **Debugger endpoints are still live-untested.** 17 Java + 22 Python
  bridge tools compile, pass offline tests, and fail gracefully when
  no debug session is attached, but haven't been exercised against a
  running target. v5.4.2 or v5.5.0 will ship with live-validation
  logs.
- **Three placeholder endpoints** (`/detect_crypto_constants`,
  `/find_dead_code`, `auto_decrypt_strings`) still in the schema with
  "Not yet implemented" responses.

---

## v5.4.0 - 2026-04-18

Feature release. Three new service domains land together: P-code emulation,
live debugger integration, and PCode-graph data flow analysis. Plus headless
catalog fixes, fun-doc UI improvements, and a `--use-venv` setup flag. Tool
count rises from 199 → 219 on main.

### Added

- **P-code emulation** (#127) — [`EmulationService.java`](src/main/java/com/xebyte/core/EmulationService.java)
  exposes two new endpoints backed by Ghidra's `EmulatorHelper`:
  - `POST /emulate_function` — run a function with user-supplied register
    and memory state; returns the final register values. Memory regions
    accept base64 (`data`), hex, or `string` forms, wrapped under
    `{"regions": [...]}` in the JSON body.
  - `POST /emulate_hash_batch` — brute-force API hash resolution. Iterates
    a candidate list, writes each string into scratch memory, runs the
    hash function, and compares the result register against a target hash.
    Returns all matches (collision-safe) plus a `best_match` convenience
    field.

  Live-verified against D2Common.dll: a two-instruction leaf
  (`MOV EAX, [ECX+4]; RET`) round-trips `0xDEADC0DE` through the emulator,
  and `/emulate_hash_batch` correctly isolates a single matching
  candidate from a three-item list using a contrived hash target.

- **Live debugger integration** (#128) — two-part addition:
  - Java side: [`DebuggerService.java`](src/main/java/com/xebyte/core/DebuggerService.java)
    exposes 17 `/debugger/*` endpoints (`status`, `traces`, `resume`,
    `interrupt`, `step_{into,over,out}`, `{set,remove,list}_breakpoint`,
    `registers`, `read_memory`, `stack_trace`, `modules`,
    `{static,dynamic}_to_{dynamic,static}`, `launch_offers`) wrapping
    Ghidra's `DebuggerTraceManagerService`,
    `DebuggerLogicalBreakpointService`, and `TraceRmiLauncherService`.
    Supports whatever backend Ghidra's TraceRmi framework provides
    (`dbgeng` for Windows PE targets, `gdb`/`lldb` otherwise). GUI-only —
    not wired into the headless server because `DebuggerService` requires
    a `PluginTool`.
  - Python side: new [`debugger/`](debugger/) package with a standalone
    HTTP server on port 8099 (engine, protocol, tracing, address_map,
    D2-specific convention parser). `bridge_mcp_ghidra.py` registers 22
    static MCP tools (`debugger_attach`, `debugger_continue`,
    `debugger_step_*`, `debugger_registers`, `debugger_read_memory`,
    `debugger_stack_trace`, `debugger_trace_*`, `debugger_watch_*`) that
    proxy to the server via the `GHIDRA_DEBUGGER_URL` env var.

  Compile + offline tests pass for both layers. Live-session testing is
  pending an attached debug target.

- **Data flow analysis** (#125, closes #111) — `GET /analyze_dataflow`
  traces value propagation through a function using the decompiler's
  PCode graph. Backward mode walks producers via `Varnode.getDef()`;
  forward mode walks consumers via `Varnode.getDescendants()`.
  Terminates at constants, function inputs, call boundaries, or
  `max_steps`. Phi (`MULTIEQUAL`) nodes are summarized as single steps
  rather than recursed. Anchor resolution accepts register names
  (`EAX`), HighVariable names (`param_1`, `local_14`), or empty for the
  first PcodeOp output at the address. Live-verified against
  `ANIM_GetFrameData` in D2Common.dll: the backward chain reproduces the
  decompiler output `*(byte *)(pUnit->dwField50 + 0x10 + nAnimIndex)`
  step-for-step.

- **Headless program/project management** (#121, #122, #123) — the eight
  headless-specific endpoints (`/load_program`, `/close_program`,
  `/create_project`, `/open_project`, `/close_project`,
  `/load_program_from_project`, `/get_project_info`, `/server/status`)
  were previously registered manually and invisible to `/mcp/schema`,
  so `list_tool_groups` omitted them. New
  [`HeadlessManagementService.java`](src/main/java/com/xebyte/headless/HeadlessManagementService.java)
  moves them into the annotation scanner. Parity test extended to
  scan the headless-only service so catalog drift in these endpoints
  now fails at `mvn test` time.

- **`--use-venv` flag for Linux setup** (#120) — the legacy Linux setup flow
  can now install Python deps into a local `.venv` instead of the
  system Python, required on Ubuntu 24.04+ where system Python is
  externally-managed.

### Changed

- **`tests/endpoints.json`** regenerated via `RegenerateEndpointsJson`
  — 199 → 219 entries. The `version` field, stale at `5.2.0`, is bumped
  to `5.4.0`. Categories list adds `emulation` and `headless`.
- **fun-doc UI** (#126) — layer filter dropdown (matches dashboard BFS
  computation), 7 sortable column headers replacing the previous
  dropdown sort, `Layer` column replacing `Callers`, 500-row table cap
  removed, `Focus` button on worker panes + banner wired to
  `/api/navigate`, `Stop All Workers` button with visibility logic,
  runs-today counter reads the full log file, auto-escalate to stronger
  provider when score < `good_enough`. Live smoke-tested via Playwright
  against the running dashboard.
- **`tests/endpoints.json` catalog corrections** (#123) — three headless
  endpoint params had been miscatalogued (`/load_program`: `path` →
  `file`; `/close_program`: `program` → `name`;
  `/load_program_from_project`: two params → one). Catalog is now
  authoritative and validated by the offline parity test.

### Fixed

- **Intermediate varnode rendering in `/analyze_dataflow`** (second
  commit on #125) — Ghidra's `HighVariable` returns the literal string
  `"UNNAMED"` for anonymous intermediates. The initial implementation
  rendered these as `"UNNAMED"` instead of falling through to the
  `unique:<id>` labeling. Fixed by skipping the placeholder and
  surfacing the unique varnode id, giving traceable dependency chains.

### Security

- No security-relevant changes in v5.4.0. The unchanged default state
  — unauthenticated HTTP endpoints with the option to bind `0.0.0.0`
  in headless mode — applies here as before. **A v5.4.1 security
  release is planned** to address auth, bind hardening, script-endpoint
  gating, and path canonicalization on file-handling endpoints.

### Known gaps

- **Debugger endpoints are live-untested.** All 17 Java endpoints and
  22 Python bridge tools compile, pass offline annotation-parity tests,
  and fail gracefully when no debug session is attached, but they have
  not been exercised against a running target. v5.4.1 or v5.5.0 will
  ship with live-validation logs.
- **Three placeholder endpoints** remain in the schema with "Not yet
  implemented" responses: `/detect_crypto_constants`, `/find_dead_code`,
  `auto_decrypt_strings`. These will either be implemented or switched
  to returning an error in a subsequent release.

---

## v5.3.2 - 2026-04-15 (hotfix)

Second hotfix on the v5.3.x line, shipped after a multi-hour overnight
test session exposed three bugs that v5.3.1 didn't catch. Each was
reproducible and live-verified fixed. No new features, no breaking
changes. Semver PATCH bump.

### fun-doc

#### Fixed

- **Pass 2 (`FULL:comments`) never ran for codex or claude** — [fun_doc.py:3960](fun-doc/fun_doc.py#L3960)
  gated the two-pass flow on `tool_calls_made > 0`. Both providers use
  `_wrap_result` which sets `tool_calls: -1` ("unknown, trust run") since
  neither the codex nor the claude SDKs report per-turn tool counts.
  `-1 > 0` was False, so Pass 2 was skipped on every codex/claude run.
  Pass 2 is the phase that adds plate comments and EOL markers, which is
  typically what pushes a function from ~55-65% to 80%+. Without it,
  both providers plateaued and re-entered the selector forever.
  Changed the gate to `!= 0`.

  Live verification (2026-04-15 14:18–14:23, 5 runs across both providers):

  ```text
  InitializeVideoState            codex   59→100  (+41)  FULL:comments  completed
  ResetNpcMenuState               claude  59→100  (+41)  FULL:comments  completed
  CreateMissileCheckingSkillFlags codex   61→100  (+39)  FULL:comments  completed
  InitializeExpansionAudio        claude  61→ 92  (+31)  FULL:comments  completed
  ReinitializeExpansionAudio      codex   61→ 91  (+30)  FULL:comments  completed
  ```

  Average delta: **+36.4%** vs. yesterday's +13-25%. Five for five reached
  the `good_enough_score` (80) on the first attempt.

- **Infinite re-pick loops on no-progress runs** — Selector had no
  mechanism to blacklist a function that keeps completing with zero
  progress. Observed pattern on 2026-04-15:

  ```text
  RenderResourceBarProgress       codex  ×46 runs, all +0%
  CLIENT_UpdateUnitDisplayEffects codex  ×68 + claude ×18, all +0%
  IsPathTargetMonsterBoss         codex  ×24 runs, 23 at +0% then +10
  UpdateRoomLevelTracker          claude ×28 runs, pattern [+0,-7,+7,+0×25]
  CheckNetworkSessionTimeout      claude ×27 runs, pattern [-8,+8,+0×25]
  CLIENT_UpdateUnitDisplayEffects claude ×18 runs, all +0%
  ```

  Guard #2 (no-progress downgrade) requires `tool_calls_made == 0`, so
  `-1` from codex/claude never triggered it. `consecutive_fails` only
  tracks hard failures, not stagnant completions. `partial_runs >= 3`
  only deprioritizes 10× — still pickable when nothing else is available.
  `recovery_pass_done` only fires for `complexity_tier == "massive"`.

  Fix: new `stagnation_runs` counter in [fun_doc.py:4256](fun-doc/fun_doc.py#L4256),
  incremented on `(completed|partial) and delta <= 1` (covers +0%, +1%,
  and all regressions). Reset on `delta >= 5`. Selector excludes funcs
  with `stagnation_runs >= 3` unless pinned. Cleared by `scan --refresh`,
  `refresh_candidate_scores` (dashboard "Refresh Top N"), or pinning.

- **Claude false `BLOCKED:` false-positive from ToolSearch confusion** —
  The `_invoke_claude` system prompt at [fun_doc.py:3105](fun-doc/fun_doc.py#L3105)
  instructed the agent to "Use ToolSearch to load the ghidra-mcp MCP
  tools if they are not yet available". But `ToolSearch` is for *deferred*
  tools (ones listed in `<system-reminder>` but not loaded). ghidra-mcp
  tools are statically registered via `~/.claude.json` → `mcpServers.ghidra`
  and are **immediately callable** under `mcp__ghidra-mcp__<name>`. They
  never appear as deferred.

  Following the old prompt, claude would burn 5-12 turns trying
  `ToolSearch` with various queries, get empty results each time, then
  declare "BLOCKED: the required MCP tools are not available in this
  runtime". Observed 11 false-positive `BLOCKED:` results out of 213
  claude runs (≈5%) on 2026-04-15. Score deltas on those runs were
  typically 0% or negative (because a rename had landed but the follow-up
  type/prototype work gave up).

  Fix: new system-prompt append tells claude the tools are already
  registered and to call them directly by the short or fully-qualified
  name, and explicitly says *do not* use ToolSearch for ghidra-mcp tools.
  Prevents the whole class of false-BLOCKED outcomes.

### Test coverage

- **3 new selector invariant tests** for `stagnation_runs`:
  - `test_stagnation_runs_excluded_at_threshold` (checks `== 3` and `> 3`)
  - `test_stagnation_runs_bypassed_by_pin`
  - `test_stagnation_runs_does_not_affect_unflagged` (0, 1, 2, missing)
- **Total offline test count**: 27 Python + 25 Java (was 24 + 25 in v5.3.1)

### Why this release exists

The v5.3.1 release was shipped in the afternoon with confidence that it
covered all the observed issues. It didn't. The codex Pass-2 bug was
live during v5.3.1 and triggered the multi-hour loops on codex workers
that same evening. v5.3.2 is the real "stable multi-provider workloads
finish successfully" release.

**Provider parity**: before v5.3.2, only minimax could reliably reach
`good_enough_score` on `use_two_pass`-eligible functions because only
minimax reported tool counts truthfully. After v5.3.2, all three
providers (minimax, codex, claude) reach good_enough_score on the first
attempt for the same class of function. Live-measured average score
delta parity: minimax ≈ +20%, codex ≈ +36%, claude ≈ +36% in the post-fix
session.

---

## v5.3.1 - 2026-04-14 (hotfix)

Stability and observability hotfix on top of v5.3.0. Ships after a multi-hour live test session that uncovered several issues the v5.3.0 release didn't fully address. All three AI providers (minimax, codex, claude) verified under concurrent 6-worker load; zero failures across 63 runs in the final test session.

### Ghidra Plugin

#### Fixed

- **`decompileFunctionNoRetry` cap lowered to 12 s** (was 60 s) — `FunctionService` now uses `NO_RETRY_DECOMPILE_TIMEOUT_SECONDS = 12` on all scoring/analysis code paths. Math: composite handlers like `/analyze_for_documentation` chain up to 4 sequential decompiles (primary → nested `analyze_function_completeness` → `validateParameterTypeQuality` fallback), so 4 × 12 = 48 s worst case, comfortably under the 60 s client HTTP timeout and well below Ghidra's 20 s Swing-deadlock threshold per individual call. Pathological functions exceeding 12 s are treated as "too complex to score" and blacklisted via the new fun-doc one-shot flag — an acceptable trade since they would otherwise pin the HTTP thread pool.

- **Four more MCP handler call sites routed through `decompileFunctionNoRetry`** — v5.3.0 only wired one path (`batch_analyze_completeness`). Remaining retry-wrapped callers discovered and fixed:
  - `AnalysisService.analyzeFunctionComplete` at line 2058
  - `AnalysisService.validateParameterTypeQuality` fallback at line 3607 (reachable from `analyze_function_completeness` when the primary decompile fails)
  - `AnalysisService.analyzeForDocumentation` primary decompile at line 3953
  - `DocumentationHashService.getFunctionDocumentation` at line 359

  Under v5.3.0 these paths still escalated 60 → 120 → 180 s per call. A single pathological function could pin an HTTP thread for up to 6 minutes and leak `DecompInterface` contexts on abandoned retries. Live test confirmed: zero `Decompilation attempt` log lines and zero `UnableToSwingException: Timed-out waiting for Swing thread lock` errors across a 125-minute 6-worker session with 35,653 completed tasks.

### fun-doc

#### Fixed

- **Opus empty-output parser trust** — When opus runs on massive-complexity functions it sometimes burns its entire output-token budget on `tool_use` blocks and never emits a trailing text block with a `DONE:` marker. The work is committed to Ghidra, but fun-doc's parser saw the empty `output` string, hit the `else: result = "failed"` branch at [fun_doc.py:3827](fun-doc/fun_doc.py#L3827), and re-queued the function — paying the cost twice. Observed ~$15/function of wasted opus invocations before the fix. Parser now treats `empty output + tool_calls_made >= 5` as `completed` and lets Guard #2b (score regression check) catch genuine no-ops.

- **Recovery-pass one-shot flag (`recovery_pass_done`)** — Massive-complexity functions receive exactly one complexity-forced recovery pass; the flag is set on completion and the selector excludes flagged functions from future picks until an explicit refresh clears it. Stops the "re-queue forever below `good_enough_score`" loop. Cleared by `scan --refresh`, dashboard's `Refresh Top N`, or manual pinning.

- **Decompile-timeout one-shot flag (`decompile_timeout`)** — Complement to the Java 12 s cap. When a decompile-heavy Ghidra endpoint hits a read timeout, `fetch_function_data` sets `func.decompile_timeout = True` and the selector skips it. Turns three `consecutive_fails` cycles (~180 s wasted per pathological function) into one 60 s miss. Implemented via a new `threading.local` tracker inside `ghidra_get`/`ghidra_post` that flags `ReadTimeout` specifically.

- **Bridge empty-string schema-default filter** — Codex's MCP client passes schema default values (including empty strings) to every tool call. Ghidra handlers treat empty strings as "missing" and fail on required params. Bridge now filters `v is None or v == ""` from kwargs. Matches minimax's direct-HTTP behavior. Bundled as hygiene; not the primary cause of codex failures (see codex config fix below).

- **ContextVar debug logging** — Replaced `threading.local()` with `contextvars.ContextVar[dict]` in the debug module. Defensive refactor: `ContextVar` propagates correctly across `asyncio` tasks, generators, and `asyncio.to_thread` executor boundaries where `threading.local` can silently break. Offline E2E test verifies cross-context propagation.

- **Claude `ToolResultBlock` capture** — `_invoke_claude`'s message-handler loop only iterated `AssistantMessage.content` blocks. Per `claude_agent_sdk._internal.message_parser`, `ToolResultBlock` arrives in `UserMessage.content` (the Anthropic API convention is "user sends tool results back"). The existing `ToolResultBlock` handler inside `AssistantMessage` was dead code, so `_debug_log_tool_call()` was never reached on the claude path. Refactored to iterate both `AssistantMessage` and `UserMessage` content blocks; TextBlock capture stays gated on AssistantMessage (UserMessage text is the outgoing prompt). Live-verified with a real claude session: 2 tool calls captured end-to-end with correct correlation and JSONL output.

- **Dashboard worker pane reconnect** — On page refresh the local `workerPanes` map starts empty. The `worker_status` event fires on reconnect with the server-authoritative list but the old handler did `if (!pane) return` — updating existing panes only. Result: running workers reappeared with title `? #abcde` instead of `codex #abcde`. Fix: `worker_status` now calls `getOrCreatePane(w.id, w.provider, w.binary)` for unknown workers and refreshes the title on existing panes.

### Codex configuration

- **`~/.codex/config.toml` tool approval list** — Not a code change, but critical for codex to work with the Ghidra MCP at all. The user's codex config had `approval_mode = "approve"` for only 37 tools; the other 162 Ghidra MCP tools defaulted to `ask` which in headless/SDK mode = reject. This caused a silent 35% failure rate on codex runs (observed: all 7 `get_function_callers` failures in one session). Session fix added entries for the remaining tools. Future installs should either populate the full approval list or use a newer codex SDK with wildcard approval.

### Test coverage

- **6 new selector invariant tests** in `tests/performance/test_selector_invariants.py`:
  - `test_recovery_pass_done_excluded_when_not_pinned`
  - `test_recovery_pass_done_bypassed_by_pin`
  - `test_recovery_pass_done_does_not_affect_unflagged_functions`
  - `test_decompile_timeout_excluded_when_not_pinned`
  - `test_decompile_timeout_bypassed_by_pin`
  - `test_decompile_timeout_does_not_affect_unflagged`

- **24 Python + 25 Java offline tests** all green on every commit in this release.

### Live verification (final test session)

```text
63 runs across 6 parallel workers (4×minimax, 1×codex, 1×claude)
  minimax: 37 runs, +20.9% avg score delta, 0 failures
  codex:   18 runs, +24.6% avg score delta, 0 failures
  claude:   8 runs, +16.1% avg score delta, 0 failures

Ghidra pool: 3/3 active, 0 queued, 35,653 completed tasks over 125 min uptime
Memory:      255/592 MB, healthy GC (heap grew and shrank, no leak)
Retries:     0 since test start (v5.3.0 baseline: hundreds per pathological function)
SLOW:        0 warnings since test start
Deadlocks:   0 since test start
```

---

## v5.3.0 - 2026-04-14

### Ghidra Plugin

#### Added

- **`/mcp/health` endpoint** — Returns HTTP server pool stats, uptime, memory, and active request count. Used by the fun-doc dashboard and by regression tests to observe server saturation.
- **HTTP thread pool (pool size = 3)** — `GhidraMCPPlugin` now uses a fixed thread pool for HTTP request handling instead of the default single-threaded executor. Size 3 is a deliberate compromise: large enough that a slow write doesn't block every read, small enough to avoid saturating Ghidra's Event Dispatch Thread (sizes ≥ 8 triggered `Swing.runNow` deadlocks via `ToolTaskManager.taskCompleted`).
- **Annotation scanner offline test suite** — `src/test/java/com/xebyte/offline/` adds 11 pure-reflection tests that run without Ghidra: schema generation shape, path uniqueness, HTTP method validity, `tests/endpoints.json` parity (scanner ⊆ catalog), param parity, and `total_endpoints` consistency. Partial implementation of #112.
- **`RegenerateEndpointsJson` utility** — Opt-in test (`mvn test -Dtest=RegenerateEndpointsJson -Dregenerate=true`) that rewrites `tests/endpoints.json` from the annotation scanner, preserving hand-authored descriptions and hand-registered routes like `/mcp/health` and `/check_connection`.

#### Fixed

- **`AnalysisService.batch_analyze_completeness` partial-results bug** — When one function's decompile timed out, the batch threw and discarded every successful result in the same request. Now inserts an error marker for the failed function and continues the loop. `PER_CHUNK_TIMEOUT_SEC` raised to 90 s to give the 60 s internal decompile cap a 30 s buffer.
- **`FunctionService.decompileFunctionNoRetry`** — New single-attempt decompile helper used by the scoring path. The retry-wrapped `decompileFunction` escalated 60 → 120 → 180 s and leaked `DecompInterface` contexts when the scoring timeout fired mid-retry, eventually OOMing the JVM.
- **`tests/endpoints.json` drift** — The annotation scanner catalog parity test found and fixed 5 missing endpoints (`/analysis_status`, `/import_file`, `/reanalyze`, `/set_image_base`, `/set_variables`), 10 HTTP method mismatches, ~50 missing `@Param` entries, and a missing `/mcp/health` row. `total_endpoints`: 193 → 199.

### fun-doc

#### Added

- **Priority queue system** — Replaces the old pin-one-at-a-time model. `priority_queue.json` stores a FIFO work queue. Auto-dequeues functions when they hit `good_enough_score` (configurable per-binary, default 80). Dashboard surfaces the queue with scan progress, handoff counter, and stale-skip counter.
- **Complexity handoff** — Workers can hand a function to a more capable provider when the current model's completeness plateaus. Default cascade: minimax → claude (disabled by default, set `complexity_handoff_max`).
- **Debug mode** — Per-function JSONL tool-call logs under `fun-doc/debug/<function_key>.jsonl`. Captures every MCP call, its truncated args, and result. Ship with `fun-doc/analyze_debug.py` CLI for post-hoc pattern analysis (consecutive same-tool runs, failed retries, repeated args).
- **Atomic state writes** — `_atomic_write_state()` uses temp + fsync + `os.replace` + `.bak` rotation. Fixes the lost-update race where multiple workers saving whole-state from their in-memory copies clobbered each other's per-function updates.
- **`update_function_state(key, func)`** — Per-function atomic read-modify-write under `_state_lock`. Replaces every per-function `save_state(state)` call in the processing path.
- **Pagination-aware function list fetch** — `_fetch_function_list` now pages through `list_functions_enhanced` in 10k chunks. Previously silently truncated binaries above 10,000 functions (`glide3x.dll`, `libcrypto-1_1.dll`).
- **Regression test suite** under `tests/performance/` — 30 tests across selector invariants, state atomicity, HTTP concurrency contract, listing consistency, batch scoring consistency, and `/mcp/health` shape. Most skip gracefully without a live Ghidra server; `test_selector_invariants.py` and `test_state_atomicity.py` run fully offline.

#### Fixed

- **fun-doc run/debug log provenance** — `runs.jsonl` now records `run_id`, requested vs effective provider, provider chain, `tool_calls_known`, prompt size, token metadata, and the concrete debug log path. Debug traces are now one file per run attempt instead of co-mingling multiple providers in a single per-function file, and tool names are normalized across Gemini/Claude/Codex/MiniMax while preserving the raw provider-specific name.
- **fun-doc dashboard + handoff analysis follow-up** — provider cards now compute average tool counts from known samples only, explicitly count unknown tool-call runs, surface handoff/provider-chain summaries, ship a dedicated `fun-doc/analyze_runs.py` CLI for requested→effective provider analysis, and move the live complexity handoff target from Codex to Gemini.
- **Cold-start lane infinite re-processing loop** — `_sync_func_state` didn't stamp `last_processed`, so the selector kept re-picking already-scored functions. Worst seen: SafeDelete stuck at 83% across hundreds of iterations.
- **"Stale at X%" misleading message** — The cached score was captured after `_sync_func_state` had already overwritten it, so the log always showed the live value. Captures `original_cached_score` before sync now.
- **`RETRY_SIZE` vs client timeout math** — Retry batch was 10 × 90 s = 900 s > 600 s client budget. Reduced to `RETRY_SIZE = 3` (270 s, fits with 330 s margin).
- **`tests/conftest.py` IPv6 fallback** — Default base URL changed from `http://localhost:8089` to `http://127.0.0.1:8089`. Windows dual-stack `localhost` resolution tries IPv6 first, times out after exactly 2 s, then falls back to IPv4 — adding ~2000 ms to every test request.

### Docs

- `CLAUDE.md` Testing section now documents offline vs. integration test commands and the `RegenerateEndpointsJson` escape hatch.
- Tool count updated: 193 → 199 (README, CLAUDE.md, endpoints.json).

---

## v5.2.0 - 2026-04-11

### Ghidra Plugin

#### Added

- **Request serialization in MCP bridge** — Added `threading.Lock` around all Ghidra HTTP calls in `bridge_mcp_ghidra.py` to prevent JSON-RPC stdout corruption when multiple MCP tool calls arrive concurrently (#91).
- **Dry-run mode for mutating endpoints** — Pass `dry_run=true` query parameter to any POST endpoint to preview changes without committing to the Ghidra database. Implemented via nested transaction rollback in `AnnotationScanner` — no service code changes needed. All dynamic MCP tools for POST endpoints now include an optional `dry_run` parameter (#110).
- **Composable completeness scoring** — Added `include_completeness` flag to `analyze_function_complete` endpoint. When enabled, includes full completeness scoring in the same response, eliminating the need for a separate `analyze_function_completeness` call (#109).

---

## v5.1.0 - 2026-04-10

### fun-doc: Multi-Provider Dashboard & Worker System

The fun-doc automation engine was substantially rebuilt. It now ships a real-time web dashboard, supports parallel workers across multiple AI providers, and includes quality guards that catch common AI documentation mistakes.

#### Added

- **Real-time WebSocket dashboard** — `python fun_doc.py` (no args) launches a web UI with live activity feed, progress charts, and control panel. EventBus architecture pushes updates via WebSocket.
- **Multi-provider worker system** — Run up to 4 parallel workers across Claude, Codex, and MiniMax providers simultaneously. Per-worker output panes in a 2×2 grid.
- **Continuous mode** — Workers fetch and document functions one-at-a-time in a continuous loop.
- **MiniMax AI provider** — Added MiniMax-M2.7 as a low-cost first-pass documentation option with dedicated hardening: Hungarian notation audit (Guard #4), complexity gating, `<think>` tag stripping, partial tracking, dynamic max_tokens, reasoning preservation.
- **Codex provider** — Added OpenAI Codex (gpt-5.3-codex) to the provider dropdown.
- **Quality guards** — Evidence-based documentation workflow with Guards #1–5, score-delta validation, and variable reconciliation in step-verify prompt.
- **Classification-aware prompting** — `_inject_classification_directives()` automatically limits wrapper/stub functions (≤10 code lines) to minimal plate comments (Summary, Parameters, Returns, Source only), preventing over-documentation with struct layouts and disassembly comments.
- **Phantom variable hints** — Functions with phantom variables (`in_EAX`, `in_EDX`, `extraout_*`) get a pre-prompt directive to attempt `set_function_prototype` before documenting.
- **Guard #5: magic number EOL reconciliation** — Catches models that document magic numbers in the plate comment but skip EOL comments at instruction addresses. Downgrades to partial for requeue when ≥2 undocumented magic numbers remain in non-wrapper functions.
- **Source section enforcement** — Guard #3 now validates plate comment structural completeness (missing Source line, etc.) using the scorer's `plate_issues` field. Step-comments and fix-plate-comment prompts explicitly mark Summary, Source, Parameters, and Returns as required sections.
- **Verify checklist expansion** — Step-verify prompt adds name-vs-behavior contradiction detection (rename if name contradicts actual code behavior) and magic number EOL coverage verification.
- **Folder & binary selector** — Dashboard discovers all project binaries from Ghidra, supports per-binary scan with persistent state filtering.
- **Cross-binary progress view** — Phase 3 folder switcher shows documentation progress across all binaries in a project.
- **ROI queue** — Dashboard control panel with ROI-prioritized function queue and deduction breakdown.
- **Claude agent-sdk migration** — Migrated from deprecated `claude-code-sdk` to `claude-agent-sdk`.

#### Fixed

- **Score-delta guard** — No longer falsely triggered for Claude when `tool_calls=-1`; relaxed to accept +0% when tools made changes.
- **State file race condition** — Fixed concurrent write corruption of `state.json` during parallel worker operation.
- **Page size limit** — All Functions table capped at 200 entries to prevent 24 MB pages.
- **Per-binary scan stats** — Rescan now scores unscored functions and no longer reports other binaries as removed.
- **Batch scoring** — Falls back to individual scoring when batch endpoint fails; increased timeout and added progress reporting.

### Ghidra Plugin

#### Added

- **Streamable HTTP transport** — `--transport streamable-http` is now documented and recommended for web/HTTP clients. SSE transport is deprecated. Added `ghidra-mcp-http` config example to `mcp-config.json`.
- **Engineering backlog** — Added `docs/project-management/BACKLOG.md` with prioritized roadmap from competitive fork analysis (GitHub issues #109–#114).
- **Gradle build** — Added Gradle-based Ghidra extension build as an alternative to Maven (`build.gradle`, `settings.gradle`).

#### Fixed

- **read_memory OOM** (#107) — Capped `read_memory` allocation at 16 MB to prevent out-of-memory on malicious/large length values.
- **SSRF in connect_instance** (#106) — Wired `validate_server_url()` into `connect_instance` and `_auto_connect` TCP paths.
- **urlparse import** (#113) — `validate_server_url()` used `urlparse` but it was only imported inside `tcp_request()`. The bare `except` silently swallowed the `NameError`, causing all connections to fail. Moved import to module scope.
- **LoadResults.save() signature** — Corrected to match Ghidra 12.0.3 API (takes `TaskMonitor` only). Fixes Docker build and compilation errors (#103, #104).
- **Program param standardization** — All `@Param("program")` annotations now use `QUERY` source consistently. Fixes batch operations that failed when `program` was sent in POST body.
- **import_file "Database is closed"** — Fixed race condition in program import flow.
- **Batch rename variables** — Fixed `programName` not passed through in fallback paths.
- **batch_analyze_completeness** — Now passes program param to per-function calls correctly.

---

## v5.0.0 - 2026-04-03

GhidraMCP v5.0 marks a deliberate shift: from a passive Ghidra mirror to an **active enforcement layer**. Tools that write annotations now enforce naming conventions, reject no-ops, and auto-correct struct fields. At the scale of thousands of functions, multiple binary versions, and parallel AI + human workflows, conventions can't be suggestions — they must be in the tool.

This is a contract change. If you have scripts or prompts built against earlier versions, review the breaking changes below.

### Breaking Changes

| Tool / Behavior | Before | After (v5.0) |
| ----------------- | -------- | -------------- |
| `batch_rename_variables` | endpoint name | **Renamed** to `rename_variables` — update all callers |
| `add_struct_field` | `insertAtOffset` (shifts subsequent fields) | `replaceAtOffset` — same call, different field layout |
| `set_local_variable_type` | accepted undefined→undefined silently | **Rejected with error** — type must actually change |
| Struct field names | passed through as-is | **Auto-prefixed** with Hungarian notation based on data type |

### Completeness Scoring Redesign

- **Log-scaled budget system**: Every per-count deduction category now has a fixed point budget with log-scaled penalties. No single category can dominate the score. Monster functions (5,000+ variables) no longer score 0%.
- **Tiered plate comment scoring**: Missing plate (-35pts), stub (-25pts), incomplete (-15pts), minor (-8pts), complete (0pts). Rewards quality, not just presence.
- **Effective score only counts fixable deductions**: Structural (unfixable) deductions are fully forgiven. Functions with only structural deductions score 100% effective.
- **Bulk stack-array heuristic**: Functions with 100+ undefined variables reclassify the excess as structural (impractical to fix via API).
- **Address-suffix name detection**: Functions ending with hex address suffixes (e.g., `_6FD93C30`) flagged as 20pt fixable deduction.
- **`__thiscall` ECX auto-param**: Correctly classified as structural/unfixable. `set_function_prototype` warns when `__thiscall` `this` type can't be changed.

### Naming Convention Enforcement

- **NamingConventions.java**: Centralized validation utility -- PascalCase function names, Hungarian variable prefixes, `g_` global prefixes, snake_case labels, plate comment structure.
- **Auto-fix struct field prefixes**: `create_struct`, `add_struct_field`, `modify_struct_field` automatically apply correct Hungarian prefixes based on field type.
- **Function name validation**: Warns on non-PascalCase, missing verb, too short. Module prefixes (`UPPERCASE_`) accepted and validated separately.
- **`set_local_variable_type` rejects undefined-to-undefined**: No-op type changes rejected with helpful error.

### New Tools

- **`/set_variables`**: Atomic type + rename in a single transaction. Sets types first, decompiles, then renames with Hungarian validation. Eliminates SSA churn.
- **`/check_tools`**: Verify if specific tools are callable. Returns `callable`, `not_loaded`, or `not_found` with fix suggestions.
- **`/rename_variables`**: Renamed from `/batch_rename_variables` for conciseness.

### Tool Improvements

- **`batch_set_comments`**: `decompiler_comments` and `disassembly_comments` arrays now optional (default `[]`). Omitting `plate_comment` leaves existing plate untouched.
- **`add_struct_field`**: Uses `replaceAtOffset` instead of `insertAtOffset` -- overlays undefined bytes without shifting subsequent fields. Off-by-one at struct boundary fixed.
- **`modify_struct_field`**: Accepts `offset:N` syntax (e.g., `offset:16` or `offset:0x10`) for unnamed fields.
- **`create_struct`**: Accepts flexible JSON key names (`field_name`, `fieldName`, `data_type`, etc.).
- **`get_function_variables`**: `limit` and `filter` params now optional with defaults.
- **`get_current_function` / `get_current_address`**: Now discovers CodeBrowser instances via ToolManager (was broken in FrontEnd mode). Returns JSON with program path.

### Plate Comment Validation

- **Summary line check**: First non-empty line must be >20 chars.
- **Parameter count cross-validation**: Compares Parameters section entries against function signature.
- **Returns/return-type match**: Catches void function with non-void docs and vice versa.
- **Source file reference**: Checks for `Source:` line.
- **Algorithm step substance**: Flags steps with <10 chars of content.
- **Parameter entry quality**: Flags entries lacking type + description.

### fun-doc Automation Engine

- **Codex SDK integration**: `AI_PROVIDER = "codex"` routes to OpenAI Codex Python SDK with MCP tools. Claude Code SDK also integrated.
- **Select mode (`-s`)**: Fetches current function from CodeBrowser, builds prompt. `--depth 2` recursively collects callers/callees.
- **Manual mode (`-m -s`)**: Single-keypress flow -- copies prompt, press any key for next function, `q` to quit.
- **State sync**: Pre-work and post-work sync points update `state.json` with live completeness data.
- **Short-circuit**: Functions at 95%+ with 0 fixable deductions auto-skip in auto mode (not manual).
- **Smart mode routing**: >= 100% VERIFY, >= 70% FIX, < 70% FULL. No smart promotion.

### Prompt V6 Improvements

- **Score removed from prompts**: Prevents models from coasting on high scores.
- **Consistency checklist**: Step 5 requires function name vs plate comment alignment check.
- **Module prefix decision**: 2-signal gate (Source file, behavior domain, callee family) before applying prefix.
- **Naming confidence rules**: Require evidence for semantic names. Placeholders (`dwUnknown1D0`) for unproven fields.
- **Struct creation gate**: Reuse-first, 3+ validated fields, 2+ code paths required. Otherwise comment-only.
- **Verification removed**: `analyze_function_completeness` no longer called inside prompts. Scoring handled externally.
- **Known module prefixes**: `prefixes.json` injected into every prompt.
- **Opportunistic checks in FIX mode**: Function name, prototype, plate comment, variable names.
- **`batch_set_comments` schema documented**: Exact JSON format in step-comments.md.
- **Non-ASCII sanitized**: All em dashes and arrows replaced with ASCII equivalents.

### Bridge Improvements

- **All tools loaded at startup** (`--lazy` default changed to False): Fixes Claude Code/Codex not seeing dynamically loaded tools.
- **`load_tool_group` returns tool names**: Response includes exact list of newly loaded tools.
- **TCP fallback in `list_instances()`**: Windows environments now show the active TCP connection (PR #90).
- **Program param optional on all tools**: Schema fixes from PR #92 -- omitting `program` uses active program.
- **Xref tools accept address directly**: `get_function_callers`/`get_function_callees` no longer require name-only lookup.

### Bug Fixes

- **`effective_score > max_achievable_score`**: Fixed -- effective score capped at max achievable.
- **`analyze_for_documentation` pre-fetch**: Was using `address` instead of `function_address` param. Fixed.
- **CodeBrowser detection**: `get_current_function`/`get_current_address` now search running CodeBrowser instances via ToolManager.
- **Callers/callees plain text parsing**: `fun_doc.py` now handles both JSON and text response formats from xref endpoints.

---

## v4.3.0 - 2026-03-09

### Annotation-Based Endpoints & Dynamic Bridge Registration

#### `@McpTool`/`@Param` Annotation Infrastructure

- All ~144 service methods across 12 service classes annotated with `@McpTool` and `@Param`
- `AnnotationScanner` discovers annotated methods via reflection and generates `EndpointDef` records
- `/mcp/schema` endpoint returns JSON schema describing all tools, parameters, types, and categories
- New endpoints are now a single step: annotate the service method and it's automatically discoverable

#### Dynamic Bridge Tool Registration

- Bridge fetches `/mcp/schema` from Ghidra HTTP server at startup and auto-registers ~170 MCP tools
- Reduced bridge from ~8,600 lines to ~2,400 lines (72% reduction)
- 22 complex tools with bridge-side logic (retries, local I/O, multi-call, Knowledge DB) remain as static `@mcp.tool()` functions
- `STATIC_TOOL_NAMES` set controls which tools skip dynamic registration
- `_make_tool_handler()` creates handlers with proper `inspect.Signature` for FastMCP introspection
- GET endpoints route all params as query string via `safe_get_json`
- POST endpoints separate query vs body params based on schema source field
- Graceful fallback: if Ghidra is not running, logs warning and starts with only static tools

#### Test Suite Updates

- Rewrote `test_mcp_tool_functions.py` for dynamic registration architecture
- Tests cover: schema type mapping, default conversion, handler creation, parameter routing, static tool availability
- Updated endpoint count assertions for static-only decorator count (15-50 range)

### Bug Fixes & Compatibility

- **Fixed POST endpoint data format** (#66): `safe_post()` was sending form-urlencoded data while the Java server expected JSON. Changed to send `json=data` instead of `data=data`, fixing `rename_function_by_address` and all other POST-based endpoints.
- **Added segment:offset address support** (#65): Bridge now accepts segment-prefixed addresses (e.g., `mem:20de`, `code:00169d`) used by non-x86/segmented architectures. Updated `sanitize_address()`, `validate_hex_address()`, and `normalize_address()` to pass through segment-qualified addresses without incorrect `0x` prefixing.
- **Relaxed Ghidra version compatibility check** (#64): The legacy setup flow now warns instead of error when deploying to a Ghidra installation with a different patch version (e.g., building with 12.0.3 and deploying to 12.0.4). Major.minor mismatches still block deployment.
- **Fixed Linux phantom process detection** (#63): Tightened the legacy Linux setup process detection regex to match only the Java class name pattern (`ghidra.GhidraRun`/`ghidra.GhidraLauncher`), removing overly broad alternatives that caused false positives.
- **Fixed FrontEndProgramProvider multi-version bugs**: Fixed consumer reference leak on cache overwrite, `pathToName` not cleared in `releaseAll()`, and `getAllOpenPrograms()` deduplicating by name instead of identity (hiding same-named programs from different versions).
- **Reduced MCP response token usage ~30-40%**: Optimized JSON response payloads across service endpoints.

---

## v4.2.1 - 2026-03-06

### Documentation Completeness Improvements

#### `analyze_function_completeness` Enhancements

- Added **context-aware scoring** for compiler/runtime helper functions (e.g., CRT/SEH helpers) to reduce false penalties.
- Added **fixable vs structural deductions** in response payload:
  - `fixable_deductions`
  - `structural_deductions`
  - `max_achievable_score`
  - `deduction_breakdown` (verbose mode)
- Added **structured remediation output** (`remediation_actions`) with per-issue tool mapping, evidence samples, and estimated score gain.
- Added function context flags:
  - `is_stub`
  - `is_compiler_helper`
  - `documentation_profile`
- Improved plate comment validation with a **compact helper profile** (5-line minimum, Purpose/Origin + Parameters) for compiler/helper functions.
- Updated workflow recommendations to be **classification-aware** (compact helper workflow vs full workflow).

---

## v4.2.0 - 2026-03-02

### Knowledge Database Integration + BSim + Bug Fixes

#### Knowledge Database (5 new MCP tools)

- **`store_function_knowledge`** -- Store documented function data (name, prototype, comments, score) to PostgreSQL knowledge DB with fire-and-forget semantics
- **`query_knowledge_context`** -- Keyword search across documented functions using PostgreSQL `ILIKE`/`tsvector` full-text search. Returns relevant prior documentation to inform new function analysis
- **`store_ordinal_mapping`** -- Store ordinal-to-name mappings per binary version (e.g., D2Common.dll ordinal 10375 = GetUnitPosition)
- **`get_ordinal_mapping`** -- Look up known ordinal names by binary, version, and ordinal number
- **`export_system_knowledge`** -- Generate markdown export of documented functions grouped by game system, suitable for book chapters and content creation
- **Graceful degradation**: All knowledge tools return `{"available": false}` when DB is unreachable. Circuit breaker disables DB after 3 consecutive failures for the session. RE loop proceeds without knowledge DB.
- **Connection pool**: `psycopg2.ThreadedConnectionPool` with configurable DB host/port/credentials via `.env` file
- **Schema**: 3 new tables (`ordinal_mappings`, `documented_functions`, `propagation_log`) with full-text search indexes and `updated_at` triggers

#### BSim Cross-Version Matching (4 new Ghidra scripts)

- **`BSimIngestProgram.java`** -- Ingest all functions from current program into BSim PostgreSQL DB. One-time per binary version.
- **`BSimQueryAndPropagate.java`** -- Query BSim for cross-version matches of a specific function, returns JSON sorted by similarity score
- **`BSimBulkQuery.java`** -- Bulk query all undocumented (FUN_*) functions against BSim DB for batch propagation
- **`BSimTestConnection.java`** -- Verify BSim PostgreSQL connectivity and return DB metadata
- **3-tier matching cascade** in RE loop: exact opcode hash (fastest) -> BSim LSH similarity (medium) -> fuzzy instruction pattern (slowest)

#### Bug Fixes

- **Fix #44**: Enum value parsing -- Gson parses JSON integers as `Double` (0 -> 0.0), causing `Long.parseLong("0.0")` to fail silently. Replaced hand-rolled parser with `JsonHelper.parseJson()` + `Number.longValue()`. Hex strings (`0x1F`) now also accepted.
- **Improved error messages**: Enum creation with empty/invalid values now returns descriptive errors instead of silent failures

#### Dead Code Cleanup

- Removed ~243KB of deprecated workflow modules superseded by the RE loop skill
- Deleted deprecated slash commands (`auto-document.md`, `improve-cycle.md`, `fix-issues.md`, `improve.md`)

#### Migration Scripts

- **`scripts/apply_schema.py`** -- Apply knowledge DB schema to PostgreSQL (idempotent, handles "already exists" gracefully)
- **`scripts/migrate_learnings.py`** -- One-time migration from flat files (learnings.md, loop_state.json, community_names.json) to knowledge DB tables

#### Counts

- 193 MCP tools, 175 GUI endpoints, 183 headless endpoints

---

## v4.1.0 - 2026-03-01

### Parallel Multi-Binary Support

#### Universal `program` Parameter

- **Every program-scoped MCP tool now accepts an optional `program` parameter** -- Pass `program="D2Client.dll"` to any tool to target a specific open program without calling `switch_program` first
- **Eliminates race conditions** -- Parallel requests targeting different programs no longer contend on shared `currentProgram` state
- **Backward compatible** -- Omitting `program` falls back to the current/default program, preserving existing workflows
- **Full stack coverage**: Bridge helpers (5), 136 MCP tools, 130+ GUI endpoints, 130+ headless endpoints, and all 9 service classes updated

#### Service Layer Changes

- All service methods now accept `String programName` and resolve via `getProgramOrError(programName)`
- Backward-compatible overloads (`method(args)` delegates to `method(args, null)`) preserve internal callers
- Services updated: FunctionService, CommentService, DataTypeService, SymbolLabelService, XrefCallGraphService, DocumentationHashService, AnalysisService, MalwareSecurityService, ProgramScriptService

#### Bridge Changes

- `safe_get`, `safe_get_json`, `safe_post`, `safe_post_json`, `make_request` all accept `program=` kwarg
- GET helpers inject `program` into query params; POST helpers append `?program=X` to URL
- `switch_program` docstring updated: now documented as setting the default fallback, with explicit `program=` recommended for parallel workflows

#### Counts

- 188 MCP tools, 169 GUI endpoints, 173 headless endpoints

---

## v4.0.0 - 2026-02-28

### Major Release -- Service Layer Architecture Refactor

#### Architecture Refactor

- **Monolith decomposition**: Extracted shared business logic from `GhidraMCPPlugin.java` (16,945 lines) into 12 focused service classes under `com.xebyte.core/`
- **Plugin reduced 69%**: `GhidraMCPPlugin.java` went from 16,945 to 5,273 lines (server lifecycle, HTTP wiring, and GUI-only endpoints remain)
- **Headless reduced 67%**: `HeadlessEndpointHandler.java` went from 6,452 to 2,153 lines by delegating to the same shared services
- **Zero breaking changes**: All HTTP endpoint paths, parameter names, and JSON response formats are unchanged. The MCP bridge and all clients work without modification

#### New Service Classes

- `ServiceUtils` -- shared static utilities (escapeJson, paginateList, resolveDataType, convertNumber)
- `ListingService` -- listing/enumeration endpoints (list_methods, list_functions, list_classes, etc.)
- `FunctionService` -- decompilation, rename, prototype, variable management, batch operations
- `CommentService` -- decompiler/disassembly/plate comments
- `SymbolLabelService` -- labels, data rename, globals, external locations
- `XrefCallGraphService` -- cross-references, call graphs
- `DataTypeService` -- struct/enum/union CRUD, validation, field analysis
- `AnalysisService` -- completeness analysis, control flow, similarity, analyzers
- `DocumentationHashService` -- function hashing, cross-binary documentation
- `MalwareSecurityService` -- anti-analysis detection, IOCs, malware behaviors
- `ProgramScriptService` -- program management, scripts, memory, bookmarks, metadata

#### New Feature

- **Auto-analyze on open_program**: `open_program` endpoint now accepts optional `auto_analyze=true` parameter to trigger Ghidra's auto-analysis after opening a program (inspired by PR #42 from @heeen)

#### Counts

- 184 MCP tools, 169 GUI endpoints, 173 headless endpoints

#### Design Decisions

- Instance-based services with constructor injection (`ProgramProvider` + `ThreadingStrategy`)
- GUI mode uses `GuiProgramProvider` + `SwingThreadingStrategy`; headless uses `HeadlessProgramProvider` + `DirectThreadingStrategy`
- Services return JSON strings (same as before); `Response` sealed interface deferred to v5.0
- Existing `createContext()` endpoint registration pattern preserved (grep-friendly, proven)

---

## v3.2.0 - 2026-02-27

### Bug Fixes + Version Management

#### Bug Fixes (Cherry-picked from PR #38)

- **Fixed trailing slash in DEFAULT_GHIDRA_SERVER** -- `urljoin` path resolution was broken when the base URL ended with `/`
- **Fixed fuzzy match JSON parsing** -- `find_similar_functions_fuzzy` and `bulk_fuzzy_match` now use `safe_get_json` instead of `safe_get`, which was splitting JSON responses on newlines and destroying structure
- **Fixed OSGi class cache collisions for inline scripts** -- Inline scripts now use unique class names (`Mcp_<hex>`) per invocation instead of the fixed `_mcp_inline_` prefix, which caused the OSGi bundle resolver to cache stale classloaders

#### Bug Fixes

- **Fixed multi-window port collision (#35)** -- Opening a second CodeBrowser window no longer crashes with "Address already in use". The HTTP server is now a static singleton shared across all plugin instances, with reference counting for clean shutdown

#### Completeness Checker Improvements

- **New `batch_analyze_completeness` endpoint** -- Analyze multiple functions in a single call, avoiding per-function HTTP overhead. Accepts JSON array of addresses, returns all scores at once
- **Thunk comment density fix** -- Thunk stubs are no longer penalized for low inline comment density (thunks are single JMP instructions with no code to comment)
- **Thunk comment density recommendations** -- `generateWorkflowRecommendations` no longer suggests adding inline comments to thunk functions
- **Ordinal_ auto-generated name detection** -- `isAutoGeneratedName()` helper now covers FUN_, Ordinal_, thunk_FUN_, thunk_Ordinal_ prefixes across all checker endpoints
- **Callee-based ordinal detection** -- `undocumented_ordinals` now uses `func.getCalledFunctions()` instead of text scanning, eliminating false positives from self-references and caller mentions in plate comments
- **Thunk variable skip** -- Thunks with no local variables skip all body-projected decompiler artifacts
- **Relaxed thunk plate comment validation** -- Thunks only need to identify as forwarding stubs, not include full Algorithm/Parameters/Returns sections

#### Infrastructure

- **Fixed ENDPOINT_COUNT** -- Corrected from 146 to 149 to match actual `createContext` registration count
- **Centralized version in extension.properties** -- Description now uses `${project.version}` Maven filtering instead of hardcoded version string
- **Expanded version bump workflow** -- Now covers 11 files (up from 7): added README badge, AGENTS.md, docs/releases/README.md. Extension.properties is now Maven-dynamic.
- **Version consistency audit** -- Fixed stale 3.0.0 references across setup/config files, tests/endpoints.json, README.md, AGENTS.md, and docs/releases/README.md

---

## v3.1.0 - 2026-02-26

### Feature Release -- Server Control Menu + Completeness Checker Fixes

#### New Features

- **Tools > GhidraMCP server control menu** -- Start/stop/restart the HTTP server from Ghidra's Tools menu with status indicator
- **Deployment automation** -- TCD auto-activation patches tool config for plugin auto-enable; AutoOpen launches project on Ghidra startup; ServerPassword auto-fills server auth dialog
- **Batch workflow improvements** -- Strengthened dispatch prompt with explicit storage type resolution instructions; added practical note for p-prefix pointer pattern

#### Bug Fixes

- **Completeness checker: register-only SSA variables** -- Variables with `unique:` storage that can't be renamed/retyped via Ghidra API are now tracked as unfixable, boosting `effective_score` accordingly
- **Completeness checker: ordinal PRE_COMMENT detection** -- Ordinals documented via `set_decompiler_comment` appear on the line above the code in decompiled output; checker now checks previous line for PRE_COMMENT
- **Completeness checker: Hungarian notation types** -- Added `dword`/`uint` (dw), `word`/`ushort` (w), `qword`/`ulonglong` (qw), `BOOL` (f) to expected prefix mappings
- **CI Help.jar fix** -- Added Help.jar dependency to all CI workflow configurations (build.yml, release.yml, tests.yml)
- **Dropped Python 3.8/3.9** -- CI matrix now targets Python 3.10+ only

---

## v3.0.0 - 2026-02-23

### Major Release Ã¢â‚¬â€ Headless Server Parity + New Tool Categories

#### Ã°Å¸â€“Â¥Ã¯Â¸Â Headless Server Expansion

- **Full headless parity**: Ported 50+ endpoints from GUI plugin to headless server
- All analysis, batch operation, and documentation endpoints now available without Ghidra GUI
- Script execution (`run_ghidra_script`, `run_script_inline`) works headlessly via `GhidraScriptUtil`
- New `exitServer()` endpoint for graceful headless shutdown

#### Ã°Å¸â€œÂ Project Lifecycle (New Category)

- `create_project` Ã¢â‚¬â€ create a new Ghidra project programmatically
- `delete_project` Ã¢â‚¬â€ delete a project by path
- `list_projects` Ã¢â‚¬â€ enumerate Ghidra projects in a directory
- `open_project` / `close_project` Ã¢â‚¬â€ now exposed as MCP tools

#### Ã°Å¸â€”â€šÃ¯Â¸Â Project Organization (New Category)

- `create_folder` Ã¢â‚¬â€ create folders in project tree
- `move_file` / `move_folder` Ã¢â‚¬â€ reorganize project contents
- `delete_file` Ã¢â‚¬â€ remove domain files from project

#### Ã°Å¸â€â€” Server Connection (New Category)

- `connect_server` / `disconnect_server` Ã¢â‚¬â€ manage Ghidra Server connections
- `server_status` Ã¢â‚¬â€ check server connectivity
- `list_repositories` / `create_repository` Ã¢â‚¬â€ repository management

#### Ã°Å¸â€œÅ’ Version Control (New Category)

- `checkout_file` / `checkin_file` Ã¢â‚¬â€ file version control operations
- `undo_checkout` / `add_to_version_control` Ã¢â‚¬â€ checkout management

#### Ã°Å¸â€œÅ“ Version History (New Category)

- `get_version_history` Ã¢â‚¬â€ full version history for a file
- `get_checkouts` Ã¢â‚¬â€ active checkout status
- `get_specific_version` Ã¢â‚¬â€ open a specific historical version

#### Ã°Å¸â€˜Â¤ Admin (New Category)

- `terminate_checkout` Ã¢â‚¬â€ admin checkout termination
- `list_server_users` Ã¢â‚¬â€ enumerate server users
- `set_user_permissions` Ã¢â‚¬â€ manage user access levels

#### Ã¢Å¡â„¢Ã¯Â¸Â Analysis Control (New Category)

- `list_analyzers` Ã¢â‚¬â€ enumerate available Ghidra analyzers
- `configure_analyzer` Ã¢â‚¬â€ enable/disable and configure analyzers
- `run_analysis` Ã¢â‚¬â€ trigger analysis programmatically

#### Ã°Å¸â€Â§ Infrastructure

- **Version bump workflow**: Single-command version bump across all 7 project files
- **`tests/unit/`**: New unit test suite Ã¢â‚¬â€ endpoint catalog consistency, MCP tool functions, response schemas
- **`.markdownlintrc`**: Markdown lint config for CI quality gate
- **`mcp-config.json`**: Fixed env key to match bridge (`GHIDRA_SERVER_URL`)
- Tool count: 179 MCP tools (up from 110), 147 GUI endpoints, 172 headless endpoints

#### Ã°Å¸â€Å’ GUI Plugin Additions

- `/get_function_count` Ã¢â‚¬â€ quick function count without full listing
- `/search_strings` Ã¢â‚¬â€ regex/substring search over defined strings, returns JSON
- `/list_analyzers` Ã¢â‚¬â€ enumerate all analyzers with enabled/disabled state
- `/run_analysis` Ã¢â‚¬â€ trigger Ghidra auto-analysis programmatically
- `get_function_count` MCP bridge tool added

---

## v2.0.2 - 2026-02-20

### Patch Release - Ghidra 12.0.3 Support, Pagination for Large Functions

#### Ã°Å¸Å¡â‚¬ Ghidra 12.0.3 Support (PR #29)

- **Full compatibility** with Ghidra 12.0.3 (released Feb 11, 2026)
- Updated `pom.xml` target version
- Updated Docker build configuration
- Updated all GitHub Actions workflows
- Updated documentation and setup scripts
- Fixes issue #14 for users on latest Ghidra

#### Ã°Å¸â€œâ€ž Pagination for Large Functions (PR #30)

- **New `offset` and `limit` parameters** for `decompile_function()` and `disassemble_function()`
- Prevents LLM context overflow when working with large functions
- Pagination metadata header shows total lines and next offset
- Backward compatible Ã¢â‚¬â€ only applies when parameters are specified
- Fixes issue #7

**Example usage:**

```python
# Get first 100 lines
code = decompile_function(address='0x401000', offset=0, limit=100)

# Get next chunk
code = decompile_function(address='0x401000', offset=100, limit=100)
```

**Response includes metadata:**

```c
/* PAGINATION: lines 1-100 of 523 (use offset=100 for next chunk) */
```

---

## v2.0.1 - 2026-02-19

### Patch Release - CI Fixes, Documentation, Setup Workflow Improvements

#### Ã°Å¸â€Â§ CI/Build Fixes

- **Fixed CI workflow**: Ghidra JARs now properly installed to Maven repository instead of just copied to lib/ (PR #23)
- **Proper Maven dependency management**: Works correctly with pom.xml changes from v2.0.0
- **Version as single source of truth**: `ghidra.version` now uses Maven filtering from pom.xml (PR #20)
- **Endpoint count updated**: Correctly reports 144 endpoints

#### Ã°Å¸â€œÂ Documentation

- **New troubleshooting section**: Comprehensive guide for common setup issues (PR #22)
- **Verification steps**: Added curl commands to verify server is working
- **Better error guidance**: Covers 500 errors, 404s, missing menus, and installation issues

#### Ã°Å¸â€“Â¥Ã¯Â¸Â Setup Workflow

- **Fixed version sorting bug**: Now uses semantic version sorting instead of string sorting (PR #21)
- **Correct Ghidra detection**: Properly selects `ghidra_12.0.2_PUBLIC` over `ghidra_12.0_PUBLIC`
- Fixes issue #19

#### Ã°Å¸ÂÂ³ Docker Integration

- Added as submodule to [re-universe](https://github.com/bethington/re-universe) platform
- Enables AI-assisted analysis alongside BSim similarity matching

---

## v2.0.0 - 2026-02-03

### Major Release - Security, Ghidra 12.0.2, Enhanced Documentation

#### Ã°Å¸â€â€™ Security

- **Localhost binding**: HTTP server now binds to `127.0.0.1` instead of `0.0.0.0` in both GUI plugin and headless server Ã¢â‚¬â€ prevents accidental network exposure on shared networks
- Addresses the same concern as [LaurieWired/GhidraMCP#125](https://github.com/LaurieWired/GhidraMCP/issues/125)

#### Ã¢Å¡â„¢Ã¯Â¸Â Configurable Decompile Timeout

- New optional `timeout` parameter on `/decompile_function` endpoint
- Defaults to 60s Ã¢â‚¬â€ no behavior change for existing callers
- Allows longer timeouts for complex functions (e.g., `?timeout=300`)

#### Ã°Å¸ÂÂ·Ã¯Â¸Â Label Deletion Endpoints

- **New `delete_label` tool**: Delete individual labels at specified addresses
- **New `batch_delete_labels` tool**: Efficiently delete multiple labels in a single atomic operation
- Essential for cleaning up orphan labels after applying array types to pointer tables

#### Ã°Å¸â€Â§ Environment Configuration

- New `.env.template` with `GHIDRA_PATH` and other environment-specific settings
- Deploy script reads `.env` file Ã¢â‚¬â€ no more hardcoded paths
- Auto-detection of Ghidra installation from common paths
- Python bridge respects `GHIDRA_SERVER_URL` environment variable

#### Ã°Å¸Å¡â‚¬ Ghidra 12.0.2 Support

- Updated all dependencies and paths for Ghidra 12.0.2
- Updated library dependency documentation (14 required JARs)

#### Ã°Å¸â€ºÂ Ã¯Â¸Â Tool Count

- **Total MCP Tools**: 110 fully implemented
- **Java REST Endpoints**: 133 (includes internal endpoints)
- **New tools added**: 2 (delete_label, batch_delete_labels)

#### Ã°Å¸â€œÅ¡ Documentation

- Complete README rewrite with full tool listing organized by category
- Added architecture overview, library dependency table, and project structure
- Reorganized API documentation by category
- Added comprehensive contributing guidelines

#### Ã°Å¸Â§Âª Testing

- New unit tests for bridge utilities (`test_bridge_utils.py`)
- New unit tests for MCP tools (`test_mcp_tools.py`)
- Updated CI workflow to latest GitHub Actions versions

#### Ã°Å¸Â§Â¹ Cleanup

- Removed superseded files: `cross_version_matcher.py`, `cross_version_verifier.py` (replaced by hash index system in v1.9.4)
- Removed stale data files: `hash_matches_*.json`, `string_anchors.json`, `docs/KNOWN_ORDINALS.md`
- Refactored workflow engine (`continuous_improvement.py`, `ghidra_manager.py`)

---

## v1.9.4 - 2025-12-03

### Function Hash Index Release

#### Ã°Å¸â€â€” Cross-Binary Documentation Propagation

- **Function Hash Index System**: Hash-based matching of identical functions across different binaries
- **New Java Endpoints**:
  - `GET /get_function_hash` - Compute SHA-256 hash of normalized function opcodes
  - `GET /get_bulk_function_hashes` - Paginated bulk hashing with filter (documented/undocumented/all)
  - `GET /get_function_documentation` - Export complete function documentation (name, prototype, plate comment, parameters, locals, comments, labels)
  - `POST /apply_function_documentation` - Import documentation to target function
- **New Python MCP Tools**:
  - `get_function_hash` - Single function hash retrieval
  - `get_bulk_function_hashes` - Bulk hashing with pagination
  - `get_function_documentation` - Export function docs as JSON
  - `apply_function_documentation` - Apply docs to target function
  - `build_function_hash_index` - Build persistent JSON index from programs
  - `lookup_function_by_hash` - Find matching functions in index
  - `propagate_documentation` - Apply docs to all matching instances

#### Ã°Å¸Â§Â® Hash Normalization Algorithm

- Normalizes opcodes for position-independent matching across different base addresses
- **Internal jumps**: `REL+offset` (relative to function start)
- **External calls**: `CALL_EXT` placeholder
- **External data refs**: `DATA_EXT` placeholder
- **Small immediates** (<0x10000): Preserved as `IMM:value`
- **Large immediates**: Normalized to `IMM_LARGE`
- **Registers**: Preserved (part of algorithm logic)

#### Ã¢Å“â€¦ Verified Cross-Version Matching

- Tested D2Client.dll 1.07 Ã¢â€ â€™ 1.08: **1,313 undocumented functions** match documented functions
- Successfully propagated `ConcatenatePathAndWriteFile` documentation across versions
- Identical functions produce matching hashes despite different base addresses

#### Ã°Å¸â€ºÂ  Tool Count

- **Total MCP Tools**: 118 (112 implemented + 6 ROADMAP v2.0)
- **New tools added**: 7 (4 Java endpoints + 3 Python index management tools)

---

## v1.9.3 - 2025-11-14

### Documentation & Workflow Enhancement Release

#### Ã°Å¸â€œÅ¡ Documentation Organization

- **Organized scattered markdown files**: Moved release files to proper `docs/releases/` structure
- **Created comprehensive navigation**: Added `docs/README.md` with complete directory structure
- **Enhanced release documentation**: Added `docs/releases/README.md` with version index
- **Streamlined project structure**: Moved administrative docs to `docs/project-management/`

#### Ã°Å¸â€Â§ Hungarian Notation Improvements

- **Enhanced pointer type coverage**: Added comprehensive double pointer types (`void **` Ã¢â€ â€™ `pp`, `char **` Ã¢â€ â€™ `pplpsz`)
- **Added const pointer support**: New rules for `const char *` Ã¢â€ â€™ `lpcsz`, `const void *` Ã¢â€ â€™ `pc`
- **Windows SDK integration**: Added mappings for `LPVOID`, `LPCSTR`, `LPWSTR`, `PVOID`
- **Fixed spacing standards**: Corrected `char **` notation (removed spaces)
- **Array vs pointer clarity**: Distinguished stack arrays from pointer parameters

#### Ã°Å¸Å½Â¯ Variable Renaming Workflow

- **Comprehensive variable identification**: Mandated examining both decompiled and assembly views
- **Eliminated pre-filtering**: Attempt renaming ALL variables regardless of name patterns
- **Enhanced failure handling**: Use `variables_renamed` count as sole reliability indicator
- **Improved documentation**: Better comment examples for non-renameable variables

#### Ã°Å¸â€ºÂ  Build & Development

- **Fixed Ghidra script issues**: Resolved class name mismatches and deprecated API usage
- **Improved workflow efficiency**: Streamlined function documentation processes
- **Enhanced type mapping**: More precise Hungarian notation type-to-prefix mapping

---

## v1.9.2 - 2025-11-07

### Documentation & Organization Release

**Focus**: Project organization, documentation standardization, and production release preparation

#### Ã°Å¸Å½Â¯ Major Improvements

**Documentation Organization:**

- Ã¢Å“â€¦ Created comprehensive `PROJECT_STRUCTURE.md` documenting entire project layout
- Ã¢Å“â€¦ Consolidated `DOCUMENTATION_INDEX.md` merging duplicate indexes
- Ã¢Å“â€¦ Enhanced `scripts/README.md` with categorization and workflows
- Ã¢Å“â€¦ Established markdown naming standards (`MARKDOWN_NAMING.md`)
- Ã¢Å“â€¦ Organized 40+ root-level files into clear categories

**Project Structure:**

- Ã¢Å“â€¦ Categorized all files by purpose (core, build, data, docs, scripts, tools)
- Ã¢Å“â€¦ Created visual directory trees with emoji icons for clarity
- Ã¢Å“â€¦ Defined clear guidelines for adding new files
- Ã¢Å“â€¦ Documented access patterns and usage workflows
- Ã¢Å“â€¦ Prepared 3-phase reorganization plan for future improvements

**Standards & Conventions:**

- Ã¢Å“â€¦ Established markdown file naming best practices (kebab-case)
- Ã¢Å“â€¦ Defined special file naming rules (README.md, CHANGELOG.md, etc.)
- Ã¢Å“â€¦ Created quick reference guides and checklists
- Ã¢Å“â€¦ Documented directory-specific naming patterns
- Ã¢Å“â€¦ Set up migration strategy for existing files

**Release Preparation:**

- Ã¢Å“â€¦ Created comprehensive release checklist (`RELEASE_CHECKLIST_v1.9.2.md`)
- Ã¢Å“â€¦ Verified version consistency across project (pom.xml 1.9.2)
- Ã¢Å“â€¦ Updated all documentation references
- Ã¢Å“â€¦ Prepared release notes and changelog
- Ã¢Å“â€¦ Ensured production-ready state

#### Ã°Å¸â€œÅ¡ New Documentation Files

| File | Purpose | Lines |
| ------ | --------- | ------- |
| `PROJECT_STRUCTURE.md` | Complete project organization guide | 450+ |
| `DOCUMENTATION_INDEX.md` | Consolidated master index | 300+ |
| `ORGANIZATION_SUMMARY.md` | Documentation of organization work | 350+ |
| `MARKDOWN_NAMING.md` | Quick reference for naming standards | 120+ |
| `.github/MARKDOWN_NAMING_GUIDE.md` | Comprehensive naming guide | 320+ |
| `scripts/README.md` (enhanced) | Scripts directory documentation | 400+ |
| `RELEASE_CHECKLIST_v1.9.2.md` | Release preparation checklist | 300+ |

#### Ã°Å¸â€Â§ Infrastructure Updates

- Ã¢Å“â€¦ Version consistency verification across all files
- Ã¢Å“â€¦ Build configuration validated (Maven 3.9+, Java 21)
- Ã¢Å“â€¦ Plugin deployment verified with Ghidra 11.4.2
- Ã¢Å“â€¦ Python dependencies current (`requirements.txt`)
- Ã¢Å“â€¦ All core functionality tested and working

#### Ã¢Å“â€¦ Quality Metrics

- **Documentation coverage**: 100% (all directories documented)
- **Version consistency**: Verified (pom.xml 1.9.2 is source of truth)
- **Build success rate**: 100% (clean builds passing)
- **API tool count**: 111 tools (108 analysis + 3 lifecycle)
- **Test coverage**: 53/53 read-only tools verified functional

#### Ã°Å¸â€œÅ  Organization Achievements

**Before November 2025:**

- 50+ files cluttered in root directory
- 2 separate documentation indexes (duplicate)
- Unclear file categorization
- No scripts directory documentation
- Difficult navigation and discovery

**After November 2025:**

- 40 organized root files with clear categories
- 1 consolidated master documentation index
- Complete project structure documentation
- Comprehensive scripts README with categorization
- Task-based navigation with multiple entry points
- Visual directory trees for clarity
- Established naming conventions and standards

#### Ã°Å¸Å¡â‚¬ Production Readiness

- Ã¢Å“â€¦ **Build System**: Maven clean package succeeds
- Ã¢Å“â€¦ **Plugin Deployment**: Loads successfully in Ghidra 11.4.2
- Ã¢Å“â€¦ **API Endpoints**: All 111 tools functional
- Ã¢Å“â€¦ **Documentation**: 100% coverage with cross-references
- Ã¢Å“â€¦ **Testing**: Core functionality verified
- Ã¢Å“â€¦ **Organization**: Well-structured and maintainable

---

## v1.8.4 - 2025-10-26

### Bug Fixes & Improvements - Read-Only Tools Testing

**Critical Fixes:**

- Ã¢Å“â€¦ **Fixed silent failures in `get_xrefs_to` and `get_xrefs_from`**
  - Previously returned empty output when no xrefs found
  - Now returns descriptive message: "No references found to/from address: 0x..."
  - Affects: Java plugin endpoints (lines 3120-3167)

- Ã¢Å“â€¦ **Completed `get_assembly_context` implementation**
  - Replaced placeholder response with actual assembly instruction retrieval
  - Returns context_before/context_after arrays with surrounding instructions
  - Adds mnemonic field and pattern detection (data_access, comparison, arithmetic, etc.)
  - Affects: Java plugin getAssemblyContext() method (lines 7223-7293)

- Ã¢Å“â€¦ **Completed `batch_decompile_xref_sources` usage extraction**
  - Replaced placeholder "usage_line" with actual code line extraction
  - Returns usage_lines array showing how target address is referenced in decompiled code
  - Adds xref_addresses array showing specific instruction addresses
  - Affects: Java plugin batchDecompileXrefSources() method (lines 7362-7411)

**Quality Improvements:**

- Ã¢Å“â€¦ **Improved `list_strings` filtering**
  - Added minimum length filter (4+ characters)
  - Added printable ratio requirement (80% printable ASCII)
  - Filters out single-byte hex strings like "\x83"
  - Returns meaningful message when no quality strings found
  - Affects: Java plugin listDefinedStrings() and new isQualityString() method (lines 3217-3272)

- Ã¢Å“â€¦ **Fixed `list_data_types` category filtering**
  - Previously only matched category paths (file names like "crtdefs.h")
  - Now also matches data type classifications (struct, enum, union, typedef, pointer, array)
  - Added new getDataTypeName() helper to determine type classification
  - Searching for "struct" now correctly returns Structure data types
  - Affects: Java plugin listDataTypes() and getDataTypeName() methods (lines 4683-4769)

### Testing

- Systematically tested all **53 read-only MCP tools** against D2Client.dll
- **100% success rate** across 6 categories:
  - Metadata & Connection (3 tools)
  - Listing (14 tools)
  - Get/Query (10 tools)
  - Analysis (12 tools)
  - Search (5 tools)
  - Advanced Analysis (9 tools)

### Impact

- More robust error handling with descriptive messages instead of silent failures
- Completion of previously stubbed implementations
- Better string detection quality (fewer false positives)
- Type-based data type filtering now works as expected
- All read-only tools verified functional and returning valid data

---

## v1.8.3 - 2025-10-26

### Removed Tools - API Cleanup

- Ã¢ÂÅ’ **Removed 3 redundant/non-functional MCP tools** (108 Ã¢â€ â€™ 105 tools)
  - `analyze_function_complexity` - Never implemented, returned placeholder JSON only
  - `analyze_data_types` - Superseded by comprehensive `analyze_data_region` tool
  - `auto_create_struct_from_memory` - Low-quality automated output, better workflow exists

### Rationale

- **analyze_function_complexity**: Marked "not yet implemented" for multiple versions, no demand
- **analyze_data_types**: Basic 18-line implementation completely replaced by `analyze_data_region` (200+ lines, comprehensive batch operation with xref mapping, boundary detection, stride analysis)
- **auto_create_struct_from_memory**: Naive field inference produced generic field_0, field_4 names without context; better workflow is `analyze_data_region` Ã¢â€ â€™ manual `create_struct` with meaningful names

### Impact

- Cleaner API surface with less confusion
- Removed dead code from both Python bridge and Java plugin
- No breaking changes for active users (tools were redundant or non-functional)
- Total MCP tools: **105 analysis + 6 script lifecycle = 111 tools**

---

## v1.8.2 - 2025-10-26

### New External Location Management Tools

- Ã¢Å“â€¦ **Three New MCP Tools** - External location management for ordinal import fixing
  - `list_external_locations()` - List all external locations (imports, ordinal imports)
  - `get_external_location()` - Get details about specific external location
  - `rename_external_location()` - Rename ordinal imports to actual function names
  - Enables mass fixing of broken ordinal-based imports when DLL functions change

### New Documentation

- Ã¢Å“â€¦ **`EXTERNAL_LOCATION_TOOLS.md`** - Complete API reference for external location tools
  - Full tool signatures and parameters
  - Use cases and examples
  - Integration with ordinal restoration workflow
  - Performance considerations and error handling
- Ã¢Å“â€¦ **`EXTERNAL_LOCATION_WORKFLOW.md`** - Quick-start workflow guide
  - Step-by-step workflow (5-15 minutes)
  - Common patterns and code examples
  - Troubleshooting guide
  - Performance tips for large binaries

### Implementation Details

- Added `listExternalLocations()` method to Java plugin (lines 10479-10509)
- Added `getExternalLocationDetails()` method to Java plugin (lines 10511-10562)
- Added `renameExternalLocation()` method to Java plugin (lines 10567-10626)
- Added corresponding HTTP endpoints for each method
- Fixed Ghidra API usage for ExternalLocationIterator and namespace retrieval
- All operations use Swing EDT for thread-safe Ghidra API access

**Impact**: Complete workflow for fixing ordinal-based imports - essential for binary analysis when external DLL functions change or ordinals shift

---

## v1.8.1 - 2025-10-25

### Documentation Reorganization

- Ã¢Å“â€¦ **Project Structure Overhaul** - Cleaned and reorganized entire documentation
  - Consolidated prompts: 12 files Ã¢â€ â€™ 8 focused workflow files
  - Created `docs/examples/` with punit/ and diablo2/ subdirectories
  - Moved structure discovery guides to `docs/guides/`
  - Created comprehensive `START_HERE.md` with multiple learning paths
  - Updated `DOCUMENTATION_INDEX.md` to reflect new structure
  - Removed ~70 obsolete files (old reports, duplicates, summaries)

### New Calling Convention

- Ã¢Å“â€¦ **__d2edicall Convention** - Diablo II EDI-based context passing
  - Documented in `docs/conventions/D2CALL_CONVENTION_REFERENCE.md`
  - Applied to BuildNearbyRoomsList function
  - Installed in x86win.cspec

### Bug Fixes

- Ã¢Å“â€¦ **Fixed DocumentFunctionWithClaude.java** - Windows compatibility
  - Resolved "claude: CreateProcess error=2"
  - Now uses full path: `%APPDATA%\npm\claude.cmd`
  - Changed keybinding from Ctrl+Shift+D to Ctrl+Shift+P

### New Files & Tools

- Ã¢Å“â€¦ **ghidra_scripts/** - Example Ghidra scripts
  - `DocumentFunctionWithClaude.java` - AI-assisted function documentation
  - `ClearCallReturnOverrides.java` - Clean orphaned flow overrides
- Ã¢Å“â€¦ **mcp-config.json** - Claude MCP configuration template
- Ã¢Å“â€¦ **mcp_function_processor.py** - Batch function processing automation
- Ã¢Å“â€¦ **hybrid function processor workflow** - Automated analysis workflows

### Enhanced Documentation

- Ã¢Å“â€¦ **examples/punit/** - Complete UnitAny structure case study (8 files)
- Ã¢Å“â€¦ **examples/diablo2/** - Diablo II structure references (2 files)
- Ã¢Å“â€¦ **conventions/** - Calling convention documentation (5 files)
- Ã¢Å“â€¦ **guides/** - Structure discovery methodology (4 files)

### Cleanup

- Ã¢ÂÅ’ Removed obsolete implementation/completion reports
- Ã¢ÂÅ’ Removed duplicate function documentation workflows
- Ã¢ÂÅ’ Removed old D2-specific installation guides
- Ã¢ÂÅ’ Removed temporary Python scripts and cleanup utilities

**Impact**: Better organization, easier navigation, reduced duplication, comprehensive examples

**See**: Tag [v1.8.1](https://github.com/bethington/ghidra-mcp/releases/tag/v1.8.1)

---

## v1.8.0 - 2025-10-16

### Major Features

- Ã¢Å“â€¦ **6 New Structure Field Analysis Tools** - Comprehensive struct field reverse engineering
  - `analyze_struct_field_usage` - Analyze field access patterns across functions
  - `get_field_access_context` - Get assembly/decompilation context for specific field offsets
  - `suggest_field_names` - AI-assisted field naming based on usage patterns
  - `inspect_memory_content` - Read raw bytes with string detection heuristics
  - `get_bulk_xrefs` - Batch xref retrieval for multiple addresses
  - `get_assembly_context` - Get assembly instructions with context for xref sources

### Documentation Suite

- Ã¢Å“â€¦ **6 Comprehensive Reverse Engineering Guides** (in `docs/guides/`)
  - CALL_RETURN_OVERRIDE_CLEANUP.md - Flow override debugging
  - EBP_REGISTER_REUSE_SOLUTIONS.md - Register reuse pattern analysis
  - LIST_DATA_BY_XREFS_GUIDE.md - Data analysis workflow
  - NORETURN_FIX_GUIDE.md - Non-returning function fixes
  - ORPHANED_CALL_RETURN_OVERRIDES.md - Orphaned override detection
  - REGISTER_REUSE_FIX_GUIDE.md - Complete register reuse fix workflow

- Ã¢Å“â€¦ **Enhanced Prompt Templates** (in `docs/prompts/`)
  - PLATE_COMMENT_EXAMPLES.md - Real-world examples
  - PLATE_COMMENT_FORMAT_GUIDE.md - Best practices
  - README.md - Prompt documentation index
  - OPTIMIZED_FUNCTION_DOCUMENTATION.md - Enhanced workflow

### Utility Scripts

- Ã¢Å“â€¦ **9 Reverse Engineering Scripts** (in `scripts/`)
  - ClearCallReturnOverrides.java - Clear orphaned flow overrides
  - b_extract_data_with_xrefs.py - Bulk data extraction
  - create_d2_typedefs.py - Type definition generation
  - populate_d2_structs.py - Structure population automation
  - test_data_xrefs_tool.py - Unit tests for xref tools
  - data extraction and function-processing helpers - automation utilities used during that release cycle

### Project Organization

- Ã¢Å“â€¦ **Restructured Documentation**
  - Release notes Ã¢â€ â€™ `docs/releases/v1.7.x/`
  - Code reviews Ã¢â€ â€™ `docs/code-reviews/`
  - Analysis data Ã¢â€ â€™ `docs/analysis/`
  - Guides consolidated in `docs/guides/`

### Changed Files

- `bridge_mcp_ghidra.py` (+585 lines) - 6 new MCP tools, enhanced field analysis
- `src/main/java/com/xebyte/GhidraMCPPlugin.java` (+188 lines) - Struct analysis endpoints
- `pom.xml` (Version 1.7.3 Ã¢â€ â€™ 1.8.0)
- `.gitignore` - Added `*.txt` for temporary files

**See**: Tag [v1.8.0](https://github.com/bethington/ghidra-mcp/releases/tag/v1.8.0)

---

## v1.7.3 - 2025-10-13

### Critical Bug Fix

- Ã¢Å“â€¦ **Fixed disassemble_bytes transaction commit** - Added missing `success = true` flag assignment before transaction commit, ensuring disassembled instructions are properly persisted to Ghidra database

### Impact

- **High** - All `disassemble_bytes` operations now correctly save changes
- Resolves issue where API reported success but changes were rolled back

### Testing

- Ã¢Å“â€¦ Verified with test case at address 0x6fb4ca14 (21 bytes)
- Ã¢Å“â€¦ Transaction commits successfully and persists across server restarts
- Ã¢Å“â€¦ Complete verification documented in `DISASSEMBLE_BYTES_VERIFICATION.md`

### Changed Files

- `src/main/java/com/xebyte/GhidraMCPPlugin.java` (Line 9716: Added `success = true`)
- `pom.xml` (Version 1.7.2 Ã¢â€ â€™ 1.7.3)
- `src/main/resources/extension.properties` (Version 1.7.2 Ã¢â€ â€™ 1.7.3)

**See**: [v1.7.3 Release Notes](V1.7.3_RELEASE_NOTES.md)

---

## v1.7.2 - 2025-10-12

### Critical Bug Fix

- Ã¢Å“â€¦ **Fixed disassemble_bytes connection abort** - Added explicit response flushing and enhanced error logging to prevent HTTP connection abort errors

### Documentation

- Ã¢Å“â€¦ Comprehensive code review documented in `CODE_REVIEW_2025-10-13.md`
- Ã¢Å“â€¦ Overall rating: 4/5 (Very Good) - Production-ready with minor improvements identified

**See**: [v1.7.2 Release Notes](V1.7.2_RELEASE_NOTES.md)

---

## v1.7.0 - 2025-10-11

### Major Features

- Ã¢Å“â€¦ **Variable storage control** - `set_variable_storage` endpoint for fixing register reuse issues
- Ã¢Å“â€¦ **Ghidra script automation** - `run_script` and `list_scripts` endpoints
- Ã¢Å“â€¦ **Forced decompilation** - `force_decompile` endpoint for cache clearing
- Ã¢Å“â€¦ **Flow override control** - `clear_instruction_flow_override` and `set_function_no_return` endpoints

### Capabilities

- **Register reuse fixes** - Resolve EBP and other register conflicts
- **Automated analysis** - Execute Python/Java Ghidra scripts programmatically
- **Flow analysis control** - Fix incorrect CALL_TERMINATOR overrides

**See**: [v1.7.0 Release Notes](V1.7.0_RELEASE_NOTES.md)

---

## v1.6.0 - 2025-10-10

### New Features

- Ã¢Å“â€¦ **7 New MCP Tools**: Validation, batch operations, and comprehensive analysis
  - `validate_function_prototype` - Pre-flight validation for function prototypes
  - `validate_data_type_exists` - Check if types exist before using them
  - `can_rename_at_address` - Determine address type and suggest operations
  - `batch_rename_variables` - Atomic multi-variable renaming with partial success
  - `analyze_function_complete` - Single-call comprehensive analysis (5+ calls Ã¢â€ â€™ 1)
  - `document_function_complete` - Atomic all-in-one documentation (15-20 calls Ã¢â€ â€™ 1)
  - `search_functions_enhanced` - Advanced search with filtering, regex, sorting

### Documentation

- Ã¢Å“â€¦ **Reorganized structure**: Created `docs/guides/`, `docs/releases/v1.6.0/`
- Ã¢Å“â€¦ **Renamed**: `RELEASE_NOTES.md` Ã¢â€ â€™ `CHANGELOG.md`
- Ã¢Å“â€¦ **Moved utility scripts** to `tools/` directory
- Ã¢Å“â€¦ **Removed redundancy**: 8 files consolidated or archived
- Ã¢Å“â€¦ **New prompt**: `FUNCTION_DOCUMENTATION_WORKFLOW.md`

### Performance

- **93% API call reduction** for complete function documentation
- **Atomic transactions** with rollback support
- **Pre-flight validation** prevents errors before execution

### Quality

- **Implementation verification**: 99/108 Python tools (91.7%) have Java endpoints
- **100% documentation coverage**: All 108 tools documented
- **Professional structure**: Industry-standard organization

**See**: [v1.6.0 Release Notes](docs/releases/v1.6.0/RELEASE_NOTES.md)

---

## v1.5.1 - 2025-01-10

### Critical Bug Fixes

- Ã¢Å“â€¦ **Fixed batch_set_comments JSON parsing error** - Eliminated ClassCastException that caused 90% of batch operation failures
- Ã¢Å“â€¦ **Added missing AtomicInteger import** - Resolved compilation issue

### New Features

- Ã¢Å“â€¦ **batch_create_labels endpoint** - Create multiple labels in single atomic transaction
- Ã¢Å“â€¦ **Enhanced JSON parsing** - Support for nested objects and arrays in batch operations
- Ã¢Å“â€¦ **ROADMAP v2.0 documentation** - All 10 placeholder tools clearly marked with implementation plans

### Performance Improvements

- Ã¢Å“â€¦ **91% reduction in API calls** - Function documentation workflow: 57 calls Ã¢â€ â€™ 5 calls
- Ã¢Å“â€¦ **Atomic transactions** - All-or-nothing semantics for batch operations
- Ã¢Å“â€¦ **Eliminated user interruption issues** - Batch operations prevent hook triggers

### Documentation Enhancements

- Ã¢Å“â€¦ **Improved rename_data documentation** - Clear explanation of "defined data" requirement
- Ã¢Å“â€¦ **Comprehensive ROADMAP** - Transparent status for all placeholder tools
- Ã¢Å“â€¦ **Organized documentation structure** - New docs/ subdirectories for better navigation

---

For older release details, see the [docs/releases/](docs/releases/) directory.
