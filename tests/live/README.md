# Live headless tier

These tests start the headless server this checkout builds, call its tools through the real
MCP bridge, and compare the program state those tools can read before and after. CI runs
them on pull requests into `dev` and `main` (`live-headless` in `.github/workflows/tests.yml`), and
`Build Status` fails when they fail.

## Run it

Build first: the server runs the jar in `build/libs` (or Maven's `target`), not your source.

```text
./gradlew buildExtension "-PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC"
GHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC pytest tests/live/ --no-cov
```

It needs `JAVA_HOME` (JDK 25) and takes about three minutes. Each test file starts its own
server on a free port with its own settings, project and sockets, and removes them
afterwards. The bridge is pinned to that server, so a Ghidra you have open is never touched.

Without `GHIDRA_INSTALL_DIR` the tests skip. CI sets `GHIDRA_MCP_LIVE_REQUIRED=1`, which turns
that skip into a failure.

## What it proves

- `test_reads.py`: each read tool answers with facts known about the benchmark program and
  changes no program. Refused writes change nothing either.
- `test_writes.py`: each write tool makes the changes its case lists **and no others** that
  `state.py` can see. The `dry_run` rehearsal before it leaves the program as it was.
- `test_project.py`: saved edits survive close, reopen, export and archive. Discarded edits are
  gone. An edit reaches only the program it names.

What a tool reports about itself is not evidence here. `state.py` reads functions, variables,
comments, labels, tags, data, types, references, equates, bookmarks, memory blocks, options and
property maps separately, and the test compares the two readings.

## Add a tool

`tests/unit/test_live_coverage.py` fails for a headless tool with no live case. Add a `Read` or
`Write` to the list that fits, or an entry with a reason in `UNPROVED` in `coverage.py`.

For a `Write`, run it once with empty `changes`: the failure prints every change the tool made.
Check each line against what the tool should do before you copy it into the case. An unexpected
line is a finding, not something to record. `clone_data_type` failed this way: it renamed the
type it was asked to copy.

If the tool changes something `state.py` does not read, add it there. Otherwise the test cannot
see that change.

## What it does not prove

A change that `state.py` does not read goes unnoticed. Data type categories, the values inside
enums and property maps, and instructions outside functions are examples. A case that expects no
change does not count as proof of its tool.

It does not cover the GUI plugin, tools that need a Ghidra Server, the archive service, scripts, or the debugger.
`UNPROVED` lists each tool and why.
