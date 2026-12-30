# Key gotchas

Moved from `CLAUDE.md`. Read before upgrading Ghidra, deploying, or touching
shared-server or multi-program code.

## Key Gotchas

- **On this machine `java` on PATH is 21 and Ghidra 12.2 needs 25** -- set `JAVA_HOME` to `C:\Program Files\Eclipse Adoptium\jdk-25.0.5.8-hotspot` for Gradle, Maven and `tools.setup`. Ghidra itself reads `java_home.save`.
- **Ghidra 12.2 read-only is NOT a SLEIGH bump** -- x86 stayed at 4.9 while `ProgramDB.DB_VERSION` went 32 -> 33, so `tools/upgrade_project_language.py` does not address it. The README's `analyzeHeadless ... -process` command does. 12.2 also enforces TLS server authentication, so a shared server's certificate must be in the client's trust store before `/server/status` reports `connected`.
- **A Ghidra upgrade can silently make every program read-only** -- a SLEIGH language bump (e.g. x86 4.6 -> 4.7) leaves old programs openable read-only but refuses read-write, and on a shared project that compounds with "not checked out" into one indistinguishable symptom. Fix: `python tools/upgrade_project_language.py` (dry run) then `--apply`. Check this FIRST after any Ghidra version change.
- **Decompiler output is only as correct as the language variant** -- Ghidra's loader GUESSES the variant column, and a wrong guess yields pseudocode that is syntactically perfect and fictional. Every response carrying decompiler C is stamped `language_id` + `variant`; `variant=` is optional on the four C-returning endpoints and a contradicted one is refused (`variant_mismatch`). x86 is never ambiguous (one `x86.sla`), PowerPC/ARM/MIPS often are. The server cannot re-decode: fix a wrong variant with `import_file(language=...)` or Language > Set Language. Full reasoning and measurements: the `LanguageVariants.java` row of [docs/TESTING_MATRIX.md](../TESTING_MATRIX.md).
- **Ghidra overwrites FrontEndTool.xml on exit** -- deploy must patch AFTER Ghidra exits
- **Shared server renames not persisted by save_program** -- must checkin to persist
- **Max ~5 shared server programs open at once** -- opening 20+ crashes Ghidra
- **`switch_program` changes the server-wide current program** -- for multi-version work pass `program=<full project path>` on each call instead. Names resolve through `ProjectProgramProvider.match` (exact path, exact name, then a unique substring), so a bare name like `D2Common.dll` that several version folders share is an error listing the candidates, not the first hit
- **Plate comment `\n` creates literal text**, not newlines -- use actual multi-line text
- **GUI operations from HTTP threads** must reach the Swing thread with `SwingUtilities.invokeAndWait()` (or Ghidra's `Swing.runNow`). Both servers run tool bodies on the request thread; reads/writes go through `executeRead`/`executeWrite`. Window-driving code hops itself — see [ARCHITECTURE.md](../ARCHITECTURE.md)
