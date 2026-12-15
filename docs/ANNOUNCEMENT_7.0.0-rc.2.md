# 7.0.0-rc.2 announcement drafts

Release: <https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.2> (pre-release, published 2026-10-09).
Facts below come from `CHANGELOG.md`, `tests/endpoints.json` (209 endpoints) and the release page. **Nothing here has been posted.**

Heads-up: `CLAUDE.md` still says 253 tools and 12.1.4 appears only partly; the catalog, README and release page say **209**. These drafts use 209.

---

## A. GitHub Discussion (Announcements) / release blog post

**Title:** Ghidra MCP 7.0.0-rc.2 is out: fewer tools, one JSON contract, and I need testers

7.0.0-rc.2 is up as a pre-release: https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.2

7.0.0 is a cleanup release. The tool surface went from 272 to **209**. Fewer tools means less context spent on tool definitions, which was the most common complaint after the launch thread. Nothing was removed without a replacement; every removed tool is named in the [migration guide](docs/project-management/MIGRATION_7.0.0_TOOL_CONSOLIDATION.md), and a test checks that each one has a successor.

**What changed**

- **`get_functions` replaces nine function readers.** One call reads a function.
- **`apply_documentation` replaces both documentation writers.** One tool writes a function's name, prototype, variable types, comments and labels. Each step reports its own result, and one failing entry doesn't stop a batch.
- **GUI and headless now share one set of names.** Program, version-control and CodeBrowser operations are shared services. 186 of the 209 tools run on both servers.
- **One JSON response contract** and a **MCP conformance suite**, so clients get the same shapes everywhere.
- **A bridge that follows the MCP protocol** where it used to approximate it, and a container image for it.
- **Writes that lost work or reported success for things that didn't happen are fixed.** See "Fixed" in the CHANGELOG (#569).
- **A release gate that can block.** A tagged release now needs recorded evidence of a live regression run against the exact source. It used to be skippable by accident.
- **Diablo II-specific content moved out** to its own repo. This one is for any binary.
- Built and tested against **Ghidra 12.1.4**.

**Breaking, so read this if you script against it**

53 tools were removed and 9 added since rc.1. If you call `/apply_function_documentation`, `/batch_apply_documentation`, or the old function readers directly, check the migration guide first.

**What I need from you**

Run it on a real binary and tell me what breaks. Install is the same as before (extension zip, then the bridge wheel). Bugs and "this tool I used is missing" reports are the most useful kind: open an issue with the tool name and what you were doing.

Thank you to everyone who filed issues and sent patches since the last release. A lot of this release is your reports.

---

## B. X post (single, under 280 characters)

> Ghidra MCP 7.0.0-rc.2 is out. 272 tools -> 209, one call reads a function, one call writes its documentation, GUI and headless share the same names. 53 removed, all mapped in a migration guide. Looking for testers: github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.2

(About 240 characters with X counting the link as 23; confirm in the composer.)

**Optional reply thread**

1. > What changed: `get_functions` replaces nine readers, `apply_documentation` replaces two writers, one JSON response contract, a conformance suite for the MCP bridge, and a release gate that now requires a recorded live regression.
2. > If you script against the old tool names, read the migration guide before upgrading. Every removed tool has a named successor and a test checks it.
3. > Built for Ghidra 12.1.4. It's a pre-release, so please test on something you can afford to lose and file what breaks.

---

## C. Short version (Reddit r/ReverseEngineering, Discord, HN comment)

> Ghidra MCP 7.0.0-rc.2 (pre-release): the tool surface is down to 209 from 272. `get_functions` reads a function in one call, `apply_documentation` writes one in one call, and GUI and headless share names. 53 tools removed since rc.1, each mapped in the migration guide. Needs testers on real binaries. Notes: https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.2

---

## Before posting

- [ ] Confirm the 272 -> 209 framing. 272 was the pre-consolidation catalog, but 6.0.0's published count may differ. Check `CHANGELOG.md` line ~7-22 if you want "since 6.0.0" instead.
- [ ] The "53 removed, 9 added" figure is *since rc.1*, not since 6.0.0.
- [ ] Add a screenshot or GIF if you have one. Posts with an image get far more reach on X.
- [ ] Per repo policy, a Discussion or X post is public content. You post it, or approve it.
