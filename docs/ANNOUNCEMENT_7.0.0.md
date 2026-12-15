# 7.0.0 announcement drafts

Release: <https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0> (published 2026-10-21, Latest).
Neither rc.3 announcement went out, so these tell the whole 6.0.0 -> 7.0.0 story. Format follows the rc.2 X post (@XerzesX, 2026-10-09): one post, what changed in concrete numbers, the link.
Facts: `tests/endpoints.json` at v6.0.0 (272) and v7.0.0 (209; 186 on both servers), `CHANGELOG.md`, the migration guide, the release page. **Nothing here has been posted.**

---

## A. X post

> Ghidra MCP 7.0.0 is out. 272 tools -> 209: one call reads a function, one writes its docs, GUI and headless share names, every response is JSON. Installs in 5 steps from the release files. Every removed tool is in the migration guide. github.com/bethington/ghidra-mcp/releases/tag/v7.0.0

**Optional reply thread**

1. > Also new: decompiled C says which SLEIGH variant produced it, so a wrong PowerPC VLE guess shows up instead of hiding. Thanks to Antonio Vázquez. Built for Ghidra 12.1.4.
2. > A release now can't ship without a recorded live regression run against the exact source. It used to be skippable by accident.
3. > Thanks to @heeen for 40 commits of consolidation and fixes, and to everyone who filed issues and sent patches since 6.0.

---

## B. GitHub Discussion (Announcements)

**Title:** Ghidra MCP 7.0.0 is out

7.0.0 is out: https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0

This is a cleanup release, and it's a major version because tools were removed. The surface went from 272 tools to **209**, which means less context spent on tool definitions, the most common complaint since launch. Nothing was removed without a replacement: every removed tool is named in the [migration guide](https://github.com/bethington/ghidra-mcp/blob/main/docs/project-management/MIGRATION_7.0.0_TOOL_CONSOLIDATION.md) with its successor, and a test checks that each one has one.

**What changed**

- **`get_functions` reads a function in one call**, replacing nine readers. Ask for the fields you need; it only decompiles when you ask for decompiled code.
- **`apply_documentation` writes one in one call**: name, prototype, variable types, comments and labels. Each step reports its own result.
- **GUI and headless share one set of names.** 186 of the 209 tools run on both servers.
- **One JSON response contract**, checked by a conformance suite, so clients get the same shapes everywhere.
- **Decompiled C says which SLEIGH variant produced it.** On processors where Ghidra's import had to guess (PowerPC vs PowerPC VLE, ARM), the output is flagged, and `variant=` lets you assert what the binary should be. Thanks @antoniovazquezblanco (#509).
- **Install from the release files in five steps**, no clone and no build. The README now starts with them (#500).
- **Writes that lost work or reported success for things that didn't happen are fixed**, including three found by @lzhMeow during the release-candidate soak (#598, #599, #600).
- **A release gate that can block.** A tagged release needs recorded evidence of a live regression run against the exact source.
- Built and tested against **Ghidra 12.1.4**.

**Upgrading**

If you call tools by name from scripts, read the migration guide first. If you only use it through an AI client, update the extension and the bridge and you're done.

One known limitation: two parameters (`apply_data_classification.type_definition`, `get_assembly_context.xref_sources`) are now advertised with an untyped schema so they can take JSON objects. Clients with a strict schema dialect, Gemini in particular, may reject those two tools. Neither is loaded by default.

**Which version to run**

Tagged releases like this one are stable. Release candidates and `main` are beta. `dev` is experimental and already has 7.1 work on it.

Thanks to @heeen for 40 commits of consolidation and fixes, to @antoniovazquezblanco, @lzhMeow, @x42en and everyone else who sent patches, and to everyone who filed issues. A lot of this release is your reports.

---

## C. Reddit r/ReverseEngineering (link post)

**Title:** Ghidra MCP 7.0.0: 272 tools down to 209, one call to read a function, GUI and headless share names

**Link:** https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0

---

## Before posting

- [ ] X counts a link as 23 characters; the main post is under 280 on that basis. Confirm in the composer.
- [ ] Reddit: check the subreddit's current rules on tool posts before submitting.
- [ ] @MalwareBibleJP picked up rc.2 (2.8K views); a reply there with the 7.0.0 link could help reach.
- [ ] Per repo policy, these are public posts. You post them.
