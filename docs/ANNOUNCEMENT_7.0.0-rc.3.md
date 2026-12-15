# 7.0.0-rc.3 announcement drafts

Release: <https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.3> (pre-release, published 2026-10-14, from `release/7.0`).
Format follows the rc.2 post on X (@XerzesX, 2026-10-09): one post, "is out", the concrete changes, "Looking for testers:", the link.
Facts come from the release, `CHANGELOG.md` and the README on `release/7.0`. **Nothing here has been posted.**

What rc.3 adds over rc.2, and nothing else:

- #509 (Antonio Vázquez): decompiled C from `get_functions`, `force_decompile`, `analyze_function_complete` and `analyze_for_documentation` carries `language_id` + `variant`. Where the processor has more than one SLEIGH decoder (PowerPC vs PowerPC VLE, ARM) it adds `variant_ambiguous` + candidates. An optional `variant=` is checked, and a contradicted one is refused. x86 stays quiet. `get_language_metadata` lists `available_variants`.
- README opens with a 5-step install from the release files: no clone, no build (#500).
- Support levels written down: tagged releases stable, RCs and `main` beta, `dev` experimental (#568).
- Still 209 tools, Ghidra 12.1.4. The live regression tier passed on this exact code.

---

## A. X post (single, matches the rc.2 post)

> Ghidra MCP 7.0.0-rc.3 is out. Install is now 5 steps from the release files, no clone or build. Decompiled C now says which SLEIGH variant produced it, so a wrong PowerPC VLE guess can't hide. Still 209 tools. Looking for testers: github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.3

**Optional reply thread**

1. > What's new since rc.2: get_functions, force_decompile and the analysis composites stamp language_id + variant on every decompile. Pass variant= and a contradicted guess is refused instead of answered. x86 stays quiet. Thanks to Antonio Vázquez for #509.
2. > If any of the 5 install steps trips you up, that's the bug I want. Open an issue with the step and what you saw.
3. > Final 7.0.0 ships from this branch in about a week if nothing breaks. Tagged releases are stable; RCs are beta. Test on something you can afford to lose.

---

## B. GitHub Discussion (Announcements)

**Title:** 7.0.0-rc.3: last call for testers before 7.0.0

7.0.0-rc.3 is up as a pre-release: https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.3

It's rc.2 plus two things. If nothing serious turns up in about a week, 7.0.0 final ships from the same branch.

**Decompiled code says which language variant produced it.** Ghidra picks a SLEIGH variant when it imports a binary, and on some processors it's a guess. PowerPC and PowerPC VLE decode the same bytes differently, and the wrong one gives you C that looks fine and is wrong. `get_functions`, `force_decompile`, `analyze_function_complete` and `analyze_for_documentation` now stamp `language_id` and `variant` on decompiled output. On processors with more than one decoder they also flag `variant_ambiguous`. Pass `variant=` if you know what the binary should be, and a mismatch is refused instead of answered. x86 is unaffected. `get_language_metadata` lists the legal values. Thanks to @antoniovazquezblanco (#509).

**Install from the release files.** The README now starts with five steps: install the extension zip, enable the plugin, check `/check_connection`, `uv tool install` the bridge wheel, point your client at it. No clone, no build (#500).

**What I'd like tested**

- The five-step install on a clean machine. If a step is wrong or unclear, that's a bug.
- PowerPC, ARM or other multi-variant binaries with the new `variant` fields.
- Anything you used in rc.2 that behaves differently now.

**Which version to run.** Tagged releases are stable. Release candidates and `main` are beta: live-tested, but shapes can still change before final. `dev` is experimental and already has 7.1 work on it.

Issues with the tool name and what you were doing are the most useful reports.

---

## C. Short version (Reddit r/ReverseEngineering, Discord)

> Ghidra MCP 7.0.0-rc.3 (pre-release): install is now 5 steps from the release files, and decompiled C is stamped with the SLEIGH variant that produced it, so a wrong PowerPC/VLE guess shows up instead of hiding. 209 tools, Ghidra 12.1.4. Final in about a week if nothing breaks. https://github.com/bethington/ghidra-mcp/releases/tag/v7.0.0-rc.3

---

## Before posting

- [ ] X counts a link as 23 characters. On that basis the main post is 254 and the replies are 253 / 112 / 153. Confirm in the composer.
- [ ] rc.2 went out twice on X (18:20 with a link card, 18:29 with the full URL). Pick one style for rc.3.
- [ ] @MalwareBibleJP picked up rc.2 (2.8K views). Optionally reply there with the rc.3 link.
- [ ] Antonio's X handle is unknown; the thread credits him by name. Swap in the handle if he has one.
- [ ] Per repo policy, these are public posts. You post them.
