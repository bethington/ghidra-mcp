# Ghidra MCP: promotion kit (DRAFT)

Gathered 2026-10-09 from GitHub (issues, discussions, releases, contributors) and the repo.
Everything below is traceable to a public source. Nothing is invented or paraphrased into praise.
**Not published, not posted anywhere. Ben decides what goes out.**

## 1. Proof points (verifiable numbers)

| Claim | Number | Source |
| --- | --- | --- |
| GitHub stars | 5,132 | `gh repo view` |
| Forks | 256 | `gh repo view` |
| Release-asset downloads, all versions | ~73,800 (v6.0.0 alone: 29,358) | GitHub Releases API |
| Contributors | 30+ (860 commits from the maintainer; `heeen`, `huehuehuehueing`, `PJ-Zetier` each 46-66) | contributors API |
| MCP tools | 253 (212 on both GUI and headless) | `tests/endpoints.json` |
| Modes | GUI plugin, headless server, Docker | README |
| License | Apache-2.0 | repo |
| Age | Created 2025-08-30; 37 tagged releases in ~13 months | releases API |
| Third-party packaging | Arch Linux AUR (`ghidra-mcp`, `ghidra-mcp-git`), maintained by @Mordaur | Discussion #32 |
| Open-source tooling support | JetBrains Open Source Support Program | README |

## 2. What users have actually said (public, verbatim, short)

Honest count: **few unprompted success stories exist publicly.** Most issue traffic is bug and install reports.
These are the usable ones.

| Who | Where | Quote | Strength |
| --- | --- | --- | --- |
| @zarif98 | Discussion #138 "Just wanted to say you're a beast!" | "Been using this for some of my decomp projects and it works awesome!" | Direct praise, real use |
| @Mordaur | Discussion #32 | "i use this mcp often and like to tinker around with it" and "It has come a long way since LaurieWired's initial release. keep up the good work." | Praise plus a maintained AUR package |
| @Myratec | Issue #435 (replying to a "don't install this" post) | "Already used it twice. It did what it should do." | Unprompted defence, but a thin quote |
| @jdmichaud | Issue #114 | "I had some success on this recently" (a native Java MCP SDK branch) | Contributor-level adoption, not end-user praise |
| @loudar | Issue #249 | "Works now" (after a deploy workaround) | Weak, skip |

### 2b. Hacker News (found 2026-10-09 via the HN Algolia API)

- **Show HN: "Ghidra MCP Server - 110 tools for AI-assisted reverse engineering"**, 2026-02-04, submitted by `xerzes`: **298 points, 68 comments**. <https://news.ycombinator.com/item?id=46882389>
- **Direct success, names this repo:** `comandillos`, 2026-08-26, in an unrelated thread (story 49449507): "https://github.com/bethington/ghidra-mcp . Works flawlessly." <https://news.ycombinator.com/item?id=49453394>
- **Not usable as endorsements of this repo.** Commenters in the Show HN thread posted real wins, but the thread covers several Ghidra MCP servers and none of these says it used this one:
  `grosswait` (reversed a ransomware encryptor, "Saved terabytes of data"; other MCP), `MaxLeiter` (one-to-one TypeScript port of an arcade game; tool unspecified), `Alifatisk` ("It did a incredible job"; multiple tools). Cite them only as "people in the thread of our launch", never as users of the project.
- **Criticism to expect** (same thread and the Aug thread): 110 tools is too much context noise (`stingraycharles`, `rcarmo`, `underlines`), install trouble (`JasonADrury`, `gcormier`), "slopfest README" (`badatnames`, `nananana9`). The lazy tool-group loading and the shorter README are the answers.
- A 4th HN hit (`nunobrito`, Mar 2026, "Agentic, fully-automated reverse engineering") mentions the project; context not checked.
- Third-party blog using Ghidra + Claude + MCP: Quesma's "Reverse Engineering River Raid with Claude, Ghidra, and MCP" (tool not verified as this repo).

Roughly 1 verified, quotable, repo-specific HN success (`comandillos`) plus a 298-point launch.

**Before using any quote publicly:** ask the author. Per CLAUDE.md, community text is theirs.
Drafting outreach is fine; posting it needs Ben's click through `/triage`.

## 3. Ecosystem signals (stronger than quotes)

- **Packaged by others.** The AUR packages exist because someone wanted it on their distro and kept maintaining it.
- **Built on by others.** @jdmichaud wrote a Java MCP SDK branch. @heeen added fuzzy function matching, UDS transport and a headless lifecycle. @RocketMaDev wants a direct-HTTP path to save tokens.
- **Reports are detailed.** Issues such as #156 (decompiler leak), #207 and #209 got root-cause analyses from users, which only happens when people use a tool hard.
- **Origin.** Derived from LaurieWired/GhidraMCP (Aug 2025), then substantially rewritten. Credit is already in README and NOTICE.

## 4. First-party results (Ben's own work; verify numbers before publishing)

These come from project memory notes, not from public sources. They are the project's best case studies, but each number needs re-checking against its repo before it goes in a post.

- Large-scale D2 binary documentation across many game versions (cross-version propagation, BSim identification).
- BSim identification rule: sim >= 0.95, significance >= 30, tie means abstain, giving precision 1.0 at 21.8% coverage.
- A conformance lab with PDB ground truth (661 functions) that exposed how often "documented" was not "correct".
- Game.exe reconstruction to a playable world, with a falsify loop (8 refuted, 8 fixed, 211/211).

These belong to `d2-game-exe` / D2MOO. Link to those repos rather than copying them here.

## 5. Draft copy (edit freely)

**One-liner**
> 253 MCP tools that let an AI assistant do real reverse engineering in Ghidra: GUI or headless, with naming and documentation conventions enforced by the tools themselves.

**Short post**
> Ghidra MCP: 5,000+ stars, 70K+ release downloads, 30+ contributors. Plug Claude (or any MCP client) into Ghidra and let it decompile, rename, retype, build structs and document whole binaries. Runs in the GUI or headless in Docker. The tools enforce Hungarian-notation, naming and plate-comment conventions, so a long AI session stays consistent. Apache-2.0. github.com/bethington/ghidra-mcp

**What makes it different** (all true in the code today)
1. Convention enforcement in the tool layer, not the prompt.
2. Guards against destructive writes (the eviction guard refuses to clear named globals).
3. Lazy tool-group loading so 253 tools do not flood the context window.
4. Headless server, Docker image and a Gradle/Maven build.
5. An offline test tier with a strict fake of the plugin's HTTP surface.

## 6. Gaps to close if you want real testimonials

1. Add a **"Show and tell"** pinned discussion asking users to share what they reversed. Draft only; posting is your call.
2. Message the four people above for permission to quote them (drafts in your voice on request).
3. Add a "Used by / Built on" README section once two or three people say yes (AUR maintainer is the easiest first).
4. Capture one end-to-end case study with real before/after screenshots from your own corpus. That will outsell any quote.
