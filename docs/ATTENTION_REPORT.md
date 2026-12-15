# Ghidra MCP: attention report

Snapshot taken **2026-10-09**. Sources: GitHub API, Hacker News (Algolia API), X (Ben's logged-in Chrome, read-only), and four MCP directories.
Every item links to its source or says how to find it. Where a post does not name this repo, the report says so.
Companion to [PROMOTION_KIT.md](PROMOTION_KIT.md), which holds the draft copy.

> **Honesty rules used here.** (1) A post counts as "about this project" only if it names `bethington/ghidra-mcp` or `@XerzesX`.
> Posts about LaurieWired's original GhidraMCP are listed separately. (2) Quotes are verbatim and short. (3) Nothing here has been posted or sent anywhere.
> (4) Ask the author before using a quote in marketing.

## 1. Summary

| Signal | Number / fact |
| --- | --- |
| GitHub | 5,132 stars, 256 forks, ~73,800 release-asset downloads, 30+ contributors |
| Hacker News launch (Show HN, 2026-02-04) | **298 points, 68 comments** |
| X: posts naming the repo found | **~30** across Feb to Oct 2026, from search |
| X: biggest single reach | `@aisearchio` 974 likes / 54 reposts; `@0x0SojalSec` 513 likes / 55 reposts; `@Dinosn` 331 likes / 68 reposts |
| Attention is accelerating | 13 of the 25 posts in the newest feed are from Oct 2-8 2026 |
| Third-party packaging | Arch AUR (`ghidra-mcp`, `ghidra-mcp-git`) |
| Named by an AI | Grok recommended it as "the top Ghidra MCP pick" (2026-05-07). Not a user endorsement; do not quote as one |

## 2. Verified success stories (name this repo or Ben)

These are the strongest items. Each is a person reporting something they did.

| Who | Date | What they said | Reach | Link |
| --- | --- | --- | --- | --- |
| **@casapiara** (Malik Piara) | 2026-05-03 | "This week, I was able to reverse engineer parts of the original 40 years-old software (MS-DOS) and the 2008 version thanks to @lauriewired and @xerzesx work on GhidraMCP. It would have taken me at least 2 more years of development." | 3 likes | permalink not captured; search `from:casapiara ghidra` |
| **@nikooo777** (Niko Storni) | 2026-06-05 | "I successfully reversed the famous music app to download my own liked songs with Codex and Claude :) I highly suggest taking a look at this MCP" | 3 likes | [post](https://x.com/nikooo777/status/2063013541213270203) |
| **@nikooo777** | 2026-04-09 | "try this one too, it's really good" | 65 likes, 4 reposts | [post](https://x.com/nikooo777/status/2042387397292311029) |
| **@wickerwaka** (Martin Donlon) | 2026-05-06 | "I wanted to understand better how audio works on the PGM so, after hearing about other peoples successes, I put gpt-5.4 and ghidra on the task using [this repo]. It did a pretty solid job of producing readable (not compilable) C code." | 23 likes | [post](https://x.com/wickerwaka/status/2052023578833592617) |
| **@mouse_soft_y** (ゆま) | 2026-06-10 | "For reverse compiling and binary analysis, I recommend codex+ghidra mcp ... There are various versions of ghidra mcp, but the bethington version is the one I recommend. It automates everything from import onward." (translated from Japanese) | 12 likes | [post](https://x.com/mouse_soft_y/status/2064663031783764320) |
| **@0xfluxsec** (flux) | 2026-04-03 | "Im using this plugin for Ghidra which runs an MCP server [repo] which is maintained by @XerzesX, a fork of @lauriewired initial work which is incompat with modern Ghidra afaict." | 3 likes | [post](https://x.com/0xfluxsec/status/2040133518148182152) |
| **@HaseebMir91** (Haseeb Mir) | 2026-10-08 | "Reverse engineering binaries by hand is officially becoming obsolete. @Veedubin hooked up OpenCode with 15 specialized agents and 265 MCP tools to automate decompilation. The stack pulls in @bethington Ghidra MCP server with 245 native tools alongside radare2 and ILSpy." | 1 like | [post](https://x.com/HaseebMir91/status/2108232512510083200) |
| **Hacker News, `comandillos`** | 2026-08-26 | "https://github.com/bethington/ghidra-mcp . Works flawlessly." | n/a | [comment](https://news.ycombinator.com/item?id=49453394) |

Follow-up leads:
- `@Veedubin`: built an OpenCode stack of 15 agents and 265 MCP tools that includes this server. A real downstream integration. Worth a DM.
- `@casapiara`: credits "@xerzesx work" directly. The best personal testimonial, and the project it mentions (a 40-year-old MS-DOS program) is a good case study.

## 3. Amplification posts (large reach, short endorsements)

| Who | Date | Text | Likes / reposts | Link |
| --- | --- | --- | --- | --- |
| @aisearchio (AI Search) | 2026-10-04 | "Another helpful MCP for AI agents to reverse engineer games [repo]" | **974 / 54** | [post](https://x.com/aisearchio/status/2106873484760805759) |
| @0x0SojalSec (Md Ismail Sojal) | 2026-10-08 | "AI reverse-engineer games and binaries through Ghidra with 200+ tools. Ghidra MCP gives AI agents deep access to Ghidra's capabilities for game binaries and complex software binary analysis." | **513 / 55** | [post](https://x.com/0x0SojalSec/status/2108031166502896035) |
| @Dinosn (Nicolas Krassas) | 2026-02-25 | "ghidra-mcp v3.0.0 - 179 MCP tools for AI-powered reverse engineering (full headless, Ghidra Server)" | **331 / 68** | [post](https://x.com/Dinosn/status/2026665268622020643) |
| @embee_research (Matthew) | 2026-10-04 | Image post that surfaced in the search; text not captured | 105 / 21 | [post](https://x.com/embee_research/status/2106849008711081998) |
| @foley2k2 | 2026-07-28 | "I wondered if this existed, not surprised." | 39 / 2 | [post](https://x.com/foley2k2/status/2082067049145082018) |
| @ITangoI | 2026-10-04 | "You can just do it" (reply in a thread) | 28 / 0 | [post](https://x.com/ITangoI/status/2106859683462180871) |

Other mentions, low reach: @davidarngar ("Another useful MCP for AI agents focused on game reverse engineering"), @RepoGems, @the_osps, @zVooDooMedic and @Jasonviipers (curated repo lists), @ngnicky (Korean README summary), @hulitw (Chinese, "this one"), @kmad ("Yeah the ghidra MCP will certainly accelerate that timeline"), @hackernewsj (Japanese translation of the Show HN), @ce_aj100 ("What about using Ghidra MCP and reverse engineering core tech behind these softwares?").

The Oct 2-8 cluster (aisearchio, 0x0SojalSec, embee_research, ITangoI, davidarngar, RepoGems, Jasonviipers) suggests the project was recently picked up by an AI/game-modding audience. It is the strongest recent signal, and most of it is link-sharing rather than usage reports.

## 4. Recommendations and questions from the community

- `@awakecoding` (Marc-André Moreau), 2026-05-05: asked which of "the zillion MCP servers wrapping Ghidra" he should use alongside IDA. Public evidence that people are shopping for exactly this and finding the field crowded.
- `@dagelf`, 2026-05-07, asked Grok which Ghidra MCP is best; **Grok replied** that "the top Ghidra MCP pick right now is bethington/ghidra-mcp (fork of LaurieWired's popular one)". An AI's answer, useful as SEO-style evidence that models know the project, not as a testimonial.
- Not about this repo, but adjacent: `@paulovitorjp` posted Oct 6 about a SLEIGH spec and z/OS loaders so "libghidra and ghidra-mcp workflows can now reach mainframe binaries", tagging `@XerzesX`. An ecosystem reference.

## 5. Hacker News

- **Show HN: Ghidra MCP Server – 110 tools for AI-assisted reverse engineering**, 2026-02-04: **298 points, 68 comments**. [Thread](https://news.ycombinator.com/item?id=46882389). Submitted by `xerzes` (this is Ben's account; the X handle is @XerzesX).
- Positive comments in the thread were about Ghidra-plus-LLM in general, not necessarily this repo: a ransomware-encryptor reversal ("Saved terabytes of data"), a one-to-one TypeScript port of an arcade game, a 30-year-old game decompile. Cite as "reaction on our launch thread", not as users of the project.
- **Criticism raised:** 110 tools is too much context; install trouble; "slopfest README" (Aug 2026 thread). See the response column in section 8.
- Separate mention in the Aug 2026 HN thread by `comandillos` (section 2).

## 6. Directories and aggregators

No directory shows user reviews. They do show:
[Glama](https://glama.ai/mcp/servers/bethington/ghidra-mcp) (badges, OpenSSF Scorecard), [LibHunt](https://www.libhunt.com/r/ghidra-mcp) (7 mentions, activity score 9.8), [mdskills](https://www.mdskills.ai/mcp-servers/ghidra-mcp) (automated 9.2/10 "Skill Advisor" score, not a user rating), [FeedBagel](https://feedbagel.com/post/ghidra-mcp-server-194-tools-for-ai-powered-reverse-engineering) (README restatement via HN). A dev.to article (Apr 2026) says "Inspired by GhidraMCP's lazy tool loading pattern"; unchecked which project it means.

## 7. GitHub-side signals

- 30+ contributors; `heeen`, `huehuehuehueing`, `PJ-Zetier`, `LaurieWired` each have 46+ commits.
- Arch AUR packages by `Mordaur` (Discussion #32): "It has come a long way since LaurieWired's initial release."
- Discussion #138, `zarif98`: "Been using this for some of my decomp projects and it works awesome!"
- Issue #435: `Myratec` pushed back on a "don't install this" post: "Already used it twice. It did what it should do."

## 8. Themes and what to do about them

| Theme | Evidence | Response |
| --- | --- | --- |
| "Games and game modding" is the hook | aisearchio, Sojal, davidarngar, Jasonviipers, wickerwaka (arcade audio), casapiara (MS-DOS) | Lead promotion with game RE. D2 work is the natural case study |
| Codex/Claude/OpenCode pairing | nikooo777, mouse_soft_y, HaseebMir91 | Show client-agnostic setup, not only Claude |
| Crowded field, "which one?" | awakecoding, dagelf, HN comments about ReVa/GhidrAssist | Publish an honest comparison page. The HN reply already exists in Ben's own words |
| Too many tools / context cost | HN | Document lazy tool-group loading prominently |
| Install friction, README tone | HN, issues | Shorter README, link INSTALL_GUI.md first |

## 8b. Update 2026-10-21: more X and GitHub evidence

### New X posts naming this repo

| Who | Date | What they said | Link |
| --- | --- | --- | --- |
| **@snelstack** | 2026-10-14 | "GHIDRA WITH AN MCP SERVER. For native C and C++ binaries ... The bethington ghidra-mcp server gives an agent 256 tools to decompile, document and debug. Ghidra itself is free." (point 3 of a thread on reverse-engineering tools) | permalink not captured; search `from:snelstack ghidra` |
| @foley2k2 | 2026-07-28 | the earlier "I wondered if this existed" reply is on a post with ~2.5K views | [post](https://x.com/foley2k2/status/2082067049145082018) |
| @mouse_soft_y | 2026-06-10 | the "bethington version is the one I recommend" post has ~783 views | [post](https://x.com/mouse_soft_y/status/2064663031783764320) |

### Success stories about Ghidra MCP in general (do not name this repo)

Useful as category evidence ("people are doing this and it works"), but **do not attribute them to this project**:

- **@thinkyhead** (Scott Lahteine), 2026-10-05: used Ghidra with Hermes to deconstruct two Amiga games he wrote in 1990-91, "a great success." He names LaurieWired's plugin.
- **@IntuitMachine**, 2026-10-08: someone reverse-engineered the Plex app on a 2019 LG TV with "Ghidra MCP and Claude Code" and wrote their own client (C to Rust, custom OpenGL UI).
- **@hkashfi** (Hamid Kashfi), 2026-01-15: did "the entire workflow of a reverse-engineering heavy gig for a customer" without opening Ghidra's GUI, with gpt-5.2-codex.
- **@pmigdal**, 2026-02-10: no RE experience, decompiled Chromatron; Cursor with GPT-5.2-Codex "rocked."
- **@0xKurogamii**, 2026-10-21: a Claude agent with Ghidra MCP vetting smart contracts ("killed 7 of 9 contracts").
- Many October posts that look like Ghidra-MCP praise are really about **REA** (a different project, `morluto/rea`, which has a Ghidra provider). Exclude them.

### GitHub: other projects that actually run this server

Found with `gh search code`. These are the strongest usage evidence, because someone built it into their workflow and wrote it down.

| Project | What they did | Where |
| --- | --- | --- |
| **corepunch/open-realm** (Warcraft III engine reimplementation, 353 stars) | Pins this repo at commit `5c8446d9`, built with Gradle on JDK 21, for retail audio analysis | `docs/games/warcraft-3/audio-retail-analysis.md` |
| **slaterain/nv-rs** (Fallout: New Vegas engine in Rust, 170 stars) | Evaluated it as a shared Ghidra server for per-agent runs. Recorded: v6.0.0 "compiled unchanged against our 12.1.4 and ran." | `docs/RESEARCH_WORKFLOW.md`, `docs/METHODOLOGY.md` |
| **falorfrozen-cmd/hero-siege-offline-toolkit** | Serves this repo as the project's Ghidra MCP, pinned by version and sha256, verified on 12.1.4. Measured `search_functions` at 0.9 s and a cold decompile at 23 s. | `docs/tools/ghidra-mcp.md` |
| **yhy0/CHYing-agent** (586 stars, Tencent Cloud hackathon, top 9) | Installs this server in its pentest agent's Docker image | `docker/ghidra-mcp/` |
| **ljagiello/ctf-skills** (3.5k stars) | Lists it as the Ghidra MCP for reverse, pwn and malware skills, noting the headless server needs no GUI | `ctf-reverse/SKILL.md`, `tools-mcp.md` |
| **jeFF0Falltrades/Tutorials** | A video tutorial lists "bethington's GhidraMCP Fork" as a resource | `tie-dye-chain-attack/README.md` |
| ~40 awesome-lists | e.g. awesome-reverse-engineering, awesome-ai-pentesting, awesome-ai-security-tools, awesome-java, offensive-ai-compilation | `gh search code "bethington/ghidra-mcp"` |

Honest counter-evidence: **scriptandcompile/calxgloss** adopted it (ADR-0001, v6.0.0) and later deleted the bridge in favour of its own engine (ADR-0041, 2026-10-18). Don't cite it as a success.

Other leads: a Hacker News comment by `nunobrito` (Mar 2026) calls it a "Good project" and asks to drop the Claude API-key requirement; third-party write-ups on Medium and LinkedIn that I have not opened (Ghidra + Claude Code workflow guides, a Linux install guide, Korben's article) may or may not name this repo.

## 9. What this report can't tell you

- **X search is capped.** Each query returned the same ~25 posts. X also hides replies and quote-posts that don't match the text. Real volume is higher.
- Reach numbers are likes and reposts at harvest time, not impressions. Impression counts are only visible on each post.
- `@casapiara` and `@paulovitorjp` permalinks were not captured, and some posts are truncated by X's "Show more", so full text should be re-read before quoting.
- Posts about LaurieWired's original (e.g. clearbluejar, 3k-star announcement) are excluded on purpose.
- Other places not yet searched: Reddit (r/ReverseEngineering, r/ghidra), YouTube, Bluesky, Mastodon, LinkedIn, Discord. Open issue/discussion mentions beyond what the GitHub API showed.

## 10. Method

- GitHub: `gh repo view`, releases, contributors, discussions and issues via `gh api`.
- HN: `hn.algolia.com` search and item APIs.
- X: queries `bethington/ghidra-mcp` (Latest and Top), `"ghidra mcp" bethington` (Latest), and `@XerzesX` (Latest; mostly unrelated 2022 posts), read in Ben's logged-in Chrome session by scrolling and recording each post's text, author, date, link, and like/repost counts. No posting, liking, following, or other writes.
- Directories: page fetches.
