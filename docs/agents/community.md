# Community interaction

Moved from `CLAUDE.md`. Applies to every agent working in this repo.

## Community interaction (read-only by default)

This is a public repo with real external contributors. Their issues, PRs, and commits are theirs, not yours to dispose of. Reading is always fine. Every public write needs Ben's explicit, per-action approval, and public **text** additionally needs a claim review first. Absent those, you may only *draft*.

There are three ways a write is approved:

1. **Ben posts it himself** (the GitHub UI, or a command he runs).
2. **Reviewed posting** (text): an independent claim review of the exact words, then Ben's approval in the app's own permission prompt. See "Reviewed posting" below.
3. **A `/triage` click** (state changes only: merge, close, reopen, a bodyless review). See "Approved-via-triage state changes" below.

Standing rules, which no approval path overrides:

- **Never edit or delete anyone's issue, PR or comment text**, Ben's included. That reads as tampering and is never acceptable. There is no approval path for it; Ben does it in the GitHub UI if ever.
- **Draft / WIP / "do not merge" means hands off.** Never cherry-pick, merge, or otherwise pull in a draft PR's work. Draft is the contributor's signal that it isn't ready; respect it.
- **To use a contributor's work, merge their PR through the normal flow** (which credits them) — never extract the commit around them or push it to `main` directly.
- **Never post a claim that has not been checked against the code**, about this project or about someone else's work. The claim review exists because a comment from this account stated that releases ship a native Java server; they do not (#435, corrected 2026-11-24).
- When Ben asks for a reply to a contributor, produce a short draft *in his voice* — plain, concrete, never machine-sounding.
- Security reports, hostile threads and anything reputational default to "Ben posts personally". He can choose reviewed posting for that item; never the reverse silently.
- **Exception: `dependabot[bot]` PRs.** These are the repo's own configured automation, not community contributions — no person's work is at stake. The agent may comment (e.g. `@dependabot rebase`/`recreate`) and merge these autonomously once CI is green, without per-action go-ahead and without a review. This exception is scoped to PRs whose author is literally `dependabot[bot]`; it does not extend to any human contributor, even one proposing a similar dependency bump.
- **Exception: Ben's own PRs and issues, for state changes** (added 2026-09-18, narrowed 2026-11-24, approved by Ben). `gh pr merge|close|review|ready|reopen` and `gh issue close|reopen` need no per-action approval when the target's author resolves to `bethington`. A review here means one with no body. **Comments are no longer in this exception:** text on Ben's own threads is public too and goes through reviewed posting. `edit` remains excluded, with delete/transfer/lock/unlock/pin/unpin. The author is resolved live and fails closed.
- A local `.claude/` hook (`block-community-github-writes.py`) enforces a slice of this; treat it as a backstop, not the boundary. The boundary is this section. Its behaviour is pinned by `.claude/triage/proposed-hook/test_hook_behaviour.py` (82 cases, run it after any change); the agent never installs the hook itself, because an agent must not rewrite its own guardrail.

### Reviewed posting (added 2026-11-24, decided by Ben)

Ben decided (2026-11-24) that the agent may help him post, provided nothing goes out unreviewed and he approves every post himself. It covers **all public text the agent sends**: comments and reviews on anyone's issues and PRs, Ben's own included, plus the PR descriptions, issue bodies and release notes the agent writes. The procedure is `/post` (`.claude/commands/post.md`); `/triage` uses the same steps.

- **The text is a file.** The exact body is written to `.claude/triage/outbox/` and sent with `--body-file` (`--notes-file` for a release) by absolute path. Inline `--body` is refused: it cannot be hashed.
- **An independent review comes first.** A fresh reviewer subagent, given the text and the thread but not the drafter's reasoning, lists every checkable claim, verifies each against the code, the releases and GitHub state, and writes `.claude/triage/reviews/<sha256>.json` with a verdict per claim (`true`, `false`, `unverified`), the evidence, and a recommendation (`post`, `revise`, `do-not-post`).
- **A false claim blocks.** The post does not go out until the text is corrected and reviewed again from scratch. An unverified claim does not block; it is shown to Ben, who decides.
- **Ben approves in the app's prompt.** With a clean review the hook answers "ask", and the app shows the target, the claim counts, every unverified claim, the recommendation and the full text. His approval of that prompt is the go-ahead for that one post. Nothing is ever allowed silently, and a declined prompt is final: no retry, no rewording, no other route.
- **The reviewed text is immutable.** Any change, even a typo, changes the hash and needs a new review and a new approval. Reviews expire after 60 minutes.
- **One post per approval.** A command that publishes text carries exactly one write.
- **Never write, edit or backfill a review record** as the drafter. A review you disagree with is rerun by a new reviewer, not edited. If the review could not be run as described, say so; do not produce a record.
- **What it does not prove.** The hook can show that a review record exists for those exact bytes and that Ben approved the prompt. It cannot show the review was independent or correct, because the record is a file an agent wrote. The full text is in the prompt for that reason: Ben's reading is the real check, and the review is advice to him.
- Text longer than 6,000 characters cannot be shown in full in the prompt and is refused; shorten it or hand Ben the file.
- Every post is logged to `.claude/triage/decision-log.jsonl` with its hash, the claim counts and the resulting URL.

### Approved-via-triage state changes (added 2026-08-18, narrowed 2026-11-24)

For actions that carry no text — merge, close, reopen, a bodyless review — on other people's items:

- In a `/triage` session, each pending item is presented to Ben via `AskUserQuestion` with a recommended action and alternates. **Ben's click on a specific option for a specific item is the explicit per-action go-ahead** for that exact action — nothing more.
- On approval the agent writes a single-use approval record to `.claude/triage/approved/` (target + action kind), then performs the write with `gh`. The hook consumes the record; records expire after 60 minutes.
- **These records no longer authorise text.** A comment or a review body always goes through reviewed posting, whatever was clicked in `/triage`; the click there chooses the stance and the words, and the app prompt authorises the post.
- **Scope of a click is one action.** Approval to close an issue is not approval to comment on it; approval on one issue transfers to no other. Closing with a comment is two actions. Batch approvals don't exist.
- **Never fabricate, pre-write, or backfill approval records** outside an `AskUserQuestion` answer Ben actually gave in the current session.
- Every decision (approve/alt/skip/custom) is appended to `.claude/triage/decision-log.jsonl` for audit.
