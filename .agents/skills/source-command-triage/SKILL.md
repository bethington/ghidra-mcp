---
name: "source-command-triage"
description: "Migrated source command `triage`"
---

# source-command-triage

Use this skill when the user asks to run the migrated source command `triage`.

## Command Template

# /triage — Maintainer decision session (Ben in the loop, one click per action)

Interactive session where Ben decisions the community queue. You gather and
recommend; **Ben's click is the only thing that authorizes a public write.**
This command implements the "Approved-via-triage posting" section of AGENTS.md
— read that section first; it is the boundary, this file is the procedure.

## 0. Preconditions

- Verify the approval-aware hook is installed: the live
  `.Codex/hooks/block-community-github-writes.py` must contain the string
  `_consume_matching_approval`. If it does not, the proposed hook in
  `.Codex/triage/proposed-hook/` has not been installed yet — tell Ben the
  one-line copy command and run this session in **draft-only mode** (steps 1-4
  work; step 5 posting is unavailable, output the approved texts for Ben to
  paste instead).
- All gathering is READ-ONLY `gh` (`issue view`, `pr view`, `pr diff`,
  `api` GET, `search`). Never a write outside step 5.

## 1. Gather

Read `.Codex/triage/state.json` (`{"last_triage": iso, "last_brief": iso}`;
missing file = 7 days ago). Collect items updated since then:

- Open issues + new comments on them
- Open PRs (skip `app/dependabot` — handled by its own standing exception)
- New/updated Discussions (`gh api graphql`)
- New comments on recently-closed reputationally-sensitive threads (#307 wake)

If a Maintainer Brief artifact from `/brief` is fresher than `last_triage`,
reuse its per-item work rather than re-deriving.

## 2. Assess each item

For every item produce: one-paragraph context (who, what they want, thread
history), sentiment, technical validity **verified against the code — never
assert validity from the thread alone**, and a recommended disposition with
two alternates.

## 3. Present — one AskUserQuestion per item

Options, recommended first, each with a one-line consequence description:

1. The recommended action + response text (label names the action, e.g.
   "Reply with --lazy guidance")
2. Alternate stance
3. "Ben posts personally" — mark decided, output text for Ben, no agent write
4. "Skip / decide later"

Show the FULL response text in the question or preview — Ben approves exact
words, not a summary. "Other" lets Ben type his own text; treat that text as
the approved body (it still goes through step 4/5 verbatim).

**Sensitive items** — security reports, hostile threads (#435-shaped),
anything about past process failures (#307 wake), public announcements —
default the recommendation to "Ben posts personally". Ben can still choose
agent-posts for that item; never the reverse silently.

**Spam** (growth-bots, vendor pitches): recommend a terse close — one dry
factual line or no comment at all. Never a warm template; a friendly bot
answering a bot is the exact look this system exists to end.

## 4. Record the approval (only after a real click in THIS session)

For each approved agent-posted action:

1. Write the exact approved body to `.Codex/triage/outbox/<n>-<kind>.md`
   (UTF-8, no BOM; this exact file is what gets posted AND what gets hashed).
2. Compute its SHA-256 and write the single-use record
   `.Codex/triage/approved/<kind>-<target>-<hash8>.json`:
   `{"ts": "<local iso with offset>", "repo": "bethington/ghidra-mcp",
     "kind": "issue-comment", "target": "440", "body_sha256": "<64 hex>"}`
   Kinds: `issue-comment|issue-close|issue-reopen|pr-comment|pr-review|`
   `pr-merge|pr-close|pr-reopen`. Closing WITH a comment is two records.
   Records expire in 60 minutes; never backdate, never pre-write, never
   create one for a click that did not happen in this session.
3. Append to `.Codex/triage/decision-log.jsonl`:
   `{"ts", "item", "kind", "decision": "recommended|alt|custom|ben-posts|skip",
     "body_sha256", "posted": null}`

## 5. Execute and verify

- Comments/reviews: `gh issue comment <n> --body-file .Codex/triage/outbox/<file>`
  (same for `pr comment` / `pr review`). Never `--body` inline — the hook
  hash-verifies the file.
- State changes: `gh issue close <n>` / `gh pr merge <n> --squash` etc.
- After each write, READ BACK (e.g. `gh issue view <n> --comments`) and
  confirm the comment/state landed; update the decision-log entry's `posted`
  with the comment URL or `"failed: <reason>"`. A failed post is reported to
  Ben, never silently retried with altered text (a retry with the SAME text
  needs a fresh record — ask Ben).
- Edits after approval: any change, even a typo, is a NEW approval — go back
  to step 3 for that item.

## 6. Close out

Update `state.json` `last_triage`. Summarize: items decided, posted (with
links), awaiting Ben's personal post (with ready-to-paste texts), skipped.
Delete consumed outbox files; leave the decision log forever.

## Voice (for every draft)

Plain, specific, first person, Ben's register. Lead with the substance
("Confirmed — the GID collides on Ubuntu 24.04 base images"), not with
thanks-boilerplate. Short paragraphs, no emoji, no "great question!", no
signature. Admitting fault plainly ("You were right on both counts") beats
defending. If a template could have written it, rewrite it.
