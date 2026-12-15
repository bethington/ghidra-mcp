---
name: "source-command-brief"
description: "Migrated source command `brief`"
---

# source-command-brief

Use this skill when the user asks to run the migrated source command `brief`.

## Command Template

# /brief — Daily Maintainer Brief (read-only gather, zero GitHub writes)

Non-interactive daily sweep that keeps the Maintainer Brief artifact current
so `/triage` sessions start decided-ready. This command NEVER writes to
GitHub, never asks questions, never posts. It reads, thinks, publishes the
brief, and (only when warranted) pings Ben.

## 1. Gather (read-only gh only)

Read `.Codex/triage/state.json` (`last_brief`; missing = 7 days ago).
Collect everything new/updated since then:

- Issues: new, updated, new comments (`gh issue list`, `gh issue view -c`)
- PRs: new, updated, CI state (`gh pr list`, `gh pr checks`); note
  `app/dependabot` PRs separately (they follow the standing autonomous
  exception — mergeable-when-green is reported, not queued for decision)
- Discussions via `gh api graphql`
- CI health on the default branch (`gh run list`)
- Release drift: commits on dev/main since the latest tag

## 2. Assess

Per item: context paragraph, sentiment, validity **verified against local
code** (Read the files a claim touches; never classify from the thread
alone), disposition recommendation + 2 alternates, and a full draft response
in Ben's voice (see /triage's Voice section) plus one alternate draft.

Classify urgency:

- **URGENT**: security vulnerability reports, active data-egress or
  credential exposure, a trust thread gaining velocity (multiple new
  negative comments in 24h), CI red on the default branch blocking a
  planned release, a known contributor's PR going stale unreviewed >7 days.
- **ROUTINE**: everything else.

## 3. Publish

Update the **Maintainer Brief** artifact — same artifact URL every run
(pass the existing `url`; use Artifact action "list" to find it if this
session doesn't have it). Sections:

1. **Decision queue** — per item: context, recommendation, alternates, full
   draft texts. Ordered urgent-first. This is the exact input /triage reuses.
2. **Release state** — unreleased delta vs latest tag, CI table, blockers.
3. **Trends** — theme counts (setup pain, client compat, trust, security),
   week-over-week.
4. **Dependabot** — PRs green and eligible for autonomous merge.
5. **Log** — what changed since the last brief.

## 4. Notify

- Any URGENT item: PushNotification with a one-line summary + the brief link.
- Otherwise: silent. The brief waits for Ben's next /triage; do not nag.

## 5. Close out

Update `state.json` `last_brief`. Final message: 3-5 line digest (counts,
top item, link to the brief).
