# Shared Label System & Review Governance

Canonical issue-intake, PR-review, and merge-gate labels shared across public `@mv2sa` repositories.
Machine-readable definitions live in [`labels.json`](labels.json) and can be applied non-destructively with:

```sh
node scripts/sync-labels.mjs --repo mv2sa/<repo>          # dry-run
node scripts/sync-labels.mjs --repo mv2sa/<repo> --apply  # apply
```

Existing type/resolution labels (`bug`, `enhancement`, `documentation`, `accessibility`, `question`, `duplicate`, `invalid`, `wontfix`, `good first issue`, `help wanted`) and repository-local labels are preserved untouched.

---

## Issue intake & acceptance labels

| Label | Color | Meaning | Who sets / clears |
| --- | --- | --- | --- |
| `triaged` | `#bfdadc` | Initial or AI triage finished (duplicates checked, cause or scope traced). | `/triage` workflow or maintainer |
| `needs:repro` | `#fbca04` | Bug cannot be reproduced yet; needs minimal steps and expected vs. actual behavior. | `/triage` workflow or maintainer |
| `needs:evidence` | `#f9d0c4` | Missing concrete proof (synthetic screenshot/GIF, sanitized logs, or device/bench output). Also usable on PRs. | `/triage`, `/review`, or maintainer |
| `needs:clarification` | `#fef2c0` | Problem, underlying need, or desired behavior is ambiguous and needs clarification before scoping. | `/triage` workflow or maintainer |
| `human:review-needed` | `#d93f0b` | Triaged with zero `needs:*` blockers and a concrete owner decision ready right now. | `/triage` workflow or agent; cleared by owner |
| `human:reviewed` | `#0e8a16` | Checked and accepted by the repository owner; green-lit for implementation. | **Owner only** (hard-blocked from bots) |

### Deterministic trigger rule for `human:review-needed`

Apply `human:review-needed` **only when all three conditions hold**:

1. The issue has `triaged`.
2. None of `needs:repro`, `needs:evidence`, or `needs:clarification` are present.
3. A concrete owner decision is ready right now:
   - `fix-ready` (bug traced / reproducible — accept or deprioritize),
   - `feature — your call` (need vs. solution separated — scope yes/no), or
   - `duplicate of #N` / `likely fixed by <sha>` (quick nod to close).

Do **not** apply `human:review-needed` to answered questions, issues waiting on reporter input (`needs:*`), issues already marked `human:reviewed`, or closed issues. Re-running `/triage` after a reporter replies automatically clears resolved `needs:*` labels if the issue is now ready.

---

## Pull request review, trade-off & hygiene labels

| Label | Color | `Review gate` | Behavior |
| --- | --- | --- | --- |
| `review:needed` | `#fbca04` | **Blocks** | Added automatically when a PR opens ready for review (skipped on Drafts), on `ready_for_review`, and on new commits (`synchronize`). Auto-cleared on `converted_to_draft` or when another `review:*` label is added. |
| `review:needs-changes` | `#d93f0b` | **Blocks** | Reviewer found blocking issues to fix before merging. Auto-resets to `review:needed` on new commits (`synchronize`). |
| `review:approved` | `#0e8a16` | **Required** | Code review passed with no unresolved blocking findings. Auto-removes other `review:*` labels; auto-resets to `review:needed` on new commits (`synchronize`). |
| `human:tradeoff-review` | `#5319e7` | **Blocks** | Reviewer or intake flagged a risky choice, alternative approach, or sensitive/trust-boundary edit needing plain-English owner sign-off. **Never cleared by `synchronize`.** |
| `human:tradeoff-approved` | `#1d76db` | Pass (audit) | **Owner only.** Adding it auto-removes `human:tradeoff-review` and leaves a permanent audit record on the merged PR. On sensitive-path PRs, sign-off is SHA-bound and resets to `human:tradeoff-review` on new commits (`synchronize`). |
| `needs:issue` | `#c5def5` | **Blocks** | External non-draft, non-bot, non-docs/non-test PR without a linked issue. Never applied to owner or collaborators. Auto-clears on link; removing the label waives it permanently for that PR. |
| `needs:remove-media` | `#e99695` | Advisory | Stray images, recordings, or logs committed outside allowed asset folders; attach them in the PR description instead. |
| `needs:split` | `#fe7d37` | Advisory | Non-draft PR exceeds the soft size limit (default 4,000 changed lines: additions + deletions, tests included, lockfiles and configured generated outputs excluded). Auto-clears when trimmed; maintainer removes label to acknowledge an unsplittable exception. |
| `needs:benchmark` | `#f9c58d` | Advisory | PR or issue needs before/after benchmark results or post-merge measurement to verify the expected improvement. Never blocks `mv2sa/review-gate`. |
| `size:XS` .. `size:XXL` | green → red | Info | Changed lines excluding tests, snapshots, and lockfiles. |

---

## Reviewer assignments and triggers

Repositories using [review rotation](REVIEW.md) keep `reviewer:copilot` and one
secondary assignment throughout the PR, including after merge. Use these labels
to find assignments. Check the actual review on the relevant commit for coverage.
Only `review:*` labels record review disposition.

To audit a pull request, compare the current assignments with the label events
in its timeline. Record who applied each label and when. If the assignments
conflict with the review history, pause dispatch and check the original
assignment comment and vendor activity before changing any labels. Do not
assume removing a label cancels an accepted request.

| Secondary assignment | What requests a review |
| --- | --- |
| `reviewer:custom` | The shared workflow starts the read-only runner. |
| `reviewer:coderabbit` | Adding this label can start CodeRabbit. |
| `reviewer:heydeer` | The workflow posts a HeyDeer command. |
| `reviewer:sourcery` | The workflow adds `sourcery-review` separately. Sourcery removes it after processing. |

CodeAnt is retired. `reviewer:codeant` remains readable on historical PRs and is
no longer assigned or provisioned. Preserve past assignments and existing
`no-ants-allowed` exclusions. The exclusion label is no longer provisioned and
still suppresses CodeAnt where an installation has the matching exclusion rule.

To test the exclusion, start with a draft and apply `no-ants-allowed` before
marking it ready. Record the label and ready-event timestamps. Check CodeAnt's
review history for that revision and compare it with an eligible PR without
the exclusion under the same settings. Silence on both PRs is inconclusive.
This test covers the draft-to-ready transition only. A PR opened ready can
reach CodeAnt before a workflow adds the label.

Let the workflow manage trigger labels. Adding one manually can spend review
capacity. Removing `sourcery-review` does not establish whether review succeeded.

After a successful custom review, `inference:azure`, `inference:openai` or
`inference:openrouter` identifies the provider used. A PR can accumulate several
of these labels across revisions while keeping `reviewer:custom` as its sole
secondary assignment. Check the review comment for the model used on a specific commit.

## `mv2sa/review-gate` merge check (fail-closed, SHA-bound, single-writer)

`pr-intake.yml` is the sole serialized writer of the **`mv2sa/review-gate`** Commit Status on `pr.head.sha` (`pr-review.yml` dispatches `pr-intake.yml` via `workflow_dispatch` after posting its review comment and labels). Require `mv2sa/review-gate` in the default-branch ruleset, paired with `fork-pr-contributor-approval: all_external_contributors`:

- **Draft PR:** `pending` (GitHub natively prevents merging drafts).
- **Ready PR:** `success` **only** when `review:approved` is valid for the exact current `pr.head.sha` (applied by an authorized maintainer on `pr.head.sha`, witnessed by `github-actions[bot]` status on that SHA, or backed by a `github-actions[bot]` `pr-review-meta` `approved` comment for that SHA), there are no conflicting state labels (`>1` of `review:*`, or both `human:tradeoff-review` and `human:tradeoff-approved`), and none of `review:needed`, `review:needs-changes`, `human:tradeoff-review`, or `needs:issue` (when `block-on-missing-issue` is `true`) are present.

Deleting `review:needed` without setting `review:approved` still fails the check, and pushing a new commit after `review:approved` invalidates approval on the new SHA even if a `synchronize` event is cancelled or skipped. PRs modifying sensitive/trust-boundary paths (matching `sensitive-path-regex`, including workflows, `AGENTS.md`, and `CONTRIBUTING.md`) require **both** a cleared technical review (`review:approved`) and SHA-bound owner sign-off (`human:tradeoff-approved`), invalidated independently on head changes; external PRs modifying `.github/workflows/` also receive a warning comment. Only repository admins/owners may apply `human:tradeoff-approved` or remove `human:tradeoff-review`.

---

## Plain-English trade-off check (`human:tradeoff-review`)

Code review (`review:approved` / `review:needs-changes`) is **orthogonal** to trade-off sign-off (`human:tradeoff-review`). Clean code that makes a risky assumption or picks between two plausible approaches with downstream consequences should be marked `review:approved` **and** `human:tradeoff-review` with this concise summary so the owner does not have to read the diff to decide:

```markdown
<!-- pr-review:tradeoff -->
### Trade-off check for owner (`human:tradeoff-review`)

**Approach taken:** <1–2 plain-English sentences on the overall direction — no diff walkthrough.>

**Why it needs your nod:** <The risk, assumption, or alternative approach not taken and its implications down the line.>

**Decision needed:** <One direct yes/no or A/B question.>

_To accept this approach, apply `human:tradeoff-approved` (which clears `human:tradeoff-review` automatically). To switch direction, reply with your preference and apply `review:needs-changes`._
```

---

## Agent & automation authority boundaries

- **Sensitive-path additive human approval:** Automated `/review` always runs the full read-only technical review on PRs modifying workflows, `AGENTS.md`, `CONTRIBUTING.md`, review convergence rules, or CI/review guard files. A sensitive-path match is never a technical finding or blocker: a trusted independent reviewer may satisfy the technical review check (`review:approved`) when coverage is `COMPLETE` with zero P0/P1 blockers, while reserving `review:needs-changes` for actual blockers and reporting failed or partial runs as `INCOMPLETE`. Sensitive paths separately enforce SHA-bound owner approval (`human:tradeoff-review` / `human:tradeoff-approved`), which automated review cannot supply or waive and which invalidates independently on head changes.
- **Bounded review convergence (`pr-review.yml`):** Round 1 runs an exhaustive `full` pass (`models`); Round 2+ automatically narrows to `delta` (author changes since the prior reviewed HEAD, optionally on `delta-models`) or `base-sync` (verified clean merge/rebase of an already-approved PR onto the base branch). Maintainers can force a full re-audit with `/review full`. If a PR still returns `needs-changes` at or past `convergence-cap` (default `4`), `/review` deterministically raises `human:tradeoff-review` with a plain-English Convergence Checkpoint so the owner decides whether to fix, defer, redesign in Draft, or split.
- **Owner-only labels:** Automated workflows and local coding agents must **never** add `human:reviewed` or `human:tradeoff-approved`, and must **never** remove `human:review-needed` or `human:tradeoff-review`, without explicit owner confirmation.
- **No blind self-approval:** Local coding agents must not flip `review:needed` → `review:approved` on PRs they authored without an independent review pass or explicit owner approval.
