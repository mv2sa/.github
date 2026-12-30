# Account review rotation

## Before enabling

Use public repositories only. Keep existing CI and required checks. Require native
Copilot at ready time, with draft and push reviews off. Verify its allowance first.
Use SonarQube Cloud OSS for eligible repositories: bind the default branch, enable
PR decoration, verify a fork and a same-repo PR, then require the observed new-code
quality gate after a reporting period. Choose automatic analysis or CI with coverage,
never both. Never give untrusted builds credentials. Disable other AI integrations
that start reviews without selection, even if their weight is zero.

Install the canonical labels via `node scripts/sync-labels.mjs --repo mv2sa/REPO`
(inspect, then repeat with `--apply`). Disable autonomous fixes, approvals and
merges, auto-reload and overages. Canary each service on a separate PR alongside
Copilot. Test an unassigned PR and a later push for silence. Confirm a real review
on the expected commit, independence from peer comments, cost and free plan.

* CodeRabbit: `reviews.auto_review.enabled: false`, `auto_incremental_review: false`,
  positive `labels: ["reviewer:coderabbit"]`, no description keyword. Test the
  follow-up command `@coderabbitai review` from Actions.
* HeyDeer: Manual only, Standard, authorize `github-actions[bot]` only after
  checking every workflow with comment permissions. No Autopilot.
* Sourcery: verify automated runs are suppressed with the command label
  `sourcery-review` still functional. Keep `reviewer:sourcery` after execution.
* CodeAnt: verify manual-only operation and bot acceptance of `@codeant-ai: review`.
* Custom: validate dedicated, hard-capped credentials. Use a free-only OpenRouter
  account without paid fallback. Check GLM alias support on the pinned CLI.
  The catalog guard rejects missing, ambiguous or nonzero prices. The alias is
  recorded as requested; do not infer the underlying model from its name.

## Manual pilot in `mv2sa/.github`

`review-pilot.yml` accepts `/review` only from the individual account that owns
`mv2sa/.github`. It passes no model secrets. For each hosted reviewer:

1. Leave `REVIEW_PILOT_PR` unset. Before opening the PR, configure `REVIEW_POLICY`
   as below with `enabled: true`, a UTC `start` at the beginning of this test
   and only the tested service covered.
2. Once `start` has passed, open a new low-risk PR targeting the default branch.
   Confirm native Copilot was requested and no secondary reviewer started.
3. Set `REVIEW_PILOT_PR` to the decimal PR number. Post `/review` once.
4. Clear the PR variable and disable the policy after the run, including on
   failure. Verify the actual assessment and revision separately.

If delivery is uncertain, preserve the receipt and inspect vendor activity.
Remove this pilot caller before installing the regular rotation caller.

### Verify a hosted pilot run

Open the Actions run linked to the owner's command. Other comments can produce
skipped runs. In the routing job's **Set up job** log, check the `GITHUB_TOKEN`
permissions. Stop if it has Actions write access or if the custom review job ran.

Compare the PR timeline with the run. Record the assignment labels, the trigger
actor and time, and the submitted review's author and commit. A trigger posted
by the owner cannot establish that the vendor accepts `github-actions[bot]`.
For Sourcery, check that the temporary label was removed and both assignment
labels remain. Count the review only after verifying the submitted assessment.

### Verify a command from GitHub Actions

For HeyDeer or CodeAnt, open the command comment and verify its author is
`github-actions[bot]`. Check the exact comment text: `@heydeer review standard`
for HeyDeer or `@codeant-ai: review` for CodeAnt.

Compare the command time with the vendor's check start time and comment edit
time. A skip posted before the command only describes the earlier event.
`Dispatch recorded` means GitHub accepted the trigger. If the vendor stays
silent, record the observation window and leave coverage unconfirmed. Check
the vendor's bot permissions and activity before considering another request.

## Activation

Use [the caller](examples/review-rotation.yml) in place of any existing `/review`
caller, preserving stricter local guards. Pin the intake and review workflows
to the same reviewed SHA. Allow the trusted `pull_request_target` caller in the
Actions event policy. Never run a PR checkout there. Audit the base branch's
OpenCode configuration and plugin sources before granting inference credentials.
Remove unused secrets and `actions: write` where intake dispatch is disabled
(the reusable workflow must also have matching job permissions).

Set the repository Actions variable `REVIEW_POLICY` to JSON. This example is inert:

```json
{
  "enabled": false,
  "start": "2026-01-01T00:00:00Z",
  "coveredUntil": {},
  "creditExpiry": {},
  "weights": {"custom":40,"coderabbit":20,"heydeer":20,"sourcery":10,"codeant":10},
  "inference": {
    "low":{"azure":25,"openai":25,"openrouter":50},
    "medium":{"azure":35,"openai":35,"openrouter":30},
    "high":{"azure":50,"openai":50,"openrouter":0}
  }
}
```

Set `start` to rollout time, then enable. Use UTC expirations in `coveredUntil`
for validated `azure`, `openai`, `openrouter`, `coderabbit`, `heydeer`, `sourcery`
and `codeant` capacity. Remove an entry when exhausted. Leave at least 30 minutes
of headroom. These are operator attestations. They cannot enforce shared budgets.
Only grant capacity with account-level hard stops and reconciled repository allocations.
`creditExpiry` prioritizes credits expiring within seven days. Optional `authorFamily`
maps verified commit SHAs to `gpt` or `glm`. Set `frontier: true` for a stricter
repository. High-risk routes require Azure Sol xhigh or OpenAI Astra medium.

## Operations and rollback

The first ready event reserves one secondary in a bot comment before dispatch.
Persistent labels show identity. Never manually apply trigger labels. Treat all
other Actions writers as trusted; an out-of-band command can bypass orchestration.
Existing PRs pre-dating rollout require manual reconciliation. External submissions
need a maintainer `/review`. Request `/review` after substantial revisions. No
automatic push reruns. A dispatch receipt suppresses repeated requests for the same
head, base SHA and target branch. A recorded trigger does not prove completion.
If dispatch failed, inspect the Actions run and vendor activity first. Only a
maintainer or admin should use `/review retry` to explicitly request another attempt
after confirming no work remains in flight. Replaying a job is blocked. PR labels
and comment APIs cannot atomically bind to a commit; the workflow checks revisions
around dispatch and flags changes for reconciliation. No third reviewer.
Custom clean results remain advisory; resolve
owner holds and apply authorized approval separately.

`python3 scripts/review-evidence.py mv2sa/REPO NUMBER` collects bot review IDs and
custom review metadata for comparison, excluding Copilot quota/error stubs and
tagging automated Copilot-fallback custom reviews with `trigger: "copilot_fallback"`.
When native Copilot fails to review a same-repo maintainer PR (for example due to
exhausted quota), the zero-permission [`examples/copilot-review-watcher.yml`](examples/copilot-review-watcher.yml)
sentinel wakes the default-branch `pr-review.yml` caller via `workflow_run` to run a
per-revision deduplicated custom fallback; fork PRs still require an explicit
maintainer `/review`. Verify the actual reviews, not merely labels,
checks or bot comments. For custom reports `current: null` means missing base evidence.
Hosted review rows only attest the head. Exclude stale, skipped, throttled or non-independent reviews.

Custom rows also carry the normalized hosted route (`route`: configured models, ordered
`attempts` with failure category, HTTP status and exit code, the succeeded route, `declaredModel`
from meta, and `fallback` as `true`/`false`/`null` when unknown), plus `round`, `mode`, `trigger`,
`benchmark` and the revision list. Requested effort, trigger and handled-comment id are copied
only from a structurally valid, non-conflicting `pr-review-provenance:v1` block bound to that
review's head (`provenance: present`); anything missing, malformed, unbound, conflicting or bound
to another head stays `unknown`/unset and the row's `provenance` says why. Native reviewers expose
no model identity, so none is attributed. Spell Decomposer inline annotation wrappers from trusted
hosted publishers are excluded from independent reviews (`hostedWrappers`). Copilot "unable to
review" stubs are listed under `failures`, not as reviews. Unparseable markers go under `invalid`.

`--at-merge` adds a `reconstruction` of the final head's state at merge time, kept apart from
the latest state: authenticated `github-actions[bot]` `mv2sa/review-gate` (exact PR/base-bound)
and `mv2sa/pr-provenance` (effective SHA status plus PR-bound `witness`, activating a pending peer
digest only for the same evaluation that finalized `success` and flagging unfinalized witnesses as
`provenance_witness_unfinalized`) statuses, `review:*` / `human:*` labels, verified merge-commit
base SHA (`mergeBaseSha`; multi-commit rebase parents are left unknown rather than assumed to be
squash merges), post-merge review dismissals (`review_dismissed`) and base changes
(`base_ref_changed`) replayed up to `merged_at`, reviews on the final versus prior revisions, stale
approvals, exemptions (parsed strictly from the status payload after the PR/base prefix), `missing`
evidence, `absentGates` (gates never configured on the SHA), `postMerge` events, and
`changedSinceMerge`. Statuses, labels, dismissals and base changes after merge never overwrite the
at-merge view (unverifiable historical state stays unknown, and unresolved final-head dismissals
withhold positive approval). `approvedOnFinal` requires each actor's latest verified
decision-bearing review (`current: true`; comment-only reviews do not clear `CHANGES_REQUESTED`)
on the final head to be non-blocking, with at least one approval; advisory, unverified, unknown-state
and superseded-base reviews do not count. Rows carry `source` (`review` or `comment`) because their
ids are separate id spaces. Check `latest` only for current state.

`python3 scripts/review-evidence.py mv2sa/REPO --report [--limit 30]` needs no operator input.
It resolves the central review bot from trusted repository workflows (`review-bot-login`),
`mv2sa/.github` Actions variables (`CENTRAL_REVIEW_BOT_LOGIN`), or a successful `main`-branch
`central-pr-review.yml` run log whose `client-id` matches the currently configured
`CENTRAL_REVIEW_APP_CLIENT_ID` (never from PR comments; if identity still cannot be verified,
`centralReviewer.status: "unverified"` marks the report incomplete and Spell Decomposer inline
wrapper candidates stay excluded from independent coverage under `unresolvedWrappers`). It reconstructs
the latest merged PRs and reports verified matched native/custom pairs per final head (separating
unverified pairs), per-client attribution, final-revision coverage at merge time (later reviews do
not count), digest discrepancies (status witness versus the digest recomputed from the current PR
body; only the digest is emitted), invalid evidence, reconstruction gaps (including missing
merge-time statuses for configured gates), unknowns and missing data by client.
Unavailable telemetry (unknown model or effort, legacy/malformed/conflicting provenance) is
counted apart from failed execution (failed attempts, Copilot stubs); skipped attempts are
counted separately as neither. Native reviewers expose no identity by design (`identityNotExposed`)
and do not make a report incomplete. Run-level `pr-review-attempt` comments are not collected.
`incomplete: true` stays set while any coverage, base verification, digest, telemetry, invalid-marker,
reconstruction or central-identity gap remains. The report is read-only and does not schedule itself.
For versioned per-PR delivery baseline records joining review evidence with revisions, inventory policy,
authorship provenance, verification checks, timing separation, owner interruptions and per-review overhead,
use `python3 scripts/delivery-baseline.py` (see [`BASELINE.md`](BASELINE.md)).
For 30–50 PRs track accepted, unique, duplicated and false-positive findings,
latency, failure rate, usage, incremental spend and maintainer minutes. Match head
SHAs and distinguish trial/OSS, policy, model and effort cohorts. Keep unknowns
explicit. Stop on unexpected spend, unselected activity or mismatched coverage.

To pause, set `enabled: false` and cancel active jobs; inspect pending vendor work.
Restore previous caller pins only for new PRs or after reconciling existing assignments.
Keep review history, labels, mandatory checks and manual holds intact.
