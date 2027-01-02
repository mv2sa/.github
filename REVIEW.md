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
* Custom: validate dedicated, hard-capped credentials. Use a free-only OpenRouter
  account without paid fallback. Check GLM alias support on the pinned CLI.
  The catalog guard rejects missing, ambiguous or nonzero prices. The alias is
  recorded as requested; do not infer the underlying model from its name.

## Manual pilot in `mv2sa/.github`

`review-pilot.yml` accepts a revision-bound `/review` only from the account that owns
`mv2sa/.github`. It passes no model secrets. For each hosted reviewer:

1. Leave `REVIEW_PILOT_PR` unset. Before opening the PR, configure `REVIEW_POLICY`
   as below with `enabled: true`, a UTC `start` at the beginning of this test
   and only the tested service covered and qualified for `github-actions[bot]`.
2. Once `start` has passed, open a new low-risk PR targeting the default branch.
   Confirm native Copilot was requested and no secondary reviewer started.
3. Set `REVIEW_PILOT_PR` to the decimal PR number. Post
   `/review <full-head-sha> <full-base-sha>` once.
4. Clear the PR variable and disable the policy after the run, including on
   failure. Verify the actual assessment and revision separately.

If delivery is uncertain, preserve the receipt and inspect vendor activity.
The pilot is dormant unless both of its variables are configured. The central
poller must be disabled and drained, with its rotation policy unset.

### Completed Toolkit CodeRabbit qualification

The one-PR `workflow_dispatch` job for [#70][toolkit-qualification] is retired.
[Toolkit #79][toolkit-canary] is closed, its temporary branch and
`TOOLKIT_CODERABBIT_CANARY_PR` were removed, and the sole
[label dispatch][toolkit-dispatch] has a completed run and a retained receipt.
The job was never a Toolkit review or approval dependency. The account-local
comment pilot above still delegates to the shared rotation router. The qualification
does not authorize new CodeRabbit exposure or replace Toolkit's intake.

Before merging retirement, verify the qualification is closed, the variable is
absent, and no old pilot runs are queued or executing. Do not move qualification
work to central rotation. The existing App reservation and dispatch markers
continue to fence legacy review; a pending receipt still means the label may
already have been sent. Preserve both receipts and the label history.

A rollback of the workflow code is a reviewed revert on `main`. The old
[workflow revision][toolkit-pilot-revision] restores the entry point with the
variable still absent. A reservation alone is held for reconciliation; never
delete it, reopen the qualification, re-arm the variable, or resend a pending or
recorded dispatch as part of rollback. The original dispatcher and its tests are
reproducible at the linked revision without contacting GitHub or the vendor.

[toolkit-qualification]: https://github.com/mv2sa/.github/issues/70#issuecomment-8273404717
[toolkit-canary]: https://github.com/mv2sa/agent-toolkit/pull/79
[toolkit-dispatch]: https://github.com/mv2sa/.github/actions/runs/53086323132
[toolkit-pilot-revision]: https://github.com/mv2sa/.github/tree/72c22e6dcc527b3b990386244351960d2829c1b0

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

For HeyDeer, open the command comment and verify its author is
`github-actions[bot]` and the text is `@heydeer review standard`.

Compare the command time with the vendor's check start time and comment edit
time. A skip posted before the command only describes the earlier event.
`Dispatch recorded` means GitHub accepted the trigger. If the vendor stays
silent, record the observation window and leave coverage unconfirmed. Check
the vendor's bot permissions and activity before considering another request.

## Central rotation activation

The implementation is inert until `CENTRAL_REVIEW_ROTATION_POLICY` is configured
in `mv2sa/.github`. It uses the existing central schedule and authenticated
discovery, with no extra per-repository caller. The central reviewer on the
protected default branch owns the cohort's initial assignment and `/review`
requests. It scans ready PRs, including draft-to-ready, and pins the head, base
SHA, and base branch it observed. Legacy dispatch claims ownership before using
inference, under the same assignment lock as rotation. Existing legacy claims
and rotation receipts survive policy changes. Incidental vendor activity alone
does not disable the existing mandatory writer. Do not install the [standalone
caller](examples/review-rotation.yml), pilot or watcher alongside central
rotation. Audit existing default-branch callers and their immutable pins before
enrollment; remove incompatible callers from the audited tree and drain
overlapping jobs before cutover. Audit vendor settings and external callers too;
the workflow tree covers only the repository's tracked Actions callers.

Central discovery loads [`scripts/central-review-routing.cjs`](scripts/central-review-routing.cjs)
from `mv2sa/.github` at `github.workflow_sha`, the exact commit that supplied
the central workflow. The pinned checkout uses the discovery job's existing
read-only token, persists no credentials and runs before minting the App token.
If the source cannot be loaded, discovery fails without dispatching reviews.
The workflow and helper ship and roll back together; revert the extraction
commit to restore the inline decisions. Central discovery is a standalone
workflow, so this dependency does not affect any reusable caller pin or the
[caller compatibility catalog](policy/workflow-compatibility.json).

The reusable worker loads `scripts/review-context-decisions.py` and
`scripts/review-publication.cjs` from the public `mv2sa/.github` repository at
the GitHub.com called-workflow SHA (`job.workflow_sha`), before it checks
out the target repository. The HTTPS requests send no token, follow no
redirects and save both helpers under runner temp. A missing SHA or failed
download stops the worker before inference. Both dependencies are tracked
in the caller compatibility catalog. Existing pinned callers continue using
their immutable workflow revision; older revisions embed the decisions they
use. Roll back central use by reverting the relevant extraction and catalog
entry together, latest extraction first if reverting both. A downstream
caller using a later reviewed pin can return to its previous reviewed pin
under its own migration procedure.

### Protect central credentials before enrollment

Create `central-review` in `mv2sa/.github` with a selected deployment **branch**
rule for `main` only and no allowed tags. Keep `main` protected. Put
`CENTRAL_REVIEW_APP_PRIVATE_KEY` and the central inference credentials in this
environment. Use the same secret names. The protected central workflow is the
only reusable caller allowed to request central credentials. It passes each
secret by name so [GitHub resolves the environment value in the reusable job](https://docs.github.com/en/actions/sharing-automations/reusing-workflows#using-inputs-and-secrets-in-a-reusable-workflow).

While migrating an existing deployment, leave rotation unset. Verify a
default-branch run can authenticate in discovery and in the reusable legacy
review jobs, and verify the branch restriction. A probe against a closed PR
only exercises discovery. After checking other consumers, remove repository-
and organization-scoped copies and set `CENTRAL_REVIEW_PROTECTED=true`.
Confirm an authorized legacy review can still authenticate with only the
environment copies before enrolling a cohort. For rollback, leave credentials
in the protected environment.

### Admit an advisory cohort

Use an explicitly approved public, non-retired repository with an **advisory**
secondary review. Check live rules, effective branch protection, mandatory
technical or human gates, native Copilot allowance, and independent SonarCloud
and CI. A repository requiring an exact technical review from a particular
integration is ineligible for advisory rotation. Sensitive changes need exact
technical review and separate current-revision human approval. While [#56](https://github.com/mv2sa/.github/issues/56)
is open, keep enrollment to approved low-risk canaries wherever that coverage
cannot be preserved. The router checks effective Copilot and reviewer-check
rules and holds sensitive changes rather than automatically sending them to a vendor.
Capture the reviewed `.github/workflows` tree SHA from `GET /repos/{owner}/{repo}/contents/.github`
at the default branch tip. Set `workflowTreeSha` to that SHA and `requiredChecks`
to the exact effective classic and ruleset status-check contexts. A mismatch
leaves previously unclaimed PRs on the legacy lane. Repeat the caller and gate
audit before changing either value. Existing rotation assignments never fall back
to legacy dispatch.

The variable is an object keyed by lowercase repository name. This example is inert:

```json
{
  ".github": {
    "enabled": false,
    "reviewMode": "advisory",
    "start": "2026-01-01T00:00:00Z",
    "workflowTreeSha": "replace-with-audited-tree-sha",
    "requiredChecks": ["Validate"],
    "qualified": {},
    "coveredUntil": {}
  }
}
```

1. Choose the UTC cutover `start` before creating the canary draft, then set
   `canaryPr` to that draft's number before marking it ready. PRs created before
   `start` and at or after an optional exclusive `end` are outside the cohort.
   Clearly identify the PR as qualification evidence, outside the prospective
   observation cohort. Use one vendor with confirmed headroom per initial canary.
2. Set `qualified` entries for vendors with verified activation **and** silence
   from the actual sender on this repository. The sender is `github-actions[bot]`
   on `mv2sa/.github`; other repositories use the central App. One identity's
   success does not qualify another.
   Use `coveredUntil` UTC expirations for independently confirmed, hard-capped
   `azure`, `openai`, `openrouter`, `coderabbit`, `heydeer`, and `sourcery`
   allowances. Leave at least 30 minutes of headroom. Remove expired or exhausted
   allowances. These are operator attestations, not billing controls.
3. Confirm the current variables, installed App, effective permissions and no
   overlapping jobs. Enable the bounded cohort and mark the draft ready. Verify
   native Copilot and the selected vendor independently on the expected revision.
   Check unassigned activity and a later push before explicitly requesting any
   re-review. Confirm billable usage did not increase and CI/approval gates held.
4. Expand only with evidence for the production actor, a qualified route for
   each enrolled risk class, and continuing budget coverage. Do not remove
   `canaryPr` to silently adopt earlier work; set a fresh future `start`.
   A candidate unable to preserve mandatory coverage stays on its existing lane.

Default eligible weights are custom 40, CodeRabbit 20, HeyDeer 20 and Sourcery 10.
`weights` can adjust them. Weighted selection is stable for a repository/PR and
the first assignment receipt records the eligible weights. Custom has one
identity across providers. Its existing low/medium/high `inference` weights,
credential checks, `creditExpiry` priority and optional verified `authorFamily`
are preserved. High-risk routes exclude hosted vendors and the free OpenRouter
alias; configured frontier routes use Azure Sol xhigh or OpenAI Astra medium
only if that route is actually covered. Verify deployment, effort, price and
hard budget before attesting each provider. The existing free-only OpenRouter
guard does not authorize adding an account or a paid fallback.

### Qualification evidence

| Integration | Verified evidence and enrollment boundary |
| --- | --- |
| Copilot | First-round-only rules are active on `.github` and Toolkit. [.github #21](https://github.com/mv2sa/.github/pull/21#pullrequestreview-6539832202) shows a same-head historical assessment. No request or submitted Copilot review was visible on the sampled current `.github` #64–67 or Toolkit #75 heads. Current allowance must be confirmed before a canary. |
| Sourcery | [.github #21](https://github.com/mv2sa/.github/pull/21#pullrequestreview-6539835394) completed from the [Actions trigger](https://github.com/mv2sa/.github/actions/runs/52445234962); Sourcery removed `sourcery-review`, leaving the assignment intact. Recent unassigned checks skipped for lack of the trigger. [Free public coverage](https://docs.sourcery.ai/admin/plans) has per-author limits. Verify remaining allowance and no paid seat/top-up. Recommended first canary on `.github`. |
| HeyDeer | [.github #28](https://github.com/mv2sa/.github/pull/28#pullrequestreview-6540536756) completed from [`github-actions[bot]`](https://github.com/mv2sa/.github/pull/28#issuecomment-8175601696). Toolkit #74 used an owner command; its results do not qualify the Toolkit App sender. Preserve [Manual only and Standard](https://heydeer.ai/docs/commands), verify the current bot allowlist and free balance, and leave auto-reload, paid fallback and Autopilot off. |
| CodeRabbit | `.github` #60 and Toolkit #65 have exact-head review evidence after owner labels/commands. Neither proves automated free OSS coverage. [.github #24](https://github.com/mv2sa/.github/pull/24) recorded an under-10-stars automatic skip and no reply to the Actions follow-up. Both repositories had zero stars at inspection. Keep `reviewer:coderabbit` and incremental review off. Exclude until current [OSS](https://docs.coderabbit.ai/management/plans), accepted automated trigger and suppression are demonstrated without Advanced trial, Carrots or overages. |
| CodeAnt | Retired after the [#14 qualification record](https://github.com/mv2sa/.github/issues/14#issuecomment-8214911716) and PRs #51–54 showed unsolicited reviews and no review after the Actions command that worked for the owner. The workflow cannot select it. Preserve historical `reviewer:codeant` assignments and any existing `no-ants-allowed` exclusions, as described in [LABELS.md](LABELS.md). |
| Custom | [Central `.github` #65](https://github.com/mv2sa/.github/pull/65#issuecomment-8266778591) records Azure Astra medium after an OpenAI attempt. That does not establish hard caps or current availability of rotation's configured routes. No new provider enrollment based on historical success alone. |

## Operations and rollback

* **Draft, ready and assignment:** GitHub owns PR state and native Copilot. For
  eligible same-repo maintainer PRs, central rotation reserves one secondary on
  its first ready observation. Native Copilot may have reviewed an earlier head
  if a push preceded discovery; do not credit a pair on those two revisions.
  External contributors and forks need an authorized maintainer
  `/review <full-head-sha> <full-base-sha>`. Central legacy review also requires
  these SHAs for forks.
* **Dispatch:** The bot keeps the `reviewer:copilot` and `reviewer:<secondary>`
  labels and exact PR-bound receipt markers. A pending receipt plus an
  interrupted run means the outcome is unknown. Only a reservation with no
  trigger receipt may resume automatically, and only on its original revision.
  Do not manually apply trigger labels or bypass the caller with vendor commands.
  Rejected comparisons without a trigger receipt back off for 30 minutes.
  Polling rotates the first repository and PR so a blocked batch cannot starve
  later work. A higher risk classification holds any route it makes ineligible.
* **Push and re-review:** Pushes do not trigger another review or a fallback in
  rotation. Comment `/review <full-head-sha> <full-base-sha>` on the intended
  revision. Post a new comment to correct a request; the workflow ignores edits
  and rechecks the request before dispatch. The same reviewer is retained through
  changes, failure, missing capacity, and rollback. An accepted or uncertain
  dispatch is never resent on the same comparison. For custom review, the worker
  requires the receipt for its own run, and provider fallback is limited to an
  explicit refusal before any model output or tool work. A GitHub label or comment
  cannot atomically bind the vendor to a SHA; verify the reviewed revision separately.
* **Completion and disposition:** Use the review actor, genuine assessment,
  reviewed SHA, run timeline and, where exposed, scope/provenance. Assignment
  without a receipt is assigned only. An acknowledged or running request is
  not completed. Vendor failure and quota reports are failures, a successful
  trigger with no activity is expected-but-absent after the observation window,
  and check-only evidence without an assessment stays unverified. An unassigned
  skip or intentional Copilot suppression on pushes is not a failure. Reviews
  on earlier revisions stay in history without clearing the current head.
  Intake continues to own label/check reconciliation; an authorized human owns
  decisions and current-revision approval. GitHub owns merge and closure.

To pause, set `enabled: false` for the cohort, cancel outstanding owned jobs
and inspect already delivered vendor requests. Verify the next central discovery
no longer targets the cohort, including through forced legacy dispatch. To
return future PRs to the previous caller, set an exclusive `end` while paused
and verify the old lane only owns new PRs outside the cohort. Keep existing
assignments, history, required checks and holds. Reconcile affected open PRs
within their original reviewer identity before changing pins or clearing config.

`python3 scripts/review-evidence.py mv2sa/REPO NUMBER` collects bot review IDs and
custom review metadata for comparison, excluding Copilot quota/error stubs and
tagging automated Copilot-fallback custom reviews with `trigger: "copilot_fallback"`.
Custom rotation reports use `trigger: "rotation"` and include handled comment IDs
for central manual requests. Legacy Copilot fallback still applies outside
rotation. Silent fallback requires evidence of the initial ready head
from branch activity in central discovery, or a matching open/ready event in the
[legacy watcher](examples/copilot-review-watcher.yml). A later push alone is not
evidence of a missed review. For custom reports `current: null` means missing base evidence.
Hosted review rows only attest the head. Exclude stale, skipped, throttled or non-independent reviews.

Custom rows also carry the normalized hosted route (`route`: configured models, ordered
`attempts` with failure category, HTTP status and exit code, the succeeded route, `declaredModel`
from meta, and `fallback` as `true`/`false`/`null` when unknown), plus `round`, `mode`, `trigger`,
`benchmark` and the revision list. Requested effort, trigger and handled-comment id are copied
only from structurally valid provenance whose head matches the report; `revisionBinding` shows
whether the complete head/base SHA/base ref tuple is present. An incomplete, malformed, conflicting
or mismatched present route cannot establish or clear positive approval. A genuinely absent legacy
route remains distinct and may still support a legacy approval; absence is not treated as a malformed
or mismatched route. Native reviewers expose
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

Both single-PR commands and
`python3 scripts/review-evidence.py mv2sa/REPO --report [--limit 30]` resolve the central review
bot from trusted repository workflows (`review-bot-login`),
`mv2sa/.github` Actions variables (`CENTRAL_REVIEW_BOT_LOGIN`), or a successful `main`-branch
`central-pr-review.yml` run log whose `client-id` matches the currently configured
`CENTRAL_REVIEW_APP_CLIENT_ID` (never from PR comments; if identity still cannot be verified,
`centralReviewer.status: "unverified"` and an explicit `evidenceGaps` entry mark single-PR output
incomplete; report output is also incomplete. Spell Decomposer inline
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

See [offline reviewer comparisons](REVIEW-COMPARISON.md) for inactive
registrations, protocol adapters, exact-scope pairing and qualification rehearsal.
