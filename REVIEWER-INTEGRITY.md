# Reviewer integrity evidence (`v1`)

`scripts/reviewer-integrity.py` is a read-only reconciliation over GitHub PR evidence. It reuses
`scripts/review-evidence.py` for bot reviews, hosted report metadata, route attempts, failures and
revision bindings. It adds issue timeline events, reviewer labels and receipts, submitted inline
comments, immutable base/head comparison paths, reviewer check runs and their annotations. It does
not request reviews, write labels, invoke a model, change policy, or treat a successful check as a
completed review.

## Usage

```sh
# One PR
python3 scripts/reviewer-integrity.py mv2sa/REPO 74

# A bounded set of PRs with coverage denominators
python3 scripts/reviewer-integrity.py mv2sa/agent-toolkit 45 47 71 74
```

The caller needs authenticated, read-only GitHub API access through `gh`. The optional
`--review-bot` value must identify a dedicated GitHub App bot and is used as a trusted hosted
reviewer/publisher identity. The shared `github-actions[bot]` identity is never trusted for
reports, receipts or workflow markers, even when supplied with `--review-bot`. Omit the option
when a dedicated identity cannot be verified. The command prints normalized evidence only. It
never prints PR, review, annotation or check text.

## Reconciliation rules

- **Eligibility is not inferred from assignment.** A time-bound effective policy snapshot is
  required to mark a reviewer `eligible` or `ineligible`. The live collector reports `unknown`
  when historical policy, app-installation state or quota cannot be verified. Unknown starts stay
  visible and do not enter the eligible-pair denominator. Per-reviewer `eligible` entries do not
  count unless the enclosing policy snapshot is itself `known`; known-ineligible pairs are reported
  separately from unknown eligibility.
- **Assignment and requests are separate.** Reviewer labels and a dedicated-app-authored assignment
  receipt describe assignment. Receipt markers must lead the comment body and match the repository
  ID and PR number; conflicting exact receipts stay unresolved. Legacy receipts posted by the
  shared Actions account are unattributed. `review_requested` events and current requested-reviewer
  state describe requests. Request events have no guaranteed base binding, so they are not attached
  to an exact revision unless another platform record binds them.
  Dispatch receipt digests are checked against the current `(head, base SHA, base ref)` tuple when
  that tuple is available; a nonmatch is not assumed to be a failure because it may be historical.
  Dispatch progress is written as separate unedited `pending` and `recorded` comments rather than
  editing one receipt in place. One matching pending/recorded pair is a completed dispatch; a
  pending-only receipt remains unconfirmed, while duplicate or malformed receipts stay unresolved.
  Only a recorded receipt whose digest matches the exact current tuple enters request counts;
  unbound timeline requests remain separate.
- **A submitted review is completion, not scope proof.** Review comments are linked through their
  parent review ID and that review's `commit_id`; an inline comment's own commit ID is not used to
  move the review to another revision. A current custom report with platform metadata `mode: full`
  and verified base/head binding does not alone prove full scope. Its `reviewedPaths` attestation
  must cover the complete enumerated inventory and carry
  `reviewedPathsSource: "reviewer_inspection_attestation_v1"`. The reviewer explicitly lists files
  whose full contents it opened and audited; the workflow validates each claim against pinned text
  files available in the read-only context. Availability alone is not scope evidence. Legacy
  reports without this source marker, missing or malformed attestations, and claims for omitted or
  unreadable content cannot receive full-scope credit. If the comment-size limit requires omitting
  a large attestation, the verdict is preserved and
  `reviewedPathsStatus: "unknown_size_limit"` explicitly withholds scope credit. `base-sync` reports
  preserve their verdict and completion evidence but never receive full-scope credit. For historical
  and current full reports, the collector compares
  immutable base/head commit SHAs and independently confirms
  the exact head commit; the mutable PR file listing is never used as the scope inventory. GitHub's
  compare response does not contain `head_commit`, so the collector does not infer the tip from its
  paginated `commits` array. Another comparison for the same head but a different base is not
  interchangeable. GitHub's compare endpoint exposes at most 300 changed paths and no total file
  count, so only responses below that cap are accepted as complete. Current inventories also require
  matching changed-file counts from both stable PR snapshots; renamed files contribute both the old
  and new paths. Delta reports, native reviews without scope metadata, partial reviewer-path
  attestations, partial annotations and
  unavailable or capped diffs stay `unknown` or `partial`.
- **First round and final revision stay distinct.** Round-one custom metadata or an explicit
  `firstRoundRevision` (or its head/base fields) identifies the first-round
  `(head, base SHA, base ref)` tuple. A same-head report from another base cannot lend its
  completion or changed-file inventory to round one. The first observed review is not silently
  promoted to the first-round revision. A Copilot `review_on_push: false` policy marks a later
   missing Copilot review `not_expected_after_first_round`; it is not a failure and does not trigger
   a fallback unless a verified request binds Copilot to the final revision. A later unbound explicit
   request remains unbound. Native reviews and checks expose a head but not the review-time base
  tuple. They remain visible as `headOnlyEvidence` but cannot establish exact first-round/final
   completion, starts, failures or scope, even if no base-retarget event was recorded. Reports and
   workflow markers with verified exact base bindings remain independently eligible. A partial
   round-one anchor is compared only on the base fields it actually supplies; missing values are
   never inferred. Missing eligible first-round reviews or still-expected final reviews keep the
   reconciliation incomplete even when the first-round-only Copilot exception makes the final-pair
   denominator zero.
- **Results and routes stay distinct.** A review report establishes a reviewer completion. A check
  run can establish start, suppression or execution failure, but not review coverage by itself.
  Check runs require a reviewer-specific trusted app, an exact returned head, and a repository-
  bearing PR URL matching this repository and number; an ordinary shared GitHub Actions app is not
  a custom reviewer. Native reviews and checks remain head-only and cannot be upgraded into an
  exact-revision result by a matching current head. Unbound observations are kept apart from
  verified runs and cannot supply final starts, failures or annotations. Check runs are collected
  for heads surfaced by reports, native
  failures, trusted workflow markers and head-bound timeline starts. Trusted
  `pr-review-progress` and `pr-review-attempt` comments also record central-workflow starts and
  failed attempts when their head/base SHA/base ref tuple is well-formed, the publisher is the
  configured dedicated review bot, and edit status is verifiably unedited. Shared Actions-account
  comments and comments with unknown or edited status remain unverified gaps; only a progress marker
  from the last 22 minutes marks a review as currently started. Comment-derived checkpoints and
  failed benchmark attempts carry `collection_evidence.trust_contract_version: 2`; records without
  that exact version retain timeline history but cannot restore or report those facts.
  Final status uses only reports and dedicated workflow markers bound to the exact final revision.
  Head-only native results remain visible even when they are the only reviewer evidence. The newest
  attributable completion, failure or active
  attempt determines current status when timestamps are comparable; older failures remain in
  historical totals. Native failures that cannot be reconfirmed remain visible as evidence gaps but
  cannot drive a final failure status. Unbound request events remain separate and cannot turn an
  absent final review into a failure.
  Review-failure records and failed check runs remain separate observations; check runs are
  deduplicated by stable check-run identity rather than suppressed by a same-reviewer/head failure.
  Provider retries and fallback attempts are counted separately from `copilot_fallback` reviewer
  dispatches. Structured failure categories are preserved, including distinct `quota` and
  `rate-limit` categories; known runner categories such as `runner-timeout`, `launch` and `killed`
  are not collapsed to unknown.
  Verified advisory reports remain visible as execution evidence and contribute provider attempts,
  but do not satisfy eligible completion, pair coverage or full-scope attestation. Reports identified
  as benchmarks are execution-only even when their report marker is not advisory.
- **The collector brackets mutable PR evidence.** It compares the upstream evidence head/base tuple
  with PR snapshots before and after collection. Drift or missing dedicated report-comment identity
  makes final completion and current scope unknown. Changed-file counts must match both stable PR
  snapshots and the immutable comparison result before current full-scope coverage is credited. If
  the final snapshot is unavailable,
  no initial-snapshot label, request, native review or custom report is treated as final evidence.
  Native review IDs, actors, commits and states are checked against a later read; failure evidence
  from both report reads is reconciled by stable ID against that final read. Unmatched or conflicting
  failures remain visible with an evidence-gap reason rather than being dropped or duplicated.
  Report identities seen on only one of the two collector reads are retained as an evidence gap.
  Recognizable reports and unclassified edited comments from the intermediate raw comment snapshot
  are also kept as unverified observations; a newly observed same-revision blocker or later
  malformed/edited publisher report invalidates older current-head approval and scope credit.
  Independently identified assignment and dispatch receipts are not review blockers. Native review
  IDs from both parser reads are checked against the final platform read, including publisher,
  commit, state, wrapper and failure identity. Missing, dismissed or conflicting final records do
  not count as completions. Native reviews seen only on a later read are retained as head-only
  evidence and cannot earn exact-revision completion.
- **Report identity is rechecked against the platform comment.** The report/advisory marker,
  verdict, head, base ref, base SHA, mode and round must match the upstream evidence parsed from the
  same comment ID. Only supported verdicts and well-typed optional revision metadata are accepted.
  The upstream parser is run again on a later read, so a removed report heading,
  changed route provenance or changed PR head/base tuple also invalidates credit. A malformed
  provenance footer, duplicate footer or provenance/metadata coverage conflict is not treated as
  legacy absence. When route provenance is present, its head, base SHA, base ref and any declared
  coverage must match the report and remain stable across reads. Missing or edited
  metadata is excluded from completion and scope credit. The collector joins GraphQL comment IDs
  to REST `node_id` values and requires a present, null `lastEditedAt` field with no GraphQL errors,
  in addition to matching REST `created_at` and `updated_at`, before trusting an App comment. This
  catches same-second edits without relying on a narrow numeric database ID. An edited,
  malformed or uncheckable publisher report remains an evidence gap and withholds approval rather
   than exposing an older decision as current. A malformed observation older than a later verified
   approval does not permanently suppress that approval; unknown event times remain conservative.
   Merge-time reconstruction uses the original post time for visibility. An edit at or before the
   merge cutoff can affect the historical decision; a post-merge edit leaves the pre-edit content
   unknown and therefore keeps that report conservatively unresolved. The same rule applies to
   reports, revision observations, receipts and workflow markers. Revision tuples from report rows and trusted
  platform comments across both
  reads are retained for reconciliation. Shared Actions comments cannot inject report revisions or
  turn an unbound native observation into exact-revision evidence.
- **Third reviewers are explicit.** The normal two slots are Copilot plus at most one secondary.
  A trusted assignment receipt or an unambiguous two-reviewer assignment identifies the intended
  secondary. When multiple secondary assignments exist without that evidence, all are reported as
  unexplained candidates rather than assigning a guessed identity as the third reviewer.
- **Deduplication is by stable platform identity.** Duplicate timeline IDs, report IDs, inline
  annotation IDs and verified check-run IDs count once. Unbound check observations remain separate
  from a verified observation that shares their ID. Identical check and inline annotation
  fingerprints are counted once across those surfaces. Distinct IDs remain distinct
  attempts/reports. Check annotation ranges must be complete and well-formed, and the advertised
  count must match unique annotations after deduplication within that verified run.
- **Accepted corrections are linked only by exact identity.** If a later correction source is
  available, the optional `acceptedCorrections` input records `reviewer`, `head`, `reviewId`,
  `findingId`, `accepted` and `fixRevision`. Only an explicit accepted record with a safe finding
  ID and fix revision matching the exact review tuple is linked. Missing or ambiguous disposition
  is unresolved, not accepted.

## Output and denominators

Each PR result carries reviewer-level request, start, completion, first-round and final-revision
states. Per-report verdict and mode remain visible in each reviewer’s decision list. Advisory
execution is reported separately from eligible completion. Unbound reviewer-like
checks are exposed separately as `unboundChecks`; check annotations are used only when their
verified check identity and advertised annotation count reconcile. Native reviews, checks, failures
and starts that lack review-time base evidence are listed under `headOnlyEvidence`. Failed reports
with unconfirmed native-review identity carry an evidence-gap reason. `routes` compares assignments,
successful final reviewers, missing/extra reviewers and third-reviewer candidates.
`coverage.firstRound` and `coverage.final` count only pairs whose
reviewer expectations and eligibility are known. Each numerator is shown with its eligible-start
denominator; `unknownStarts` and first-round-only `notExpected` cases are separate. A pair counts as
complete only when every expected reviewer has a verified review bound to the same head, base SHA
and base ref with complete full-scope attestation. Completion-only reports remain visible in
reviewer-level results but do not increment pair coverage. Incomplete passes appear in
`incompleteReviewIds` and the decision list, but cannot anchor rounds or count as completed
reviewers; incomplete blocking decisions remain separately listed in `incompleteBlockerReviewIds`.
Native head-only reviews are listed
separately and do not satisfy that pair. `ineligiblePairStarts` and `unknownPairStarts` remain distinct from the eligible
denominator. `incomplete: true` is expected when policy, scope, request binding or history is
unavailable.
`completionCount`, `advisoryCompletionCount` and `benchmarkCompletionCount` count only non-incomplete
reports. Aggregate evidence coverage also excludes advisory and benchmark reports and contradictory
custom provenance, plus trust-boundary policy-only reports; incomplete but non-contradictory revision
bindings remain explicitly unverified.
Trust-boundary policy-only approvals do not satisfy technical approval or clear invalid evidence,
while their blocking decisions remain blocking.

The collector cannot recover a historical policy snapshot that GitHub never exposed. In
particular, a current ruleset is not retroactively applied to a merged PR. The four sanitized
replays in `tests/fixtures/reviewer-integrity-cases.json` preserve that limitation and cover:

- `mv2sa/agent-toolkit#45`: duplicate events, reports, annotations and checks, plus multiple
  secondary reviewers;
- `#47`: repeated Copilot requests, later revisions and an explicit quota failure;
- `#71`: first-round-only Copilot, with no false later-revision failure or fallback;
- `#74`: multiple secondary assignments with ambiguous pair identity, trust-boundary report
  exclusion, and provider fallback.

These histories establish feasibility only. They are not a prospective benchmark or proof of
policy eligibility. The accepted-correction input remains `not_provided` until the separate 3.2
finding/disposition evidence is available.
