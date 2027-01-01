# Review exchange counter (`v1`)

`scripts/review-exchanges.py` is an offline consumer of normalized per-PR JSON
from `scripts/review-evidence.py`. It makes no GitHub requests, dispatches no
reviewers, changes no policy, and does not run a benchmark.

```sh
python3 scripts/review-evidence.py mv2sa/REPO NUMBER --at-merge \
  --review-bot 'spell-decomposer[bot]' > evidence.json
python3 scripts/review-exchanges.py evidence.json --format json
python3 scripts/review-exchanges.py evidence.json --format markdown
python3 scripts/review-findings.py evidence.json --format json
python3 scripts/review-findings.py evidence.json --format markdown
```

For the current `mv2sa/.github` central-review installation,
`spell-decomposer[bot]` is resolved from a successful main-branch workflow run
bound to the configured App client ID. Re-verify the login if that installation
changes; do not infer it from PR comments.

The input may be one `review-evidence.py` record, an array of records, or JSONL.
Conflicting snapshots for the same PR are rejected rather than silently
selecting one. The input file must resolve inside the current working directory;
run the command from the directory containing the evidence file. Raw review and
failure bodies are not emitted; the 3.2 finding report retains only SHA-256
digests for finding evidence.

## Counter semantics

- The unit is one observed `(repository, PR, reviewer)` pair. The first recorded
  review or failure is its observed start. The evidence collector currently
  returns bot review evidence only. Known benchmark and advisory rows are
  excluded. Exact replays with the same source and event ID are removed; a
  conflicting duplicate ID, including copies that disagree on benchmark,
  advisory, or scope eligibility, makes that pair's result unknown. Current and
  reviewed heads must be full 40-character commit SHAs; malformed review heads
  remain unknown and an invalid current head rejects the record.
- A first-pass clean is an explicit `APPROVED` / `approved` review as the first
  observed event. It has zero correction exchanges. A comment-only review is
  not a clean verdict. An explicitly incomplete or policy-only approval leaves
  clean coverage unknown; a blocking decision still counts as blocking.
- A correction exchange is counted when a reviewer with a pending
  `CHANGES_REQUESTED` / `needs-changes` verdict reviews a previously unseen
  head SHA. A repeated review on the same or previously reviewed head is
  recorded separately as `repeat_without_fixes`. This is a revision-backed
  proxy; 3.2 adds reviewer-attributed finding relations, not independent proof
  that the new commit fixed a particular finding.
- Counting stops at the first known explicit clean verdict. Its history is
  retained even when a later uncovered head invalidates `final_coverage`.
  Final coverage is evaluated independently against the PR's current/final
  head; only a latest explicit clean decision on that head is `covered`.
  A conflicting ID, ambiguous order, or unknown scope through the candidate
  clean leaves both eventual-clean credit and elapsed time unknown.
- Provider retry attempts and failed review attempts are separate from
  correction exchanges. Failures do not count as clean verdicts. Retry counts
  require explicit route attempts; a missing route or empty attempts list is
  unknown, not zero. Skipped attempts count as neither retries nor failures.
- `unresolved_by_observed_review_round` uses the ordinal count of recorded
  review results, not a policy cap or a hosted model's declared round.
  It is cumulative by round: a pair still unresolved after rounds one and two
  contributes to both prefixes, then moves into clean-by-round at its first
  verified clean. Each row retains the fixed observed-start denominator and
  reports censoring and unknown history separately. A conflict-only pair whose
  deduplicated review history is empty remains unknown in the round aggregate,
  even when the open PR would otherwise be censored.
  Cap status remains unknown because the current evidence API has no verified
  cap event. Closure before clean and open-PR censoring remain separate.
- For an open pair without a clean verdict, the exchange count is an observed
  lower bound and the eventual-clean outcome is censored. Ambiguous ordering,
  conflicting IDs, unknown review scope, or unknown benchmark status instead
  make the count unknown.
- Elapsed time is measured from the first recorded reviewer result/failure to
  first clean only when the first-clean history is complete, not from assignment
  or reviewer start. Cost stays unknown:
  review-evidence v1 has no per-review pricing, and delivery-cost accounting
  remains deferred under item 4.3. No cost is inferred from model identity.

## Denominators and limits

The report includes first-pass and eventual clean counts against the number of
observed PR/reviewer pairs, plus known-outcome denominators, unknown outcomes,
censoring, and the `n` used for median/p90 exchanges and elapsed time. The
exchange distribution's `unknown_exchange_count` counts every observed pair
whose correction exchange count is unknown, including pairs with conflicting,
ambiguous, or unverified evidence. Known lower bounds remain separate.
`eligibility.status` remains `unknown`: review-evidence v1 does not enumerate
every assigned or started reviewer when no review result or failure was
recorded. Therefore observed-pair rates are not claims about all eligible
starts. Complete eligibility coverage depends on the separate reviewer
integrity and collection work. A pair whose only recorded events are at or
after the known merge/closure timestamp is excluded from observed starts.

Custom review rows require an exact recorded `(baseRef, baseSha)` match.
For merged PRs, custom scope is instead bound to `reconstruction.atMerge` and
the verified `mergeBaseSha`; current-base metadata cannot replace merge-time
scope. Missing or unknown historical scope stays unknown.
Missing or mismatched scope, unknown benchmark provenance, conflicting IDs,
and ambiguous ordering never receive clean credit. If a closed-unmerged
record lacks `closedAt`, clean timing and coverage are unknown. Invalid review
markers remain unattributed and increase report incompleteness. Dismissed
reviews retain their original submission timestamp rather than a dismissal
timestamp, so dismissal ordering cannot safely be inferred; final coverage on
that head is reported unknown. A verdict without a verified head can invalidate
final coverage when its timestamp is later than or unordered against the latest
known final-head verdict. PR/reviewer pairs whose only recorded evidence is at
or after a known merge or closure are excluded from observed-start denominators
and counted as post-terminal diagnostics.

## Finding normalization (3.2)

`scripts/review-findings.py` consumes the same offline `review-evidence.py`
record. Central reviews now carry a versioned `pr-review-findings:v1` marker
with one structured entry per P0/P1 blocker and P2 note. Each entry is bound to
the review comment, reviewer, full HEAD, round, mode, and recorded base scope.
Categories are `correctness`, `security`, `reliability`, `data_integrity`,
`compatibility`, `performance`, `test_coverage`, `other`, or `unknown`.

The report emits path and line range, severity, category, an opaque
SHA-256 evidence digest, and a source reference; it never emits the finding
title, explanation, suggestion, or inline comment body. Bot-authored native
inline comments are included with their revision/location and a body digest.
Current and original inline coordinates remain bound to their corresponding
commit, parent review, and supported diff side; ambiguous locations are omitted.
Their category and round remain unknown. Benchmark and advisory central reviews
are excluded. A review with unknown benchmark scope is not included as a
finding observation and makes coverage unknown/incomplete.

Exact duplicate observations are clustered only when reviewer, revision,
location, severity, category, and evidence digest all match. Same-looking
findings at different locations are not automatically called siblings. A
cross-round relation must cite an exact earlier finding ID:
`comment:<issue-comment-id>:<zero-based-index>` for central findings or
`review-comment:<id>` for native inline comments. The report checks the
structural prerequisites for incomplete fixes, sibling instances, regressions,
contradictory advice, and scope changes. Coverage is reconciled against source
events and retained observations, including reviewer, revision, round, mode,
verdict, and finding counts; mismatches make the report incomplete. A present
marker is invalid when its P0/P1 presence contradicts the verdict: `approved`
requires none, while `needs-changes` requires at least one. Event timestamps are
validated as timezone-aware instants and normalized to UTC before ordering. A
regression also requires a known distinct intervening revision, the same
verified base scope, and a present clean full-review marker whose source coverage
is not explicitly incomplete. A later P0/P1 explicitly prefixed
`[Missed in earlier round — High/Critical]` is retained as a reviewer-attributed
missed-original claim.
Scope-dependent central relationships are retained only when both referenced
reviews include a verified base ref and base SHA.
Marker indexes must be contiguous from zero; dismissed native reviews are
explicitly excluded, while unresolved native wrappers leave coverage unknown.

These relation labels are reviewer-attributed evidence, not adjudicated
ground truth. A structurally invalid reference, absent prior finding, missing
intervening full clean review, or incomplete scope remains `unknown`. Explicit
infrastructure failures are reported separately rather than counted as
findings. Coverage is `incomplete` when a marker is missing or invalid, or
when evidence is inline-only; historical reviews without the marker therefore
remain unknown rather than being treated as clean. Explicit `coverage: INCOMPLETE`
on a source review also makes aggregate coverage incomplete, while its observed
findings remain available and cannot establish an intervening clean review.

The 3.1 exchange count remains a revision-backed proxy and does not use these
finding relations to claim a fix. Neither report declares a population
baseline, starts an observation window, makes a reviewer-quality claim, or
changes deployed policy.

## Verification

```sh
python3 -B -m unittest tests.test_review_exchanges -v
python3 -B -m unittest tests.test_review_findings -v
python3 -B -m unittest discover -s tests
```
