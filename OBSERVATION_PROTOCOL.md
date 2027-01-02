# 30-Day Observation Protocol (`v1`)

Versioned pre-day-zero observation protocol, day-zero baseline manifest, and
30-day report for `mv2sa/.github#61` item **3.7** (parent `mv2sa/.github#39`).

`policy/observation-protocol.json` freezes the measurement definitions before
day zero. `scripts/observation-protocol.py` validates the protocol (and
optionally cross-checks enrolled repositories against `policy/catalog.json`),
generates a frozen day-zero baseline manifest with exact UTC boundaries, and
evaluates 30-day observation reports over sanitized PR delivery records
(including `scripts/delivery-baseline.py` `v1` JSON/JSONL records). Execution
is strictly read-only and offline: it never calls GitHub, never mutates
repository settings or policy, and never emits raw PR or comment text, local
paths, tokens, or session IDs.

## Frozen protocol definitions

| Area | Frozen rule |
| --- | --- |
| **Window** | 30 complete UTC days (`2,592,000` seconds) using half-open boundaries `[day_zero_utc, day_zero_utc + 30d)`. Eligible start timestamp is `ready_for_review_at` when present, else `created_at` for non-draft PRs. |
| **Enrolled repositories** | Explicit list matching `policy/catalog.json` (`implicit_enrollment: false`, `retired` excluded). Public repositories are committed; private participating repositories belong in a local overlay kept out of version control. Non-primary repositories (such as `mv2sa/mv2sa`) are observed without entering primary review-exchange cohorts. |
| **Eligible starts & exclusions** | Enrolled primary-cohort repository, default base branch, non-draft start inside `[start_utc, end_utc)`, non-bot author, non-zero diff, non-synthetic. Excluded PRs are accounted by reason (`unenrolled_repository`, `non_primary_exchange_cohort`, `historical_feasibility`, `post_window`, `draft_never_ready`, `bot_authored`, `non_default_base`, `trivial_zero_diff`, `pilot_or_synthetic`, `compromised_pair`) and never silently dropped. |
| **Matching strata** | Exact `head_sha` revision key for same-revision pairs; scope buckets (`small`, `medium`, `large`); risk tiers (`low`, `standard`, `high`); policy cohort; and model cohort (alias/version changes start a new cohort per `mv2sa/.github#45`). |
| **Completeness & sample size** | Minimum `30` eligible starts total (exploratory target `30–50`), `10` per matched cohort for cohort-level readiness, `>= 90%` record completeness, `>= 90%` reviewer attribution, `>= 80%` same-revision pair rate (reported on baseline and enforced for paired reviewer comparisons via `paired_cohort_meets_min_rate`), and `<= 25%` combined censoring/incomplete attrition. Missing coverage stays `incomplete`. |
| **Censoring & follow-up maturity** | PRs open at window close are right-censored and retained in the `eligible_starts` denominator. Closed-before-clean and convergence-cap (`4` rounds) outcomes are tracked distinctly. Post-merge `7d`, `30d`, and `90d` windows remain explicitly `open_immature` until `merged_at + N days <= evaluated_at_utc` and are never coerced to `0` escapes. |
| **Primary exchange metric (3.1)** | Substantive correction and re-review exchanges through the first explicit no-findings verdict on the verified revision and scope. First-pass clean = `0` extra exchanges. Repeats without fixes, duplicate events, infrastructure retries, and fallback reroutes are tracked separately. Uncovered post-clean changes invalidate final coverage while preserving first-clean history. |
| **Hypothesis** | `H1_exchange_reduction_25pct`: 25% fewer exchanges is explicitly recorded as `hypothesis_untested` until a prospective pilot comparison runs after baseline readiness. |
| **Quality safeguards & inconclusive criteria** | Requires 30 complete UTC days, explicit positive verification of pre-day-zero prerequisites (`1.7`, `2.7`, `2.8`, via a verified baseline manifest or `--prerequisites`; standalone reports default to unverified), zero unexplained mode discrepancies, sample/completeness/attribution/attrition thresholds (missing primary exchange evidence stays incomplete), and no coverage decline or escape increase. Any failed threshold yields `verdict: "inconclusive"`; any safeguard breach yields `verdict: "blocked_safeguard"`. |
| **Historical feasibility** | Pre-day-zero PRs are kept strictly in `historical_feasibility` (`role: "feasibility_only"`, `excluded_from_prospective_metrics: true`) and never mixed into prospective denominators or metrics. |

Protocol `1.0.1` removes the retired `mv2sa/gaia-terrarium-tracker` from
prospective enrollment. Its earlier records remain available as historical
evidence under the existing retention rules.

Protocol `1.0.2` keeps `mv2sa/agent-toolkit-companion` enrolled for delivery
observation and excludes it from the primary review-exchange cohort while its
automatic Copilot review is off.

## Usage

```sh
# Validate the versioned protocol and cross-check enrolled repos against policy/catalog.json
python3 scripts/observation-protocol.py validate \
  --protocol policy/observation-protocol.json \
  --catalog policy/catalog.json --format markdown

# Generate a frozen day-zero baseline manifest with exact UTC boundaries
python3 scripts/observation-protocol.py baseline \
  --protocol policy/observation-protocol.json \
  --catalog policy/catalog.json \
  --day-zero 2027-01-01T00:00:00Z --format markdown

# Generate a 30-day observation report from sanitized PR records (JSON or JSONL)
python3 scripts/observation-protocol.py report \
  --protocol policy/observation-protocol.json \
  --day-zero 2027-01-01T00:00:00Z \
  --evaluated-at 2027-01-31T00:00:00Z \
  --records examples/observation-protocol-30d-fixture.json \
  --format markdown
```

Optional `--require-prerequisites` on `baseline` and `--fail-on-inconclusive` on
`report` exit `2` after emitting the report when prerequisites are unverified or
the verdict is not `ready_for_pilot_comparison` (default exit `0` after
reporting).

### Reporting from collected review evidence

`report` uses the existing exchange counter on digest-verified collector exports.
It clips reviews to the eligible start, lifecycle outcome and report cutoff.
Known advisory and benchmark activity does not affect production exchanges.
Conflicting evidence and head-only native reviews cannot establish exact scope.
Failed attempts remain visible with unknown outcomes if no assessment occurred.
An earlier scoped clean can survive a base advance; final coverage still requires
the cutoff head and base. A zero exchange count does not itself mean first-pass clean.
A later edit or disappearance preserves prior scope only if a saved unedited observation
covers the report cutoff or, for a terminal PR, its earlier merge or close time.
Once collection moves past the observation window, the report uses the saved in-window view.
Later conflicts and arrivals stay in current evidence. If no in-window view was saved, the
report leaves historical review outcomes unknown.
For a PR still open at the completed cutoff, an earlier read can establish a reviewer start
but cannot supply cutoff scope without an observation through that boundary.

An existing automated policy source can supply independently verified expectations
through the optional private `report --reviewer-expectations` JSON array. Each row
contains `record_id`, `window_start`, `protocol_digest` and `at` from the exact
frozen start, `reviewers` (the complete list, using `custom` for the configured
central reviewer), and `evidence_ref`. Labels, one observed reviewer, or current
rules do not prove historical expectations. A verified sole expected reviewer
can supply a PR outcome when its evidence supports one. The report does not
aggregate multiple reviewers into one inferred PR result. Expected reviewers
remain in denominators even when older records lack exchange evidence.

The current hosted APIs can leave expectations or exact scope unknown despite
successful collection. This input joins existing evidence; it does not call
reviewers, establish readiness, or authorize an observation window.

### Descriptive observation (report schema 1)

`descriptive-observation.py` reads the same private collector export offline.
It uses the frozen start rules and lifecycle cutoff, reports observed-only
repositories separately, and does not change `report` or protocol `1.0.2`.

```sh
python3 scripts/descriptive-observation.py --protocol policy/observation-protocol.json \
  --window-start 2027-01-01T00:00:00Z --evaluated-at 2027-01-02T06:48:08Z \
  --records records.json --health health.json
```

The JSON report counts dated reviewer activity visible in cutoff-compatible evidence,
records with multiple distinct revision IDs in compatible PR history snapshots, and
elapsed seconds from a frozen eligible start to a verified terminal event. Commit
membership does not establish a change to the PR head, a push, or a correction.
Unknown lifecycle stays separate from verified open-at-close censoring and unmerged
closure. Review dispositions (including verified non-clean), substantive
corrections, active time and charges are not evaluated. Inputs explicitly bound
to another window or protocol, or with inconsistent observation timestamps, are
rejected. Later snapshots do not fill earlier revision or missing-evidence counts.

For historical replay, use `--records-sha256` and `--records-read-completed-at`
together. Take both values from the same separately retained run receipt: the
exact export checksum and an upper bound on when all its source reads completed.
Use a completion bound rounded up if the receipt has limited precision. A read
start time or a checksum computed at report time is insufficient. A checksum
mismatch rejects the export. The tool verifies the bytes; it relies on the retained
receipt for the completion bound, which must be before the exclusive close or at
or before an interim cutoff to count revision snapshots, missingness, or review
activity. Legacy saved review projections do not carry their own completion bound,
so they cannot bypass the export-level cutoff. Open and unmerged lifecycle states
require a verified export and a timeline read that began at or after the cutoff.
Without a receipt, the report retains frozen starts and dated merges while
snapshot-dependent facts stay unknown. This compatibility path does not establish
reconciliation.

The optional health export shows reported reconciliation cutoffs and whether
counts are lower bounds. Even matching cutoff and counts do not bind that export
to the report's start population. Descriptive readiness remains unverified;
strict H1 stays held and economics is unverified independently. The offline
report does not authorize collection or start or backdate an H1 baseline.

## Verification

```sh
python3 -B -m unittest tests.test_observation_protocol -v
python3 -B -m unittest discover -s tests
```

## Known Limits

- Item **3.7** defines and validates the pre-day-zero observation protocol,
  baseline manifest, and 30-day reporting contract. Item **3.8** (derived
  intervention history) is tracked separately on `mv2sa/.github#61`.
- Starting the real 30-day observation clock still requires verifying
  pre-day-zero prerequisites `1.7` (`mv2sa/.github#63`) and `2.7`–`2.8`
  (`mv2sa/.github#62`).
- This protocol authorizes no spend, live experiments, policy changes, or
  deployment by itself.
