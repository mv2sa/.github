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

### Collector exchange evidence

`report` uses the existing exchange counter on verified ledger exports. It
separates observed reviewer evidence from the primary PR denominator and clips
reviews to the eligible start, actual lifecycle outcome, and report cutoff.
Identical replays count once; conflicting IDs, failed reviewers and uncertain
scope remain visible. Head-only native reviews do not earn exact scope credit.
An execution failure without an assessment has an unknown exchange outcome.
A verified re-read can recover temporarily unavailable comment edit status;
observed edits and conflicting platform identities remain unresolved.
An earlier scoped result survives a base advance, but final coverage requires
the cutoff head and base together.
An explicit first-pass verdict is separate from a zero exchange count after a
same-revision follow-up.

The optional private `report --reviewer-expectations` JSON array can join an
independently verified source of expected reviewers when one exists. Each row
contains `record_id`, `window_start`, `protocol_digest` and `at` from the
collector's frozen start, `reviewers` (the complete list of reviewer identities;
use `custom` for the configured central reviewer), and a bounded `evidence_ref`
to the verification. Use existing automated policy evidence, not a manual log.
An expectation for another repository, start, or protocol does not match.
Assignment labels, a current policy snapshot or one observed reviewer do not
establish that the reviewer was the only one expected at the time.

Use a verified sole expected reviewer when the evidence supports a PR outcome.
Otherwise the PR result stays unknown unless an independent PR outcome already
exists; aggregation across multiple reviewers is undefined. The report retains
every eligible PR, as well as separately reported expected reviewers lacking an
observed result, even when the current revision or review projection is unavailable.
Unverifiable final coverage cannot improve record completeness.
If the PR was retargeted and its base at review time cannot be verified, the
earlier scoped outcome remains unknown. Older exports can still account for
verified expected starts; they cannot supply missing exchange evidence.
The current hosted APIs may leave reviewer expectations or exact scope unknown
even when collection succeeds.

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
