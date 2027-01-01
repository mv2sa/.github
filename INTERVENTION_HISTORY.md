# Derived Intervention History (`v1`)

Automated, diary-free intervention history and segmented cohort comparisons for
`mv2sa/.github#61` item **3.8** (parent `mv2sa/.github#39`).

`scripts/intervention-history.py` derives a dated intervention timeline from
four evidence sources without requiring a manual diary:

1. **Policy snapshots** (`scripts/inventory-rules.py` output or compatible
   dated snapshots) -> `review_policy`, `workflow_pin`, and missing-telemetry /
   snapshot-gap uncertain intervals.
2. **Workflow revisions** (dated workflow pin / routing / model / effort /
   prompt digest / severity policy metadata) -> `workflow_pin`, `routing`,
   `model`, `effort`, `prompt`, `severity`, `review_policy`.
3. **Toolkit versions** (dated Toolkit version observations) ->
   `toolkit_version` and co-occurring configuration changes.
4. **Platform evidence** (`scripts/delivery-baseline.py` `v1` records or
   normalized `scripts/review-evidence.py` route/failure records) -> observed
   routing/model/effort shifts plus observable operational incidents (`outage`,
   `quota`, `fallback`, `uncertain`).

Execution is strictly read-only and offline: it never calls GitHub, never
mutates settings or policy, and never emits raw PR/comment/prompt text, local
paths, tokens, or session IDs.

## Segmentation and Operational Separation

- **Mid-window segmentation:** When an observation window (`--window-start` /
  `--window-end` or `--baseline`) is provided, the half-open UTC interval
  `[start_utc, end_utc)` is automatically partitioned at every corroborated
  in-window configuration intervention (`policy_snapshot`, `workflow_pin`,
  `toolkit_version`; `splits_window: true`) into contiguous regime segments so
  comparisons never silently pool across mid-window policy, prompt, severity,
  workflow, or Toolkit changes. Observed `platform_evidence` route transitions
  are recorded as descriptive evidence (`splits_window: false`) and stratified
  via `model_cohort` without fragmenting stable windows under complexity-based
  routing.
- **Operational failures separated from reviewer quality:** For every segment
  and cohort, `reviewer_quality` aggregates only clean-execution observations,
  while `operational_incidents` (`outage`, `quota`, `fallback`, `uncertain`)
  are reported separately so infrastructure outages, quota exhaustion, or
  fallback reroutes are never treated as reviewer quality degradation.
- **Missing telemetry & uncertain intervals:** Absent/malformed route
  provenance, unknown policy snapshot fields, missing evidence sources, and
  snapshot gaps exceeding `--max-gap-hours` (default `168` hours / 7 days) are
  explicitly flagged under `uncertain_intervals` and on overlapping segments.
  `policy_coverage` (semantics version `6`) lists half-open policy intervals per
  concrete repository. Snapshots at the same time are reconciled together.
  Coverage stops at missing evidence, the snapshot age limit, or window close.
  When the next known policy, reviewer pin, or caller configuration differs,
  the period from the last known observation to detection stays uncovered.
  Configured caller inputs remain distinct from values observed at execution.
  A missing caller input map cannot stand in for an observed empty map.
  Closing or later snapshots can withhold earlier coverage but cannot add it.
  Older manifests remain readable but cannot prove prospective policy coverage.

## Usage

```sh
# Derive intervention history and segmented comparisons from a combined bundle
python3 scripts/intervention-history.py derive \
  --bundle examples/intervention-history-fixture.json \
  --format markdown

# Derive from individual sources bound to a frozen 3.7 baseline manifest
python3 scripts/intervention-history.py derive \
  --baseline baseline.json \
  --policy-snapshots snapshots.jsonl \
  --workflow-revisions workflow-revisions.json \
  --toolkit-versions toolkit-versions.json \
  --platform-evidence delivery-baseline.jsonl \
  --format json > history.json

# Verify digest integrity and invariants of a derived artifact
python3 scripts/intervention-history.py validate --history history.json
```

## Verification

```sh
python3 -B -m unittest tests.test_intervention_history -v
python3 -B -m unittest discover -s tests
```

## Known Limits

- Derived interventions depend on dated snapshot/revision/platform inputs;
  unobserved gaps between snapshots are flagged as `uncertain_intervals` rather
  than guessed.
- This script authorizes no spend, live experiments, policy changes, or
  deployment by itself.
