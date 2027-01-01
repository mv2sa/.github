# Delivery Baseline Records (`v1`)

Read-only baseline instrumentation for pull request delivery records (**4.1**) and timer-free timing/overhead decomposition (**4.2**) per `mv2sa/.github#46`.

`scripts/delivery-baseline.py` reuses `scripts/review-evidence.py` for hosted review routes and at-merge reconstruction, and optionally links `scripts/inventory-rules.py` policy snapshots by reference. It never mutates GitHub settings, never requires manual timers, and never emits raw PR descriptions, review/comment bodies, local filesystem paths, tokens, or session IDs.

## Usage

```sh
# Single PR (JSON or Markdown)
python3 scripts/delivery-baseline.py mv2sa/.github 50 --format json
python3 scripts/delivery-baseline.py mv2sa/.github 50 --inventory inventory.json --format markdown

# Batch recent merged PRs, deduplicating into an existing JSONL ledger
python3 scripts/delivery-baseline.py mv2sa/agent-toolkit --limit 30 --inventory inventory.json \
  --merge-ledger baseline.jsonl --format jsonl

# Include automatic agent session activity spans (array for single PR; PR-keyed map for --limit)
python3 scripts/delivery-baseline.py mv2sa/.github 50 --agent-spans spans.json --format json
python3 scripts/delivery-baseline.py mv2sa/.github --limit 10 --agent-spans spans-by-pr.json --format jsonl

# Offline snapshot replay & ledger deduplication
python3 scripts/delivery-baseline.py --stdin-snapshot < snapshot.json
python3 scripts/delivery-baseline.py --dedupe existing.jsonl --incoming incoming.jsonl
```

## Versioned Record Contract (`schema_version: 1`)

Each `delivery_baseline` record has a canonical `record_id` (`delivery:v1:<owner>/<repo>#<number>`) and a deterministic `record_digest` (12-hex canonical SHA-256 over normalized record content excluding ephemeral `collected_at` / observation timestamps).

For offline snapshots, `statuses_head_sha` identifies the commit-status API
endpoint when API-shaped rows omit their `sha` field. Explicit row SHAs are
preserved and must match that endpoint to receive hosted-workflow credit.
The endpoint SHA must also match the PR head; a mismatched endpoint invalidates
the entire status collection for governance and CI joins.
`workflow_run_metadata` is a list of sanitized GitHub Actions workflow-run
objects keyed by the run IDs in trusted provenance status URLs. A workflow
revision is recorded only when the run, repository, reusable-workflow path,
resolved workflow SHA, PR/base binding, and timestamp window agree. Missing
run metadata leaves the evidence `unknown`. The new absent-context and empty
hosted-evidence defaults are omitted from the v1 digest projection so replaying
an older v1 record remains idempotent; actual context or verified revision
evidence remains digest-significant.
Legacy success statuses whose long base was displayed with the old plain
ellipsis prefix are no longer accepted as new verified witnesses. A newly
collected record keeps them `unfinalized` and may carry a
`legacy_witness_candidate_digest` hint. At the exact same source watermark,
ledger merge can preserve a pre-change verified record only when the hint
matches the old witness and unchanged v1 body digest, and a migration-only
counterfactual digest matches the complete old record projection, either
directly or after the normal historical-reference union. The counterfactual
rebuilds from the same source with only the candidate status using the new
unambiguous base prefix; therefore timing, overlap, coverage, completeness,
and every other derived field must match exactly. Its digest-bound projection
delta lets ledger merge reproduce that verified record before applying history
union. The `legacy_replay` fingerprint is itself digest-significant, and replay
also checks the fresh unfinalized projection digest before using it. The hint
never grants verification to a new record or a newer watermark. For a
shared-head pending witness, candidate extraction still requires a trusted
same-run success with the same target URL and a clean intervening status chain.
If either counterfactual or fresh projection differs, the same-watermark merge
conflicts.

| Section | Trust Layer | Contents (by reference) |
| --- | --- | --- |
| `repository` | `platform_verified` | Repo slug, default branch, visibility, private/archived flags (`unknown` if unavailable). |
| `pr` | `platform_verified` | Number, URL, state, draft, timestamps, head/base/merge SHAs, author type, labels, diff counts. |
| `revisions` | mixed | Chronological per-`head_sha` list joining commits, force-pushes, `pr-provenance:v1` revisions, review refs, and verification refs. |
| `policy` | `platform_verified` | Optional reference (`digest`, `generated_at`, `schema_version`) to an `inventory-rules.py` snapshot plus PR-observed gates/labels; marked `missing`/`partial` when omitted. |
| `authorship` | `author_claimed` + `bot_witnessed_claim` | Allowlisted summary from `pr-provenance:v1` cross-checked against the `mv2sa/pr-provenance` witness digest (`verified`, `mismatch`, `unfinalized`, `absent`, `exempt`). |
| `review_evidence` | `platform_verified` | Delegated to `scripts/review-evidence.py`: normalized review refs, failures (Copilot stubs), invalid markers, dismissed refs, hosted wrappers, and at-merge reconstruction summary. |
| `verification` | `platform_verified` | Deduplicated check-run and commit-status references distinguishing pre-merge vs post-merge results and required-check coverage. |
| `merge` | `platform_verified` | Merge state, timestamps, merge commit, verified `merge_base_sha`, at-merge approval/gate/provenance statuses, post-merge event count. |
| `follow_up` | `platform_verified` | Linked issue keywords and timeline cross-references; 7/30/90-day regression windows are evaluated separately by `scripts/regression-linkage.py` (see [`REGRESSIONS.md`](REGRESSIONS.md)). |
| `cost` | evaluated separately | Computed offline with strict four-plane separation and `0600`/`0700` private billing isolation by `scripts/delivery-cost.py` (see [`COST.md`](COST.md)). |
| `timing` | `platform_verified` (+ optional telemetry) | Disjoint timeline partition, raw category totals, parallel overlap, unknown accounting, owner interruptions, and per-review overhead. |
| `deduplication` | — | Counts of duplicate reviews, comments, statuses, check runs, commits, and timeline/issue events removed. |
| `missing_data` / `incomplete` | — | Explicit structured gaps (`{ section, field, reason, detail }`); inaccessible data stays `unknown`, never `0`/`false`. |

## Deduplication Rules

- **Intra-record:** Reviews, comments, statuses, check runs, commits, and merged `/events` + `/timeline` entries (including `id: null` `committed` and `cross-referenced` events) are deduplicated before joining.
- **Cross-record (`merge_records` / `--merge-ledger` / `--dedupe`):** Keyed by `record_id`. Identical `record_digest` updates `last_observed_at` without duplicating. Updates follow monotonic precedence (`merged > closed > open`, then latest watermark) while preserving historical revisions, per-SHA `review_refs`/`verification_refs`, and follow-up references. Stale replays are skipped (`skipped_stale`); divergent payloads at identical watermarks are reported under `conflicts` in JSON mode and emit sanitized diagnostics to `stderr` with exit status `2` in `jsonl`/`markdown` modes rather than silently dropping evidence.

## Timing & Overhead Semantics (`4.2`)

- **Disjoint `timeline_partition`** spans `[pr.created_at, merged_at | closed_at | observed_at]` using exact microsecond sweep-line partitioning so measured buckets plus explicit `unknown` sum identically to `total_pr_elapsed_seconds`. Priority order on overlap: `active_agent_work > owner_wait > ci_wait > review_wait > correction_wait > merge_wait > unknown`. Non-exclusive raw durations and `parallel_overlap_seconds` are reported alongside it.
- **Explicit unknown time:**
  - `active_agent_work` is credited **only** from automatic session-activity spans (`--agent-spans`). Without session spans, `active_agent_work` is `null` (`status: "unknown"`), pre-PR active work is `unknown`, and correction windows explicitly report `unseparated_active_vs_wait_seconds`.
  - Draft intervals without agent spans, unattributed gaps, and missing endpoints are recorded under `unknown_accounting.unknown_intervals` with explicit reasons.
  - Clock-skew anomalies (e.g., GitHub API check runs with `completed_at < started_at`) are recorded under `timing.anomalies` rather than producing negative durations.
  - Open PRs are marked `censored: true` and `incomplete: true`. Post-merge events never inflate pre-merge waiting.
- **Owner interruptions:** Automatically classifies human owner/maintainer actions (excluding bots and automated Copilot review requests), separating `mid_flight_count` (`tradeoff_or_hold_resolutions`, `manual_review_commands`, `human_review_submissions`, `human_comments`, `manual_label_edits`) from routine `manual_merges`.
- **Per-review overhead:** Attributes `review_wait_seconds` (split into `queue_wait_seconds` and `execution_seconds` when start signals like `copilot_work_started` or review check runs exist), `follow_up_correction_seconds`, and follow-up `re_ci_seconds` per review and per reviewer (`median` / `p90` / totals), listing missing components in `unknown_fields`.
