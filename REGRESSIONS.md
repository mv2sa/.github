# Post-Merge Regression Linkage (`v1`)

Read-only 7/30/90-day post-merge regression linkage engine (**item 4.4**, `mv2sa/.github#46`).

`scripts/regression-linkage.py` consumes `scripts/delivery-baseline.py` `v1` records (or `scripts/delivery-collector.py --export-records` arrays), either an offline sanitized post-merge repository follow-up snapshot (`--snapshot`) or strictly read-only live GitHub REST API reads (`--live`), and an explicit UTC `--evaluated-at` timestamp. It inspects commit/PR/issue/deployment metadata strictly in memory and emits only structural references, confidence tiers, reason codes, and SHA-256 evidence digests (never raw descriptions, commit bodies, tokens, paths, or session IDs).

## Linked Signal Classes

| Signal Class | Confirmed (`confirmed`) | Probable (`probable`) | Uncertain (`uncertain`) |
| --- | --- | --- | --- |
| `revert` | Merged revert PR or default-branch commit explicitly reverting `merge_commit_sha` / PR commit SHA or `Reverts #N`. | Open revert PR with exact reference, or merged `Revert` PR/commit mentioning `#N`. | Unmerged `Revert` PR mentioning `#N` without exact SHA/`Reverts`, or `Revert` PR with file overlap only. |
| `regression_fix` | Merged PR or direct commit with explicit `#N`/SHA reference and causal regression statement (or `regression` label + fix signal). | Merged fix PR with non-neutral `#N` reference and overlapping code files, or open causal regression fix PR. | Non-neutral fix PR referencing `#N` without causal statement or code overlap, or unreferenced `regression`-labeled PR overlapping target code files. |
| `reopened_issue` | Issue closed by the PR (commit-bound, `source_pr`, or closing keyword closed near merge) and reopened in `(merged_at, merged_at + Nd]`. | Closing-keyword linked issue reopened in window when closing attribution is unverified. | Non-closing (`refs`, `part_of`, `cross_referenced`) issue reopened in window. |
| `deployment_failure` | Failed GitHub Deployment status, post-merge deploy check run, or incident bound directly to `merge_commit_sha` / `causal_pr`. | Failed deployment or incident where the PR is the sole undeployed PR in the release. | Multi-PR bundled deployment failure or incident marked uncertain. |

Unrelated post-merge changes, neutral cross-references (`Part of #N`, `Builds on #N`, `See also #N`), non-target branch changes, and pre-merge events produce zero links. A merged revert PR and its merge commit deduplicate into one canonical `revert` link and are never double-counted under `regression_fix`.

## Window Maturity & Completeness (`d7`, `d30`, `d90`)

- **`mature_complete`**: `evaluated_at >= merged_at + Nd` and all required sources (`commits`, `pull_requests`, `issue_timelines`, `deployments`) are available and non-truncated. `follow_up_escapes[f"{N}d"]` holds the confirmed regression count.
- **`immature_open`**: `evaluated_at < merged_at + Nd`. Observed links so far remain visible, while `follow_up_escapes[f"{N}d"]` stays `null` (never coerced to `0`).
- **`incomplete`**: `evaluated_at >= merged_at + Nd`, but one or more required sources (or a linked closing issue's timeline) is unavailable or truncated. `follow_up_escapes[f"{N}d"]` stays `null` and `missing_sources` lists exact gaps.
- **`not_applicable_unmerged`**: Unmerged PRs (`merged: false` or `merged_at: null`).

## Usage

Offline snapshot evaluation:

```sh
python3 scripts/regression-linkage.py \
  --records baseline.jsonl \
  --snapshot followup-snapshot.json \
  --evaluated-at 2026-04-15T00:00:00Z \
  --format markdown
```

Read-only live GitHub collection with optional sanitized deployment incidents and direct export for `scripts/observation-protocol.py`:

```sh
python3 scripts/regression-linkage.py \
  --records baseline.jsonl \
  --live \
  --incidents incidents.json \
  --format observation-escapes > escapes.json

# Pass the same evaluated_at timestamp recorded in escapes.json to observation-protocol.py:
python3 scripts/observation-protocol.py report \
  --protocol policy/observation-protocol.json \
  --day-zero 2026-11-01T00:00:00Z \
  --evaluated-at "$(jq -r .evaluated_at escapes.json)" \
  --records prospective.jsonl \
  --regressions escapes.json \
  --format markdown
```

### Live Collection Guarantees (`--live`)

- Executes strictly read-only `GET` requests through `gh api --method GET` against allowlisted repository REST endpoints (default-branch commits, pull requests + files, linked same-repo and cross-repo issue event timelines, target-SHA deployments + statuses, and target-SHA check runs).
- Captures the wall-clock collection time before reading live GitHub state, rejects future `--evaluated-at` timestamps (`evaluated_at_in_future`), and propagates any API failure or `--max-pages` pagination truncation into `missing_sources` so incomplete windows never collapse to `0`.
- `observation-protocol.py report --regressions` accepts either `regression-linkage.py` `v1` JSON/JSONL records or the `--format observation-escapes` envelope, verifies `evaluated_at` matches the report cutoff, rejects non-null counts on unmerged/immature/incomplete windows, and keeps probable/uncertain counts separated from confirmed `follow_up_escapes`.
