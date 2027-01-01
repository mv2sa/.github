# Post-Merge Regression Linkage (`v1`)

Offline, read-only 7/30/90-day post-merge regression linkage engine (**item 4.4**, `mv2sa/.github#46`).

`scripts/regression-linkage.py` consumes `scripts/delivery-baseline.py` `v1` records (or `scripts/delivery-collector.py --export-records` arrays), a sanitized post-merge repository follow-up snapshot, and an explicit UTC `--evaluated-at` timestamp. It inspects commit/PR/issue/deployment metadata strictly in memory and emits only structural references, confidence tiers, reason codes, and SHA-256 evidence digests (never raw descriptions, commit bodies, tokens, paths, or session IDs).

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

```sh
python3 scripts/regression-linkage.py \
  --records baseline.jsonl \
  --snapshot followup-snapshot.json \
  --evaluated-at 2026-04-15T00:00:00Z \
  --format markdown
```

Live read-only GitHub collection (`--live`) and direct `scripts/observation-protocol.py` bridge integration are delivered in 4.4 Scope B.
