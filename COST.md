# Delivery Cost Accounting (`v1`)

Offline, read-only cost accounting for pull request delivery records (**item 4.3**, `mv2sa/.github#46`).

`scripts/delivery-cost.py` consumes `scripts/delivery-baseline.py` `v1` records alongside optional sanitized rate cards, public `pr-provenance:v1` payloads, `scripts/review-evidence.py` routes, and strictly private `0600` billing inputs. It makes no GitHub API or provider calls and never reads user home directories implicitly.

## Accounting Planes (Strictly Separated)

Every category (`author`, `specialist`, `hosted_review`, `retries`, `ci`, and `amortized_benchmark`) and `totals` separates four accounting planes:

| Plane | Meaning | Never conflated with |
| --- | --- | --- |
| `actual_incremental_spend` | Marginal USD actually billed (provider-reported cost, private invoice override, paid CI overage) or verified `$0.0` (verified zero-price route or public-repo standard Actions runner). | Rate-card token estimates or unconfigured `0.0` defaults. |
| `equivalent_api_estimate` | Token-priced or runner-rate estimate using a versioned rate card (`USD per 1,000,000 tokens`, compatible with `agent-toolkit/benchmarks/configs/pricing.json`). Reports exact or `[usd_low, usd_high]` bounds for `1k`-rounded coarse tokens. | Actual provider invoices. |
| `subscription_usage` | Plan-included usage in native units (`requests`, `tokens`, `runner_minutes`, `providers`, `billing_modes`). | Marginal pay-as-you-go spend. |
| `unknown_components` / `unknown_costs` | Explicit structured gaps (`{ category, component, reason, detail }`). Missing rates, unavailable endpoints, unexposed vendor billing, and unseparated PR aggregates stay `unknown` (`null`), never `0.0`. | Verified zero cost. |

## Category Boundaries (Zero Double-Counting)

- **`author` vs `specialist`:** Author roles (`primary_author`, `fix_round`, `test_author`, `docs_author`, `human_manual`, `other`) are separated from specialist roles (`architect_escalation`, `recon_explorer`, `visual_artist`, and independent local review passes). Telemetry is reconciled per `head_sha` (granular `role_metrics` > revision aggregate `local_metrics` > public `pr-provenance:v1` `coarse_tokens` > explicit `unknown`). When only PR-level aggregate tokens exist across mixed roles or multiple contributing models, mixed-model estimates and mismatched billing modes stay `unknown`, historical specialist roles propagate across revisions, and totals never double-count across categories or overlapping `invoice_overrides`.
- **`hosted_review` vs `retries`:** Hosted reviews, dismissed bot reviews (`dismissed_refs`), and vendor failure stubs are clipped to the PR delivery cutoff (`merged_at` or `closed_at`). Only verified `provenance_status == "present"` routes can supply model identities for pricing or zero-cost claims (disputed/conflicting `declared_model` values stay `unknown`). Failed fallback attempts (`route.attempts` with `outcome == "failed"`), local failed attempts, and vendor failure stubs land strictly in `retries`. Skipped attempts (`outcome == "skipped"`) count as neither retries nor cost.
- **`ci` vs `retries`:** Post-merge check runs (`at_merge: false` on merged PRs) are excluded from PR delivery cost. Pre-merge CI check runs are grouped by `(head_sha, name, app)`: the final effective attempt lands in `ci` and earlier same-SHA rerun attempts land in `retries`. GitHub Actions defaults (`public_free`, `private_repo_plan_mode`, Actions runner rates) apply strictly to verified `github-actions` runs; external CI apps stay `unknown` without explicit `--ci-billing` entries, and wall-clock rate math populates `equivalent_api_estimate` rather than `actual_incremental_spend`. Check runs with clock skew (`completed_at < started_at`) and real baseline `missing_data` gaps (`verification.prior_check_runs`, `review_evidence.client:*`, `review_evidence.comment:*`) stay explicitly `unknown`.
- **`amortized_benchmark`:** Consumes committed public `toolkit benchmark-upkeep --format json` (`schema_version: 1`) reports and an explicit positive `--amortization-prs <N>` denominator (never guessing `N = 1`). Recorded benchmark inference totals populate `equivalent_api_estimate` (`basis: "benchmark_upkeep_amortized"`, `source: "benchmark_upkeep_json"`) while keeping partial/unknown benchmark reports and unrecorded active agent effort explicitly visible in `unknown_components`. `actual_incremental_spend` stays `unknown` unless an explicit private `0600` `billing_config.benchmark_upkeep.actual_usd` invoice amount is supplied (and is redacted in `public_safe` output alongside private denominators).

## Cohort Rollups (`--format rollup` / `--format rollup-markdown`)

`scripts/delivery-cost.py` aggregates batches of `delivery_cost` `v1` records into a versioned `delivery_cost_rollup` (`schema_version: 1`) grouped by `overall`, `by_repository`, `by_authorship_mode`, and `by_merge_state`, with per-category breakdowns and unknown-reason counts. Rollups strictly preserve four-plane separation and fail-closed redaction: if any PR in a bucket has redacted private spend, estimates, or runner minutes, that bucket's public sum stays `null` (`status: "redacted"`) rather than exposing partial sums that could leak private amounts across cohorts.

## Privacy Contract

Private billing data stays private by construction:

1. **Private inputs require `0600` regular files:** `--billing-config`, `--local-ledger`, and `--ci-billing` refuse symlinks (`O_NOFOLLOW`), non-regular files, files not owned by the current UID, and files with any group or other permission bits (`mode & 0o077 != 0`).
2. **Full private records write only to `--private-output`:** written atomically with mode `0600` inside a verified `0700` directory owned by the current UID.
3. **Stdout is always `public_safe`:** exact private USD figures, private rate-card estimates, exact local token counts, and subscription `plan_labels` are redacted before serialization. Only public-only `1k` coarse-token estimates (using a public `--pricing` card) and verified public `$0.0` routes remain numeric. A final fail-closed privacy scan blocks secrets, tokens, local filesystem paths, and session/message IDs.

## Usage

```sh
# Public-safe summary to stdout from baseline records + public rate card
python3 scripts/delivery-cost.py \
  --records baseline.jsonl \
  --pricing pricing.json \
  --provenance provenance-map.json \
  --format markdown

# Full private accounting + amortized benchmark upkeep & cohort rollup
python3 scripts/delivery-cost.py \
  --records baseline.jsonl \
  --pricing pricing.json \
  --review-evidence review-evidence.jsonl \
  --benchmark-upkeep benchmark-upkeep.json \
  --amortization-prs 50 \
  --billing-config /private/0600/billing.json \
  --local-ledger /private/0600/pr-provenance.jsonl \
  --ci-billing /private/0600/ci-billing.json \
  --private-output /private/0700/delivery-cost-rollup.json \
  --format rollup-markdown
```
