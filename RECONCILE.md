# Review Mode Reconciliation (`v1`)

Read-only reconciliation of required, advisory, and disabled review modes for
`mv2sa/.github#40` item 1.4.

`scripts/reconcile-review-gates.py` reuses the materialized intended policy from
`policy/catalog.json` and `scripts/resolve-policy.py`, the observed inventory
from `scripts/inventory-rules.py`, reviewer drift from `scripts/report-drift.py`,
and at-merge review evidence matching the `scripts/review-evidence.py --at-merge`
contract. It never mutates repository settings, policy, checks, statuses,
comments, reviews, approvals, or routine alerts.

## Reconciliation rules

For each repository, intended modes from the policy catalog are compared with
observed inventory modes through the drift reporter. Reviewer drift and unknown
reviewer observations are unexplained discrepancies; reviewer activation covers
`review_gate`, `provenance`, `per_repo_review`, Copilot, and central-review
eligibility. Existing non-reviewer drift is reported as context only and left
untouched. Each merged PR's at-merge evidence is then checked against intended
modes:

| Mode | At-merge evidence behavior |
| --- | --- |
| `required` / `required_without_emitter` | Missing or non-success `mv2sa/review-gate` or `mv2sa/pr-provenance` status is unexplained. |
| `advisory` | Non-success gate or provenance is explained as non-blocking. A pre-merge provenance status starting with `Advisory (would fail):` is explained only when a later clean success bound to the same PR and context precedes merge; an unresolved, unrelated-PR, or at-merge would-fail status is unexplained. |
| `advisory_required_check` | Advisory validation semantics still require successful provenance status delivery because the check is required; non-success is unexplained. |
| `disabled` | Missing gate and provenance statuses are expected; a present status is unexplained. |
| Unknown / undeclared | Missing intended gate or provenance modes are marked indeterminate, any mismatch remains unexplained, and eligibility is blocked. |

A successful provenance status at merge must also have a finalized witness
(`witnessFinalized: true`) with no unfinalized witness gap; otherwise it is
unexplained. Label/gate mismatches compare asserted positive blockers,
`Code approved; ...` approval claims, `unverified review:approved`,
`unverified human:tradeoff-approved`, ` (trade-off approved)` suffix claims,
`conflicting review labels (...)` / `conflicting trade-off labels (...)`
assertions, and negative `missing ...` claims against merge labels and are
explained only when matching label removal/change events occurred after the
gate timestamp and before merge; otherwise they remain unexplained. `needs:issue` is reconstructed
from live label events (and offline events when supplied), and live collection
records complete label history so its absence is known; its assertion is skipped
only when offline state is unavailable. Conflicting review-state labels (more
than one `review:*` state, or both tradeoff labels) are unexplained independently
of gate state or presence, and gate assertions are still checked alongside a
label conflict. Status and label-event records preserve optional GitHub `id`
values as chronological tie-breakers; same-second same-context status or same-timestamp
label entries without unique offline IDs are rejected as ambiguous, while live
collection preserves API IDs. Present at-merge statuses require
timestamps not later than `mergedAt`; supplied reconstruction `finalHead` and
`mergedAt` must match the enclosing entry. Verified GitHub decision approvals
are separate from label-based gate modes: `approvedOnFinal: false` is an
observation (with whether `required_approving_review_count` is zero), not a
substitute for mode checks. Post-merge changes are observations excluded from
the at-merge view, matching `review-evidence.py`. Raw PR bodies, comments,
prompts, and status descriptions are not emitted in report output.

## Usage

```sh
python3 scripts/inventory-rules.py --scope public-participating --format json > inventory.json

# Offline sanitized replay
python3 scripts/reconcile-review-gates.py --catalog policy/catalog.json \
  --inventory inventory.json --evidence examples/reconcile-agent-toolkit-replay.json \
  --repo mv2sa/agent-toolkit --format markdown

# Live read-only window collection (no manual evidence entry)
python3 scripts/reconcile-review-gates.py --catalog policy/catalog.json \
  --inventory inventory.json --repo mv2sa/agent-toolkit \
  --window-start 2026-12-29T02:00:00Z --window-end 2026-12-31T03:30:00Z --format markdown

# Explicit live PR replay or drift gate
python3 scripts/reconcile-review-gates.py --catalog policy/catalog.json \
  --inventory inventory.json --repo mv2sa/agent-toolkit --pr 43 --pr 45 --pr 47
python3 scripts/reconcile-review-gates.py --catalog policy/catalog.json \
  --inventory inventory.json --repo mv2sa/agent-toolkit \
  --window-start 2026-12-29T02:00:00Z --window-end 2026-12-31T03:30:00Z --fail-on-unexplained
```

`--policy` accepts a materialized `schema_version: 1` policy instead of
`--catalog`. Offline evidence bundles declare `schema_version: 1` and a non-empty
`prs` list; each entry carries the `review-evidence.py --at-merge` shape (extra
fields ignored) plus optional `status_history`, `label_events`, and
`label_history_complete` (boolean; asserts complete label history so absent
labels are known). Offline windows also require `window_complete` as an object
with `start`, `end`, and non-empty `repositories` whose interval covers the
requested window and whose repository list covers the evaluated scope; when
`--repo` is omitted, scope defaults to all enrolled policy repositories for
mode reconciliation, attestation coverage, and eligibility. Replay bundles
without that attestation remain usable for reporting but cannot satisfy window
eligibility. Live collection requires at least one explicit `--repo` and
enumerates merged PRs itself. Live windows must close before collection starts,
and malformed listing rows fail closed. Inputs must stay inside the working
directory or system temporary directory, are bounded to 50 MiB, and reject
duplicate JSON keys and malformed timestamps.

## Replay of `mv2sa/agent-toolkit#43`, `#45`, and `#47`

The committed fixture `examples/reconcile-agent-toolkit-replay.json` contains
sanitized at-merge evidence and pre-merge status/label observations for the
three PRs. Offline replay against the committed catalog accounts for six
discrepancies with zero unexplained:

| PR | Merged at | Accounted discrepancies |
| --- | --- | --- |
| `mv2sa/agent-toolkit#43` | `2026-12-28T16:29:19Z` | Gate failure explained by advisory mode; `review:approved` label versus `Blocked by: review:needed` description explained by label changes at `16:28:57Z`/`16:28:58Z` after the `16:22:55Z` gate timestamp. Post-merge provenance change excluded from at-merge state; zero required approving reviews explains no verified decision approval. |
| `mv2sa/agent-toolkit#45` | `2026-12-29T00:29:33Z` | Gate failure with matching `review:needed` explained by advisory mode; pre-merge `Advisory (would fail): stale head_sha` success at `00:03:35Z` explained as transient because a clean provenance success followed at `00:04:02Z`, before merge. |
| `mv2sa/agent-toolkit#47` | `2026-12-29T01:14:32Z` | Gate failure with matching `review:needed` explained by advisory mode; pre-merge `Advisory (would fail): stale head_sha` success at `00:51:28Z` explained as transient because a clean provenance success followed at `00:52:02Z`, before merge. |

All three reconcile cleanly against intended policy for the reconciled modes
(`review_gate: advisory`, `provenance: advisory`, `per_repo_review: disabled`,
Copilot enabled, central review eligible). The replay declares no observation
window, so stricter enforcement is not eligible from replay alone.

## Declared observation window

For considering stricter enforcement on `mv2sa/agent-toolkit`, the declared
observation window is the closed UTC interval `2026-12-29T02:00:00Z` to
`2026-12-31T03:30:00Z`: it starts after `#43`, `#45`, and `#47` merged and ends
after the latest merged PR (`#72` at `2026-12-31T03:22:35Z`) at evaluation time.
Live collection on `2026-12-31` evaluated all 10 merged PRs in that interval:
`#49`, `#50`, `#53`, `#55`, `#57`, `#65`, `#67`, `#68`, `#70`, and `#72`.
Modes reconciled cleanly; there was one explained discrepancy (`#65` merged
with `review:needed` and a matching failure gate under advisory mode) and zero
unexplained discrepancies. `eligible_to_consider_stricter_enforcement` is
therefore `true` for that declared window.

This is a prerequisite for consideration only. No policy, ruleset, check,
status, review, or approval was changed; stricter enforcement needs separate
authorization. The requirement is zero unexplained discrepancies inside the
declared window; unexplained historical discrepancies outside it are reported
separately and do not block window eligibility. An undeclared, open,
collection-overlapping, empty, unattested or uncovered offline, or
window-unexplained report fails closed with explicit blocking reasons.
Existing non-reviewer drift (32 entries across pins, protection, and reviewer
fields on the public inventory at evaluation time) remains reported separately
and is not mutated.

## Verification

```sh
python3 -B -m unittest tests.test_reconcile_review_gates -v
python3 -B -m unittest discover -s tests
```

Focused tests cover offline replay of the three PRs, mode reconciliation
(required/advisory/disabled, advisory-required-check, undeclared modes, drift,
indeterminate, missing), witness finalization, workflow approval/tradeoff
assertions, same-second ID ordering, label/gate assertions and conflicts,
pre-merge status accounting, bound offline attestations, observation-window
completeness and fail-closed blocking reasons, live collection bounds and
malformed rows, validation handling, and exit behavior.

## Known Limits

- Reconciliation judges modes against the supplied inventory/policy snapshot;
  it does not establish historical inventory at PR merge time.
- Live collection uses read-only `gh api`; unavailable endpoints fail the run
  rather than producing a partial clean report.
- Offline window coverage depends on the bundle's bound `window_complete`
  attestation covering the selected interval and repositories; non-reviewer
  drift is not remediated or counted here.
