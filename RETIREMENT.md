# Engineering automation retirement (5.5)

Use this guide when a proposed change, recurring failure, or support decision raises the question
of what to keep. Assess one named component at a time; a reviewer product, one of its inference
routes, and the workflow that invokes it can have different answers. Reuse an existing PR or issue
for the decision. There is no review schedule, new inventory, or score to maintain.

## Questions to answer

| Question | What to establish |
| --- | --- |
| **Purpose** | What problem does the component solve? Is it still relevant or required by policy or contract? Which people, callers, and operational or recovery paths depend on it? |
| **Contribution** | What useful decisions, accepted corrections, or avoided failures can be traced to it? What would have been missed without it? Did it save active work or owner intervention? Look for an independent result, test, or auditable disposition. |
| **Redundancy** | Which alternative covers the same inputs, conditions, and failure modes? Would removing the component lose independent or complementary coverage? Shared code or overlapping results alone do not establish equivalence. |
| **Upkeep** | How often is it used, repaired, or requalified? Check active engineering work, repeated CI or review work, failure and retry frequency, human intervention, credential or privileged-environment upkeep, and inference, quota, or runner usage. Separate recurring upkeep from one-time migration. |
| **Removal consequences** | What would stop working? Can consumers move to a verified replacement or mitigation? Check reliability, safety, evidence interpretation, recovery, authorization, and a tested way back. |
| **Evidence quality** | Are observations recent and representative of the component and revision? Are comparisons matched on relevant scope and conditions? Give the denominator, surface gaps or conflicting results, and defer if they could reverse the decision. |

## Recommendations

- **KEEP:** The capability is mandatory or has demonstrated continuing value. Rare use can justify
  retention when failure has serious consequences.
- **SIMPLIFY:** Keep a valuable capability while removing unnecessary complexity or upkeep. Name
  the behavior that must survive.
- **CONSOLIDATE:** Replace overlapping implementations when one verified path preserves their
  required coverage and callers, with a migration and rollback.
- **RETIRE:** The evidence supports ending the named component or scope of support, and its
  obligations are satisfied, migrated, or explicitly ended with authorization.
- **DEFER:** A decision depends on missing evidence, an unresolved dependency, or an unverified
  replacement. Name the missing fact and what would settle it.

In a short decision note, name the component and purpose, cite the dated evidence and revisions
for outcomes and upkeep, and record dependencies, replacement or mitigation, uncertainty, and the
recommendation. For removal, also name who or what must authorize it, the verification and rollback
steps, and what would change the recommendation. The recommendation grants no execution authority.
Required review, independent approval, spending, and safety gates still apply.

## Reuse the evidence already collected

| Evidence needed | Existing source and limits |
| --- | --- |
| Which configuration is deployed, which callers depend on it, and which alternatives are supported? | Start with the [policy catalog](POLICY.md) and [inventory, drift, and compatibility reports](DRIFT.md), backed by `scripts/inventory-rules.py`, `scripts/report-drift.py`, and `policy/workflow-compatibility.json`. Verify actual pins, downstream consumers, and effective settings. An approved pin, a fresh pin, and compatible behavior are separate facts. Check deployment and vendor evidence where static inspection cannot see it. |
| What ran, what failed, and what did it contribute? | Use [`scripts/reviewer-integrity.py`](REVIEWER-INTEGRITY.md) for eligibility, assignment, starts, verified completions, scope, missing results, and route failures or fallback. Use [`scripts/review-exchanges.py` and finding normalization](EXCHANGES.md) for exchanges, explicit clean outcomes, and duplicate or related findings. Verify material findings, false positives, and accepted fixes against review dispositions and revision-bound changes or tests; a finding or an inline comment alone is not an accepted correction. For workflows, compare caller-specific run histories and receipts with [offline replay](REVIEW-REPLAY.md). |
| What did usage and upkeep cost? | Use [delivery baseline timing](BASELINE.md) for active spans, CI/review waits, retries, and countable owner interventions; use [delivery cost accounting](COST.md) (`scripts/delivery-cost.py`) for actual incremental charges, API-equivalent estimates, included subscription usage, and unknowns. For active maintenance, cite concrete upkeep changes, incidents, or requalifications, and time only where recorded. Git changes are a footprint, not hours. An owner action count is not human intervention time, and included usage still consumes capacity. |
| Did it prevent a regression, and how complete is the record? | Use verified regressions, negative controls and replays, plus [post-merge linkage](REGRESSIONS.md) for escapes at 7/30/90 days. Respect confidence and window maturity; an immature window is not a clean one. Check [collection health and retention](COLLECTION.md) for missing starts, incomplete visibility, and gaps before relying on negative observations. For benchmarks use [Toolkit's upkeep report](#benchmarks). |

Record observations, estimates with their basis, and the recommendation separately. Unknown usage,
spend, time, or coverage stays unknown. Historical evidence can support a bounded retirement
decision, but it does not establish prospective comparative effectiveness. Follow the
[frozen observation protocol](OBSERVATION_PROTOCOL.md) for prospective comparisons; 25% fewer
review exchanges remains an unproven hypothesis.

## Apply the questions to each category

### Reviewers and inference routes

- Compare unique **accepted** findings by severity and materiality, misses and complementary
  coverage, false positives, and duplicates. Compare substantive exchanges and first-pass versus
  eventual clean on verified scope, including incomplete, capped, and abandoned starts. Match
  revision, scope, risk, policy, and model cohort; report missing pairs and attrition. Initial
  detection and later convergence answer different questions once reviewers share fixes.
- Compare latency, failure and availability, quota exhaustion and fallback, incremental spend
  and subscription capacity, plus trigger, credential, and integration upkeep. Fewer findings,
  an undisclosed model, temporary unavailability, higher spend, more correction exchanges, or
  partial overlap is not decisive on its own.
- Keep product, reviewer identity, provider, model/version, reasoning effort, requested and
  successful routes, and routing policy distinct. Keep unresolved model/version or served effort
  unknown. A route may be replaceable while its reviewer still has unique value.
- Preserve the [reviewer policy](REVIEW.md): native Copilot on eligible Ready PRs, at most one
  stable secondary reviewer type per PR lifetime, and one custom reviewer identity across
  providers. Preserve qualification and spend limits, CI, independent review, and separate human
  approval where required. CodeAnt is already retired; preserve its historical attribution and
  the documented exclusions without reactivating or requalifying it.

### Workflows and entry points

- Identify who owns each transition, trigger, dispatch, and status or evidence write. Check actual
  run histories for duplicated triggers or policy, retries, failure recovery, and upkeep. A path
  that shares worker code may still serve a distinct caller, authorization boundary, or recovery mode.
- Use [5.1's extracted decisions and 5.3's existing replay](REVIEW-REPLAY.md) to compare the current
  path with the proposed replacement. Preserve supported events, reviewer assignment, single
  dispatch, approval semantics, trusted execution sources, permissions, recovery, and evidence
  publication. Verify environments and credentials for the relevant caller; permission parity is
  about what it needs and can do, not just matching YAML keys.
- Use [5.4 compatibility reporting](DRIFT.md#workflow-revision-compatibility-54) for actual
  downstream pins, interfaces, helper dependencies, migration prerequisites, and rollback.
  Check platform behavior that replay cannot prove. Consolidate only after the replacement covers
  supported callers and rollback is practical.

### Benchmarks

Use [the `toolkit benchmark-upkeep` contract][benchmark-upkeep] from Agent Toolkit item 6.3,
including its advisory dispositions. It records development/upkeep change proxies, inference
estimates, recorded run frequency, last decision, regression signals, and estimated savings where
supported. Current relevance, active upkeep, infrastructure overhead, and actual cadence or charges
may need separate evidence. Preserve unknowns and reuse the report's calculations.

Check unique failure classes, relevance to upcoming work, reproducibility, dataset and held-out
integrity, contamination risk, overlap, and whether a cheaper deterministic test covers the same
failure modes. Distinguish a completed experiment worth retaining as evidence, a recurring
regression suite, a bounded reassessment, and a superseded or high-upkeep suite. A negative or
inconclusive result can inform a decision. A past decision does not justify permanent reruns, and
no recent catches do not establish low value. A rejected capability does not retire its benchmark:
Toolkit's `freeze_evidence` requires an explicit suite-level disposition. Retain the report,
fixtures, and runner needed for reproduction and keep live reruns under their existing authorization gates.

### Compatibility paths

- Say what would end: acceptance of new requests, an older execution branch, a configuration
  alias, or support for reading historical evidence. Assess those separately; ending execution
  must leave retained records interpretable and required historical reconstruction working.
- Check known consumers, actual deployed pins or format versions, supported historical revisions,
  and repository-specific exceptions. Use recent usage, cross-version tests, migration availability,
  rollback dependencies, and maintenance/test burden. Require positive evidence that supported
  consumers migrated or that an authorized exception expired with its remaining dependencies
  addressed. Incomplete inventory is not evidence of no use.
- Verify the replacement against the caller's real inputs, permissions and outputs, and replay
  supported historical records using retained readers or an equivalent verified interpretation.
  Follow the [authorized migration and rollback procedure][pin-migration]; never move pins silently.

## Worked example: RETIRE the proposed correction checker

**Scope and status.** Retrospective recommendation to keep `check_corrections.py` out of the
shipped correction process. It was designed to check that a round was finished by comparing a
finding/disposition record with Git and flagging missing or stale evidence.
[Toolkit PR #83](https://github.com/mv2sa/agent-toolkit/pull/83) closed without merging at
[`7af5ffb`][checker-head]; its [closure record][checker-close] records that no skill or agent uses
it. No deployed caller was migrated. The [study and its recorded results][checker-study] shipped
separately in [Toolkit #85](https://github.com/mv2sa/agent-toolkit/pull/85).

**Outcome.** The second study compared current wording, a proposed correction rule, and that
same rule plus an instruction to record findings and run the checker. Compare the latter two
arms to assess the checker. With the planned scoring, Luna fixed 75% of unmentioned mistakes
with the rule and 74% with the checker arm (six messy cases, six runs per case per arm; reported
difference about −2 percentage points, interval −18 to +15). Other Luna measures moved slightly
in the checker's favor, without establishing a clear gain. Both Sol arms scored 96% on the same
measure, with two runs per messy case for the rule and one for the checker. The corrected scoring
still did not establish a clear checker advantage. The study also declined to adopt the proposed rule.

**Attributable upkeep.** The study reports list-price token estimates per run of $0.012 versus
$0.019 for Luna, and $0.158 versus $0.186 for Sol (rule versus rule plus checker). Luna's reported
elapsed time per run was 186 versus 270 seconds with several runs in parallel. These are whole-arm
costs and latency, including the record-writing instruction, not invoices, active engineering
minutes, or the isolated script's runtime. The [proposal diff][checker-diff] adds 277 implementation
lines and 332 test lines for the checker, plus changes to the existing delivery-state helper. That
is a concrete maintenance surface, not a time estimate. Actual billed amounts and active upkeep
hours are unknown, and the undeployed checker has no observed production upkeep. The study-wide
expenditure is not attributable to it.

**Decision and conditions.** **RETIRE the proposal**: the added operational step and maintenance
surface have no clear incremental benefit on the tested correction tasks. Keep the existing
batched correction, sibling sweep, focused regression tests, and exact-revision review. Retain
the study, fixtures, and closed PR for historical interpretation; there is no production removal
or rollback to execute. The small synthetic cases use fixed reviews, the Sol arms are unbalanced,
and later test tightening could not be applied to the discarded run outputs. The results do not
prove zero effect or fewer live exchanges. Reconsider if verified recurring correction failures
survive existing checks and a separately authorized matched evaluation on fresh held-out cases
shows a material incremental gain over the existing process. Any reopening needs current-revision
review and the existing Toolkit gates. Verify the proposed integration and its removal path before
adoption so it can be reverted to the existing process without losing review evidence.

## Handoff to workflow consolidation (5.2)

For example, before consolidating a per-repository Copilot failure watcher into the central path:

1. Inventory deployed watcher and central callers, vendor and manual triggers, pinned revisions,
   current consumers, and effective permissions. Establish from real receipts and recent runs
   which path can dispatch or recover on each relevant transition, including silent absence versus
   explicit failure.
2. Compare the proposed owner with the existing path in the [same replay sequences][replay].
   Include duplicate or reordered events, rapid pushes, interrupted dispatch, stale approvals,
   and rollback. Confirm exactly one dispatch where eligible, required assignments and approvals,
   trusted sources, and the same readable evidence. Separately verify applicable scheduler,
   credential, and vendor behavior.
3. Use the compatibility report to identify downstream migrations, verify their prerequisites and
   rollback to the prior reviewed pin, and preserve historical receipts. Obtain authorization before
   changing a caller or pin.

The delivered extraction and replay establish behavior in covered scenarios, not equivalence for
every deployed caller. Current transition ownership across the actual callers, their recovery
dependencies, and cutover/rollback parity must be verified in 5.2 before recommending removal.

[benchmark-upkeep]: https://github.com/mv2sa/agent-toolkit/blob/a3785ab18357fc2f10ff0275b4167eaaadfa5f71/docs/BENCHMARK_UPKEEP.md
[pin-migration]: DRIFT.md#authorized-future-migration-and-rollback-procedure
[checker-head]: https://github.com/mv2sa/agent-toolkit/commit/7af5ffbfac0cb2c0e8910f6d1e62c05eeda9a935
[checker-close]: https://github.com/mv2sa/agent-toolkit/pull/83#issuecomment-8284951061
[checker-study]: https://github.com/mv2sa/agent-toolkit/blob/119db22c4dccdc1044604915943018642e5fb53c/benchmarks/reports/correction-rounds/report.md
[checker-diff]: https://github.com/mv2sa/agent-toolkit/pull/83/files
[replay]: REVIEW-REPLAY.md#boundaries-for-51-and-52
