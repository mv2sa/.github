# Offline reviewer comparisons (3.6)

Use `scripts/review-comparison.py` to validate inactive registrations and compare
sanitized observations. It never calls GitHub, reads credentials, runs inference,
changes routing, or qualifies a real account. The central blind-benchmark path
still samples Copilot plus one custom run, strips peer material from the custom
context, and publishes advisory results. Its `benchmark` flag does not attest
both reviewers' context, exact base, or scope. Existing snapshots without those
facts retain operational evidence and pair attrition.

## Register a model, effort or provider

Copy `policy/reviewer-comparison.json` locally. For example, add this under
`providers.azure.models` to rehearse adding a model and its explicit efforts:

```json
"fixture-demo-2027-01": {"efforts": ["medium", "high"], "state": "inactive"}
```

```sh
python3 -B scripts/review-comparison.py --registry registry-copy.json validate
python3 -B -m unittest discover -s tests -p test_review_comparison.py -v
```

Add an effort within the pinned CLI protocol's supported set (`null` for an
unsuffixed request, or `low`, `medium`, `high`, `xhigh`). A compatible provider is
another `providers` entry with `protocol: "opencode-cli"` and a sparse `models`
map. The shipped entries reflect existing CLI configurations; they do not assert
current availability or provider capabilities. Optional `capability` evidence
has `{kind: "configured" | "observed", source, observed_at}`. `pricing` is a
reference `{source, version, effective_at}` to a rate card, with no copied rates.
These annotations never substitute for coverage, quota or usage evidence.

Only a new evidence format needs an adapter. The adapter receives the recorded
route, exact revision tuple, and optional bound response evidence. It returns
ordered attempts, the successful requested route, and independently observable
resolution, if any. Wire it explicitly in `ADAPTERS` and test it offline with
sanitized responses. `response_fixture_adapter` in the tests demonstrates a
different response format; it cannot be selected by the shipped CLI. An actual
new operational route still needs separate integration and approval under
[account review rotation](REVIEW.md#central-rotation-activation).

## Compare existing evidence

Run `python3 -B scripts/review-comparison.py report comparison-bundle.json`.
The v1 bundle contains `schema_version: 1`, a `cohorts` object keyed by cohort
name, and a `cases` array. The fixture builders in `tests/test_review_comparison.py`
provide reproducible examples. Prepare inputs from verified, sanitized exports;
the report checks bindings, not the authenticity of user-supplied files.

- Declare `population` (`synthetic`, `historical_feasibility`, `prospective`),
  `phase` (`blind`, `convergence`), `trigger` (`automatic`, `manual`, `benchmark`,
  `fallback`, `qualification`), `policy_cohort`, `scope_bucket`, `risk_tier`,
  two ordered `reviewers`, and the desired `level`. Levels are `product`,
  `provider`, `model`, `exact_version`, `reasoning_effort`, and `routing_policy`.
  `control_level` can retain an opaque product control alongside a more precise
  candidate. To define a cohort, add a definition and nominate its cases; no
  comparison code changes. Cases with no result still occupy their slots.
- Each case has `cohort`, `scope_digest` (SHA-256 of the exact reviewed scope
  manifest), `evidence` (existing `review-evidence.py` v1 output with the nominated
  head, base SHA and base ref), and two `arms`. Each arm nominates a `review:<id>`,
  `comment:<id>` or `failure:<id>` in `review_ref`; an empty object marks missing
  evidence. An independent `witness` binds `review_ref`, `repo`, `number`, `head`,
  `baseSha`, `baseRef`, `scope_digest`, and `ref` (the attestation digest). It
  records `protocol`, `started_at` (UTC), `mode`, `coverage`, the policy, scope,
  risk and trigger strata, `peer_findings_visible` and `peer_fixes_visible`, and
  `implementation_revision` when known. Source is `fixture` for `synthetic: true`
  cases or `review_context_attestation` for independently collected real context
  evidence. Only explicit `false` for both exposure fields supports blindness;
  a delta or subsequent pass stays separate even on the same head.
- Supply `integrity` from `reviewer-integrity.py` for non-synthetic cases. Its
  exact eligibility and result identity are necessary; heads or check success
  alone cannot establish scope. For prospective cases also supply the frozen
  `observation_baseline` from item 3.7 and the collector's `observation` delivery
  record for each case, including the protocol-bound start. Later labels do not
  rewrite the frozen start. Missing or ineligible pair assignments and reviews
  performed before the start stay in attrition. A `compromised_pair`
  stays in attrition. Pilots, fixtures, pre-window starts and retired CodeAnt do
  not contribute prospective pairs. CodeAnt remains identifiable in history.
- Optional `response` and `billing` carry the same result and subject binding
  as the witness. Only the selected adapter can use response evidence; the
  current OpenCode marker carries no provider response identity. `billing`
  identifies timestamped `coverage` (`free_tier`, `trial`, `subscription`,
  `included_credits`, `metered`) and an optional `quota_class`. Neither says what
  was charged. A matching public-safe `cost` record links the existing 4.3
  `hosted_review` and `retries` categories. These are delivery-level measures;
  additional evidence is needed to assign cost per review or accepted finding.

## Interpret the report

The report separates nominated, eligible, and matched counts, with explicit
missing/failed/compromised cases, assignments, attempts and successful fallbacks.
A CLI success identifies which provider route ran and its **requested** model
and effort. It does not prove the served model, snapshot, underlying vendor or
actual effort. An opaque hosted review can match at product level when its
context is verified. A fallback belongs to its successful route for quality and
to its full ordered attempt history for operational and cost analysis. HTTP
status alone establishes neither quota vs. throttling nor whether work started.
Costs stay in the four accounting planes from [COST.md](COST.md).

Treatment keys include the implementation revision, mode, known successful and
resolved identities, vendor, efforts and billing coverage. Routing-policy keys
use the configured and requested routes and split on observed resolution of the
requested route. A fallback remains an outcome and supplies no evidence of that
requested route's resolution. A resolved alias change makes new strata; the
last and next observations bound an uncertain change interval without backfilling
any intervening observations. An optional `intervention_history` manifest from
[3.8](INTERVENTION_HISTORY.md) contributes dated, applicable policy, prompt,
routing and effort changes. Prospective pairs need policy coverage for their
repository across the review interval from a manifest for the same window.
Pairs spanning a material change or applicable telemetry
gap stay uncertain. Observed reviewer workflow pin and caller configuration
changes split treatments even when the exact implementation is undisclosed.
Unrelated workflow revisions, PRs and reviewers do not split the treatment.

Finding counts use 3.2's coverage and event IDs; excluded or missing markers
remain unknown. Product-level convergence can link 3.1 PR/reviewer histories
without assigning a multi-round outcome to one model. Use those same source
reports for distributions, dispositions and follow-up linkage; comparison does
not adjudicate findings, rank reviewers or allocate PR-wide billing to an arm.

The 3.7 readiness assessment remains authoritative: 30 complete UTC days,
30 eligible starts overall (30–50 exploratory target), at least 10 per cohort,
90% completeness and reviewer attribution, 80% same-revision pairing, and at
most 25% combined attrition. Eligible starts and valid pairs are different
denominators. Offline matches never clear 3.7 or the pilot conditions in #44.

## Qualification and rollback

`qualification REQUEST.json` rehearses the sequence in the tests. It requires
successful direct offline adapter evidence for the registered route, then a
synthetic authorization for an exact repo, PR, comparison and sender. A simulated
assessment needs the same subject and route, verified scope and billing, and
both suppression controls. A separate independent-review and human-approval
receipt can simulate promotion eligibility. Output always has
`routing_authorized: false`. An unavailable or retired registration blocks new
rehearsals without removing historical evidence.

For a real route use the bounded [canary and admission rules](REVIEW.md), once
separately authorized. Keep the one-secondary limit, repository and human gates,
provider restrictions and hard spending caps, including CodeRabbit's verified
zero-incremental-cost condition, disabled paid overages and no paid fallback.
Disable an operational enrollment through the existing rollback procedure, then
record unavailability or retirement in the registry without deleting the route.
No live provider, canary, observation start, or account change is needed for the
offline suite.
