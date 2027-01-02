# Offline review lifecycle replay (5.3)

```sh
python3 -B -m unittest discover -s tests -p test_review_replay.py -v
python3 -B -m unittest discover -s tests
```

Run from the repository root with the same Python, PyYAML, Node, Bash and `jq`
used by [Validate](.github/workflows/validate.yml). The replay is part of ordinary
CI and needs no GitHub credentials, model access, or configured vendor accounts.

## Add a sequence

1. Start a fresh `Replay` in `tests/test_review_replay.py`. Declare the initial
   PR state, synthetic head/base, file scope, permissions and any rotation
   policy. `set_draft()` records the live state change and timeline entry once.
   Save its payload (or capture one with `event()`) to deliver it twice or after
   the PR changes. `advance()` moves the clock without a sleep.
2. Feed a real step's outputs or writes to the next job. For example, pass a
   discovery target to `route()`, use its receipt in `pin_rotation()`, then pass
   the worker's output to the publisher. A published intake dispatch is a
   recorded request; call `intake()` separately to deliver it. Use `fault` or
   `change` on a named API call for an interruption or overlapping update.
3. Check the ordered write trace, labels, exact-SHA status and approval/evidence
   view. Assert that extra triggers, reviews and successful statuses are absent.
   Give failure variants a nearby success control and derive expectations from
   the contract and public evidence. Don't generate them from the step output.

Every embedded JavaScript invocation starts a new Node process. The fixture
keeps only simulated GitHub state across calls: PR state, labels, timeline,
comments/receipts, reviews and statuses. Timers advance a fixed clock. Discovery
reuses its existing offline test driver; the inference shell runs with a fake
CLI, clock and HTTP responses. Evidence collection uses synthetic paginated
`gh` replies. The replay does not evaluate GitHub Actions expressions or invent
review policy in the mock. See the existing targeted tests for YAML-level
permission, environment binding and caller checks.

## Behavioral reference

| Sequence | Invariant and source |
| --- | --- |
| Ready, findings, correction, authorized re-review, Draft, close/reopen; delayed and duplicate deliveries | Intake is the single review-gate writer. A late Draft event respects live readiness. A historical verdict or approval cannot clear a new head; old review evidence survives. [Gate contract](LABELS.md), [mode replay](RECONCILE.md). |
| Overlapping technical and owner label events; same-head invalidation; missing required status | Preserve unrelated labels and bind each approval separately. A technical pass cannot supply sensitive-path sign-off. A green review or later status cannot replace a required at-merge status. [#72](https://github.com/mv2sa/.github/pull/72), [#81](https://github.com/mv2sa/.github/pull/81). |
| Native Copilot pending, absent, failed, actionable, explicitly re-requested, reviewed or late; watcher, central and manual overlap | GitHub owns native Copilot. Outside rotation, fallback needs a current-head failure or first-ready evidence, and rechecks before work. An actionable first-round review remains a completed Copilot assessment, while a pending first-round review and a later push alone do not justify fallback. An explicit later re-review is evaluated on its own head. A rotation receipt fences legacy dispatch even if the watcher signal itself is eligible. [#69](https://github.com/mv2sa/.github/pull/69), [rotation policy](REVIEW.md). |
| CodeRabbit skip layouts and positive label; Sourcery temporary label; HeyDeer command; retired CodeAnt history | One persistent secondary, qualified for the actual sender. A positive label/command is a trigger, and a skip or receipt proves no completed review. Preserve Sourcery's assignment after trigger removal and CodeAnt's old records without selecting it. [CodeRabbit pilot](https://github.com/mv2sa/.github/issues/70), [account qualification evidence](REVIEW.md). |
| Assignment before Copilot failure; pending dispatch, started worker, denied publication and intake interruption | Resume a reservation only at its original comparison without a trigger receipt. A pending receipt is uncertain and prevents resend. Copilot failure arriving after reservation resumes that same secondary instead of creating another assignment. Retry intake from durable verdict/status evidence, and bound the cooldown, dispatch retries and approval-revocation wait. [#74](https://github.com/mv2sa/.github/pull/74), [#84](https://github.com/mv2sa/.github/pull/84). |
| Custom inference refusal, uncertain provider work, expired route, missing coverage; fork/manual authorization; advisory self-intake | Providers share the custom identity. Only a refusal before work can try the next rotation provider; an incomplete attempt cannot approve. The reviewed comparison, reviewed coverage and publisher matter. An author claim or unverified reviewer identity doesn't supply independent coverage. [#86](https://github.com/mv2sa/.github/pull/86), [provenance contract](PROVENANCE.md). |

## Transition ownership and review state (1.5/1.6)

| Transition or state | Owner | Replay evidence |
| --- | --- | --- |
| Draft, ready, reopen, close, and current revision | GitHub owns PR state; intake reconciles the live PR and its exact-head gate status. Central discovery observes the ready transition only for initial silent-skip eligibility. | `test_rapid_pushes_draft_close_reopen_and_stale_approval`; `test_draft_push_before_ready_is_eligible_for_first_ready_fallback`. |
| Native Copilot request and execution | GitHub/Copilot. Central discovery is an observer and does not turn every later push into another native review request. | `test_copilot_pending_absent_failure_and_late_success`; `test_first_round_copilot_pending_findings_and_explicit_rereview`; `test_silent_later_push_is_not_a_missed_first_ready_review`. |
| Manual request | A maintainer creates the `/review` request; central discovery and the review gate validate the request and pin it to the current comparison. | `test_findings_correction_and_authorized_review_through_intake`; `test_legacy_claim_denial_is_not_execution_and_needs_a_new_request`. |
| Secondary selection, reservation, and dispatch | Central rotation owns the stable secondary slot. The review router records the comparison-bound reservation before dispatch, then resumes only from that reservation or a durable dispatch receipt. | `test_copilot_failure_after_secondary_reservation_resumes_same_assignment`; `test_restart_from_reservation_and_uncertain_dispatch`; `test_rotation_fences_central_watcher_and_manual_legacy_paths`. |
| Failure, inactivity, suppression, and completion classification | Central discovery classifies current-head failure and first-ready absence from GitHub review, request, timeline, and branch-activity evidence. The review gate rechecks the live PR before doing work. | `test_copilot_pending_absent_failure_and_late_success`; `test_first_round_copilot_pending_findings_and_explicit_rereview`; `test_silent_later_push_is_not_a_missed_first_ready_review`. |
| Benchmark selection | Central discovery selects only the configured sample; the benchmark route does not grant normal review-gate approval. | `test_discover_samples_blind_benchmark_prs_when_copilot_succeeded` in `tests/test_central_review.py`. |
| Disposition and approval | Intake owns gate-label/status reconciliation. A technical verdict cannot impersonate owner trade-off approval; an approval is bound to the current comparison. | `test_out_of_order_review_and_tradeoff_decisions`; `test_sensitive_technical_review_does_not_supply_human_signoff`; `test_at_merge_coverage_and_required_status_are_independent`. |

State distinctions are explicit: pending requests or pending reviews are not failures; a current-head quota/error review is a failure; expected-but-absent is limited to the first-ready comparison after the grace period with GitHub branch-activity proof; suppression includes drafts, active Copilot requests, forks, already-completed first-round reviews, and rotation-owned work; a substantive review is completed only for the revision it names. A later push invalidates final-head coverage but does not erase first-round evidence.

## Caller-level serialization boundary

The reusable `pr-intake.yml` `intake` job has no concurrency key of its own. The
verified callers provide different outer protections:

| Caller | Verified serialization | Boundary |
| --- | --- | --- |
| `mv2sa/agent-toolkit` `.github/workflows/pr-intake.yml` at `5501311ae1f066cffca423a48d960081fb0b478a` | Workflow-level group `pr-intake-${{ github.event.pull_request.number || inputs.pr-number }}`, `cancel-in-progress: false`. | The default single-pending queue can replace an older pending run with a newer one; it is not a lossless event queue. |
| `mv2sa/.github` `.github/workflows/self-intake.yml` at `36a667c5283f1d5cf91a267bbd55202c7de79b95` | Calls intake with `provenance-only: true` and `enable-review-gate: false`; provenance writes are serialized per target HEAD SHA. | This caller does not run label or review-gate reconciliation, so it is not evidence of serialization for those writes. |
| Central review worker | `pr-review.yml` queues the review job per target repository and PR; its assignment gate has a separate per-repository lock. | These locks bound review work and assignment, not a universal lock inside the reusable intake job. |

GitHub documents that concurrency groups are shared across workflows in a
repository, are case-insensitive, and, with the default single-pending queue,
replace an existing pending run when another run joins the group. See
[GitHub Actions concurrency](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/control-workflow-concurrency).
The Toolkit group is therefore not a lossless event queue, and one caller's
group name does not establish compatibility or collision safety for every
enrolled repository.

The replay exercises ordered deliveries and API interleavings, not scheduler
queue replacement or cross-caller concurrency. Existing evidence verifies the
logical owner and event behavior for the covered paths; it does not prove a
universal reusable-workflow serialization guarantee. No inspected replay
demonstrates a false approval or extra inference caused by that boundary, so a
universal intake lock is a separate hardening follow-up, not a completed
acceptance claim. Revisit it only with the full caller inventory, including
pending-run replacement and concurrency-group collision checks, or a concrete
incorrect-effect reproduction.

The earlier tests still cover algorithm and wiring details (including the #81
same-head supersession regression). The replay adds ordered handoffs: durable
receipts into subsequent jobs, worker results into intake/evidence, and fresh
jobs after a partial write. Vendor events are reduced from public pilot outcomes.
The fixture neither qualifies vendor plans nor measures cost or model quality.

## Boundaries for 5.1 and 5.2

- **Implemented on `main`:** opt-in rotation ownership, guarded first-ready
  fallback, revision-pinned routing/publication, and retry based on durable
  evidence support the replayed [1.5/1.6](https://github.com/mv2sa/.github/issues/41)
  lifecycle. The provisional legacy claim identifies the custom lane, not a
  completed or uniquely accepted request. The tested legacy deduplication
  relies on existing job serialization and the recorded review/attempt. There
  is no universal restart proof when a legacy worker vanishes before a durable
  marker or when incompatible callers are installed together.
- **Revision semantics:** routing, publication and custom evidence check the
  base SHA. The existing intake status witness is scoped by PR, base **ref**
  and head SHA. The replay doesn't attest approval invalidation for base movement
  within one branch name; that distinction needs an explicit gate policy.
- **GitHub and vendor behavior:** scheduler locks, webhook loss, native review
  dispatch, GitHub's required general CI and thread-resolution enforcement,
  App/environment credential binding and vendor activation are platform behavior.
  The replay covers ordered API interleavings and denied writes, the mocked
  caller inputs, and status/evidence reconciliation. CodeRabbit's conversation
  assessment can fence a route, but the current collector doesn't grant
  native-review coverage from it. The replay includes [#76](https://github.com/mv2sa/.github/pull/76)'s
  separate durable dispatch confirmation and retains the single-dispatch
  assertion. [#89](https://github.com/mv2sa/.github/pull/89) adds independently
  verified workflow-revision provenance; it does not change those receipt semantics.

Run these same sequences before and after extracting logic (5.1) or changing
caller ownership (5.2). Keep the expected writes and approval results fixed for
equivalent behavior. If a contract is intentionally changed, review the change
and add a regression for the old failure before changing the expectation.
Keep these fixtures outside the [prospective observation cohort](OBSERVATION_PROTOCOL.md).

### Central discovery decisions (5.1)

`scripts/central-review-routing.cjs` owns repository filtering, benchmark
sampling, command normalization, risk-tier classification and ordered model
lists. The central scan still owns GitHub reads, maintainer authorization,
live PR eligibility and dispatch targets. The worker still owns credential and
availability checks, inference and execution fallback.

Run `python3 -B -m unittest discover -s tests -p test_central_review.py -v` for
direct decision tests and the same scan scenarios used before extraction. The
scan harness runs the actual workflow step against simulated GitHub data and
checks the resulting targets, exclusions and model order. The 5.3 suite covers
the subsequent ordered handoffs and approval boundaries.

### Reusable worker context decisions (5.1)

`scripts/review-context-decisions.py` owns review focus, convergence-cap
parsing, prior comment selection, and incomplete-coverage classification.
The worker still fetches PR data, applies blind-context filtering, computes
Git diffs and writes context files. Run
`python3 -B -m unittest discover -s tests -p test_sensitive_review_gate.py`
for real context-step replay, helper loading failures, and direct decisions.
The offline loader test substitutes only the HTTP response; it never
contacts GitHub or exercises production credential binding.

### Reusable worker verdict and evidence decisions (5.1)

`scripts/review-publication.cjs` validates the model's final verdict against
the expected head and base ref, checks its coverage and visible verdict, and
builds revision-bound provenance, findings and inspection-scope markers. It
keeps the same escaping, byte budget, and explicit unknown evidence when a
marker has to be compacted. The workflow still owns convergence escalation,
path and diff verification, the live comparison recheck, and GitHub writes.
The existing evidence and reviewer-integrity readers still interpret the
published receipts. None of these decisions grants human approval.

Run `python3 -B -m unittest discover -s tests -p test_review_presentation.py`
and `python3 -B -m unittest discover -s tests -p test_review_failures.py` for
direct verdict, coverage and evidence checks. The 5.3 replay and sensitive-gate
suite run the real publisher with a simulated API and unchanged expectations
for ordered writes, dispatch counts, and technical versus human approvals.

### Handoff to workflow consolidation (5.2)

Keep caller and ownership changes separate from these extractions. Before
consolidating, inventory each deployed caller and vendor trigger, resolve
incompatible overlap and caller-level serialization, and confirm which
recovery and historical pin paths are still needed. Replay the cutover and
rollback with single dispatch, stale-revision and human-approval assertions
intact. A passing offline replay does not validate the Actions scheduler,
vendor activation, or credential binding on a real runner.

Use the [retirement guide](RETIREMENT.md#handoff-to-workflow-consolidation-52)
to decide whether the evidence is sufficient to remove any of those paths.

## Review entry points and cutover (5.2)

The read-only public inventory at [`72c22e6`](https://github.com/mv2sa/.github/tree/72c22e6dcc527b3b990386244351960d2829c1b0)
covered eight repositories. A registered Actions workflow is not necessarily
installed: the watcher appeared in the Actions list for Toolkit,
Companion, `omos-queues`, `openchamber-agent-task-timeline` and
`openchamber-codex-reset-forecast`, each with a historical run on December 29
([Toolkit example](https://github.com/mv2sa/agent-toolkit/actions/runs/52569865512)).
None of those default branch trees contained a watcher or a `workflow_run`
review caller when inspected. App-only repositories, external dispatch clients,
vendor settings and Copilot quota are not fully observable with this token.

| Entry point | Ownership and disposition |
| --- | --- |
| Ready, Draft, push, close, and native Copilot | GitHub owns lifecycle and native execution; Copilot draft and push reviews are off on `.github` and Toolkit. The watcher is a zero-permission compatibility signal for opened/Ready and explicit failure. Keep the template and its worker support for standalone callers. A central poll must independently establish first-ready absence from branch activity; it cannot substitute a later push for that witness. |
| Account-local `/review` pilot and standalone rotation example | The owner-only pilot calls the local `pr-review.yml` without model secrets. It is dormant with both pilot variables absent and explicitly excludes central operation. `examples/review-rotation.yml` is a template, not an observed deployment. Both already delegate selection, reservation and dispatch to the shared gate. Keep their distinct admission conditions. |
| Toolkit #70 qualification | The old protected App job reserved its one draft and applied one positive label on the same comparison. Its three manual runs ended with the [recorded dispatch](https://github.com/mv2sa/.github/actions/runs/53086323132). [The dedicated writer is retired](REVIEW.md#completed-toolkit-coderabbit-qualification); neither central nor intake takes over its historical reservations or receipts. |
| Standalone legacy `/review` | Gaia's retained `issue_comment` caller pins `pr-review.yml` at `9fae7d113a04c174d9ba171c3c4ab247601b0e0c`, with Contents/Issues read, Pull requests/Actions write, its own credentials, and required `mv2sa/review-gate`. [Recent run](https://github.com/mv2sa/gaia-terrarium-tracker/actions/runs/53217604236). Keep its pin and gate; the observed central configuration does not dispatch intake and cannot be treated as a replacement. |
| Central schedule, `repository_dispatch` and `workflow_dispatch` | All three were observed ([schedule](https://github.com/mv2sa/.github/actions/runs/53191048248), [repository dispatch](https://github.com/mv2sa/.github/actions/runs/53221115910), [manual](https://github.com/mv2sa/.github/actions/runs/53106770430)). Keep the triggers and maintainer checks. Discovery reads with an installation token restricted to read, unifies legacy manual/fallback targets, and hands dispatch to the reusable gate with a single-repo token. It applies the existing advisory cohort rules for rotation; the four observed rotation entries were paused. A protected forced request cannot displace an existing rotation claim. |
| Publication and reconciliation | The custom worker publishes verdict and evidence for the pinned comparison. Vendors publish their own execution results. Autofallback and blind benchmark eligibility share the same native evidence reader, but a sampled advisory report never clears approval. Intake remains the gate writer when configured; `.github` self-intake is provenance-only. Human approval is separate. |

`scripts/review-dispatch.cjs` is the shared source for native review state in
discovery and the two live worker checks. Those checks still re-read GitHub at
their existing boundaries. The watcher signal and the poller's initial-head
proof remain distinct. The reusable gate and queued worker also share the
legacy record check for automatic requests. It only suppresses repeats; it
cannot grant approval or infer execution from assignment. Central loads the
helper in its exact workflow checkout. The reusable jobs fetch it without a
token or redirects at `job.workflow_sha`, before any target repository checkout.
It is a declared 5.4 dependency; old pins keep their embedded logic and the
assessed-through revision remains unchanged.

A recorded source download failure blocks automatic retry on the same live
central comparison. If the PR closed, became draft, or moved head or base after
discovery, the failure handler leaves the replacement comparison untouched.
The attempt report records a failed workflow, without asserting inference,
review coverage or approval. Gate failure reports now queue with the review
worker's publication. Before writing an automatic failure, both check for a
trusted verdict or attempt on that comparison while holding the same PR lock.
For comment-triggered manual requests, they check the handled request ID, so a
queued duplicate cannot supersede a verdict and a new comment still requests
a review. These checks work even when the dispatch helper could not load.

### Supported sequencing and rollback

- A central run's outer group keys on event name and requested repository. The
  default single pending slot can be replaced, and different discovery groups
  can overlap. The reusable assignment job queues by target repository and the
  review job by target PR (`queue: max`, `cancel-in-progress: false`). These
  groups belong to the workflow repository, even when the target is elsewhere.
  Matching keys in a downstream repository and `.github` do not share a lock.
- Keep each repository on its current caller and reviewed pin. Old and new code
  can read the same durable state, including work started by a previous run of
  the same caller. Do not simultaneously install a standalone caller and enable
  central dispatch for the same PRs. Before any separately authorized move,
  establish the current caller and trusted identities, stop new events on the
  old lane, drain queued and running jobs, and reconcile reservations, pending
  receipts and terminal evidence. Only resume a verified unsent reservation
  under the same eligible reviewer and original comparison; a pending trigger
  is an unknown outcome and must not be sent again. Retain the audited workflow
  tree, required checks and prior pin as described in [5.4](DRIFT.md#authorized-future-migration-and-rollback-procedure).
- Roll back shared logic by reverting the workflow and helper dependency together,
  or restoring a downstream caller's previous reviewed pin after the same drain.
  Do not erase receipts or use a legacy/manual trigger to supersede a rotation
  receipt. Existing legacy in-progress markers still have their bounded discovery
  window; the replay does not establish a cross-repository lock, reliable webhook
  delivery, or safe replay of a legacy run that disappeared before durable
  execution evidence. Verify those cases separately before migrating a caller.
