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
| Native Copilot pending, absent, failed, reviewed or late; watcher, central and manual overlap | GitHub owns native Copilot. Outside rotation, fallback needs current failure or first-ready evidence, and rechecks before work. A later push alone does not justify fallback. A rotation receipt fences legacy dispatch even if the watcher signal itself is eligible. [#69](https://github.com/mv2sa/.github/pull/69), [rotation policy](REVIEW.md). |
| CodeRabbit skip layouts and positive label; Sourcery temporary label; HeyDeer command; retired CodeAnt history | One persistent secondary, qualified for the actual sender. A positive label/command is a trigger, and a skip or receipt proves no completed review. Preserve Sourcery's assignment after trigger removal and CodeAnt's old records without selecting it. [CodeRabbit pilot](https://github.com/mv2sa/.github/issues/70), [account qualification evidence](REVIEW.md). |
| Assignment, pending dispatch, started worker, denied publication and intake interruption | Resume a reservation only at its original comparison without a trigger receipt. A pending receipt is uncertain and prevents resend. Retry intake from durable verdict/status evidence, and bound the cooldown, dispatch retries and approval-revocation wait. [#74](https://github.com/mv2sa/.github/pull/74), [#84](https://github.com/mv2sa/.github/pull/84). |
| Custom inference refusal, uncertain provider work, expired route, missing coverage; fork/manual authorization; advisory self-intake | Providers share the custom identity. Only a refusal before work can try the next rotation provider; an incomplete attempt cannot approve. The reviewed comparison, reviewed coverage and publisher matter. An author claim or unverified reviewer identity doesn't supply independent coverage. [#86](https://github.com/mv2sa/.github/pull/86), [provenance contract](PROVENANCE.md). |

The earlier tests still cover algorithm and wiring details (including the #81
same-head supersession regression). The replay adds ordered handoffs: durable
receipts into subsequent jobs, worker results into intake/evidence, and fresh
jobs after a partial write. Vendor events are reduced from public pilot outcomes.
The fixture neither qualifies vendor plans nor measures cost or model quality.

## Boundaries for 5.1 and 5.2

- **Implemented on `main`:** opt-in rotation ownership, guarded first-ready
  fallback, revision-pinned routing/publication, and retry based on durable
  evidence give 5.3 a usable baseline even while [1.5/1.6](https://github.com/mv2sa/.github/issues/41)
  stay open. The provisional legacy claim identifies the custom lane, not a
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
  native-review coverage from it. [#76](https://github.com/mv2sa/.github/pull/76)
  changes receipt publication from an edit to a separate durable confirmation;
  its rollout will need to update the expected write trace without relaxing
  the single-dispatch assertion. [#89](https://github.com/mv2sa/.github/pull/89)
  extends provenance separately.

Run these same sequences before and after extracting logic (5.1) or changing
caller ownership (5.2). Keep the expected writes and approval results fixed for
equivalent behavior. If a contract is intentionally changed, review the change
and add a regression for the old failure before changing the expectation.
Keep these fixtures outside the [prospective observation cohort](OBSERVATION_PROTOCOL.md).
