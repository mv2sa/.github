# Prospective delivery evidence collection (2.7)

The collector reads GitHub and writes to the existing private local ledger pattern in
[PROVENANCE.md](PROVENANCE.md). It uses the enrollment and 30-day UTC window in
[OBSERVATION_PROTOCOL.md](OBSERVATION_PROTOCOL.md), the inventory collector, and the
[delivery baseline](BASELINE.md) and review-evidence joins. No GitHub write credential, Actions
artifact, reviewer dispatch, or inference is needed. Local protocol and policy catalog copies can
enroll approved private repositories without making their names public.

## Scheduled operation

The checked-in [systemd service](examples/delivery-collector@.service) and
[timer](examples/delivery-collector@.timer) are opt-in templates for the approved collector host.
After rollout is authorized, use a trusted checkout of the approved revision and existing GitHub
read access to the enrolled repositories. Install the templates under `~/.config/systemd/user/`
and set `COLLECTOR_SCRIPT` (absolute path to `scripts/delivery-collector.py`) and `DAY_ZERO_UTC`
(the approved UTC timestamp) in `~/.config/mv2sa/delivery-collector/<window-id>.env`, with no credentials
in that file. Check that `/usr/bin/python3` can import PyYAML and the user manager's
`gh api` supports `--paginate --slurp`. On hosts with an older system CLI, set
`PATH` in the instance environment file with literal absolute directories and
put the compatible `gh` first. Verify read access and preflight under the service
environment because the interactive shell can use a different CLI.
Enable `delivery-collector@<window-id>.timer` in the user manager. A persistent timer
restarts collection on the next available host run. Use an always-on user manager for the six-hour
cadence. Starting the collector before day zero only inventories policy; it does not certify any
of the readiness prerequisites.

The entry point is also suitable for an existing authorized scheduler. One private state directory
belongs to one fixed window and protocol digest:

```sh
python3 -B scripts/delivery-collector.py --day-zero "$DAY_ZERO_UTC" --state-dir "$STATE_DIR"
```

Place an approved private `protocol.json` and/or `catalog.json` in the state directory to override
the corresponding version in the checkout. A private `inventory.json` in the same directory can
reuse an existing `inventory-rules.py` snapshot in place of fetching current policy. These inputs
must be regular files owned by the collector user with mode `0600`; symlinks and paths supplied as
individual file arguments are not accepted. Remove any operator-supplied inventory copy according
to its own retention policy. The ledger stores bounded baseline policy projections with their
original digest and capture time, on the first observation and when that digest changes. A snapshot collected after a
PR event is evidence of when policy was **observed**; policy at the earlier event remains unknown.

## Recovery and retention

- Each run enumerates all PR states, in GitHub update order, continuing through pages to the
  repository's saved scan point minus two days. The first run and `--backfill` scan from day zero.
  This includes PRs created before day zero that move from draft to ready during the window
  under the first-ready rule. A PR that first becomes ready after the cutoff cannot enter a
  cohort that requires a non-draft start.
  Confirmed starts outside the 30-day window are excluded. Other in-window candidates are retained
  with their eligibility or exclusion, including non-primary repositories and ambiguous starts.
- The ledger records observed exact heads and bases, closed-unmerged and reopened states, trusted
  convergence checkpoint references, and abandonment when GitHub explicitly records `not_planned`.
  Open work stays open. Earlier revision, review, and verification references survive retries and
  subsequent changes; historical evidence cannot satisfy the current revision. The timeline also
  retains GitHub events recovered between visits. Reports use the frozen start classification,
  replay terminal events at the reporting cutoff, and count attributed reviews and cap events
  only inside the eligible interval.
  GitHub does not expose every intermediate head
  or historical scope, and a deleted or unwitnessed event cannot be reconstructed from today's head.
- The collector refreshes open PRs and recently updated PRs, records successful 7/30/90-day
  follow-up captures for in-window starts that merge by the lifecycle cutoff. Each milestone owns
  an immutable sanitized snapshot, even when two captures have identical baseline digests.
  The collector checks that each capture belongs to the repository, PR, observation window, and milestone storing it.
  If required policy or PR evidence is unavailable, the capture remains pending and is retried.
  Those captures leave regression attribution to item 4.4.
- State and scan checkpoints commit together per repository, with an exclusive lock and atomic
  replacement. A failed listing or required evidence read withholds that repository's checkpoint;
  later runs replay the overlap or catch up from the last successful scan. Quarantined PR history
  still blocks health and export, but a successful scan can advance the checkpoint. Failed reads
  preserve the last verified observation and remain due for retry even after the lifecycle cutoff.
  Malformed repository state is preserved without blocking collection of other repositories.
  Exit `2` signals a failed/partial run and prints only
  aggregate counts or a fixed error code.
- The collector checks lifecycle changes through 90 days after window close. After that cutoff it
  finishes due follow-up reads; records still open can remain censored. The first invocation after
  the lifecycle cutoff plus 90 days and a seven-day reporting grace purges the evidence. Expiry
  uses the original ledger deadline even if the current configuration changes, and keeps only
  the window metadata. The host must keep running for automatic pruning.
- The directory must be private (`0700`), and the ledger is written `0600`. It holds normalized
  delivery records and references: no PR/review text, arbitrary labels, local session IDs, raw API
  responses, or unenrolled issue links. Do not publish the ledger or keep copies beyond its
  retention window.

For private reporting, `--export-records` outputs an array accepted by
`observation-protocol.py report --records`. Export only to a private destination and apply the same
retention. Unverified repository or PR history blocks the entire export. This is not needed for
routine collection.

New captures retain a versioned `collection_evidence.review_exchange` projection: review and
attempt references, revision and verdict metadata, and exact file-scope verification when available.
The projection contains neither review text nor paths. Advisory and benchmark evidence stays
separate from production scoring; distinct platform identities stay separate even if their numeric
IDs match. Benchmark failure markers are retained so a conflicting copy cannot look like a verified
production failure. A fingerprint distinguishes normalized route identities before display labels
are sanitized, without storing the configured or attempted models. An invalid report is one
unresolved observation. A verified re-read can recover unavailable edit-status metadata, but
cannot clear a known edit or conflict.
When edit status is temporarily unavailable, matching structured publication markers can retain
a previously verified advisory or benchmark classification without contributing a verdict or
verified scope. A changed marker or route remains unresolved even when its lane has not changed.
The verified claim is remembered through the gap for both production and non-production review.
An unavailable comparison keeps earlier verified scope only for the same unedited attestation
and immutable revision. A scope proof from a complete read survives a later source gap, but scope
is not credited until the source is complete again. A conflicting claim or a completed negative
comparison cannot inherit that proof. Ledger repair from saved captures requires a fresh scope
comparison because the repair can replay older captures out of order. Repair retains verified claim
identity through a missing marker without restoring historical scope. Disagreement across saved
captures stays quarantined regardless of replay order.
If a verified comment later changes or disappears, the ledger retains its earlier scoped observation
and the last verified unedited observation time. That evidence is available only through the time
it was verified. Known edit timestamps can rule out earlier scope, but a latest edit timestamp
cannot prove the comment was unedited before that edit.
Collection after the window saves the last in-window review view separately. Later observations
remain available for current review and lifecycle work without replacing the frozen view.
An empty captured view is preserved separately from missing evidence.
Older records without the projection are still readable and cannot supply missing review evidence.

An observed start or merge conflict quarantines that PR and blocks export. The ledger retains the
normalized contradiction and the earlier evidence. A later read that omits the contradiction is
not proof of resolution; the collector does not automatically clear this quarantine.

Within a capture, malformed workflow attempts from trusted, unedited comments remain unresolved
so another copy of the same comment cannot establish a definite failure. The projection retains a
fingerprint of workflow request, dispatch, and run identifiers to detect disagreements.

## Collection health (2.8)

The same scheduled process verifies repository visibility and collector readiness before day zero,
then checks day zero, UTC days 7/14/21/28, and window close. Preflight does not certify prospective
starts or sample size. A missed
checkpoint is recorded with the actual check time; a later result does not stand in for a
measurement on the missed date. A failed check retries on the next scheduled run until it
passes or the next checkpoint becomes due.

The health check independently walks GitHub's creation-ordered GraphQL pull request pages,
including closed PRs and pre-window drafts. It compares eligible PR numbers and start times
with the REST collector's ledger. It does not use the REST scan cursor to decide what GraphQL
should find. It makes one targeted retry for independently found starts that were skipped or
recorded with a different time. A still-missing or mismatched start, inaccessible repository,
stale collector, or digest discrepancy remains an actionable blocker. The command exits `2`
and prints aggregate counts; repository details stay in the private ledger.

The report also retains unknown eligibility, reviewer attribution, evidenced benchmark pair
attrition, and sample-size risks by policy, scope, risk, and model cohort. Pair attrition uses only
assignments with a benchmark evidence marker. A missing marker or an unverified head or base
never proves coverage. Agreement between reads on either side of a cutoff cannot verify an open
PR's revision at the cutoff, and a later read cannot verify a closed PR's close-time base.
Interim checks can assess an open PR's pair at the time of its fresh snapshot, before window close.
Current GitHub metadata cannot always confirm eligibility frozen before a
retarget or label change, so those cases stay unknown rather than becoming false missing starts.
The independent primary-start count is a lower bound when eligibility or enumeration is uncertain
in a repository counted toward that total, including when a frozen start cannot be confirmed.
Recorded benchmark failures without a matching successful retry count toward attrition. A new
snapshot cannot re-certify historical references from a digest-invalid record.
Sample risk and expected unknowns are reported without failing the run.

`--export-health` emits checkpoint reports for private inspection. The report data shares the
ledger's existing expiry. Every collector run checks retained digests, even after the final
checkpoint. The export includes unresolved integrity failures found between checkpoints.
A malformed checkpoint is retained privately and omitted from the export. The collector reports
`checkpoint_history_not_verified` and continues ordinary repository scans and unaffected checkpoints.
A recreated repository ledger or a later PR read cannot certify missing historical evidence.
No additional scheduler, storage, or review dispatch is required.
