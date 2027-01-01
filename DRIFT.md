# Repository Rules Drift Report (`v1`)

Read-only drift reporting for checks, branch protection, workflow pins, and
reviewer activation per `mv2sa/.github#40` item 1.3.

`scripts/report-drift.py` compares the read-only inventory from
`scripts/inventory-rules.py` with an explicit intended per-repository policy.
It never mutates repository settings, never posts comments or checks, and never
generates routine alerts. Unlisted repositories stay unmanaged and are not
evaluated implicitly. Category defaults and exceptions from item 1.2 materialize
into the explicit policy input; this script only evaluates the declared policy.

## Usage

```sh
# Materialize explicit policy from category defaults and exceptions
policy_file="$(mktemp)"
trap 'rm -f "$policy_file"' EXIT
python3 scripts/resolve-policy.py --catalog policy/catalog.json > "$policy_file"

# Live read-only collection plus intended policy
python3 scripts/report-drift.py --policy "$policy_file" --scope public-participating --format markdown
python3 scripts/report-drift.py --policy "$policy_file" --scope participating --format json

# Reuse an existing inventory-rules.py JSON snapshot (no GitHub API calls)
python3 scripts/report-drift.py --policy "$policy_file" --inventory inventory.json --format markdown

# Offline replay from a raw API snapshot fixture
python3 scripts/report-drift.py --policy "$policy_file" --stdin-snapshot --owner mv2sa

# Optional CI gate: default exits 0 after reporting; --fail-on-drift exits 1 on drift
python3 scripts/report-drift.py --policy "$policy_file" --inventory inventory.json --fail-on-drift
```

Input files must reside inside the working directory or system temporary
directory and are bounded to 50 MiB. Policy keys are validated against a strict
allowlist so typos fail closed instead of silently skipping checks. JSON inputs
reject duplicate object keys at every nesting level instead of silently letting
a later key overwrite an earlier enrollment or expectation. `--inventory`
rejects a snapshot whose recorded scope cannot satisfy an explicit
`--scope public-participating` request instead of exposing private repository
identifiers from a broader snapshot. Public-scope inventories must affirmatively
mark every record as `visibility: public`, and policy or inventory validation
diagnostics omit repository identifiers so malformed private entries cannot
leak through stderr.

## Policy Contract (`schema_version: 1`)

```json
{
  "schema_version": 1,
  "policy_id": "example-policy",
  "repositories": {
    "acme/application": {
      "checks": {
        "required_contexts": ["validate", "mv2sa/review-gate", "mv2sa/pr-provenance"],
        "strict_policy": true
      },
      "protection": {
        "protected": true,
        "deletion_blocked": true,
        "non_fast_forward_blocked": true,
        "pull_request_required": true,
        "required_approving_review_count": 0,
        "dismiss_stale_reviews_on_push": false,
        "required_review_thread_resolution": true
      },
      "pins": {
        "required_workflows": ["pr-intake.yml", "pr-review.yml"],
        "allow_local": false,
        "require_step_action_pins": true,
        "sha_pinning_required": true
      },
      "reviewers": {
        "copilot": {
          "enabled": true,
          "review_on_push": false,
          "review_draft_pull_requests": false
        },
        "review_gate": {
          "effective_mode": "required",
          "review_bot_login": "acme-review[bot]"
        },
        "provenance": {
          "effective_mode": "required",
          "scope": "maintainers"
        },
        "per_repo_review": {"mode": "manual_caller"},
        "central_review": {"policy_eligible": true}
      }
    }
  }
}
```

- `repositories` keys are explicit `<owner>/<repo>` enrollment. Every listed
  repository may define any non-empty subset of `checks`, `protection`, `pins`,
  and `reviewers`.
- `checks.required_contexts` is an exact set comparison; missing and unexpected
  contexts are reported separately in `details`.
- `protection` compares effective branch-rule fields from the inventory.
- `pins` checks required reusable workflows, every observed reusable caller's
  pin status (`current` unless `allow_local` permits `local`), optional
  step-action pinning, and repository `sha_pinning_required`. Optional
  `approved_workflow_revisions` maps a workflow filename to a non-empty list of
  40-character commit SHAs so a policy can deliberately accept a tested
  immutable pin instead of tracking every central HEAD commit; unapproved stale
  or unpinned callers still drift. Caller observations are validated against
  collector combinations: `current`, `stale`, and `unknown` require a `sha`
  reference kind and 40-character SHA; `local` requires `local` with explicit
  `null`; `unpinned` requires `tag_or_branch` with a non-empty non-SHA ref.
  Missing or malformed identity, status, reference kind, reference, or
  contradictory combinations are reported individually as indeterminate
  (`missing_observation` or `malformed_observation`) without invalidating the
  inventory or sibling findings, and malformed values never satisfy an
  approval. Collected workflow basenames use a separate structural observation
  validator that rejects path separators, control characters, empty stems, and
  missing `.yml`/`.yaml` extensions while accepting punctuation and non-ASCII
  names such as `_build.yml`, `build+test.yml`, or `构建.yml`, even when policy
  enrollment keeps its own stricter filename constraints.
- `reviewers` compares Copilot rules, review-gate and provenance effective
  modes, per-repository review mode, and central-review policy eligibility.
- `central_review.policy_eligible: false` may include an expected
  `ineligible_reason` such as `in_excludelist` or `archived_or_fork`.

## Output & Semantics

JSON output includes `schema_version`, `policy_id`, canonical `policy_digest`
(`sha256:<12-hex>`), `status` (`clean`, `drift`, or `indeterminate`), `summary`
counts by area, per-repository `drift` and `indeterminate` entries, plus
`missing_repositories` and `unmanaged_repositories`.

- **Drift** means a known observed value differs from the declared expectation.
- **Indeterminate** means the observation is genuinely `unknown`, incomplete,
  or missing (for example `plan_restricted`, `workflows_incomplete`,
  `source_head_unknown`, or `missing_observation`). Unknowns are never coerced
  into drift or clean. Partial inventory records leave missing nested fields as
  indeterminate instead of comparing absent values as `null`; explicit `null`
  values that the collector uses for known absence remain comparable. An
  incomplete workflow scan always reports indeterminate reusable-caller
  coverage, even when every caller observed so far is current or step-action
  pin checks are disabled; independently confirmed drift is still retained,
  including positive unpinned step-action counts from successfully parsed
  files and stale or unpinned valid caller siblings. Caller entries with
  missing identity or invalid types keep required-workflow absence
  indeterminate instead of confirmed missing; when approved revisions are
  configured, an unidentified stale SHA that could match an approved workflow
  revision is also indeterminate rather than confirmed drift. Compound review
  modes with an unknown component (such as `unknown+copilot_watcher`) are also
  indeterminate rather than drift.
  Protection fields are evaluated independently from aggregate ruleset-listing
  availability, so known effective-rule drift is preserved when only the
  ruleset listing request fails.
- **Unmanaged** repositories appear in the inventory but are absent from the
  policy. They are listed for visibility and never evaluated.
- **Missing** repositories are listed in the policy but absent from the
  inventory snapshot; they mark coverage as indeterminate, not drift. Under
  `public-participating` scope their identifiers are redacted in both JSON and
  Markdown while preserving the missing count.
- Markdown output provides a status table, drift details, indeterminate checks,
  missing policy repositories, and unmanaged inventory repositories.

## Verification

```sh
python3 -B -m unittest tests.test_report_drift -v
python3 -B -m unittest discover -s tests
```

Focused tests use sanitized fixtures to demonstrate detection of drift in all
four areas, unknown/incomplete handling and partial-scan coverage, partial
inventory records with explicit-null preservation, confirmed protection drift
despite failed ruleset listing, compound unknown review modes, central-review
exclusion, public-scope visibility enforcement and diagnostic redaction,
caller decision matrix across approval maps, adversarial caller evidence
mutations with sibling drift in both orders and complete/incomplete scans,
duplicate-key rejection, policy validation, offline file and stdin-snapshot
modes, and the absence of mutation or alerting behavior.

## Known Limits

- Category defaults and explicit exceptions live in `policy/catalog.json` and
  materialize through `scripts/resolve-policy.py` (see [`POLICY.md`](POLICY.md));
  this reporter evaluates only the resulting explicit policy input.
- Central GitHub App installation state remains `unknown` under a user token
  in the underlying inventory, so central-review expectations compare policy
  eligibility rather than installation.
- Reporting does not remediate drift, apply rulesets, or open issues/alerts.

## Workflow Revision Compatibility (5.4)

Read-only workflow revision compatibility and migration reporting for
`mv2sa/.github#48` item 5.4.

`scripts/workflow-compatibility.py` reuses `scripts/inventory-rules.py`,
`scripts/resolve-policy.py`, and `scripts/report-drift.py` (and can also be
attached directly to `scripts/report-drift.py` via `--workflow-compatibility`).
It never moves workflow pins, opens migration PRs, mutates repository settings,
or dispatches live workflows.

### Usage

```sh
# Validate sparse compatibility catalog schema and Git commit references
python3 scripts/workflow-compatibility.py \
  --validate-only \
  --compatibility policy/workflow-compatibility.json

# Standalone live read-only public compatibility report with catalog categories
python3 scripts/workflow-compatibility.py \
  --catalog policy/catalog.json \
  --compatibility policy/workflow-compatibility.json \
  --scope public-participating \
  --format markdown

# Offline compatibility report from a saved inventory-rules.py snapshot
python3 scripts/workflow-compatibility.py \
  --catalog policy/catalog.json \
  --compatibility policy/workflow-compatibility.json \
  --inventory inventory.json \
  --format json

# Combined drift + workflow compatibility report (existing drift is never suppressed)
policy_file="$(mktemp)"
trap 'rm -f "$policy_file"' EXIT
python3 scripts/resolve-policy.py --catalog policy/catalog.json > "$policy_file"
python3 scripts/report-drift.py \
  --policy "$policy_file" \
  --inventory inventory.json \
  --workflow-compatibility policy/workflow-compatibility.json \
  --format markdown
```

Use `--scope public-participating` whenever sharing output publicly so private
repository identifiers stay local or redacted. Offline tests and historical
replays may also supply `--revision-snapshot <json>` instead of inspecting a
local Git checkout (`--repo-root`). Report metadata explicitly classifies the
input source as `observed_deployed_state`, `provided_snapshot`, or
`synthetic_fixture`, and lists inaccessible or partial repositories separately
under `sections.unavailable_or_inaccessible`.

### Freshness, Policy Approval, and Compatibility

Each caller record keeps these dimensions separate:

- **Reference immutability (`reference_immutability`):** `immutable` (40-char
  commit SHA), `mutable` (branch or tag), `local`, or `unknown`.
- **Revision freshness (`effective_pin_status` vs `revision_freshness`):**
  `inventory-rules.py` classifies `pin_status` against the repository-wide
  central HEAD (`current`, `stale`, `unpinned`, `local`, `unknown`).
  `revision_freshness` distinguishes `current`, `repo_stale_workflow_current`
  (central repository advanced without changing the workflow or its declared
  dependencies), `workflow_stale`, `dependency_changed`, `unpinned`, `local`,
  `ahead`, `diverged`, and `unknown`.
- **Explicit policy approval (`policy_approval_status` and `policy_drift_status`):**
  `approved_workflow_revisions` in `policy/catalog.json` suppresses pin drift in
  `report-drift.py`, but policy approval does not prove behavioral equivalence.
  Likewise, a favorable compatibility assessment (`keep_pin`) never silently
  suppresses existing `report-drift.py` pin drift.
- **Compatibility (`compatibility`) and differences (`interface_differences`,
  `relevant_behavior_changes`):** Derived from structural `on.workflow_call`
  contract analysis (inputs, requiredness, types, defaults, secrets, permission
  ceilings, outputs, job environments, trigger assumptions) combined with sparse
  reviewed declarations in `policy/workflow-compatibility.json`.

### Interpreting Recommendations

| Recommendation | Meaning |
| --- | --- |
| `keep_pin` | Current pin, byte-identical workflow and dependencies (`compatible_unchanged`), or an intentionally supported older revision with no applicable material changes. |
| `optional_upgrade` | Older pin remains compatible (`compatible_missing_optional` or `deprecated`); target adds optional features or non-mandatory improvements. |
| `migration_required` | Older pin is missing a required fix or behavior (`incompatible_missing_required`), uses a mutable reference, or violates an explicit `allow_local: false` policy, and target has no unverified breaking caller prerequisites. |
| `review_required_before_migration` | Target introduces a breaking caller requirement (`incompatible_caller_requirements`), changes a default on an omitted input or material behavior (`compatible_with_behavior_differences`), is ahead/diverged, has contradictory declarations, or combines a required fix with unassessed commits or unobserved caller interface deltas. |
| `unknown_insufficient_evidence` | Compatibility cannot be established from available evidence (missing/deleted commits, unassessed workflow or dependency commits, missing compatibility or dependency declarations, or malformed caller observations). |
| `not_applicable` | Permitted local workflow inside the central repository, retired/archived repository (`retired_repositories`), or inactive/disabled caller job (`job_disabled: true` or `executable: false`; factual pin and compatibility fields are still retained for auditability). |

### Maintaining `policy/workflow-compatibility.json`

`policy/workflow-compatibility.json` (`schema_version: 1`, owner `mv2sa`) holds
sparse compatibility evidence for reusable workflows:

- **`dependencies`:** Explicit repository-relative paths outside the workflow
  file whose changes affect runtime behavior (`[]` for self-contained workflows).
  Declaring `dependencies` lets the reporter verify unchanged workflows across
  unrelated central repository commits without manual entries per commit, while
  detecting shared script or policy changes even when the workflow file itself is
  byte-identical.
- **`assessed_through`:** Latest reviewed commit SHA covering the workflow and
  its declared dependencies. Unrelated commits to docs, tests, scripts, or other
  workflows require no catalog update. When a reusable workflow (or a declared
  dependency) changes in a future PR, CI does not force an immediate catalog edit;
  instead, the reporter runs structural interface diffing and surfaces the new
  commit under `uncertainty` (`unassessed_workflow_changes` or
  `unassessed_dependency_changes`) until an owner reviews it, adds a `changes`
  entry if caller-facing behavior changed, and updates `assessed_through`.
- **`changes`:** Sparse list of meaningful behavioral milestones (`impact`,
  `migration_necessity`, `compatibility_of_older_revisions`, optional
  `applies_when` input matcher, optional `required_triggers`, `prerequisites`,
  and reviewable `evidence` references such as PRs, docs, and offline replay
  tests in `tests/test_review_replay.py`).
- **`supported_revisions`:** Optional list of intentionally `supported`,
  `deprecated`, or `unsupported` historical revisions with `rationale`,
  `evidence`, and optional `applies_when`.
- **Validation:** Run `python3 scripts/workflow-compatibility.py --validate-only
  --compatibility policy/workflow-compatibility.json` in a full-history Git
  checkout (shallow clones lack historical commit objects). Before advancing
  `assessed_through`, inspect the emitted `assessment_audit` section
  (`unclassified_commits_in_assessed_window` and
  `unassessed_commits_after_assessed_through`) so every intervening workflow or
  dependency commit without a `changes` entry is explicitly reviewed. Validation
  fails closed on unsupported future schema versions, duplicate JSON keys,
  unknown keys, unsafe paths, schema-level contradictions, and missing commit
  SHAs or declared dependency paths; evaluation also flags history-level
  contradictions when a `supported` revision conflicts with a subsequent
  applicable `required_fix`, and flags intervening reverted changes
  (`reverted_workflow_changes`).

### Unknown and Incomplete Evidence

Incomplete evidence is never coerced into compatibility or approval, and remains
distinct from an observed incompatibility:

- Missing or unavailable revisions emit `missing_target_revision`,
  `target_revision_unavailable`, or `pinned_revision_unavailable` (unknown
  central `head_sha` never falls back silently to a local checkout `HEAD`, and
  unavailable target commits stay `unknown` even when the configured SHA
  matches).
- Older inventory snapshots without `caller_interface` emit
  `caller_interface_unobserved`; malformed nested `caller_interface` shapes emit
  `malformed_caller_interface` without aborting the report; potentially breaking
  workflow contract changes (including newly required `secrets: inherit` secrets
  or removed secrets with unobserved mappings) stay `compatibility: "unknown"`
  with `review_required_before_migration`.
- Dynamic expressions (`${{ ... }}`) on inputs used by `applies_when` fail closed:
  changes remain conservatively included (`dynamic_or_unobserved_input_for_change`),
  potential-only required fixes stay `compatibility: "unknown"` with
  `review_required_before_migration`, and conditional `supported_revisions`
  exemptions do not match (`support_condition_unverified`).
- Missing declared dependencies (`declared_dependency_missing`), unavailable Git
  history or ancestry (`history_unavailable`, `ancestry_check_failed`), missing
  catalog milestone commits (`catalog_change_commit_unavailable`), and undeclared
  workflows with central-repository tree changes (`missing_dependency_declaration`)
  all fail closed rather than assuming equivalence.
- Repositories enrolled without a `pins` policy section report
  `policy_approval_status: "not_configured"` and
  `policy_drift_status: "not_evaluated"`. Under `public-participating` scope,
  `retired_repositories_observed` strips free-form catalog reasons and redacts
  `replaced_by` unless the replacement repository is affirmatively public in the
  inventory.

### Authorized Future Migration and Rollback Procedure

Reporting never moves pins. When an operator authorizes a downstream migration:

1. Identify the caller's current immutable 40-character commit SHA from the report.
2. Establish the proposed target immutable SHA (`recommended_target_revision` or
   an independently verified supported `target_revision`; never migrate to an
   unsupported `relevant_source_revision`).
3. Review all `interface_differences` and `relevant_behavior_changes` between
   the current and target revisions.
4. Verify all `known_prerequisites` (caller `with` inputs, `secrets`,
   `permissions`, `on:` triggers, GitHub Actions environments, canonical labels,
   and repository Actions event policies).
5. Validate relevant behavioral contracts against the existing offline replay
   suite (`python3 -B -m unittest discover -s tests -p test_review_replay.py`;
   see [`REVIEW-REPLAY.md`](REVIEW-REPLAY.md)).
6. Apply the pin and any caller prerequisite updates through a reviewable pull
   request in the consumer repository.
7. Verify deployed workflow execution and required status checks on the PR and
   default branch after merge.
8. Retain the previous immutable commit SHA in the PR description for immediate
   revert-PR rollback if deployed behavior regresses.

### Limitations Requiring Independent Verification

- Static YAML and Git analysis cannot observe live GitHub platform behavior,
  UI-only Actions `pull_request_target` event policies, external vendor settings,
  or runtime values of dynamic `${{ ... }}` expressions.
- Semantic equivalence across arbitrary source diffs is never inferred
  automatically; commits after `assessed_through` require explicit owner review.
- Private repository configurations must be evaluated locally using private
  catalog copies and never committed to public reports.

### Compatibility Verification

```sh
python3 -B -m unittest discover -s tests -p 'test_workflow_compatibility.py' -v
python3 -B -m unittest discover -s tests
```
