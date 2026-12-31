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
