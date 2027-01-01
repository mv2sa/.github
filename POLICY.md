# Intended Repository Policy Catalog (`v1`)

Category defaults, explicit repository enrollment, and explicit exceptions for
`mv2sa/.github#40` item 1.2.

`policy/catalog.json` is the source of truth. `scripts/resolve-policy.py`
validates the catalog and materializes the strict `schema_version: 1`
per-repository policy consumed by `scripts/report-drift.py`. Resolution is
offline and read-only: it never calls GitHub, mutates repository settings, or
creates alerts.

## Categories

Every catalog defines exactly these six categories. Categories supply defaults
only; they never enroll repositories on their own.

| Category | Enrollment | Intended defaults summary |
| --- | --- | --- |
| `infrastructure` | active | Required `mv2sa/review-gate` check, protected default branch, required `pr-intake.yml` and `pr-review.yml`, local callers allowed only by exception, Copilot on (draft/push off), required review gate, advisory maintainer provenance, central review eligible. The `.github` exception uses `Validate` and a disabled gate with local callers allowed. |
| `applications` | active | Required `mv2sa/review-gate` check (repo CI context via explicit exception), protected default branch with thread resolution, required `pr-intake.yml` and `pr-review.yml`, Copilot on (draft/push off), required review gate, advisory maintainer provenance, central review eligible. |
| `extensions` | active | No required checks by default (repo CI context via explicit exception), protected default branch with thread resolution, required `pr-intake.yml`, Copilot on (draft/push off), review gate disabled until callers demonstrate reliable status delivery, advisory maintainer provenance, central review eligible. |
| `research` | active | No required checks by default, protected default branch, required `pr-intake.yml`, SHA-pinned actions, Copilot off, advisory review gate, advisory maintainer provenance, central review ineligible. |
| `profile` | active | Minimal default-branch protection (`protected`, deletion and non-fast-forward blocked), no required checks, required `pr-intake.yml`, SHA-pinned actions, Copilot off, review gate disabled, advisory maintainer provenance, central review eligible. |
| `retired` | excluded | Represented in `retired_repositories` only; has no defaults and is never materialized into active policy. |

The committed catalog enrolls public repositories only. Private participating
repositories must be enrolled in a local catalog copy or local overlay that is
never committed to this public repository. Forks and unlisted repositories
remain unmanaged.

## Explicit exceptions

`repositories` maps an explicit `<owner>/<repo>` slug to a category plus
optional `exceptions`:

Illustrative fragment from the catalog schema:

```json
"repositories": {
  "mv2sa/.github": {
    "category": "infrastructure",
    "exceptions": {
      "checks": {"required_contexts": ["Validate"]},
      "pins": {"allow_local": true},
      "reviewers": {"review_gate": {"effective_mode": "disabled"}}
    }
  }
},
"retired_repositories": {
  "mv2sa/old-project": {"category": "retired", "reason": "archived"}
}
```

The complete catalog also defines all six canonical categories with their
defaults and the top-level `schema_version` and `policy_id` fields.

Exceptions merge over category defaults recursively: JSON objects merge by
key, arrays and scalar values replace the inherited value, and `null` removes an
inherited field (removing a field that is not inherited fails closed). The
resolved per-repository policy is validated by the same strict schema as
`report-drift.py`, so unknown keys, invalid values, and malformed nested
sections fail closed. The resolver also rejects contradictory gate settings
when both fields are declared: `required` or `required_without_emitter` needs
`mv2sa/review-gate` in `checks.required_contexts`, while `advisory` or
`disabled` cannot coexist with that required context. Catalog parsing also
rejects duplicate JSON keys at every level, invalid slugs, duplicate repository
keys (case-insensitive), and repository identifiers in validation diagnostics.

`retired_repositories` explicitly represents retired repositories without
enrolling them. Each entry requires `category: "retired"` and a non-empty
`reason`, and may include `replaced_by`. Retired entries cannot define
`exceptions`, cannot use an active category, and cannot duplicate an activated
repository. They never appear in the materialized policy `repositories` map.

Only slugs explicitly listed under `repositories` are materialized. An empty
`repositories` map produces an empty policy even when all category defaults are
defined, so categories cannot enroll repositories implicitly.

## Usage

`mktemp` creates the intermediate policy file with private permissions and the
`trap` removes it on exit:

```sh
policy_file="$(mktemp)"
trap 'rm -f "$policy_file"' EXIT
python3 scripts/resolve-policy.py --catalog policy/catalog.json > "$policy_file"
python3 scripts/report-drift.py --policy "$policy_file" --scope public-participating --format markdown
```

For a local catalog that includes private participating repositories, pass that
local file path to `--catalog` and keep it outside version control. Input path
validation accepts files inside the working directory (for example an
untracked `.local/policy-catalog.json`) or under the system temporary directory
(for example a directory created with `mktemp -d`). Do not commit private
repository names to this public repository or include them in public drift
output; use `--scope public-participating` whenever sharing output.

## Verification

```sh
python3 -B -m unittest tests.test_resolve_policy -v
python3 -B -m unittest discover -s tests
```

Focused tests cover category defaults for all six categories, recursive
exception merging, list replacement and `null` removal, incompatible gate and
context rejection, Copilot-disabled exception interoperability with the drift
reporter, explicit-only enrollment, retired representation and rejection paths,
strict schema and duplicate-key validation, diagnostic redaction, the committed
public catalog (including a repository inheriting infrastructure defaults
without exceptions), and integration with the drift report where retired and
unlisted repositories stay unmanaged.

## Known Limits

- Category defaults are a prospective policy declaration. Existing repository
  drift is reported by `scripts/report-drift.py`, workflow revision
  compatibility and sparse behavior-change evidence live in
  `policy/workflow-compatibility.json` and `scripts/workflow-compatibility.py`
  (see [`DRIFT.md`](DRIFT.md#workflow-revision-compatibility-54)), and
  reviewer-mode reconciliation, replay, and observation-window checks live in
  [`RECONCILE.md`](RECONCILE.md). Extensions retain a disabled review gate
  default until their workflow callers demonstrate reliable status delivery.
- Central GitHub App installation state remains `unknown` under a user token, so
  drift reporting evaluates central-review policy eligibility rather than
  installation.
- This catalog does not mutate settings, apply rulesets, archive repositories,
  or enforce approvals. It only materializes explicit intended policy input.
