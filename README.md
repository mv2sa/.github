# Account-wide GitHub defaults (`mv2sa/.github`)

This repository holds default community health files, the canonical [label system](LABELS.md), and reusable workflows shared across public repositories under `@mv2sa`.

## Inherited defaults

Any public repository under `@mv2sa` that does not define its own copy automatically inherits:

- Issue forms and chooser config (`.github/ISSUE_TEMPLATE/`)
- Pull request template (`.github/PULL_REQUEST_TEMPLATE.md`)
- Contribution guide (`CONTRIBUTING.md`)
- Code of conduct (`CODE_OF_CONDUCT.md`)
- Security policy and private vulnerability form (`SECURITY.md`, `.github/VULNERABILITY_REPORT.yml`)

A repository can override any individual file (or the entire `.github/ISSUE_TEMPLATE/` folder) by adding its own version.

## Canonical labels

See [`LABELS.md`](LABELS.md) and [`labels.json`](labels.json) for the shared issue-intake, PR-review, trade-off, and merge-gate taxonomy. Sync canonical labels to any repository without deleting repo-local labels:

```sh
node scripts/sync-labels.mjs --repo mv2sa/<repo>          # dry-run
node scripts/sync-labels.mjs --repo mv2sa/<repo> --apply  # apply
```

## Repository rules inventory

Inspect effective branch rules, required status checks, native Copilot code-review rules, pinned workflow versions, provenance settings, and reviewer modes across participating repositories without mutating any repository settings:

```sh
python3 scripts/inventory-rules.py --scope public-participating --format markdown
python3 scripts/inventory-rules.py --scope participating --format json
python3 scripts/inventory-rules.py --repo mv2sa/agent-toolkit --format markdown
```

Inaccessible settings are recorded explicitly as `unknown` with a reason code (for example, `plan_restricted` for private repository rulesets on free plans, `requires_github_app_auth` for GitHub App repository installations under a user token, `not_exposed_by_api` for per-workflow `pull_request_target` event policies and Copilot quota, and `dynamic_expression` for non-literal workflow inputs). Use `--scope public-participating` whenever sharing output publicly so private repository metadata stays local.

When a required check declares a GitHub App, JSON inventory records its App ID,
repository, base ref, context and source in the optional top-level
`required_check_app_observations` array. The rows describe what the inventory read
observed at capture time. They leave the repository policy records and existing
verification, intervention and timing reports unchanged.

## Repository rules drift report

Compare the read-only inventory with an explicit intended per-repository policy to report drift in checks, branch protection, workflow pins, and reviewer activation without mutating repository settings or generating routine alerts:

```sh
python3 scripts/report-drift.py --policy intended-policy.json --scope public-participating --format markdown
python3 scripts/report-drift.py --policy intended-policy.json --inventory inventory.json --format json
python3 scripts/report-drift.py --policy intended-policy.json --stdin-snapshot --format json
```

Unlisted repositories remain unmanaged, unknown or incomplete observations stay `indeterminate` instead of becoming false drift, and `--fail-on-drift` is optional (default exit 0 after reporting). See [`DRIFT.md`](DRIFT.md) for the policy contract, output semantics, and fixture-backed tests.

## Intended policy categories and exceptions

Define intended defaults for infrastructure, applications, extensions, research, profile, and retired repositories, with explicit per-repository exceptions, without enrolling repositories implicitly:

```sh
policy_file="$(mktemp)"
trap 'rm -f "$policy_file"' EXIT
python3 scripts/resolve-policy.py --catalog policy/catalog.json > "$policy_file"
python3 scripts/report-drift.py --policy "$policy_file" --scope public-participating --format markdown
```

The committed catalog enrolls public repositories only and represents retired repositories without activating them; private participating repositories belong in a local catalog copy kept out of version control inside the checkout or a secure temporary directory. See [`POLICY.md`](POLICY.md) for the category defaults, merge semantics, schema validation, and tests.

## Review mode reconciliation

Reconcile required, advisory, and disabled reviewer modes against the intended policy, observed inventory, reviewer drift, and at-merge evidence without mutating settings or policy:

```sh
python3 scripts/reconcile-review-gates.py --catalog policy/catalog.json --inventory inventory.json \
  --evidence examples/reconcile-agent-toolkit-replay.json --repo mv2sa/agent-toolkit --format markdown
python3 scripts/reconcile-review-gates.py --catalog policy/catalog.json --inventory inventory.json \
  --repo mv2sa/agent-toolkit --window-start 2026-12-29T02:00:00Z --window-end 2026-12-31T03:30:00Z
```

It replays the sanitized `mv2sa/agent-toolkit` `#43`, `#45`, and `#47` discrepancies, declares the observation window, and requires zero unexplained discrepancies in that window before stricter enforcement is eligible for consideration. See [`RECONCILE.md`](RECONCILE.md) for the rules, replay accounting, and tests.

## Reviewer integrity reconciliation

Reconcile reviewer assignment, request/start evidence, per-revision results, routing anomalies,
scope coverage and eligibility without triggering reviews or changing policy:

```sh
python3 scripts/reviewer-integrity.py mv2sa/agent-toolkit 45 47 71 74
```

Unknown historical policy and scope remain explicit and do not count toward eligible-pair
coverage. Full-scope credit requires revision-bound reviewer-path evidence for the complete
inventory; files omitted from the review context do not count. `base-sync` verdicts remain visible
without receiving full-scope credit. Shared Actions comments and edited App comments cannot
establish trusted review evidence; authoritative GraphQL edit timestamps are checked, and
unverifiable comments create an evidence gap. See
[`REVIEWER-INTEGRITY.md`](REVIEWER-INTEGRITY.md) for the evidence rules, output denominators and
sanitized regressions.

## Delivery baseline records and timing

Collect versioned PR delivery baseline records (`schema_version: 1`) joining repository, PR, revisions, inventory policy, authorship provenance, hosted review evidence, verification checks, merge state, follow-up references, and timer-free timing/overhead breakdowns without emitting raw PR or comment text:

```sh
python3 scripts/delivery-baseline.py mv2sa/.github 50 --format markdown
python3 scripts/delivery-baseline.py mv2sa/agent-toolkit --limit 30 --inventory inventory.json --format jsonl
```

See [`BASELINE.md`](BASELINE.md) for the record schema, deduplication semantics, and explicit unknown-time rules.

See [`COLLECTION.md`](COLLECTION.md) for scheduled evidence collection, restart and backfill, and the private ledger's retention rules.

## Delivery cost accounting

Compute offline, versioned PR delivery cost records (`schema_version: 1`) and cohort rollups covering author, specialist, hosted review, retries, CI, and amortized benchmark upkeep while keeping marginal spend, equivalent API estimates, subscription usage, and unknown costs strictly separated and isolating private `0600`/`0700` billing data:

```sh
python3 scripts/delivery-cost.py --records baseline.jsonl --pricing pricing.json --provenance provenance-map.json --format markdown
python3 scripts/delivery-cost.py --records baseline.jsonl --benchmark-upkeep benchmark-upkeep.json --amortization-prs 50 --format rollup-markdown
```

See [`COST.md`](COST.md) for the four-plane schema, amortized benchmark upkeep rules, cohort rollups, and privacy contract.

## Post-merge regression linkage

Link merged PR baseline records to post-merge reverts, regression fixes, reopened issues, and deployment failures over 7, 30, and 90 UTC days with explicit confidence tiers (`confirmed`, `probable`, `uncertain`) and window maturity states (`mature_complete`, `immature_open`, `incomplete`):

```sh
python3 scripts/regression-linkage.py --records baseline.jsonl --snapshot followup-snapshot.json --evaluated-at 2026-04-15T00:00:00Z --format markdown
python3 scripts/regression-linkage.py --records baseline.jsonl --live --format observation-escapes
```

See [`REGRESSIONS.md`](REGRESSIONS.md) for signal rules, privacy boundaries, live read-only collection guarantees, and `scripts/observation-protocol.py report --regressions` integration.

## 30-day observation protocol

Validate the versioned pre-day-zero observation protocol, generate a frozen day-zero baseline manifest with exact UTC boundaries, and generate 30-day observation reports without mutating settings or mixing historical feasibility data into prospective cohorts:

```sh
python3 scripts/observation-protocol.py validate --protocol policy/observation-protocol.json --catalog policy/catalog.json --format markdown
python3 scripts/observation-protocol.py baseline --protocol policy/observation-protocol.json --day-zero 2027-01-01T00:00:00Z --format markdown
python3 scripts/observation-protocol.py report --protocol policy/observation-protocol.json --day-zero 2027-01-01T00:00:00Z --evaluated-at 2027-01-31T00:00:00Z --records examples/observation-protocol-30d-fixture.json --format markdown
```

See [`OBSERVATION_PROTOCOL.md`](OBSERVATION_PROTOCOL.md) for enrolled repositories, eligible starts, exclusions, matching strata, completeness and sample-size thresholds, censoring, immature 7/30/90-day follow-up handling, quality safeguards, and inconclusive criteria.

## Derived intervention history

Derive a dated intervention history from policy snapshots, workflow pins, Toolkit versions, and platform evidence, flag observable outages/quotas/fallbacks/uncertain intervals, and segment cohort comparisons without treating operational failures as reviewer quality or requiring a manual diary:

```sh
python3 scripts/intervention-history.py derive --bundle examples/intervention-history-fixture.json --format markdown
```

See [`INTERVENTION_HISTORY.md`](INTERVENTION_HISTORY.md) for input sources, mid-window segmentation, operational-failure separation, and verification tests.

## Infrastructure retirement decisions

Use the [retirement guide](RETIREMENT.md) when assessing an automated reviewer, workflow,
benchmark, or compatibility path. It links the existing evidence sources and shows how to weigh
an outcome against the upkeep it would require.

## Reusable workflows

### `pr-intake.yml`

Metadata-only pull request intake and merge gate (runs safely under `pull_request_target` without checking out PR code or using secrets):

- Applies `size:XS` through `size:XXL` labels (excluding tests, lockfiles, snapshots, and optional extra paths)
- Flags non-draft PRs exceeding the 4,000-line soft limit (`additions + deletions`, tests included by default, lockfiles and `extra-size-excludes` excluded) with an advisory `needs:split` label and breakdown comment (configurable via `soft-size-limit` and `size-limit-include-tests`; never blocks merge)
- Manages draft-aware `review:needed` lifecycle, resets `review:approved` / `review:needs-changes` to `review:needed` on new commits (`synchronize`), and enforces 1-click mutual exclusivity for `review:*` and `human:tradeoff-*`
- Labels external non-draft, non-bot, non-docs/non-test PRs without a linked issue with `needs:issue` (blocking by default; auto-clears on link or maintainer label removal)
- Flags screenshots, recordings, or logs committed outside allowed paths with `needs:remove-media`
- Enforces SHA-bound owner sign-off (`human:tradeoff-review` / `human:tradeoff-approved`) on sensitive/trust-boundary paths (configurable via `sensitive-path-regex`, invalidated independently on head changes) and adds a warning comment on external PRs modifying `.github/workflows/`
- Publishes a fail-closed, SHA-bound **`mv2sa/review-gate`** Commit Status on `pr.head.sha`
- Optionally validates the PR description's `pr-provenance:v1` block (`enable-provenance-gate: true`) and publishes an independent, SHA-bound **`mv2sa/pr-provenance`** Commit Status carrying a tamper-evident canonical SHA-256 digest witness (`PROVENANCE.md`). Bots and draft PRs are handled safely, and default `provenance-scope: "maintainers"` keeps external contributors exempt.

Set `provenance-only: true` together with `enable-provenance-gate: true` to
skip the entire label, comment and review-gate job. The default is `false`,
so existing callers retain their current intake behavior. Turning off
`enable-review-gate` alone still reconciles labels.

This repository's `self-intake.yml` uses that mode on PRs targeting `main`.
It calls `./.github/workflows/pr-intake.yml` at the trusted caller commit
without checking out the PR. Only preparation and advisory maintainer
provenance run. Invalid records warn and receive a successful advisory status;
drafts remain pending. If Actions event policy restricts `pull_request_target`,
the relevant path for this caller is `.github/workflows/self-intake.yml`.

> **Note:** On public repositories, GitHub blocks `pull_request_target` by default unless an Actions event policy explicitly allows it. Add a repository Actions policy scoped strictly to `.github/workflows/pr-intake.yml` allowing both `pull_request_target` and `workflow_dispatch` (so `pr-review.yml` can dispatch `pr-intake.yml` while other workflows remain protected).

```yaml
name: PR intake

on:
  pull_request_target:
    types: [opened, reopened, synchronize, ready_for_review, converted_to_draft, edited, labeled, unlabeled, closed]
  workflow_dispatch:
    inputs:
      pr-number:
        description: Pull request number to refresh
        required: true
        type: string
      invalidate-approval:
        description: Revoke existing review:approved before a re-review
        required: false
        type: boolean
        default: false

permissions:
  contents: read
  pull-requests: write
  issues: write
  statuses: write

concurrency:
  group: pr-intake-${{ github.event.pull_request.number || inputs.pr-number }}
  cancel-in-progress: false

jobs:
  intake:
    uses: mv2sa/.github/.github/workflows/pr-intake.yml@<commit-sha>
    with:
      pr-number: ${{ fromJSON(format('{0}', github.event.pull_request.number || inputs.pr-number)) }}
      invalidate-approval: ${{ inputs.invalidate-approval == true || inputs.invalidate-approval == 'true' }}
    permissions:
      contents: read
      pull-requests: write
      issues: write
      statuses: write
```

### `issue-triage.yml`

Owner-triggered, read-only AI issue triage modeled on OpenChamber's sandboxed intake pattern. Only commenters with `admin` or `write` permission can trigger it by commenting `/triage` (or `/triage <focus>`) on an issue; the model runs inside the checkout with workspace-only read tools (`read`, `grep`, `glob`; `external_directory` and absolute paths denied), no shell, no network tools, and no GitHub token, and a fail-closed check refuses to post if any configured API key appears in the generated comment. Deterministically applies `triaged`, specific `needs:repro` / `needs:evidence` / `needs:clarification` labels (clearing stale ones on re-triage), and `human:review-needed` only when triaged with zero `needs:*` blockers and a concrete owner decision ready; never applies `human:reviewed`.

Supports single or ordered fallback multi-provider execution via `models` (or single `model`) using any combination of configured repository secrets:

- **OpenCode Go / Zen (`opencode-go/*`, `opencode/*`):** `OPENCODE_API_KEY`
- **Azure OpenAI / Microsoft Foundry (`azure/*`):** `AZURE_API_KEY` + `AZURE_RESOURCE_NAME`
- **OpenAI API (`openai/*`):** `OPENAI_API_KEY`

```yaml
name: Issue triage

on:
  issue_comment:
    types: [created]

permissions:
  contents: read
  issues: write
  pull-requests: read

jobs:
  triage:
    if: >-
      !github.event.issue.pull_request &&
      (github.event.comment.body == '/triage' || startsWith(github.event.comment.body, '/triage '))
    uses: mv2sa/.github/.github/workflows/issue-triage.yml@<commit-sha>
    with:
      issue-number: ${{ github.event.issue.number }}
      commenter: ${{ github.event.comment.user.login }}
      author-association: ${{ github.event.comment.author_association }}
      comment-body: ${{ github.event.comment.body }}
      models: ${{ vars.ISSUE_TRIAGE_MODELS }}
    secrets:
      OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}
      AZURE_API_KEY: ${{ secrets.AZURE_API_KEY }}
      AZURE_RESOURCE_NAME: ${{ secrets.AZURE_RESOURCE_NAME }}
      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
    permissions:
      contents: read
      issues: write
      pull-requests: read
```

### `pr-review.yml`

See [account review rotation](REVIEW.md) for the optional Copilot plus one pilot,
its admission checks and rollback. Existing pinned callers keep their current behavior.

Owner-triggered, read-only AI pull request review with bounded convergence. Only commenters with `admin`, `maintain`, or `write` permission can trigger it by commenting `/review` (or `/review <focus>`, or `/review full [focus]` to force a fresh full-PR pass) on a pull request. Pins immutable `base.sha` and `head.sha` (deriving sensitive paths, diff, and changed files from passive git objects), always runs the full sandboxed read-only OpenCode review including sensitive/trust-boundary paths with fail-closed secret checking, reports exact head/base coverage (reserving `needs-changes` for actual blockers and reporting failed or incomplete runs as `INCOMPLETE`), adds a separate human approval requirement (`human:tradeoff-review`) for sensitive paths without suppressing clean technical verdicts, applies orthogonal `human:tradeoff-review` (with plain-English owner summary) and `needs:evidence`, and dispatches `pr-intake.yml` so all **`mv2sa/review-gate`** writes serialize through a single writer.

When a model command fails, look for `category=… http=… exit=…` in the **Run read-only PR review agent** step. `quota` indicates a reported budget or usage limit; `rate-limit` indicates reported throttling. A bare `http-429` leaves the cause open. Check credentials or permissions for `auth`, the provider and deployment for `model-route` or `model-not-found`, and request size for `context-limit`. `runner-timeout` is the outer command timeout. `unknown` means the workflow had insufficient structured evidence. A failed review never grants approval.

The workflow reads at most the last MiB of each attempt's JSONL for a terminal error. It suppresses raw CLI stderr, does not log error messages or response bodies, and removes the temporary event file on exit. Every posted review comment also records workflow-verified model provenance (`<!-- pr-review-provenance:v1 ... -->`, a one-line `Reviewer model:` header, and `succeededModel` in `<!-- pr-review-meta ... -->`; see [`PROVENANCE.md`](PROVENANCE.md)), stripping any LLM-emitted provenance tags so model identity is never guessed or forged. Run `python3 -B -m unittest discover -s tests` with PyYAML and jq to exercise the actual shell step and provenance validator with synthetic responses and no provider access.

Convergence controls built into `pr-review.yml`:

- **Round 1 (`full`):** Exhaustive whole-PR audit using `models` (never stopping at the first defect; groups sibling instances by defect class).
- **Round 2+ (`delta`):** Uses optional `delta-models` (falling back to `models`), computes the author delta since the prior reviewed HEAD without unrelated base-branch noise, verifies prior findings and fix regressions, and suppresses new Medium/Low findings on untouched Round-1 lines (only Critical or High security/data-loss/safety regressions may be raised as `[Missed in earlier round — High/Critical]`).
- **Clean base sync (`base-sync`):** When the previous reviewed HEAD was `approved` and the new HEAD is a cryptographically verified clean sync with the base branch (`git merge-tree --write-tree`), checks only base-change compatibility instead of re-auditing already-approved PR code.
- **Convergence checkpoint (`convergence-cap`, default `4`):** If a PR still returns `needs-changes` at or past `convergence-cap`, `pr-review.yml` deterministically escalates `human:tradeoff-review` with a plain-English owner decision checkpoint.

- **Copilot failure fallback (`copilot-review-watcher.yml` -> `workflow_run`):** Pair `pr-review.yml` with the zero-permission, zero-secret [`examples/copilot-review-watcher.yml`](examples/copilot-review-watcher.yml) sentinel. When `copilot-pull-request-reviewer[bot]` submits a `"Copilot was unable to review this pull request..."` review (for example, exhausted quota) on an open, non-draft, same-repo maintainer PR, the sentinel completes and wakes `pr-review.yml` on the protected default branch via `workflow_run`. `pr-review.yml` never trusts sentinel outputs—it re-verifies the live PR, human maintainer author, absence of `review:approved`, live Copilot failure review on `pr.head.sha`, and per-revision deduplication before running the custom review (fork PRs still require an explicit maintainer `/review`).

```yaml
name: PR review

on:
  issue_comment:
    types: [created]
  workflow_run:
    workflows: ["Copilot review watcher"]
    types: [completed]

permissions:
  contents: read
  issues: read
  pull-requests: write
  actions: write

jobs:
  review:
    if: >-
      (github.event_name == 'issue_comment' &&
        github.event.issue.pull_request &&
        (github.event.comment.body == '/review' || startsWith(github.event.comment.body, '/review '))) ||
      (github.event_name == 'workflow_run' &&
        github.event.workflow_run.conclusion == 'success' &&
        (github.event.workflow_run.event == 'pull_request_review' || github.event.workflow_run.event == 'pull_request') &&
        github.event.workflow_run.head_repository.full_name == github.repository)
    uses: mv2sa/.github/.github/workflows/pr-review.yml@<commit-sha>
    with:
      pr-number: ${{ github.event.issue.number || github.event.workflow_run.pull_requests[0].number || 0 }}
      commenter: ${{ github.event.comment.user.login || '' }}
      author-association: ${{ github.event.comment.author_association || '' }}
      comment-body: ${{ github.event.comment.body || '/review' }}
      models: ${{ vars.PR_REVIEW_MODELS || 'openai/gpt-6.3-astra,azure/gpt-6.2-sol' }}
      delta-models: ${{ vars.PR_REVIEW_DELTA_MODELS || 'azure/gpt-6.2-sol,openai/gpt-6.3-astra' }}
      convergence-cap: 4
    secrets:
      OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}
      AZURE_API_KEY: ${{ secrets.AZURE_API_KEY }}
      AZURE_RESOURCE_NAME: ${{ secrets.AZURE_RESOURCE_NAME }}
      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
    permissions:
      contents: read
      issues: read
      pull-requests: write
      actions: write
```

## Centralized PR review (`central-pr-review.yml`, zero per-repo workflows or secrets)

Instead of installing `pr-review.yml` and duplicating LLM secrets in every repository, `.github/workflows/central-pr-review.yml` can review **all** installed `@mv2sa` repositories from `mv2sa/.github` alone:

1. **Create one private GitHub App** under `@mv2sa` (GitHub Settings -> Developer settings -> GitHub Apps -> New GitHub App):
   - Disable webhooks (for the zero-infra 5-minute poller; can be enabled later for `repository_dispatch`).
   - Repository permissions: **Contents: Read**, **Issues: Read & write**, **Pull requests: Read & write** (and optionally **Commit statuses: Read** + **Actions: Read & write** if you also enable `CENTRAL_REVIEW_ENABLE_GATE=true` for `mv2sa/review-gate` repos).
   - Generate a Private Key (`.pem`) and install the App on the public `@mv2sa` repositories you want covered (private repos are skipped by default because `mv2sa/.github`'s Actions logs are public; only set `CENTRAL_REVIEW_ALLOW_PRIVATE=true` if you accept public log visibility of repo names/PR numbers).
2. **Add secrets & variables once in `mv2sa/.github`**:
   - **`central-review` environment secrets:** `CENTRAL_REVIEW_APP_PRIVATE_KEY`, plus your LLM provider key(s) (`AZURE_API_KEY` + `AZURE_RESOURCE_NAME`, `OPENAI_API_KEY`, or `OPENCODE_API_KEY`). Restrict the environment to the protected `main` branch and follow the [credential cutover](REVIEW.md#protect-central-credentials-before-enrollment) before enabling rotation.
   - **Variables:** `CENTRAL_REVIEW_APP_CLIENT_ID` (from the App's About page), and optionally `PR_REVIEW_ROUTINE_MODELS` (default `openai/gpt-6.2-sol#medium,azure/gpt-6.2-sol#medium`), `PR_REVIEW_HIGH_MODELS` (default `openai/gpt-6.3-astra#medium,azure/gpt-6.3-astra#medium`), `CENTRAL_REVIEW_ASTRA_PROD_LINES` (default `800`), `CENTRAL_REVIEW_ASTRA_PROD_FILES` (default `10`), `CENTRAL_REVIEW_BENCHMARK_PCT` (default `0`; set e.g. `20` to run a blind head-to-head advisory benchmark on ~1 in 5 PRs where Copilot already reviewed), `CENTRAL_REVIEW_REPOS` (allowlist; blank auto-discovers all installed public non-archived non-fork `@mv2sa` repos), `CENTRAL_REVIEW_EXCLUDE_REPOS`, `CENTRAL_REVIEW_ENABLE_GATE=true` (when the App has Actions write + Statuses read), and `CENTRAL_REVIEW_ENABLED=false` to pause. *(Migration note: if `PR_REVIEW_ROUTINE_MODELS` / `PR_REVIEW_HIGH_MODELS` are unset, both tiers fall back to legacy `PR_REVIEW_MODELS`; `PR_REVIEW_DELTA_MODELS` is no longer used by `central-pr-review.yml` because Round-2+ provider order is rotated automatically from the tier list.)*
3. **Optional `mv2sa/review-gate` integration:** On repositories where `pr-intake.yml` enforces `mv2sa/review-gate`, pass `review-bot-login: "<app-slug>[bot]"` to `pr-intake.yml` so central approvals update the gate.
4. **How it triggers & routes models:** Runs every 5 minutes via an offset `schedule` (`:03/:08/...`, plus manual `workflow_dispatch` and drop-in `repository_dispatch` `type: central-pr-review`), picking up maintainer `/review` comments and automatic Copilot-failure / silent-skip fallbacks using single-repo-scoped short-lived installation tokens. Routine/medium PRs route to `PR_REVIEW_ROUTINE_MODELS` (`sol#medium`), while high-complexity PRs (≥ 800 production code lines or ≥ 10 production code files excluding docs/lockfiles/snapshots/tests, strict risk production paths such as auth/security/crypto/billing/migration/schema/database/concurrency/token/oauth/rbac, `risk:high`/`security` labels, or `/review astra`; `/review sol` forces routine) route to `PR_REVIEW_HIGH_MODELS` (`astra#medium`). Within the selected tier, providers rotate 50/50 per PR (`sha256("<owner>/<repo>#<pr>")`), fall back to the alternate provider (and opposite tier as last resort) on failure, and flip provider on Round 2+. Reviews post a live animated **Spell Decomposer** progress banner updated in place, enforce a zero-nit P0/P1 blocker rubric (expanded by default) with clickable HEAD-pinned `file:line` citations, attach verified inline diff annotations (with `suggestion` blocks where safe), and add an XL walkthrough on high-tier full passes.

## Repository baseline checklist

When onboarding a new public repository under `@mv2sa`:

1. **Repo settings:** disable unused wiki (`has_wiki: false`), squash-only merges (`allow_squash_merge: true`, merge commit & rebase off), `delete_branch_on_merge: true`, `allow_update_branch: true`, set repository `topics`, and publish tagged GitHub Releases for shipped versions.
2. **Canonical labels:** run `node scripts/sync-labels.mjs --repo mv2sa/<repo> --apply`.
3. **Security & supply chain:** enable `sha_pinning_required: true` in Actions permissions, set fork PR approval policy to `all_external_contributors`, enable Private Vulnerability Reporting, Dependabot vulnerability alerts + automated security updates, secret scanning + push protection, and `.github/dependabot.yml`.
4. **Default-branch ruleset:** enforce `deletion`, `non_fast_forward`, `pull_request` (`required_approving_review_count: 0` for solo maintenance), required CI status check(s) plus **`mv2sa/review-gate`**, and `copilot_code_review` (paired with a short `.github/copilot-instructions.md`).
5. **Governance workflows:** add SHA-pinned `.github/workflows/pr-intake.yml`, `issue-triage.yml`, and `pr-review.yml`, and create a repository Actions policy scoped strictly to `.github/workflows/pr-intake.yml` allowing `pull_request_target` and `workflow_dispatch`.
6. **CI hygiene:** scope `on: push:` to the default branch (`branches: [main]` or `[master]`) so PR pushes do not run duplicate CI jobs, and pin every GitHub Action to a 40-char commit SHA.
