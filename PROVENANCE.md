# Pull Request Model & Review Provenance (`v1`)

Machine-verifiable provenance specification shared across `@mv2sa` repositories so later look-back benchmarks can compare developer/reviewer pairings, review churn, defect escapes, quality, and cost without guessing from defaults or failed-provider warnings.

## Trust Layers (Never Conflate)

| Layer | Marker / Source | Trust Tier | Purpose |
| --- | --- | --- | --- |
| **Local PR provenance** | `<!-- pr-provenance:v1 ... -->` in PR body | `author_claimed` | Records local development models (configured, attempted, succeeded, unknown), roles, local internal review (self-review vs. independent), strategy/pass/scope/coverage, revision history, and optional coarse (`1k`) token totals. |
| **Hosted `/review` provenance** | `<!-- pr-review-provenance:v1 ... -->` + `<!-- pr-review-meta ... -->` posted by `github-actions[bot]` | `platform_verified` | Workflow-observed configured models, ordered attempts (with safe failure categories, HTTP status, exit code), and exact succeeded model for each `/review` round. Never inferred from failed-provider warnings. |
| **External reviews & GitHub state** | Copilot, CodeRabbit, human reviews, checks, commit history | `platform_verified` | Harvested directly from GitHub APIs at look-back time (no circular PR-body copy required). Unexposed model identities or unverified profiles remain `"unknown"`. |
| **Tamper-evident witness** | Immutable `mv2sa/pr-provenance` Commit Status on `pr.head.sha` | `bot_witnessed_claim` | Embeds `sha256:<12-hex>` of the canonicalized `pr-provenance:v1` JSON payload on `pr.head.sha`. Post-validation edits to the PR body are detectable offline by digest mismatch. |

## Profile A: owned `@mv2sa` repositories

Generate the entire section from the PR checkout using the actual target branch:

```sh
toolkit provenance collect --base origin/main --format markdown
```

Paste the output verbatim, replacing the previous heading, bullets and machine
comment together. Keep `Authorship / telemetry`, `Development` and `Internal
review` in that order. Omit `Coarse tokens` when `current.coarse_tokens` is
`null` (no `N/A`). Keep exactly one unfenced `pr-provenance:v1` block bound
to `pr.head.sha`. Use `--manual-only` only for human-only work; declare missing
telemetry with `--missing-telemetry <reason>` when necessary.

Before updating a PR, save its current body. Pass both `--base origin/<target-branch>`
and `--prior-body <saved-body-file>` to preserve the target and `revisions`.
For `--change-kind fix_round --self-reviewed`, keep the current review as
`self_review`. The visible summary should also identify the latest independent
review from `revisions` when available, with its earlier head. Use a renderer
supporting this summary. Put round narratives under `## Review follow-up` or
`## Disposition Ledger` outside the generated section.

## Profile B: upstream and external repositories

Respect the upstream template. Use only the compact visible model list, with
actual roles and `provider/model#effort` tokens where known. Example:

```markdown
## Models used

- **Development:** `openai/gpt-6.3-astra#high`
- **Internal review:** `openai/gpt-6.3-astra#high` (code), `github-copilot/claude-opus-5.5#high` (security)
```

Once the PR number is known, mirror the full v1 payload to the user-local
`0600` JSONL ledger. Replace the example PR and target ref as appropriate:

```sh
toolkit provenance collect --base upstream/main --format upstream --record-local \
  --pr-ref 'owner/repo#42' --scope upstream_local
```

Keep the ledger private. Never inject hidden `mv2sa` JSON into upstream PRs.

## `pr-provenance:v1` Author Record Schema

A Profile A pull request description contains:
1. A visible `## Provenance` summary referencing the current short HEAD SHA (first 7 hex chars).
2. **Exactly one** un-fenced `<!-- pr-provenance:v1 { ... } -->` HTML comment (blocks inside Markdown code fences are ignored; payload limit 32 KiB).

### Required Top-Level Keys (Strict Allowlist — Unknown Keys Rejected)

- `schema_version`: `1`
- `trust`: `"author_claimed"`
- `authorship_mode`: `"ai_assisted"` | `"manual_only"` | `"unknown"`
- `telemetry_status`: `"auto_collected"` | `"partial"` | `"manual_declared"` | `"missing"`
- `missing_reason`: `null` when `telemetry_status` is `"auto_collected"` or `"manual_declared"`; otherwise one of `"no_local_db"`, `"external_client"`, `"multi_machine"`, `"pre_tooling_session"`, `"telemetry_unavailable"`.
- `current`: current HEAD snapshot:
  - `head_sha`: 40-char lowercase hex SHA (must match `pr.head.sha`).
  - `base_ref`: target base branch name (must match `pr.base.ref`).
  - `merge_base_sha`: 40-char lowercase hex SHA (must match GitHub `compare(base, head).merge_base_commit.sha`; stays stable when unrelated commits land on the default branch).
  - `observed_base_sha`: 40-char lowercase hex SHA or `null`.
  - `change_kind`: `"initial"` | `"fix_round"` | `"feature_update"` | `"base_sync"` | `"docs_only"` | `"manual_edit"`.
  - `recorded_at`: ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
  - `development`: array of `{ role, actor_type, configured, attempts, succeeded }` entries:
    - `role`: `"primary_author"` | `"fix_round"` | `"architect_escalation"` | `"recon_explorer"` | `"visual_artist"` | `"test_author"` | `"docs_author"` | `"human_manual"` | `"other"`.
    - `actor_type`: `"ai"` | `"human"` | `"hybrid"` | `"unknown"`.
    - `configured`: `ModelRef | null` (`{ provider, model, effort }` — unknown values must be `"unknown"`).
    - `attempts`: ordered list of `{ provider, model, effort, outcome, failure_category }`.
    - `succeeded`: list of `ModelRef` (every non-`"unknown"` entry must match an `attempts` item with `outcome: "succeeded"`; `configured` is never silently copied into `succeeded`).
  - `internal_review`: `{ mode, strategy, passes }`:
    - `mode`: `"none"` | `"self_review"` | `"independent_subagent"` | `"independent_fresh_session"` | `"independent_human_local"` | `"mixed"` | `"unknown"`.
    - `strategy`: `"none"` | `"single_pass_code"` | `"single_pass_security"` | `"dual_code_and_security"` | `"bounded_2pass"` | `"sibling_sweep"` | `"custom"` | `"unknown"`.
    - `passes`: ordered array of `{ pass, role, independence, scope, head_sha, configured, attempts, succeeded, coverage, blocking_findings }`.
  - `coarse_tokens`: `null` or `{ granularity: "1k", input, cache_read, cache_write, output, reasoning }` where each non-null count is a non-negative integer multiple of `1000`.
- `revisions`: array of compact prior-`head_sha` snapshots (`{ head_sha, merge_base_sha, change_kind, recorded_at, dev_succeeded, internal_review_mode, internal_review_succeeded, coarse_tokens }`) preserving earlier development/review pairings across fix rounds.

### Privacy & Fail-Closed Rules

- Public PR provenance blocks **must never** contain secrets/tokens, local absolute filesystem paths (`/home/`, `/Users/`, `C:\`), raw OpenCode session/message IDs (`ses_...`, `msg_...`), raw prompts, transcripts, or exact billing/USD figures. The validator fails closed if any of these patterns appear.
- Exact local token/cost metrics and provenance for upstream contributions (forks/third-party repos) are recorded strictly in a user-local `0600` JSONL ledger rather than injected into upstream PR templates.

### Canonical SHA-256 Digest

Recursively sort all JSON object keys in ascending ASCII/UTF-16 code-point order, serialize compactly with no insignificant whitespace, hash the UTF-8 bytes with SHA-256, and take the first 12 lowercase hex characters (`sha256:<12-hex>`).

## Optional Version Context (`pr-provenance-context:v1`)

Profile A producers may append one optional, unfenced context block beside the
existing v1 record. Its absence is valid for older producers. The strict
`pr-provenance:v1` allowlist, canonical digest, commit-status witness, and
revision history remain unchanged.

```json
{
  "schema_version": 1,
  "trust": "author_claimed",
  "current": {
    "head_sha": "<same 40-hex SHA as pr-provenance:v1 current.head_sha>",
    "recorded_at": "<ISO-8601 UTC>",
    "toolkit": { "version": "1.3.0", "commit_sha": null },
    "runtimes": [{ "name": "opencode", "version": null }],
    "specialists": null,
    "skills": null,
    "policies": null
  },
  "revisions": []
}
```

`current` and each item in `revisions` have exactly the same snapshot fields.
Context revisions must join to a matching prior v1 revision by `head_sha` and
`recorded_at`; known context may be omitted for earlier v1 revisions.
`toolkit` has a compact release `version` and a nullable 40-hex `commit_sha`.
`runtimes` is `null` when unavailable, otherwise a list of known runtime names
(`opencode`, `codex`, or `antigravity`) and nullable versions. `specialists`,
`skills`, and `policies` are `null` when usage/version evidence is unavailable;
an empty list means the producer observed none. List entries are `{ id,
version }` with safe identifiers and known versions only. A Toolkit specialist
is listed only when its observed agent ID matches a file in the verified
installed release manifest. Skills and effective local policies are not
inferred from installed configuration. A prior context snapshot is archived
only when present and valid; pre-context versions remain unknown.

This extension is author-claimed and is **not covered by** the v1 status
witness. Consumers validate its shape, privacy, and current-head binding, but
must retain its separate `author_claimed_unwitnessed` trust label. It does not
change `pr-provenance:v1` digest semantics or upstream `--format upstream`
output. Consumers may compute the same canonical 12-hex digest for parity
checks, but that digest is not a platform witness.

The extension is independently optional: a malformed, stale, or privacy-invalid
context block is rejected as context and reported as `invalid`, but does not
invalidate an otherwise valid v1 core record or its commit-status witness.
Consumers must not use rejected context data.

The reusable `pr-intake.yml` workflow records its called-workflow SHA from
GitHub's platform `job.workflow_sha` context in the fragment of the existing
`mv2sa/pr-provenance` status target URL. Consumers accept it only from the
trusted GitHub Actions status on the exact PR head, and then corroborate the
linked Actions run through GitHub's run metadata. The run ID and repository
must match the status URL; the run must reference this exact reusable workflow
with a resolved SHA equal to the fragment. If the referenced-workflow path pins
a full commit SHA, that pin must also equal the resolved SHA. PR number, base
ref, PR creation time, and terminal cutoff must also match. Missing,
contradictory, ambiguous, or out-of-window evidence remains unknown. A status
SHA supplied by an offline snapshot must agree with its row;
`statuses_head_sha` may bind API-shaped rows that omit SHA. The endpoint must be the PR head for any rows from that
collection to be used. Rows whose explicit SHA contradicts the endpoint are
excluded; the endpoint binding never overwrites an explicit row value.

Run metadata corroborates which reusable-workflow revision the linked run
referenced. It is not a cryptographic proof that the run itself authored the
status; consumers still require the trusted publisher identity. Re-run
attempts are left unknown because the status target URL does not bind an
attempt. This revision evidence is separate from author-provided context.
Never infer the called workflow revision from the PR body or from the caller's
workflow SHA.

Unknown JSON keys in either provenance block are rejected with fixed
diagnostics; supplied key names are not copied into status descriptions or
workflow logs.

## `pr-review-provenance:v1` Hosted `/review` Marker

For `model`, `models` and `delta-models`, append a supported variant such as
`azure/gpt-6.2-sol#xhigh` or `openai/gpt-6.3-astra#medium` (`low`, `medium`,
`high`, `xhigh`). The requested effort travels with each configured, skipped,
failed and successful model. This records the CLI request; provider internals
are unverified. Unsuffixed models retain `unknown`, including on fallback.

Posted directly above `<!-- pr-review-meta ... -->` by `pr-review.yml` under `github-actions[bot]`:

```json
{
  "schema_version": 1,
  "trust": "platform_verified",
  "head_sha": "<40-hex>",
  "base_ref": "main",
  "base_sha": "<40-hex>",
  "round": 1,
  "mode": "full",
  "verdict": "approved",
  "configured": [{ "provider": "azure", "model": "gpt-6.2-sol", "effort": "xhigh" }],
  "attempts": [
    {
      "provider": "azure",
      "model": "gpt-6.2-sol",
      "effort": "xhigh",
      "outcome": "succeeded",
      "failure_category": null,
      "http_status": null,
      "exit_code": 0
    }
  ],
  "succeeded": { "provider": "azure", "model": "gpt-6.2-sol", "effort": "xhigh" }
}
```

Any `pr-review-provenance` or `pr-review-meta` text emitted by the review LLM is disarmed (and any dangling unclosed `<!--` is escaped) before the workflow appends its own authoritative markers. Downstream consumers must trust **only** the exact penultimate line (`<!-- pr-review-provenance:v1 ... -->` immediately preceding the final `<!-- pr-review-meta ... -->` line) of a `github-actions[bot]` review comment. Historical `/review` comments predating `pr-review-provenance:v1` must be recorded as `"unknown"` rather than inferred from failed-provider warnings.

## Enforcement Scope (`mv2sa/pr-provenance`)

- Emitted as an independent Commit Status on `pr.head.sha` by `pr-intake.yml` (decoupled from `mv2sa/review-gate` so PR-body edits never disturb `review:approved` and repos without `/review` can require provenance independently).
- **Draft PRs:** `pending`.
- **Departed heads:** On `synchronize` or `closed`, preserve a previous commit's witness if no open PR still uses that SHA. Refresh the originating PR and reconcile remaining peers under the SHA lock. A new PR reusing the SHA must undergo fresh validation; the current head gets `pending` before listing PRs. A failed PR lookup or list request under the lock also invalidates the status and fails the job. If the last PR disappears after invalidation, publish `error` instead of restoring an earlier success.
- **Bot PRs** (e.g. `dependabot[bot]`): always exempt (`success`).
- **Default scope (`provenance-scope: "maintainers"`):** strictly validated for repository owner and maintainers; external community contributors are exempt (optional).
- **Visible drift:** After v1 validation, intake warns about missing canonical bullets or successful models, inconsistent authorship, telemetry, head or review mode, mismatched pass roles, scope or coverage, and coarse-token bullet presence. This heuristic leaves the digest and status unchanged even in strict mode. Existing v1 checks for a visible provenance heading and short HEAD still apply.
