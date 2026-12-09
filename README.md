# Account-wide GitHub defaults (`mv2sa/.github`)

This repository holds default community health files and reusable workflows shared across public repositories under `@mv2sa`.

## Inherited defaults

Any public repository under `@mv2sa` that does not define its own copy automatically inherits:

- Issue forms and chooser config (`.github/ISSUE_TEMPLATE/`)
- Pull request template (`.github/PULL_REQUEST_TEMPLATE.md`)
- Contribution guide (`CONTRIBUTING.md`)
- Code of conduct (`CODE_OF_CONDUCT.md`)
- Security policy and private vulnerability form (`SECURITY.md`, `.github/VULNERABILITY_REPORT.yml`)

A repository can override any individual file (or the entire `.github/ISSUE_TEMPLATE/` folder) by adding its own version.

## Reusable workflows

### `pr-intake.yml`

Metadata-only pull request intake (runs safely under `pull_request_target` without checking out PR code or using secrets):

- Applies `size:XS` through `size:XXL` labels (excluding tests, lockfiles, snapshots, and optional extra paths)
- Labels external non-docs/non-test PRs that lack a linked issue with `needs-issue` and posts a single advisory comment (never auto-closes)
- Flags screenshots, recordings, or logs committed outside allowed paths with `evidence-in-branch`

> **Note:** On public repositories, GitHub blocks `pull_request_target` by default unless an Actions event policy explicitly allows it. Add a repository Actions policy scoped strictly to `.github/workflows/pr-intake.yml` allowing `pull_request_target` so other workflows remain protected.

```yaml
name: PR intake

on:
  pull_request_target:
    types: [opened, reopened, synchronize, ready_for_review, converted_to_draft, edited]

permissions:
  contents: read
  pull-requests: write
  issues: write

concurrency:
  group: pr-intake-${{ github.event.pull_request.number }}
  cancel-in-progress: true

jobs:
  intake:
    uses: mv2sa/.github/.github/workflows/pr-intake.yml@<commit-sha>
    with:
      pr-number: ${{ github.event.pull_request.number }}
    permissions:
      contents: read
      pull-requests: write
      issues: write
```

### `issue-triage.yml`

Owner-triggered, read-only AI issue triage modeled on OpenChamber's sandboxed intake pattern. Only commenters with `admin` or `write` permission can trigger it by commenting `/triage` (or `/triage <focus>`) on an issue; the model runs inside the checkout with workspace-only read tools (`read`, `grep`, `glob`; `external_directory` and absolute paths denied), no shell, no network tools, and no GitHub token, and a fail-closed check refuses to post if any configured API key appears in the generated comment. Per-issue concurrency is enforced inside the reusable `triage` job *after* the authorization gate passes, so unrelated or unauthorized comments cannot evict queued maintainer triage runs.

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
      models: "azure/<deployment>,opencode-go/deepseek-v4.1-flash"
    secrets:
      OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}
      AZURE_API_KEY: ${{ secrets.AZURE_API_KEY }}
      AZURE_RESOURCE_NAME: ${{ secrets.AZURE_RESOURCE_NAME }}
    permissions:
      contents: read
      issues: write
      pull-requests: read
```

## Repository baseline checklist

When onboarding a new public repository under `@mv2sa`:

1. **Repo settings:** disable unused wiki (`has_wiki: false`), squash-only merges (`allow_squash_merge: true`, merge commit & rebase off), `delete_branch_on_merge: true`, `allow_update_branch: true`, set repository `topics`, and publish tagged GitHub Releases for shipped versions.
2. **Security & supply chain:** enable `sha_pinning_required: true` in Actions permissions, Private Vulnerability Reporting, Dependabot vulnerability alerts + automated security updates, secret scanning + push protection, and `.github/dependabot.yml`.
3. **Default-branch ruleset:** enforce `deletion`, `non_fast_forward`, `pull_request` (`required_approving_review_count: 0` for solo maintenance), required CI status check(s), and `copilot_code_review` (paired with a short `.github/copilot-instructions.md`).
4. **PR intake policy:** add `.github/workflows/pr-intake.yml` (pinned to a commit SHA of this repo) and create a repository Actions policy scoped strictly to `.github/workflows/pr-intake.yml` allowing `pull_request_target`.
5. **CI hygiene:** scope `on: push:` to the default branch (`branches: [main]` or `[dev]`) so PR pushes do not run duplicate CI jobs, and pin every GitHub Action to a 40-char commit SHA.
