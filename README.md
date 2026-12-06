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

Owner-triggered, read-only AI issue triage modeled on OpenChamber's sandboxed intake pattern. Only commenters with `admin` or `write` permission can trigger it by commenting `/triage` (or `/triage <focus>`) on an issue; the model runs with read-only tools (`read`, `grep`, `glob`) and no shell or GitHub token. Requires an `OPENCODE_API_KEY` repository secret on the calling repository.

```yaml
name: Issue triage

on:
  issue_comment:
    types: [created]

permissions:
  contents: read
  issues: write
  pull-requests: read

concurrency:
  group: >-
    issue-triage-${{
      (!github.event.issue.pull_request &&
        (github.event.comment.body == '/triage' || startsWith(github.event.comment.body, '/triage ')))
      && github.event.issue.number || github.run_id
    }}
  cancel-in-progress: false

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
    secrets:
      OPENCODE_API_KEY: ${{ secrets.OPENCODE_API_KEY }}
    permissions:
      contents: read
      issues: write
      pull-requests: read
```
