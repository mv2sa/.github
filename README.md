# Account-wide GitHub defaults (`mv2sa/.github`)

This repository holds default community health files and reusable workflows shared across public repositories under `@mv2sa`.

## Inherited defaults

Any public repository under `@mv2sa` that does not define its own copy automatically inherits:

- Issue forms and chooser config (`.github/ISSUE_TEMPLATE/`)
- Pull request template (`.github/PULL_REQUEST_TEMPLATE.md`)
- Contribution guide (`CONTRIBUTING.md`)
- Security policy and private vulnerability form (`SECURITY.md`, `.github/VULNERABILITY_REPORT.yml`)

A repository can override any individual file (or the entire `.github/ISSUE_TEMPLATE/` folder) by adding its own version.

## Reusable workflows

### `pr-intake.yml`

Metadata-only pull request intake (runs safely under `pull_request_target` without checking out PR code or using secrets):

- Applies `size:XS` through `size:XXL` labels (excluding tests, lockfiles, snapshots, and optional extra paths)
- Labels external non-docs/non-test PRs that lack a linked issue with `needs-issue` and posts a single advisory comment (never auto-closes)
- Flags screenshots, recordings, or logs committed outside allowed paths with `evidence-in-branch`

Example caller (`.github/workflows/pr-intake.yml`), pinned to a commit SHA of this repository:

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
