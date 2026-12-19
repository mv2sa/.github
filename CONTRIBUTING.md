# Contributing

Thanks for taking the time to contribute.

## Before you start

- **Bug fixes, docs, and tests:** You can open a pull request right away. For bug fixes, link an existing bug report (`Fixes #N`) or open one briefly so there is a clear record of the problem.
- **New features or behavior changes:** Open a **Feature request** issue first and wait for agreement before writing code. Anything where two reasonable people could disagree about whether it should exist or how it should behave belongs in an issue first—it takes one paragraph and can save you a whole pull request.

## Pull request guidelines

- **Keep changes focused:** One issue or logical change per PR. Separate unrelated cleanups or refactors.
- **Stay under the 4,000-line soft limit:** Aim to keep each PR at or under 4,000 changed lines (additions + deletions, including tests; lockfiles and generated outputs excluded). Split larger efforts into smaller, independently reviewable PRs; for rare cases where a safe split cannot be achieved, note the rationale in the PR description.
- **Write in your own words:** Explain what changed, why, and how you verified it. Skip long generated essays, file lists, or commit-by-commit walkthroughs. AI-assisted code is welcome as long as you understand, run, and verify every line yourself.
- **Provide concrete evidence:** Include the exact commands you ran and their results. For bug fixes, show or describe what failed before the fix. For user-visible changes, verify the running app/tool live and attach screenshots or a short GIF in the PR description (never commit review captures or logs to the branch).

## Local setup and checks

Follow the target repository's `README.md` (and any repository-specific `CONTRIBUTING.md`) for install, build, test, and packaging instructions.

## Security

Do **not** open a public issue or pull request for suspected security vulnerabilities. Follow [SECURITY.md](SECURITY.md).
