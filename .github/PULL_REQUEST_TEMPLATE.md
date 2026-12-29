<!--
Issue linking:
- Use `Fixes #N` / `Closes #N` for a bug fix or a complete agreed feature (auto-closes the issue on merge).
- Use `Part of #N` or `Refs #N` for partial work so the issue stays open.
- Docs-only and test-only PRs do not need a linked issue.

Keep one focused change per PR. Write in plain words—skip generated file lists or diff walkthroughs.
-->

## What and why

<!-- What was broken or missing, what changed, and why this approach (what the diff alone can't say).
     Link the related issue here, e.g. `Fixes #12` or `Part of #12`. -->

## Validation

<!-- Exact commands you ran and their results. For bug fixes, note what failed before your change.
     For user-visible changes, include a short live-run note (what you exercised in the running app/tool and what you saw). -->

- Command(s) & result:
- Live run (if user-visible):

## Visual evidence

<!-- For UI changes, attach before/after screenshots or a short GIF right here in the PR description.
     Do not commit review screenshots, recordings, or logs to the branch.
     Delete or write "N/A" when there is no visual change. -->

## Provenance

<!-- Maintainers (optional for external contributors): replace this entire section, including
     the heading, with verbatim `toolkit provenance collect --format markdown` output.
     When updating an existing PR, save its current body first and pass both
     --base origin/<target> and --prior-body <saved-body-file>.
     Keep the single unfenced v1 comment. Omit the optional Coarse tokens bullet when null.
     Put round notes under a separate Review follow-up heading. See mv2sa/.github/PROVENANCE.md.
     Never include secrets, local paths, session IDs, prompts, or raw transcripts. -->

- **Authorship / telemetry:** `<authorship>` (`<telemetry>`) — HEAD `<short-sha>` (base `<branch>`, merge-base `<short-sha>`)
- **Development:**
- **Internal review:**
<!-- Optional when available: - **Coarse tokens:** ... -->

<!-- Optional sections — uncomment if relevant:
## Size exception (only if over 4,000 lines)

Why this change cannot be split safely into smaller PRs, and how reviewers should navigate the diff.

## Breaking changes / compatibility

## Out of scope / known limitations
-->
