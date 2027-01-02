# Hosted reviewer pilot record

Copy this checklist into the rollout tracker for each [manual pilot](../REVIEW.md#manual-pilot-in-mv2sagithub).
Record unknowns explicitly. Keep credentials and private dashboard data out of public PRs.

## Before dispatch

- Repository, PR, head SHA and base SHA:
- Selected reviewer, effective plan, profile and confirmed spending limit:
- Vendor settings verified at (UTC):
- Effective trigger settings and values (for CodeRabbit, `reviews.auto_review.enabled`,
  `reviews.auto_review.auto_incremental_review` and `reviews.auto_review.labels`):
- For label triggers, exact positive label in the vendor settings and matching GitHub label:
- Native Copilot request and evidence of initial secondary reviewer silence:

## After dispatch

- Actions run URL, trigger actor, event and time (UTC):
- Vendor response to each trigger, including any skip reason and time (UTC):
- Persistent assignments, receipt state and temporary label cleanup, if applicable:
- Submitted review links, reviewed SHAs and submission times (UTC):
- Unselected reviewer activity, CI and SonarQube results:
- Pilot variables cleared at (UTC):

If the vendor configuration was incomplete, record a setup failure. A skipped
check from before the trigger cannot establish throttling. Keep the original
assignment and test the corrected configuration on a fresh PR.
