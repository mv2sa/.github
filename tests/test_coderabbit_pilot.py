"""Keep the old CodeRabbit notices and verify the surviving pilot entry point."""

from pathlib import Path
import unittest

import yaml


SKIP_END = "<!-- end of auto-generated comment: skip review by coderabbit.ai -->"
SKIP_HINT = (
    "> You can disable this status message by setting the `reviews.output.walkthrough.review_status` "
    "to `false` in the CodeRabbit configuration file."
)
ICONS = "https://storage.googleapis.com/coderabbit_public_assets/review-comment-icons-v1"
SKIP_PREAMBLE = """<!-- coderabbit-ai-generated:v1 -->

<!-- This is an auto-generated comment: summarize by coderabbit.ai -->
<!-- This is an auto-generated comment: skip review by coderabbit.ai -->"""
LABEL_FILTER = """## Review skipped

Auto reviews are limited based on label configuration.
<details>
<summary><strong>:label: Required labels (at least one): 1</strong></summary>
<dl>
<dd>
<br>
* reviewer:coderabbit
</dd>
</dl>
</details>"""
UI_HELP = "Please check the settings in the CodeRabbit UI or the `.coderabbit.yaml` file in this repository."
CHECKBOX = '- [ ] <!-- {"checkboxId":"12345678-1234-abcd-1234-abcdefabcdef"} --> Trigger review'
RUN_CONFIG = f"""<details>
<summary><strong><picture><source media="(prefers-color-scheme: dark)" srcset="{ICONS}/cog-dark.svg"><img src="{ICONS}/cog.svg" width="16" height="16" align="absmiddle" alt=""></picture> Run configuration</strong></summary>
<dl>
<dd>
<br>
- **Source mode**: Auto
- **Repository**: Unavailable
- **Branch**: Unavailable
- **File**: No configuration file from this repository applied
- **Commit**: Unavailable
- **Layers**: Organization UI
- **Review profile**: ASSERTIVE
- **Plan**: Advanced
- **Run ID**: `12345678-1234-abcd-1234-abcdefabcdef`
</dd>
</dl>
</details>"""
QUOTED_SKIP_CONTENT = "\n".join((
    "[!IMPORTANT]", LABEL_FILTER,
    UI_HELP + " To trigger a single review, invoke the `@coderabbitai review` command.",
    RUN_CONFIG, "Use the checkbox below for a quick retry:", CHECKBOX,
))
LABEL_SKIP = "\n\n".join((
    SKIP_PREAMBLE, "\n".join(f"> {line}" if line else ">" for line in QUOTED_SKIP_CONTENT.splitlines()), SKIP_END,
))
READY_LABEL_SKIP = "\n\n".join((SKIP_PREAMBLE, LABEL_FILTER, UI_HELP, CHECKBOX, RUN_CONFIG, SKIP_END))

AUTOFIX_FOOTER = """<!-- autopilot:start -->
- [ ] <!-- {"checkboxId":"12345678-1234-abcd-1234-abcdefabcdef"} --> <strong title="Keep fixing CodeRabbit findings and required CI, and resolving merge conflicts">Autofix</strong> · Keep fixing CodeRabbit findings and required CI, and resolving merge conflicts
<!-- autopilot:end -->"""

class CodeRabbitPilot(unittest.TestCase):
    def test_completed_toolkit_job_cannot_mint_a_token_or_accept_a_dispatch(self):
        workflow = yaml.safe_load(Path(".github/workflows/review-pilot.yml").read_text())
        self.assertEqual(workflow[True], {"issue_comment": {"types": ["created"]}})
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(set(workflow["jobs"]), {"pilot"})
        pilot = workflow["jobs"]["pilot"]
        self.assertEqual(pilot["uses"], "./.github/workflows/pr-review.yml")
        self.assertTrue(pilot["with"]["rotate"])
        self.assertFalse(pilot["with"]["enable-review-gate"])
        self.assertNotIn("secrets", pilot)
        for guard in ("github.event.comment.user.id == github.event.repository.owner.id",
                      "vars.REVIEW_PILOT_PR == format", "vars.CENTRAL_REVIEW_ROTATION_POLICY == ''",
                      "vars.CENTRAL_REVIEW_ENABLED == 'false'"):
            self.assertIn(guard, pilot["if"])
