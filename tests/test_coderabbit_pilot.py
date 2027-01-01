"""Replay the protected Toolkit pilot without GitHub or model calls."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import unittest

import yaml


WORKFLOW = yaml.safe_load(Path(".github/workflows/review-pilot.yml").read_text())
JOB = WORKFLOW["jobs"]["toolkit-coderabbit"]
STEP = next(step for step in JOB["steps"] if step.get("id") == "qualify")
HEAD, BASE = "a" * 40, "b" * 40
SEED = "1494876355:76:v1"
REVISION = hashlib.sha256(json.dumps([HEAD, BASE, "main"], separators=(",", ":")).encode()).hexdigest()
ASSIGNMENT = (
    f"<!-- mv2sa-assignment:{SEED}:coderabbit -->\n"
    f"Initial revision: {REVISION}\nQualification only: mv2sa/.github#70."
)
RECEIPT = f"<!-- mv2sa-dispatch:{SEED}:coderabbit:{REVISION} -->"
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

HARNESS = r"""
const input = JSON.parse(process.env.CASE), calls = [];
const repository = {id:1494876355,owner:{id:2573094},private:false,visibility:'public',default_branch:'main'};
const pr = {state:'open',draft:process.env.PHASE==='reserve',user:{id:2573094},changed_files:1,
  head:{repo:repository,ref:'qualify/70-coderabbit',sha:process.env.EXPECTED_HEAD},
  base:{repo:repository,ref:'main',sha:process.env.EXPECTED_BASE},labels:[]};
const author = {login:'spell-decomposer[bot]',type:'Bot'};
const context = {runId:11};
const copilot = {user:{login:'copilot-pull-request-reviewer[bot]',type:'Bot'},state:'COMMENTED',
  commit_id:input.copilotHead||pr.head.sha,body:input.copilotBody||'Reviewed the documentation change.'};
let reads = 0;
const github = {paginate:async fn=>fn(),rest:{
  repos:{get:async()=>({data:{...repository,...input.repository}}),
    compareCommitsWithBasehead:async({basehead,per_page})=>{
      require('node:assert/strict').equal(basehead, `${pr.base.sha}...${pr.head.sha}`);
      require('node:assert/strict').equal(per_page, 1);
      return {data:{base_commit:{sha:pr.base.sha},
        files:[{filename:input.path||'README.md',status:'modified',changes:2}]}};
    }},
  pulls:{get:async()=>({data:{
    ...structuredClone(pr),...input.pr,...(++reads===input.changeAt?{head:{...pr.head,sha:'c'.repeat(40)}}:{}),
  }}),listReviews:async()=>process.env.PHASE==='reserve'||input.noCopilot?[]:[copilot]},
  issues:{listEvents:async()=>input.events||[],
    listComments:async()=> [
      ...(input.notes||[]).map(body=>({user:input.untrusted?{login:'someone'}:author,body})),
      ...(input.vendorComment?[{user:{login:'coderabbitai[bot]',type:'Bot'},body:input.vendorComment}]:[]),
    ],
    createComment:async({body})=>({data:{id:calls.push(body)}}),
    addLabels:async({labels})=>{
      calls.push(...labels);
      pr.labels=labels.map(name=>({name}));
    },
    updateComment:async({body})=>calls.push(body),
  },
}};
const fetch = async url => ({ok:url.includes('filter=all'),json:async()=>{
  const check_runs = [{name:'CodeRabbit',conclusion:input.rabbitStatus||'skipped'}];
  return {total_count:check_runs.length,check_runs};
}});
(async()=>{
"""


class CodeRabbitPilot(unittest.TestCase):
    def run_pilot(self, phase, *, sender="spell-decomposer", **case):
        script = HARNESS + STEP["with"]["script"] + """
        })().then(()=>({calls})).catch(e=>({calls,error:e.message}))
          .then(result=>console.log(JSON.stringify(result)));
        """
        env = dict(PATH=os.environ["PATH"], CASE=json.dumps(case), PHASE=phase, APP_SLUG=sender,
                   EXPECTED_HEAD=HEAD, EXPECTED_BASE=BASE, PR_NUMBER="76")
        run = subprocess.run(["node", "-e", script], env=env, capture_output=True, text=True, check=True)
        return json.loads(run.stdout)

    def test_protected_caller_and_existing_assignment_lock(self):
        self.assertEqual(JOB["environment"], "central-review")
        self.assertEqual(JOB["concurrency"]["group"], "review-assignment-mv2sa/agent-toolkit")
        for required in ("refs/heads/main", "github.actor_id", "github.run_attempt", "TOOLKIT_CODERABBIT_CANARY_PR"):
            self.assertIn(required, JOB["if"])
        self.assertNotIn("secrets.OPENAI", json.dumps(JOB))
        self.assertEqual(WORKFLOW["jobs"]["pilot"]["permissions"]["pull-requests"], "write")
        token = next(step["with"] for step in JOB["steps"] if step.get("id") == "app_token")
        self.assertEqual(token["repositories"], "agent-toolkit")
        self.assertEqual(token["permission-pull-requests"], "write")

    def test_reservation_is_inert_and_dispatch_sends_only_one_positive_label(self):
        self.assertEqual(self.run_pilot("reserve", vendorComment=LABEL_SKIP), {"calls": [ASSIGNMENT]})
        prior_skip = LABEL_SKIP.replace(
            "> Use the checkbox", f"{SKIP_HINT}\n> Use the checkbox"
        ) + "\n\n" + AUTOFIX_FOOTER
        result = self.run_pilot("dispatch", notes=[ASSIGNMENT], vendorComment=prior_skip)
        self.assertNotIn("error", result)
        pending, label, recorded = result["calls"]
        self.assertTrue(pending.startswith(RECEIPT))
        self.assertEqual(label, "reviewer:coderabbit")
        self.assertTrue(recorded.startswith(RECEIPT))
        self.assertIn("Dispatch recorded.", recorded)

    def test_a_skip_notice_cannot_hide_review_findings(self):
        for comment in (
            LABEL_SKIP.replace(SKIP_END, "> Review finding: a regression was found.\n" + SKIP_END),
            LABEL_SKIP + "\n\nReview finding: a regression was found.",
            LABEL_SKIP + "\n\n" + AUTOFIX_FOOTER + "\n\nReview finding: a regression was found.",
            READY_LABEL_SKIP.replace(SKIP_END, "Review finding: a regression was found.\n" + SKIP_END),
            READY_LABEL_SKIP + "\n\nReview finding: a regression was found.",
        ):
            with self.subTest(comment=comment[-120:]):
                result = self.run_pilot("dispatch", notes=[ASSIGNMENT], vendorComment=comment)
                self.assertIn("Another secondary assignment or review", result.get("error", ""))
                self.assertEqual(result["calls"], [])

    def test_dispatch_accepts_a_complete_ready_state_label_skip(self):
        result = self.run_pilot("dispatch", notes=[ASSIGNMENT], vendorComment=READY_LABEL_SKIP)
        self.assertNotIn("error", result)
        self.assertEqual(result["calls"][1], "reviewer:coderabbit")

    def test_dispatch_rejects_stale_or_competing_work_before_touching_the_pr(self):
        for case in (
            {"sender": "other-app"}, {"notes": []}, {"notes": [ASSIGNMENT, RECEIPT]},
            {"noCopilot": True}, {"copilotHead": BASE}, {"copilotBody": "Copilot was unable to review this pull request"},
            {"untrusted": True}, {"rabbitStatus": "success"}, {"vendorComment": "Review findings"},
            {"rabbitStatus": "in_progress"}, {"path": ".github/workflows/ci.yml"},
            {"repository": {"visibility": "private"}}, {"pr": {"draft": True}},
            {"events": [{"label": {"name": "reviewer:sourcery"}}]},
            {"events": [{"label": {"name": "sourcery-review"}}]}, {"changeAt": 2},
        ):
            with self.subTest(case=case):
                result = self.run_pilot("dispatch", **{"notes": [ASSIGNMENT], **case})
                self.assertIn("error", result)
                self.assertEqual(result["calls"], [])

        result = self.run_pilot("dispatch", notes=[ASSIGNMENT], changeAt=3)
        self.assertIn("error", result)
        self.assertEqual(len(result["calls"]), 1)
        self.assertTrue(result["calls"][0].startswith(RECEIPT))
