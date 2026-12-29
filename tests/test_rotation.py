"""Exercise the deployed workflow scripts without calling any model or GitHub."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


WF = yaml.safe_load(Path(".github/workflows/pr-review.yml").read_text())
ROUTE, ACCESS = WF["jobs"]["gate"]["steps"]
FUTURE = "2099-01-01T00:00:00Z"
HARNESS = r"""
const data = JSON.parse(process.env.CASE);
const calls = [], outputs = {};
const user = {login:"owner"};
const payload = {repository:{id:42,private:false,default_branch:'main'},
  sender:user,action:'opened',pull_request:{number:1}};
const context = {payload,repo:{owner:'owner',repo:'repo'},eventName:'pull_request_target'};
if (data.manual) {
  context.eventName = 'issue_comment';
  Object.assign(payload,{action:'created',issue:{number:1,pull_request:{}},comment:{user,body:'/review'}});
}
const pr = {created_at:'2026-01-01',draft:data.draft,state:'open',head:{sha:'abc'},
  base:{sha:'def',ref:'main'},labels:data.prior?[{name:'reviewer:'+data.prior}]:[],changed_files:1,additions:3,deletions:0};
let count = 0;
const github = {paginate:async fn=>fn(),rest:{
  repos:{getCollaboratorPermissionLevel:async()=>({data:{permission:data.role||'write'}})},
  pulls:{get:async()=>({data:data.stale && count++ ? {...pr,head:{sha:'moved'}} : pr}),
    listReviews:()=>data.other?[{user:{login:'heydeer[bot]'}}]:[],
    listFiles:()=>[{filename:data.path||'main.js'}]},
  issues:{
    listComments:()=>data.skip?[{user:{login:'coderabbitai[bot]'},
      body:'<!-- This is an auto-generated comment: skip review by coderabbit.ai -->\n> ## Draft PR not reviewed'}]:
      data.prior?[{user:{login:'github-actions[bot]'},
      body:`<!-- mv2sa-assignment:42:1:v1:${data.prior} -->`}]:[],
    listEvents:()=>data.history?[{event:'labeled',label:{name:'reviewer:'+data.history}}]:[],
    addLabels:async arg=>calls.push(...arg.labels),
    createComment:async arg=>calls.push(arg.body)
  }
}};
const core = {setOutput:(k,v)=>outputs[k]=v};
(async()=>{
"""


class Rotation(unittest.TestCase):
    def test_return_to_advisory_head_clears_stale_approval(self):
        workflow = yaml.safe_load(Path(".github/workflows/pr-intake.yml").read_text())
        source = workflow["jobs"]["intake"]["steps"][0]["with"]["script"]
        parser = source[source.index("const latestReviewBotMeta ="):source.index("// Read latest non-pending")]
        ready = source[source.index("const reviewBotApproved ="):source.index("const explicitNeedsChangesOnHead =")]
        draft = source.split('else if (action === "synchronize" && pr.draft) {', 1)[1].split("} else if (!pr.draft)",1)[0]
        # Force push B -> A (manual approval) -> B. No status or explicit approval on B.
        script = """
        const assert = require('node:assert/strict');
        const listComments = async()=>[{id:1,user:{login:'github-actions[bot]'},
          body:'<!-- pr-review-advisory {"head":"B","base":"main","verdict":"approved"} -->'}];
        const pr={head:{sha:'B'},base:{ref:'main'}},prNumber=1,latestNonPendingStatus=async()=>null;
        const statusWitnessApproved=false,explicitStillValid=false,action="synchronize",core={notice(){}};
        const headSha='B',baseRef='main',liveLabels=new Set(['review:approved']),currentLabels=new Set(liveLabels);
        const removeLabel=async(s,k)=>s.delete(k),addLabel=async(s,k)=>s.add(k);
        (async()=>{
        """ + parser + """
        const latestBotReview=await latestReviewBotMeta(headSha,baseRef);
        assert.equal(latestBotReview.meta.advisory,true);
        """ + ready + draft + """
        assert.deepEqual([...liveLabels],['review:needed']);
        assert.equal(currentLabels.size,0);
        })();
        """
        result = subprocess.run(["node","-e",script],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)

    def run_route(self, *keys, policy=None, **case):
        settings = dict(enabled=True, start="2025-01-01",
                        coveredUntil={k: FUTURE for k in keys})
        settings.update(policy or {})
        script = HARNESS + ROUTE["with"]["script"] + """
        })().catch(e=>outputs.error=e.message).finally(()=>console.log(JSON.stringify({calls,outputs})));
        """
        env = dict(CASE=json.dumps(case), POLICY=json.dumps(settings), NUMBER="1",
                   OPENAI="true", OPENROUTER="true", AZURE="true", PATH=os.environ["PATH"])
        res = subprocess.run(["node", "-e", script], env=env, capture_output=True,
                             text=True, check=True)
        data = json.loads(res.stdout)
        return data["calls"], data["outputs"]

    def test_one_adapter_at_a_time(self):
        for name, trigger in (("coderabbit", None), ("heydeer", "@heydeer review standard"),
                              ("sourcery", "sourcery-review"), ("codeant", "@codeant-ai: review")):
            calls, out = self.run_route(name)
            self.assertEqual(out, {})
            self.assertEqual(calls[0], "reviewer:copilot")
            self.assertTrue(calls[1].startswith("<!-- mv2sa-assignment:"))
            self.assertEqual(calls[2:], ["reviewer:"+name] + ([trigger] if trigger else []))

    def test_draft_skip_is_not_an_assessment(self):
        calls, out = self.run_route("sourcery", skip=True)
        self.assertEqual(out, {})
        self.assertEqual(calls[-1], "sourcery-review")
        self.assertIn("error", self.run_route("sourcery", skip=True, other=True)[1])

    def test_assignment_survives_weight_changes(self):
        self.assertEqual(self.run_route("azure", "sourcery", prior="sourcery")[0],
                         ["reviewer:copilot"])
        calls, out = self.run_route("azure", "sourcery", prior="sourcery", manual=True)
        self.assertEqual(calls[-1], "sourcery-review")
        self.assertEqual(out, {})
        calls, out = self.run_route("azure", prior="sourcery", manual=True)
        self.assertIn("unavailable", out["error"])
        self.assertNotIn("reviewer:custom", calls)

    def test_fail_closed(self):
        for case in ({"role":"read"}, {"stale":True}, {"history":"custom"}, {"other":True},
                     {"prior":"custom","history":"codeant"}, {"policy":{"enabled":False}}):
            calls, out = self.run_route("azure", **case)
            self.assertIn("error", out)
            self.assertFalse(calls)
        self.assertEqual(self.run_route("azure", draft=True), ([], {}))
        self.assertIn("error", self.run_route("openrouter", path="auth/token.py")[1])
        self.assertIn("error", self.run_route(policy={"coveredUntil":{"azure":"2020-01-01"}})[1])

    def test_model_policy(self):
        _, high = self.run_route("azure","openai","openrouter",path="src/migrations/a.sql")
        self.assertEqual(set(high["models"].split(",")),
                         {"azure/gpt-6.2-sol#xhigh","openai/gpt-6.3-astra#medium"})
        _, low = self.run_route("azure","openrouter",policy={"authorFamily":{"abc":"gpt"}})
        self.assertEqual(low["models"], "openrouter/~z-ai/glm-latest:free,azure/gpt-6.2-sol#xhigh")
        self.assertEqual(self.run_route("azure","openai"),self.run_route("azure","openai"))

    def test_model_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "output"
            env = dict(ROTATE="true", GITHUB_OUTPUT=str(path), HAS_AZURE_KEY="true",
                       HAS_AZURE_RESOURCE="true", HAS_OPENAI_KEY="true", HAS_OPENROUTER_KEY="true")
            env["ROUTED"] = self.run_route("azure","openai","openrouter")[1]["models"]
            subprocess.run(["bash","-e","-c",ACCESS["run"]], env=env, check=True)
            self.assertIn("resolved_models="+env["ROUTED"],path.read_text())
            env["ROUTED"] = "openrouter/z-ai/glm-5.3"
            self.assertNotEqual(subprocess.run(["bash","-e","-c",ACCESS["run"]], env=env).returncode,0)

    def test_free_only_and_isolated_credentials(self):
        script = next(s["run"] for s in WF["jobs"]["review"]["steps"]
                      if s["name"].startswith("Run read-only PR review"))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".review-context").mkdir()
            (root / ".review-context/focus.txt").touch()
            for cmd, body in {
                "curl": "cat catalog",
                "opencode": """test -n "$OPENROUTER_API_KEY"
test -z "${OPENAI_API_KEY+x}${AZURE_API_KEY+x}${OPENCODE_API_KEY+x}"
touch invoked
cat response"""
            }.items():
                (root / cmd).write_text("#!/bin/bash\nset -eu\n"+body+"\n")
                (root / cmd).chmod(0o700)
            meta = dict(head="a"*40, verdict="approved", tradeoff=False, needsEvidence=False)
            text = ("<h3>Code Review Summary</h3>\nReviewed HEAD: `"+meta["head"]+"`\n"
                    "**Verdict:** APPROVED\n**Trade-off check:** NONE\n"
                    "<!-- pr-review-meta "+json.dumps(meta)+" -->")
            (root / "response").write_text(json.dumps({"type":"text","part":{"messageID":"1","text":text}}))
            alias = "~z-ai/glm-latest:free"
            env = dict(PATH=tmp+":/usr/bin:/bin", RUNNER_TEMP=tmp, ROTATE="true",
                       ACTIVE_MODELS="openrouter/"+alias, OPENROUTER_API_KEY="fake-router",
                       AZURE_API_KEY="fake-azure", OPENAI_API_KEY="fake-openai",
                       OPENCODE_API_KEY="fake-code", REVIEW_HEAD_SHA=meta["head"], BASE_REF="main")
            for pricing, ok in [({},False), (dict(prompt="0",completion="1"),False),
                                (dict(prompt="0",completion="0",request="1"),False),
                                (dict(prompt="0",completion="0"),True)]:
                (root / "catalog").write_text(json.dumps({"data":[dict(id=alias,pricing=pricing)]}))
                run = subprocess.run(["bash","-e","-c",script],env=env,cwd=root,capture_output=True)
                self.assertEqual(run.returncode == 0, ok, run.stdout+run.stderr)
                self.assertEqual((root / "invoked").exists(),ok)
