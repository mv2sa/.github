"""Exercise the deployed workflow scripts without calling any model or GitHub."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import runpy
from unittest.mock import patch

import yaml


WF = yaml.safe_load(Path(".github/workflows/pr-review.yml").read_text())
ROUTE, ACCESS = WF["jobs"]["gate"]["steps"]
FUTURE = "2099-01-01T00:00:00Z"
NOTICE = """<!-- coderabbit-ai-generated:v1 -->

<!-- This is an auto-generated comment: summarize by coderabbit.ai -->
<!-- This is an auto-generated comment: skip review by coderabbit.ai -->

> [!IMPORTANT]
> ## Review skipped
>
> Auto reviews are disabled on this repository.

<!-- end of auto-generated comment: skip review by coderabbit.ai -->"""
HARNESS = r"""
const data = JSON.parse(process.env.CASE);
const calls = [], outputs = {};
const user = {login:"owner"};
const payload = {repository:{id:42,private:false,default_branch:'main'},
  sender:user,action:'opened',pull_request:{number:Number(process.env.NUMBER)}};
const context = {payload,repo:data.repo||{owner:'owner',repo:'repo'},eventName:'pull_request_target'};
if (data.manual) {
  context.eventName = 'issue_comment';
  Object.assign(payload,{action:'created',issue:{number:1,pull_request:{}},comment:{user,body:data.command||'/review'}});
}
const pr = {created_at:'2026-01-01',draft:data.draft,state:'open',head:{sha:'abc'},
  base:{sha:'def',ref:'main'},labels:data.prior?[{name:'reviewer:'+data.prior}]:[],changed_files:1,additions:3,deletions:0};
let count = 0, reads = 0, reviewReads = 0;
const github = {paginate:async fn=>fn(),rest:{
  repos:{getCollaboratorPermissionLevel:async()=>({data:{permission:data.role||'write'}})},
  pulls:{get:async()=>{
    ++count;
    if (count === data.editAt) {
      pr.labels = pr.labels.filter(l=>l.name!==data.remove);
      if (data.insert) pr.labels.push({name:data.insert});
    }
    return {data:count >= (data.changeAt||2) && data.stale ?
    {...pr,head:{sha:'moved'}} : data.retarget && count>1 ? {...pr,base:{ref:'other',sha:'def'}} : structuredClone(pr)};
  },
    listReviews:()=>++reviewReads > 1 && data.nextReviews ? data.nextReviews : data.reviews || (data.unknown?[{user:{login:'unknown[bot]',type:'Bot'}}]:
      data.other?[{user:{login:'heydeer[bot]'}}]:[]),
    listFiles:()=>[{filename:data.path||'main.js'}]},
  issues:{
    listComments:()=>++reads > 1 && data.nextComments ? data.nextComments : data.comments|| (data.prior?[{user:{login:'github-actions[bot]'},
      body:`<!-- mv2sa-assignment:42:1:v1:${data.prior} -->`}]:[]),
    listEvents:()=>data.history?[{event:'labeled',label:{name:'reviewer:'+data.history}}]:[],
    addLabels:async arg=>{
      calls.push(...arg.labels);
      for (const name of arg.labels)
        if (!pr.labels.some(l=>l.name===name)) pr.labels.push({name});
    },
    createComment:async arg=>({data:{id:calls.push(arg.body)}}),
    updateComment:async arg=>{calls[arg.comment_id-1]=arg.body}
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
        # Force push B -> A (manual approval) -> B. A failure is not an approval witness.
        script = """
        const assert = require('node:assert/strict');
        const listComments = async()=>[{id:1,user:{login:'github-actions[bot]'},
          body:'<!-- pr-review-advisory {"head":"B","base":"main","verdict":"approved"} -->'}];
        const pr={head:{sha:'B'},base:{ref:'main'}},prNumber=1;
        const readGateStatuses=async()=>({latest:{description:'#1@main | Blocked by: review:needed'}});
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
        env = dict(CASE=json.dumps(case), POLICY=json.dumps(settings), NUMBER=str(case.get("number",1)),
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
            self.assertIn("Dispatch recorded.",calls[2])
            self.assertEqual(calls[3:], ["reviewer:"+name] + ([trigger] if trigger else []))

    def test_revision_dispatch_receipt(self):
        calls, _ = self.run_route("heydeer", comments=[{"user":None}])
        comments = [dict(user=dict(login="github-actions[bot]"),body=c) for c in calls[1:3]]
        again, out = self.run_route("heydeer", comments=comments,manual=True,prior="heydeer")
        self.assertEqual(again,["reviewer:copilot"])
        self.assertFalse(out)
        comments[-1]["body"] = comments[-1]["body"].replace("Dispatch recorded.","Dispatch pending.")
        self.assertIn("unconfirmed",self.run_route("heydeer",comments=comments,manual=True)[1]["error"])
        calls, out = self.run_route("heydeer", stale=True,changeAt=3)
        self.assertIn("changed",out["error"])
        self.assertNotIn("@heydeer review standard",calls)

    def test_assignment_changes_stop_dispatch(self):
        for provider in ("sourcery","heydeer","codeant","azure","coderabbit"):
            name = "reviewer:" + ("custom" if provider == "azure" else provider)
            for edit in (dict(editAt=3,insert="reviewer:other"),
                         dict(editAt=4,remove="reviewer:copilot"),
                         dict(editAt=4,insert="reviewer:other"),
                         dict(editAt=4,insert=name) if provider=="coderabbit" else dict(editAt=4,remove=name)):
                with self.subTest(provider=provider,edit=edit):
                    calls,out = self.run_route(provider,**edit)
                    self.assertEqual(list(out),["error"])
                    self.assertIn("Dispatch pending",calls[2])
                    self.assertEqual(calls[3:],[] if edit["editAt"]==3 or provider=="coderabbit" else [name])
        calls,out = self.run_route("coderabbit",manual=True,prior="coderabbit",editAt=4,remove="reviewer:coderabbit")
        self.assertEqual(list(out),["error"])
        self.assertIn("Dispatch pending",calls[-1])

    def test_retry_needs_maintainer_and_receipt(self):
        calls, _ = self.run_route("heydeer")
        comments = [dict(user=dict(login="github-actions[bot]"),body=c) for c in calls[1:3]]
        for role, history in (("write", []), ("write", comments), ("maintain", [])):
            calls, out = self.run_route("heydeer",manual=True,command="/review retry",role=role,comments=history)
            self.assertIn("error",out)
            self.assertFalse(calls)
        calls, out = self.run_route("heydeer",manual=True,command="/review retry",role="maintain",comments=comments)
        self.assertFalse(out)
        self.assertEqual(calls.count("@heydeer review standard"),1)

    def test_pin_before_invalidation(self):
        pin = WF["jobs"]["review"]["steps"][0]["with"]["script"]
        check = pin[pin.index("if (process.env.ROTATE"):pin.index("if (pr.state")]
        env = dict(PATH=os.environ["PATH"], ROTATE="true", ROUTED_HEAD="abc", ROUTED_BASE_REF="main",
                   ROUTED_BASE_SHA="def", GITHUB_RUN_ATTEMPT="1")
        for key in (None,"ROUTED_HEAD","ROUTED_BASE_REF","ROUTED_BASE_SHA","GITHUB_RUN_ATTEMPT"):
            script = "const pr={head:{sha:'abc'},base:{ref:'main',sha:'def'}};\n"+check
            res = subprocess.run(["node","-e",script],env={**env,**({key:"2"} if key else {})},capture_output=True)
            self.assertEqual(res.returncode==0,key is None,res.stderr)

    def test_evidence_base_and_advisory(self):
        collect = runpy.run_path("scripts/review-evidence.py")["collect"]
        pr = dict(head=dict(sha="H"),base=dict(sha="B",ref="main"),labels=[])
        for base, sha, current in [("main","B",True),("main","A",False),("dev","B",False),("main",None,None)]:
            meta = dict(head="H",base=base,baseSha=sha,verdict="approved")
            comment = dict(id=1,created_at="now",user=dict(login="github-actions[bot]"),
                           body="<h3>Code Review Summary</h3>\n<!-- pr-review-advisory "+json.dumps(meta)+" -->")
            with patch("subprocess.check_output",side_effect=[json.dumps(pr),"[]",json.dumps([[comment]])]):
                row = collect("mv2sa/example",1)["evidence"][0]
            self.assertTrue(row["advisory"])
            self.assertIs(row["current"],current)

    def test_intake_survives_label_failure(self):
        post = WF["jobs"]["review"]["steps"][-1]["with"]["script"]
        tail = post[post.index("await github.rest.issues.createComment({ owner, repo, issue_number: prNumber, body });"):]
        script = """
        const called=[], owner='o',repo='r',prNumber=1,body='review',enableReviewGate=true,
          intakeWorkflow='intake.yml',defaultBranch='main',provenance={succeeded:{provider:'azure'}};
        const github={rest:{issues:{createComment:async()=>called.push('post'),
          addLabels:async()=>{throw Error('label');}},actions:{createWorkflowDispatch:async()=>called.push('dispatch')}}};
        const core={warning:()=>called.push('warning')};
        (async()=>{
        """ + tail + """
        require('node:assert/strict').deepEqual(called,['post','warning','dispatch']);
        })();
        """
        subprocess.run(["node","-e",script],env={"PATH":os.environ["PATH"],"ROTATE":"true"},check=True)

    def test_context_isolation_only_for_rotation(self):
        state = next(s["run"] for s in WF["jobs"]["review"]["steps"] if s.get("id")=="state")
        snippet = state[state.index("if review_round == 1"):state.index("latest_prior = prior_reviews")]
        with tempfile.TemporaryDirectory() as tmp:
            ctx = Path(tmp)
            (ctx / "pr.json").write_text('{"title":"test","reviews":["peer"]}')
            comments = [dict(user=dict(type="User",login="owner"),author_association="OWNER",body="clarification"),
                        dict(user=dict(type="Bot",login="bot"),author_association="OWNER",body="peer")]
            for rotate in ("false","true"):
                scope = dict(ctx=ctx,os=os,json=json,issue_comments=comments,review_round=1)
                with patch.dict(os.environ,ROTATE=rotate):
                    exec(snippet,scope)
                self.assertEqual(scope["issue_comments"],comments if rotate=="false" else comments[:1])

    def test_draft_skip_is_not_an_assessment(self):
        draft = NOTICE.replace("Review skipped","Draft PR not reviewed").replace(
            "Auto reviews are disabled on this repository.","Draft PRs are not automatically reviewed by default.")
        comments = [dict(user=dict(login="coderabbitai[bot]",type="Bot"),body=draft)]
        calls, out = self.run_route("sourcery", comments=comments)
        self.assertEqual(out, {})
        self.assert_sourcery_dispatch(calls)
        self.assert_blocked(comments,other=True)

    def assert_sourcery_dispatch(self,calls):
        revision = hashlib.sha256(b'["abc","def","main"]').hexdigest()
        self.assertEqual(calls,[
            "reviewer:copilot",
            "<!-- mv2sa-assignment:42:1:v1:sourcery -->\nAssigned Copilot + sourcery (low). Assignment alone does not confirm coverage.",
            f"<!-- mv2sa-dispatch:42:1:v1:sourcery:{revision} -->\nDispatch recorded. Check sourcery results separately for abc.",
            "reviewer:sourcery","sourcery-review"
        ])

    def assert_blocked(self, comments, **kwargs):
        calls, out = self.run_route("sourcery",comments=comments,**kwargs)
        self.assertEqual(calls,[])
        self.assertEqual(list(out),["error"])

    def test_positive_label_skip_requires_complete_matching_notice(self):
        icons = "https://storage.googleapis.com/coderabbit_public_assets/review-comment-icons-v1"
        body = NOTICE.replace("> Auto reviews are disabled on this repository.", f"""> Auto reviews are limited based on label configuration.
> <details>
> <summary><strong>:label: Required labels (at least one): 1</strong></summary>
> <dl>
> <dd>
> <br>
> * reviewer:coderabbit
> </dd>
> </dl>
> </details>
> Please check the settings in the CodeRabbit UI or the `.coderabbit.yaml` file in this repository. To trigger a single review, invoke the `@coderabbitai review` command.
> <details>
> <summary><strong><picture><source media="(prefers-color-scheme: dark)" srcset="{icons}/cog-dark.svg"><img src="{icons}/cog.svg" width="16" height="16" align="absmiddle" alt=""></picture> Run configuration</strong></summary>
> <dl>
> <dd>
> <br>
> - **Source mode**: Auto
> - **Repository**: Unavailable
> - **Branch**: Unavailable
> - **File**: No configuration file from this repository applied
> - **Commit**: Unavailable
> - **Layers**: Organization UI
> - **Review profile**: ASSERTIVE
> - **Plan**: Advanced
> - **Run ID**: `00000000-0000-0000-0000-000000000001`
> </dd>
> </dl>
> </details>
> You can disable this status message by setting the `reviews.output.walkthrough.review_status` to `false` in the CodeRabbit configuration file.
> Use the checkbox below for a quick retry:
> - [ ] <!-- {{"checkboxId":"00000000-0000-0000-0000-000000000002"}} --> Trigger review""")
        rabbit = dict(user=dict(login="coderabbitai[bot]",type="Bot"),body=body)
        calls,out = self.run_route("coderabbit",comments=[rabbit])
        self.assertEqual(out,{})
        self.assertEqual(calls[3:],["reviewer:coderabbit"])
        self.assert_sourcery_dispatch(self.run_route("sourcery",comments=[rabbit])[0])
        for invalid in (body.replace("reviewer:coderabbit","other"),
                        body.replace("one): 1","one): 2"),
                        body.replace("> * reviewer:","> Finding\n> * reviewer:"),
                        body[:body.index("> <details>",body.index("> Please check"))]+body[body.index("<!-- end"):],
                        body+"\nFinding"):
            self.assert_blocked([dict(rabbit,body=invalid)])
        self.assert_blocked([rabbit],reviews=[rabbit])

    def test_disabled_review_and_quality_gate_notices(self):
        rabbit = dict(user=dict(login="coderabbitai[bot]",type="Bot"), body=NOTICE)
        for mixed in (NOTICE+"\nReview findings", "Review findings\n"+NOTICE, NOTICE+NOTICE,
                      NOTICE.replace("\n<!-- end","\n> Unexpected finding\n<!-- end"),
                      NOTICE.replace("repository.","repository. Unexpected finding"),
                      NOTICE.split("<!-- end")[0], NOTICE.replace("\n<!-- end","\n## Findings\n<!-- end")):
            self.assert_blocked([dict(rabbit,body=mixed)])
        dashboard = "https://sonarcloud.io/dashboard?id=owner_repo&pullRequest=1"
        badge = "https://sonarsource.github.io/sonarcloud-github-static-resources/v2/checks/QualityGateBadge/qg-passed-20px.png"
        metric = ("![](https://sonarsource.github.io/sonarcloud-github-static-resources/v2/common/passed-16px.png '') "
                  "[0 New issues](https://sonarcloud.io/project/issues?id=owner_repo&pullRequest=1&issueStatuses=OPEN,CONFIRMED&sinceLeakPeriod=true)")
        sonar = dict(user=dict(login="sonarqubecloud[bot]",type="Bot"),
                     body=f"## [![Quality Gate Passed]({badge} 'Quality Gate Passed')]({dashboard}) **Quality Gate passed**\n"
                          f"Issues\n{metric}\nMeasures\n[See analysis details on SonarQube Cloud]({dashboard})")
        for empty in ("", "Issues\nMeasures\n<!-- sqra-placement-anchor -->\n"):
            self.assert_blocked([dict(sonar,body=sonar["body"].replace(f"Issues\n{metric}\nMeasures\n",empty))])
        edited = dict(sonar,body=sonar["body"].replace("passed**","passed** Findings"))
        for mixed in (sonar["body"]+"\nFindings",sonar["body"].replace("Measures","Measures\nFindings"),edited["body"]):
            self.assert_blocked([dict(sonar,body=mixed)])
        comments = [rabbit,sonar]
        calls, out = self.run_route("sourcery",comments=comments)
        self.assertEqual(out,{})
        self.assert_sourcery_dispatch(calls)
        changed = dict(rabbit,body=NOTICE.replace("\n<!-- end","\n> - **Plan**: Advanced Findings\n<!-- end"))
        for delta in (dict(nextComments=[rabbit,edited]),dict(nextComments=[changed,sonar]),dict(nextReviews=[rabbit])):
            for provider in ("sourcery","coderabbit","azure"):
                calls,out = self.run_route(provider,comments=comments,**delta)
                self.assertEqual(list(out),["error"])
                self.assertIn("Dispatch pending",calls[2])
                self.assertEqual(calls[3:],{"sourcery":["reviewer:sourcery"],"coderabbit":[],"azure":["reviewer:custom"]}[provider])
        calls, out = self.run_route("coderabbit", comments=comments)
        self.assertEqual(out,{})
        self.assertEqual(calls[3:],["reviewer:coderabbit"])
        calls,out = self.run_route("coderabbit",prior="coderabbit",manual=True)
        self.assertEqual(out,{})
        self.assertEqual(calls[2:],["@coderabbitai review"])
        for bot in comments:
            for extra in (dict(reviews=[bot]),dict(comments=[*comments,dict(bot,body="Review findings")])):
                args = {"comments":comments,**extra}
                calls, out = self.run_route("sourcery",**args)
                self.assertIn("error",out)
                self.assertFalse(calls)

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
        for case in ({"role":"read"}, {"stale":True}, {"retarget":True}, {"unknown":True}, {"history":"custom"}, {"other":True},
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
            env["ROUTED"] = "azure/example#high,openai/example#low"
            subprocess.run(["bash","-e","-c",ACCESS["run"]], env=env, check=True)
            self.assertIn("resolved_models="+env["ROUTED"],path.read_text())
            env["ROUTED"] = "azure/example#bogus"
            self.assertNotEqual(subprocess.run(["bash","-e","-c",ACCESS["run"]], env=env, capture_output=True).returncode,0)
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
