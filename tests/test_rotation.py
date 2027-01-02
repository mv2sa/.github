"""Exercise the deployed workflow scripts without calling any model or GitHub."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import runpy
from unittest.mock import patch

import yaml

from test_coderabbit_pilot import AUTOFIX_FOOTER, LABEL_SKIP, READY_LABEL_SKIP, SKIP_END, SKIP_HINT


WF = yaml.safe_load(Path(".github/workflows/pr-review.yml").read_text())
DISPATCH_HELPER = Path("scripts/review-dispatch.cjs").resolve()
GATE_STEPS = {s["id"]: s for s in WF["jobs"]["gate"]["steps"] if "id" in s}
ROUTE, FALLBACK, ACCESS = GATE_STEPS["route"], GATE_STEPS["copilot_fallback"], GATE_STEPS["access"]
FUTURE = "2099-01-01T00:00:00Z"
NOTICE = """<!-- coderabbit-ai-generated:v1 -->

<!-- This is an auto-generated comment: summarize by coderabbit.ai -->
<!-- This is an auto-generated comment: skip review by coderabbit.ai -->

> [!IMPORTANT]
> ## Review skipped
>
> Auto reviews are disabled on this repository.

<!-- end of auto-generated comment: skip review by coderabbit.ai -->"""


def receipt_bodies(calls):
    return [
        body for body in calls
        if isinstance(body, str)
        and body.startswith(("<!-- mv2sa-assignment:", "<!-- mv2sa-dispatch:"))
    ]


HARNESS = r"""
const data = JSON.parse(process.env.CASE);
const calls = [], outputs = {};
const user = {login:"owner",type:"User"};
const repo = data.repo || {owner:'owner',repo:'repo'};
const fullName = repo.owner + '/' + (process.env.TARGET_REPO || repo.repo);
const number = Number(process.env.NUMBER);
const payload = {repository:{id:42,private:false,visibility:'public',default_branch:'main',full_name:fullName},
  sender:user,action:data.action || 'opened',pull_request:{number,draft:false,
    head:{sha:data.eventHead || 'abc'},base:{sha:'def',ref:'main'}}};
const context = {payload,repo,eventName:'pull_request_target',runId:19};
if (data.manual) {
  context.eventName = 'issue_comment';
  Object.assign(payload,{action:'created',issue:{number,pull_request:{}},comment:{user,id:data.commandId||50,body:data.command||'/review abc def'}});
}
const pr = {created_at:'2026-01-01',draft:Boolean(data.draft),state:data.state || 'open',
  head:{sha:data.head || 'abc',repo:{full_name:data.fork ? 'fork/repo' : fullName}},
  user:{login:data.author || 'owner',type:data.authorType || 'User'},
  base:{sha:'def',ref:'main',repo:{id:42,private:false}},labels:data.prior?[{name:'reviewer:'+data.prior}]:[],changed_files:1,additions:3,deletions:0};
if (data.holdTrigger) pr.labels.push({name:'sourcery-review'});
if (data.worker) pr.labels.push({name:'reviewer:copilot'}, {name:'reviewer:custom'});
if (data.highRisk) pr.labels.push({name:'risk:high'});
let count = 0, reads = 0, reviewReads = 0, repoReads = 0, requestReads = 0;
const github = {paginate:async fn=>typeof fn === 'function' ? fn() : data.rules ?? [{
  type:'copilot_code_review',parameters:{review_on_push:false,review_draft_pull_requests:false},
}],rest:{
  repos:{get:async()=>({data:(++repoReads > 1 && data.becomesPrivate) || data.private ? {...payload.repository,private:true} : payload.repository}),
    getContent:async()=>({data:[{path:'.github/workflows',type:'dir',sha:data.workflowTree||'1'.repeat(40)}]}),
    getBranch:async()=>({data:{protected:true,commit:{sha:'def'},protection:{
      required_status_checks:{contexts:data.classicChecks||[]},
    }}}),
    compareCommitsWithBasehead:async({basehead,per_page})=>{
      if (basehead !== `def...${pr.head.sha}` || per_page !== 1) throw Error('unbound comparison');
      return {data:{base_commit:{sha:'def'},files:data.incomplete ? [] :
        [{filename:data.path||'main.js',previous_filename:data.renamedFrom,additions:3,deletions:0}]}};
    },
    getCollaboratorPermissionLevel:async({username})=>({data:{permission:data.roles?.[username] || data.role || 'write'}})},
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
       data.other?[{user:{login:'heydeer[bot]'}}]:[])},
   issues:{
     getComment:async()=>{
       if (++requestReads > 1 && data.withdrawn) throw Error('request unavailable');
       return {data:{user,issue_url:`https://api.github.com/repos/${fullName}/issues/${data.wrongPr ? 2 : number}`,
         body:data.command||`/review ${pr.head.sha} ${pr.base.sha}`,created_at:'today',updated_at:data.edited?'later':'today'}};
     },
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
const core = {setOutput:(k,v)=>outputs[k]=v,notice:()=>{}};
(async()=>{
"""


class Rotation(unittest.TestCase):
    def test_return_to_advisory_head_clears_stale_approval(self):
        workflow = yaml.safe_load(Path(".github/workflows/pr-intake.yml").read_text())
        source = workflow["jobs"]["intake"]["steps"][0]["with"]["script"]
        parser = source[source.index("const latestReviewBotMeta ="):source.index("// Read latest non-pending")]
        ready = source[source.index("const reviewBotApproved ="):source.index("const explicitNeedsChangesOnHead =")]
        draft = source.split('if (action === "synchronize" && pr.draft) {', 1)[1].split("} else if (!pr.draft)",1)[0]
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
                        coveredUntil={k: FUTURE for k in keys},
                        qualified={k: "github-actions[bot]" for k in keys},
                        reviewMode="advisory", workflowTreeSha="1" * 40, requiredChecks=[])
        settings.update(policy or {})
        script = HARNESS + ROUTE["with"]["script"] + """
        })().catch(e=>outputs.error=e.message).finally(()=>console.log(JSON.stringify({calls,outputs})));
        """
        env = dict(CASE=json.dumps(case), POLICY=json.dumps(settings), NUMBER=str(case.get("number",1)),
                   OPENAI="true", OPENROUTER="true", AZURE="true", PATH=os.environ["PATH"],
                   ENABLE_REVIEW_GATE="true" if case.get("required") else "false",
                   GITHUB_RUN_ATTEMPT=str(case.get("attempt", 1)))
        if case.get("central"):
            target = case.get("targetRepo", "")
            env.update(
                CENTRAL_TRIGGER="rotation", CENTRAL_COMMENT_ID=str(case.get("commandId", 0)),
                TARGET_REPO=target, APP_SLUG=case.get("appSlug", ""),
                ROTATION_POLICIES=json.dumps({target or "repo": settings}),
                ROTATION_PROTECTED="true",
                EXPECTED_HEAD=case.get("expectedHead", "abc"), EXPECTED_BASE_SHA="def", EXPECTED_BASE_REF="main",
                SENSITIVE_PATH_REGEX=r"^(\.github/workflows/|CONTRIBUTING\.md$)",
            )
        res = subprocess.run(["node", "-e", script], env=env, capture_output=True,
                             text=True, check=True)
        data = json.loads(res.stdout)
        return data["calls"], data["outputs"]

    def test_one_adapter_at_a_time(self):
        for name, trigger in (("coderabbit", None), ("heydeer", "@heydeer review standard"),
                              ("sourcery", "sourcery-review")):
            calls, out = self.run_route(name)
            self.assertEqual(out, {})
            self.assertEqual(calls[0], "reviewer:copilot")
            self.assertTrue(calls[1].startswith("<!-- mv2sa-assignment:"))
            self.assertIn("Dispatch pending", calls[2])
            self.assertIn("Dispatch recorded.", calls[-1])
            self.assertEqual(calls[3:-1], ["reviewer:"+name] + ([trigger] if trigger else []))
        calls, out = self.run_route("codeant")
        self.assertEqual(calls, [])
        self.assertIn("unavailable", out["error"])

    def test_retired_codeant_is_not_provisioned_or_dispatched_by_the_pilot(self):
        catalog = json.loads(Path("labels.json").read_text())
        self.assertTrue({"reviewer:codeant", "no-ants-allowed"}.isdisjoint(
            entry["name"] for entry in catalog["labels"]
        ))
        pilot = yaml.safe_load(Path(".github/workflows/review-pilot.yml").read_text())
        self.assertEqual(pilot["jobs"]["pilot"]["uses"], "./.github/workflows/pr-review.yml")
        # An earlier assignment must prevent a replacement, even if a now
        # eligible provider or a stale CodeAnt weight is present.
        calls, out = self.run_route("sourcery", "codeant", prior="codeant", manual=True,
                                    policy={"weights": {"codeant": 100}})
        self.assertEqual(calls, [])
        self.assertIn("error", out)

    def test_revision_dispatch_receipt(self):
        calls, _ = self.run_route("heydeer", comments=[{"user":None}])
        comments = [
            dict(user=dict(login="github-actions[bot]"), body=c)
            for c in receipt_bodies(calls)
        ]
        again, out = self.run_route("heydeer", comments=comments,manual=True,prior="heydeer")
        self.assertEqual(again,["reviewer:copilot"])
        self.assertFalse(out)
        comments[-1]["body"] = comments[-1]["body"].replace("Dispatch recorded.","Dispatch pending.")
        self.assertIn("unconfirmed",self.run_route("heydeer",comments=comments,manual=True)[1]["error"])
        duplicate_receipts = receipt_bodies(calls)
        duplicate_receipts.append(duplicate_receipts[-1])
        self.assertIn(
            "unconfirmed",
            self.run_route(
                "heydeer",
                comments=[
                    {"user": {"login": "github-actions[bot]"}, "body": body}
                    for body in duplicate_receipts
                ],
                manual=True,
            )[1]["error"],
        )
        calls, out = self.run_route("heydeer", stale=True,changeAt=3)
        self.assertIn("changed",out["error"])
        self.assertNotIn("@heydeer review standard",calls)

    def test_assignment_changes_stop_dispatch(self):
        for provider in ("sourcery","heydeer","azure","coderabbit"):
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

    def test_same_revision_cannot_be_retried_even_after_a_reported_failure(self):
        calls, _ = self.run_route("azure", central=True)
        actor = {"login": "github-actions[bot]"}
        comments = [
            {"id": i, "user": actor, "body": body}
            for i, body in enumerate(receipt_bodies(calls), 20)
        ]
        comments.append({"id": len(comments) + 20, "user": actor, "body":
                         '<!-- pr-review-attempt {"head":"abc","baseSha":"def","base":"main","outcome":"failed"} -->'})
        calls, output = self.run_route("azure", central=True, prior="custom", commandId=50,
                                       command="/review abc def retry", role="admin", comments=comments)
        self.assertEqual(calls, [])
        self.assertIn("never retries", output["error"])
        calls, out = self.run_route("azure", central=True, prior="custom", commandId=51, comments=comments)
        self.assertNotIn("models", out)
        self.assertFalse(any("Dispatch pending" in call for call in calls))

    def test_pin_before_invalidation(self):
        pin = next(s["with"]["script"] for s in WF["jobs"]["review"]["steps"] if s.get("id") == "pr")
        check = pin[pin.index("if (rotation ||"):pin.index("if (pr.state")]
        env = dict(PATH=os.environ["PATH"], ROTATE="true", ROUTED_HEAD="abc", ROUTED_BASE_REF="main",
                   ROUTED_BASE_SHA="def", GITHUB_RUN_ATTEMPT="1")
        for key in (None,"ROUTED_HEAD","ROUTED_BASE_REF","ROUTED_BASE_SHA","GITHUB_RUN_ATTEMPT"):
            script = "const rotation=true,pr={head:{sha:'abc'},base:{ref:'main',sha:'def'}};\n"+check
            res = subprocess.run(["node","-e",script],env={**env,**({key:"2"} if key else {})},capture_output=True)
            self.assertEqual(res.returncode==0,key is None,res.stderr)

    def test_locked_worker_requires_its_own_current_receipt(self):
        pin = next(s["with"]["script"] for s in WF["jobs"]["review"]["steps"] if s.get("id") == "pr")
        calls, route = self.run_route("azure", central=True)
        receipts = receipt_bodies(calls)
        pending_body = next(body for body in receipts if "Dispatch pending" in body)
        recorded_body = next(body for body in receipts if "Dispatch recorded." in body)
        pending_receipt = {
            "id": int(route["receiptId"]),
            "user": {"login": "github-actions[bot]"},
            "body": pending_body,
        }
        recorded_receipt = {
            "id": int(route["receiptId"]) + 2,
            "user": {"login": "github-actions[bot]"},
            "body": recorded_body,
        }
        script = HARNESS + pin + """
        })().catch(e=>outputs.error=e.message).finally(()=>console.log(JSON.stringify({calls,outputs})));
        """
        env = dict(PATH=os.environ["PATH"], ROTATE="true", PR_NUMBER="1", NUMBER="1",
                   ROUTED_HEAD="abc", ROUTED_BASE_REF="main", ROUTED_BASE_SHA="def",
                   ROUTE_REPO_ID="42", ROUTE_EXPIRES=route["expires"], RECEIPT_ID=route["receiptId"],
                   ENABLE_REVIEW_GATE="false", GITHUB_RUN_ATTEMPT="1")
        for record, options, overrides, allowed in (
            ([pending_receipt, recorded_receipt], {}, {}, True),
            ([], {}, {}, False),
            ([pending_receipt], {}, {}, False),
            ([pending_receipt, recorded_receipt, {**recorded_receipt, "id": 100}], {}, {}, False),
            ([{**pending_receipt, "body": pending_body.replace("Run: 19", "Run: 99")}, recorded_receipt], {}, {}, False),
            ([pending_receipt, {**recorded_receipt, "body": recorded_body.replace("Run: 19", "Run: 99")}], {}, {}, False),
            ([pending_receipt, recorded_receipt], {"private": True}, {}, False),
            ([pending_receipt, recorded_receipt], {"highRisk": True}, {}, False),
            ([pending_receipt, recorded_receipt], {}, {"ROUTE_EXPIRES": "1700000000000"}, False),
            ([pending_receipt, recorded_receipt, {**pending_receipt, "body": '<!-- pr-review-progress {"head":"abc","base":"main","baseSha":"def"} -->'}],
             {}, {}, False),
        ):
            with self.subTest(records=record, options=options, overrides=overrides):
                case = json.dumps({"worker": True, "comments": record, **options})
                result = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True,
                                        env={**env, "CASE":case, **overrides})
                self.assertEqual("error" not in json.loads(result.stdout)["outputs"], allowed, result.stdout)

    def test_legacy_claim_and_rotation_are_exclusive_in_either_order(self):
        script = HARNESS + GATE_STEPS["claim"]["with"]["script"] + """
        })().catch(e=>outputs.error=e.message).finally(()=>console.log(JSON.stringify({calls,outputs})));
        """
        actor = {"login": "github-actions[bot]"}
        calls, _ = self.run_route("sourcery", central=True)
        rotation = [{"id": i, "user": actor, "body": body}
                    for i, body in enumerate(receipt_bodies(calls), 20)]
        for entry in ("", "manual", "copilot_fallback", "benchmark"):
            for comments in ([], rotation):
                env = dict(PATH=os.environ["PATH"], CASE=json.dumps({
                    "comments": comments, "prior": "codeant", "history": "codeant", "other": True,
                }),
                           NUMBER="1", PR_NUMBER="1", CENTRAL_TRIGGER=entry)
                res = subprocess.run(["node", "-e", script], env=env, capture_output=True, text=True, check=True)
                result = json.loads(res.stdout)
                if comments:
                    self.assertEqual(result, {"calls": [], "outputs": {}})
                else:
                    self.assertEqual(result["outputs"], {"allowed": "true"})
                    claim = result["calls"][0]
                    self.assertTrue(claim.startswith("<!-- mv2sa-legacy-custom:42:1:v1"))
                    self.assertEqual(self.run_route("sourcery", central=True, comments=[{
                        "id": 10, "user":actor, "body":claim,
                    }])[0], [])

    def test_rotation_deferral_is_bound_to_the_rejected_revision(self):
        script = HARNESS + GATE_STEPS["defer"]["with"]["script"] + """
        })().catch(e=>outputs.error=e.message).finally(()=>console.log(JSON.stringify({calls,outputs})));
        """
        env = dict(PATH=os.environ["PATH"], CASE="{}", NUMBER="1", EXPECTED_HEAD="abc",
                   EXPECTED_BASE_SHA="def", EXPECTED_BASE_REF="main")
        digest = hashlib.sha256(b'["abc","def","main"]').hexdigest()
        for head in ("abc", "other"):
            result = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True,
                                    env={**env, "EXPECTED_HEAD": head})
            data = json.loads(result.stdout)
            self.assertEqual(data["outputs"], {})
            if head == "abc":
                [note] = data["calls"]
                self.assertTrue(note.startswith(f"<!-- mv2sa-rotation-deferred:42:1:v1:{digest} -->"))
            else:
                self.assertEqual(data["calls"], [])

    def test_evidence_base_and_advisory(self):
        collect = runpy.run_path("scripts/review-evidence.py")["collect"]
        pr = dict(head=dict(sha="H"),base=dict(sha="B",ref="main"),labels=[])
        for base, sha, current in [("main","B",True),("main","A",False),("dev","B",False),("main",None,None)]:
            meta = dict(head="H",base=base,baseSha=sha,verdict="approved")
            comment = dict(id=1,created_at="now",updated_at="now",node_id="IC_kw_1",
                           user=dict(login="reviewerbot[bot]"),
                           body="<h3>Code Review Summary</h3>\n<!-- pr-review-advisory "+json.dumps(meta)+" -->")
            edit_statuses = json.dumps([{
                "data": {
                    "repository": {
                        "pullRequest": {
                            "comments": {
                                "nodes": [{"id": "IC_kw_1", "lastEditedAt": None}],
                                "pageInfo": {"hasNextPage": False, "endCursor": None},
                            },
                        },
                    },
                },
            }])
            with patch("subprocess.check_output",side_effect=[json.dumps(pr),"[]","[]",json.dumps([[comment]]),edit_statuses]):
                row = collect("mv2sa/example",1,review_bot="reviewerbot[bot]")["evidence"][0]
            self.assertTrue(row["advisory"])
            self.assertIs(row["current"],current)

    def test_intake_survives_label_failure(self):
        post = next(s["with"]["script"] for s in WF["jobs"]["review"]["steps"] if s.get("name", "").startswith("Verify verdict"))
        tail = post[post.index("await github.rest.issues.createComment({ owner, repo, issue_number: prNumber, body });"):]
        script = """
        const called=[], owner='o',repo='r',prNumber=1,body='review',enableReviewGate=true,
          intakeWorkflow='intake.yml',defaultBranch='main',provenance={succeeded:{provider:'azure'}},
          meta={verdict:'approved'},inlineAnnotations=[],expectedHead='a'.repeat(40);
        const cleanupProgressComment=async()=>{};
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

    def test_prior_review_findings_get_stable_references_and_reject_bad_paths(self):
        state = next(s["run"] for s in WF["jobs"]["review"]["steps"] if s.get("id") == "state")
        snippet = state[
            state.index("def review_finding_marker_payloads(body):"):
            state.index("# Serialize prior reviews")
        ]
        scope = {"hashlib": hashlib, "json": json, "re": re}
        exec(snippet, scope)
        payload = {
            "schema_version": 1,
            "status": "present",
            "findings": [{
                "path": "src/auth.py",
                "start_line": 8,
                "line": 10,
                "severity": "P1",
                "category": "security",
                "title": "Access bypass",
                "evidence": "Guard is skipped.",
            }],
        }
        item = {"id": 42, "body": "<!-- pr-review-findings:v1 " + json.dumps(payload) + " -->"}
        findings = scope["prior_findings"](item)
        self.assertEqual(findings[0]["finding_id"], "comment:42:0")
        self.assertEqual((findings[0]["path"], findings[0]["line"]), ("src/auth.py", 10))
        marker = item["body"]
        item["body"] = "Example `<!--`.\n" + marker
        self.assertEqual(len(scope["prior_findings"](item)), 1)
        item["body"] = marker
        escaped_payload = dict(payload)
        escaped_payload["findings"] = [dict(payload["findings"][0], title="Check value.")]
        item["body"] = (
            "Use \\` for a literal backtick.\n<!-- pr-review-findings:v1 "
            + json.dumps(escaped_payload)
            + " -->"
        )
        self.assertEqual(len(scope["prior_findings"](item)), 1)
        item["body"] = (
            "Literal code `value\\` ends here.\n<!-- pr-review-findings:v1 "
            + json.dumps(escaped_payload)
            + " -->"
        )
        self.assertEqual(len(scope["prior_findings"](item)), 1)
        for ticks in ("``", "```"):
            with self.subTest(ticks=ticks):
                item["body"] = (
                    "Literal " + "\\" + ticks + " before marker.\n<!-- pr-review-findings:v1 "
                    + json.dumps(escaped_payload)
                    + " -->"
                )
                self.assertEqual(len(scope["prior_findings"](item)), 1)
                closing = "`" * (len(ticks) - 1) + " tail"
                item["body"] = (
                    "Example " + "\\" + ticks + " before marker.\n<!-- pr-review-findings:v1 "
                    + json.dumps(escaped_payload)
                    + " -->\n" + closing
                )
                self.assertEqual(scope["prior_findings"](item), [])
        item["body"] = marker
        self.assertEqual(findings[0]["evidence_digest"], hashlib.sha256(
            json.dumps({
                "title": "Access bypass",
                "evidence": "Guard is skipped.",
                "suggestion": None,
                "category": "security",
                "severity": "P1",
            }, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest())
        self.assertNotIn("title", findings[0])
        self.assertNotIn("evidence", findings[0])
        embedded_payload = dict(payload)
        embedded_payload["findings"] = [dict(payload["findings"][0])]
        embedded_payload["findings"][0]["title"] = "Literal <!-- pr-review-findings:v1 text with `subjectId"
        embedded_payload["findings"][0]["evidence"] = "The `verifyA()` guard is skipped."
        item["body"] = (
            "<!-- pr-review-findings:v1 " + json.dumps(embedded_payload)
            + " -->\nProse outside the marker includes `code`."
        )
        extracted = scope["prior_findings"](item)
        self.assertEqual(len(extracted), 1)
        digest_payload = {
            key: embedded_payload["findings"][0].get(key)
            for key in ("title", "evidence", "suggestion", "category", "severity")
        }
        expected_digest = hashlib.sha256(
            json.dumps(digest_payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(extracted[0]["evidence_digest"], expected_digest)

        item["body"] += "\n<!-- pr-review-findings:v1 [] -->"
        self.assertEqual(scope["prior_findings"](item), [])

        item["body"] = "<!-- pr-review-findings:v1 " + json.dumps(payload) + " -->\n<!-- pr-review-findings:v1"
        self.assertEqual(scope["prior_findings"](item), [])

        marker = "<!-- pr-review-findings:v1 " + json.dumps(payload) + " -->"
        for example in (
            f"`{marker}`",
            f"    {marker}",
            f"```json\n{marker}\n```",
            f"> ```json\n> {marker}\n> ```",
        ):
            item["body"] = example
            self.assertEqual(scope["prior_findings"](item), [])

        item["body"] = "<!-- pr-review-findings:v1 " + json.dumps(payload)
        self.assertEqual(scope["prior_findings"](item), [])

        payload["findings"][0]["evidence"] = "Lone surrogate: \ud800"
        item["body"] = "<!-- pr-review-findings:v1 " + json.dumps(payload) + " -->"
        self.assertEqual(scope["prior_findings"](item), [])

        payload["findings"][0]["evidence"] = "Guard is skipped."
        payload["findings"][0]["path"] = "../outside"
        item["body"] = "<!-- pr-review-findings:v1 " + json.dumps(payload) + " -->"
        self.assertEqual(scope["prior_findings"](item), [])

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
            f"<!-- mv2sa-dispatch:42:1:v1:sourcery:{revision} -->\nDispatch pending for sourcery on abc.\nBase: main at def\nRun: 19",
            "reviewer:sourcery","sourcery-review",
            f"<!-- mv2sa-dispatch:42:1:v1:sourcery:{revision} -->\nDispatch recorded. Check sourcery results separately for abc.\nBase: main at def\nRun: 19",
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
        self.assertEqual(calls[3:-1],["reviewer:coderabbit"])
        self.assert_sourcery_dispatch(self.run_route("sourcery",comments=[rabbit])[0])
        for invalid in (body.replace("reviewer:coderabbit","other"),
                        body.replace("one): 1","one): 2"),
                        body.replace("> * reviewer:","> Finding\n> * reviewer:"),
                        body[:body.index("> <details>",body.index("> Please check"))]+body[body.index("<!-- end"):],
                        body+"\nFinding"):
            self.assert_blocked([dict(rabbit,body=invalid)])
        self.assert_blocked([rabbit],reviews=[rabbit])

    def test_central_dispatch_ignores_only_a_complete_plain_label_skip(self):
        rabbit = dict(user=dict(login="coderabbitai[bot]", type="Bot"), body=READY_LABEL_SKIP)
        calls, out = self.run_route(
            "sourcery", central=True, comments=[rabbit], path="README.md", policy={"canaryPr": 1},
        )
        self.assertEqual(out, {})
        self.assertTrue(calls[1].startswith("<!-- mv2sa-assignment:42:1:v1:sourcery -->"))
        self.assertIn("Dispatch pending", calls[2])
        self.assertIn("Dispatch recorded.", calls[-1])
        self.assertEqual(calls[3:-1], ["reviewer:sourcery", "sourcery-review"])

        for invalid in (
            READY_LABEL_SKIP.replace("* reviewer:coderabbit", "* another-label"),
            READY_LABEL_SKIP.replace("- [ ]", "- [x]"),
            READY_LABEL_SKIP.replace(SKIP_END, f"Unexpected review text.\n{SKIP_END}"),
            READY_LABEL_SKIP + "\nUnexpected review text.",
        ):
            with self.subTest(notice=invalid):
                self.assert_blocked([dict(rabbit, body=invalid)], central=True)
        self.assert_blocked([rabbit], central=True, reviews=[rabbit])

    def test_retired_pilot_skip_layouts_keep_the_same_rotation_boundary(self):
        quoted = LABEL_SKIP.replace("> Use the checkbox", f"{SKIP_HINT}\n> Use the checkbox")
        for skip in (quoted, quoted + "\n\n" + AUTOFIX_FOOTER, READY_LABEL_SKIP):
            with self.subTest(notice=skip[-120:]):
                rabbit = dict(user=dict(login="coderabbitai[bot]", type="Bot"), body=skip)
                self.assert_sourcery_dispatch(self.run_route("sourcery", comments=[rabbit])[0])
                for mixed in (skip + "\nReview finding", skip.replace(SKIP_END, "> Review finding\n" + SKIP_END)):
                    self.assert_blocked([dict(rabbit, body=mixed)])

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
        self.assertEqual(calls[3:-1],["reviewer:coderabbit"])
        calls,out = self.run_route("coderabbit",prior="coderabbit",manual=True)
        self.assertEqual(out,{})
        self.assertEqual(calls[2:-1],["@coderabbitai review"])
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
        self.assertIn("sourcery-review", calls)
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

    def test_credential_paths_exclude_hosted_and_free_routes(self):
        for path in ("src/oauth.js", "src/RBAC.ts", "src/token.py", "src/secrets.yml"):
            for paths in ({"path": path}, {"path": "docs/reference.md", "renamedFrom": path}):
                with self.subTest(paths=paths):
                    calls, out = self.run_route("azure", "openrouter", "sourcery", **paths)
                    self.assertEqual(out.get("models"), "azure/gpt-6.2-sol#xhigh")
                    self.assertNotIn("sourcery-review", calls)
                    calls, out = self.run_route("azure", "sourcery", central=True,
                                                policy={"canaryPr": 1}, **paths)
                    self.assertNotIn("models", out)
                    self.assertIn("outside the low-risk canary scope", calls[-1])
        for path in ("src/tokenizer.py", "src/secretary.py"):
            self.assertIn("sourcery-review", self.run_route("sourcery", path=path)[0])

    def test_central_resumes_only_before_a_dispatch_claim_on_initial_revision(self):
        calls, _ = self.run_route("sourcery", central=True)
        self.assertEqual(calls.count("sourcery-review"), 1)
        assignment = {"id": 10, "user": {"login": "github-actions[bot]"}, "body": calls[1]}
        pending = {**assignment, "id": 11, "body": calls[2]}
        recorded = {
            **assignment,
            "id": 12,
            "body": next(body for body in receipt_bodies(calls) if "Dispatch recorded." in body),
        }
        # A duplicate worker gets the persisted PR state after the serialized assignment step.
        calls, _ = self.run_route("sourcery", central=True, prior="sourcery",
                                  comments=[assignment, pending, recorded])
        self.assertEqual(calls, ["reviewer:copilot"])
        # A successful GitHub mutation with no subsequent vendor review is still not retried.
        uncertain = pending
        calls, out = self.run_route("sourcery", central=True, prior="sourcery", comments=[assignment, uncertain])
        self.assertNotIn("sourcery-review", calls)
        self.assertIn("Dispatch unconfirmed", calls[-1])
        self.assertNotIn("models", out)
        calls, _ = self.run_route("sourcery", central=True, comments=[assignment])
        self.assertEqual(calls.count("sourcery-review"), 1)
        self.assertEqual(sum(c.startswith("<!-- mv2sa-assignment") for c in calls), 0)
        calls, _ = self.run_route("sourcery", central=True, comments=[assignment], expectedHead="new", head="new")
        self.assertNotIn("sourcery-review", calls)

    def test_rotation_rejects_delayed_events_forks_and_unauthorized_authors(self):
        for case in ({"expectedHead": "old"}, {"state": "closed"}, {"draft": True}, {"fork": True},
                     {"author": "outsider", "roles": {"outsider": "read"}}, {"attempt": 2}, {"required": True}):
            with self.subTest(case=case):
                calls, out = self.run_route("sourcery", central=True, **case)
                self.assertFalse(calls)
                self.assertNotIn("models", out)
        self.assertFalse(self.run_route("sourcery", eventHead="old", action="ready_for_review")[0])
        self.assertIn("sourcery-review", self.run_route("sourcery", action="ready_for_review")[0])
        calls, _ = self.run_route("sourcery", central=True, fork=True, commandId=50)
        self.assertIn("sourcery-review", calls)
        for case in ({"command": "/review abc old"}, {"edited": True}, {"wrongPr": True}, {"withdrawn": True}):
            with self.subTest(request=case):
                calls, out = self.run_route("sourcery", central=True, fork=True, commandId=50, **case)
                self.assertNotIn("sourcery-review", calls)
                self.assertIn("error", out)

    def test_rotation_rerequest_keeps_vendor_and_bounds_ambiguous_failures(self):
        calls, _ = self.run_route("sourcery", central=True)
        actor = {"login": "github-actions[bot]"}
        comments = [
            {"id": 10 + i, "user": actor, "body": body}
            for i, body in enumerate(receipt_bodies(calls))
        ]
        calls, out = self.run_route(
            "azure", "sourcery", central=True, commandId=50, head="new", expectedHead="new",
            prior="sourcery", comments=comments,
        )
        self.assertIn("sourcery-review", calls)
        self.assertNotIn("models", out)
        replay = comments + [{"id": 51, "user": actor, "body": next(c for c in calls if c.startswith("<!-- mv2sa-dispatch"))}]
        self.assertFalse(self.run_route(
            "sourcery", central=True, commandId=50, head="another", expectedHead="another",
            prior="sourcery", comments=replay,
        )[0])
        calls, out = self.run_route("sourcery", central=True, prior="sourcery", comments=comments,
                                    holdTrigger=True, commandId=50, head="new", expectedHead="new")
        self.assertNotIn("sourcery-review", calls)
        self.assertTrue(calls[-1].startswith("<!-- mv2sa-rotation-blocked:"))
        self.assertNotIn("models", out)

    def test_rotation_defers_missing_capacity_without_a_permanent_hold(self):
        for case in (
            {"policy": {"coveredUntil": {"sourcery": "2020-01-01"}}},
            {"policy": {"qualified": {}}},
            {"targetRepo": "remote", "appSlug": "spell-decomposer"},
        ):
            with self.subTest(case=case):
                calls, out = self.run_route("sourcery", central=True, **case)
                self.assertEqual(calls, ["reviewer:copilot"])
                self.assertIn("unavailable", out["error"])
                self.assertNotIn("models", out)
        calls, _ = self.run_route("sourcery", central=True)
        self.assertEqual(calls.count("sourcery-review"), 1)

    def test_rotation_requires_verified_scope(self):
        for case in (
            {"path": ".github/workflows/ci.yml"}, {"path": "CONTRIBUTING.md"},
            {"path": "policy/catalog.json"},
        ):
            calls, out = self.run_route("sourcery", central=True, **case)
            self.assertEqual(calls[0], "reviewer:copilot")
            self.assertTrue(calls[-1].startswith("<!-- mv2sa-rotation-blocked:"))
            self.assertNotIn("sourcery-review", calls)
            self.assertNotIn("models", out)
        calls, _ = self.run_route("sourcery", central=True, targetRepo="remote", appSlug="spell-decomposer",
                                  policy={"qualified": {"sourcery": "spell-decomposer[bot]"}})
        self.assertIn("sourcery-review", calls)
        native = {"type": "copilot_code_review",
                  "parameters": {"review_on_push": False, "review_draft_pull_requests": False}}
        required = {"type": "required_status_checks",
                    "parameters": {"required_status_checks": [{"context": "mv2sa/review-gate"}]}}
        for overrides in (
            {"rules": []}, {"rules": [native, required]}, {"classicChecks": ["mv2sa/review-gate"]},
            {"rules": [{**native, "parameters": {"review_on_push": True}}]}, {"workflowTree": "2" * 40},
        ):
            calls, out = self.run_route("sourcery", central=True, **overrides)
            self.assertEqual(calls, [])
            self.assertNotIn("models", out)
        for overrides in ({"incomplete": True}, {"becomesPrivate": True}, {"renamedFrom": ".github/workflows/ci.yml"},
                          {"comments": [{"user": {"login": "github-actions[bot]"},
                                         "body": "<!-- mv2sa-legacy-custom:42:1:v1 -->"}]}):
            calls, out = self.run_route("sourcery", central=True, **overrides)
            self.assertNotIn("sourcery-review", calls)
            self.assertNotIn("models", out)

    def test_new_high_risk_label_holds_the_existing_assignment(self):
        for provider in ("sourcery", "coderabbit", "azure", "openrouter"):
            with self.subTest(provider=provider):
                calls, out = self.run_route(provider, central=True, editAt=6, insert="security")
                self.assertTrue(any(call.startswith("<!-- mv2sa-assignment:") for call in calls))
                self.assertIn("risk increased", out["error"])
                self.assertNotIn("sourcery-review", calls)
                self.assertNotIn("reviewer:coderabbit", calls)
                self.assertNotIn("models", out)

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
                "curl": """case "${@: -1}" in
  */models) cat catalog ;;
  */pulls/1) cat pr ;;
  */issues/comments/50) cat request ;;
  */repos/owner/repo) cat repository ;;
  *) exit 1 ;;
esac""",
                "opencode": """if [[ -n "${OPENAI_API_KEY:-}" ]]; then
  test -z "${OPENROUTER_API_KEY+x}${AZURE_API_KEY+x}${OPENCODE_API_KEY+x}"
  printf '%s\\n' openai >> invoked
  cat response
  exit 0
fi
test -n "$OPENROUTER_API_KEY"
test -z "${OPENAI_API_KEY+x}${AZURE_API_KEY+x}${OPENCODE_API_KEY+x}"
printf '%s\\n' openrouter >> invoked
if [[ -f denial ]]; then
  cat denial
  exit 1
fi
cat response"""
            }.items():
                (root / cmd).write_text("#!/bin/bash\nset -eu\n"+body+"\n")
                (root / cmd).chmod(0o700)
            meta = dict(head="a"*40, verdict="approved", coverage="COMPLETE", tradeoff=False, needsEvidence=False)
            text = ("<h3>Code Review Summary</h3>\nReviewed HEAD: `"+meta["head"]+"`\n"
                    "**Verdict:** APPROVED\n**Trade-off check:** NONE\n"
                    "<!-- pr-review-meta "+json.dumps(meta)+" -->")
            (root / "response").write_text(json.dumps({"type":"text","part":{"messageID":"1","text":text}}))
            alias = "~z-ai/glm-latest:free"
            env = dict(PATH=tmp+":/usr/bin:/bin", RUNNER_TEMP=tmp, ROTATE="true",
                       ACTIVE_MODELS="openrouter/"+alias, OPENROUTER_API_KEY="fake-router",
                       AZURE_API_KEY="fake-azure", OPENAI_API_KEY="fake-openai",
                       OPENCODE_API_KEY="fake-code", REVIEW_HEAD_SHA=meta["head"], BASE_REF="main",
                       BASE_SHA="b"*40, GITHUB_API_URL="https://api.github.com", ROUTE_REPO_ID="42",
                       ROUTE_EXPIRES="4070908800000", REVIEW_REPOSITORY="owner/repo", PR_NUMBER="1",
                       REQUEST_ID="50", REQUEST_BODY="/review full", REQUESTER="owner")
            public = {"id": 42, "visibility": "public", "private": False, "archived": False,
                      "fork": False, "default_branch": "main"}
            pr = {"state": "open", "draft": False, "head": {"sha": env["REVIEW_HEAD_SHA"]},
                  "base": {"sha": env["BASE_SHA"], "ref": "main", "repo": public},
                  "labels": [{"name": label} for label in ("reviewer:custom", "reviewer:copilot")]}
            request = {"user": {"login": "owner"}, "issue_url": "https://api.github.com/repos/owner/repo/issues/1",
                       "body": f"/review {env['REVIEW_HEAD_SHA']} {env['BASE_SHA']} full\r\nextra",
                       "created_at": "today", "updated_at": "today"}
            for name, record in {"repository": public, "pr": pr, "request": request}.items():
                (root / name).write_text(json.dumps(record))
            for pricing, ok in [({},False), (dict(prompt="0",completion="1"),False),
                                (dict(prompt="0",completion="0",request="1"),False),
                                (dict(prompt="0",completion="0"),True)]:
                (root / "catalog").write_text(json.dumps({"data":[dict(id=alias,pricing=pricing)]}))
                run = subprocess.run(["bash","-e","-c",script],env=env,cwd=root,capture_output=True)
                self.assertEqual(run.returncode == 0, ok, run.stdout+run.stderr)
                self.assertEqual((root / "invoked").exists(),ok)
            (root / "invoked").unlink()
            for name, old, new in (
                ("repository", public, {**public, "visibility": "private", "private": True}),
                ("repository", public, {**public, "id": 43}),
                ("request", request, {**request, "updated_at": "later"}),
                ("pr", pr, {**pr, "head": {"sha": "c"*40}}),
                ("pr", pr, {**pr, "labels": [*pr["labels"], {"name": "risk:high"}]}),
            ):
                with self.subTest(recheck=name, change=new):
                    (root / name).write_text(json.dumps(new))
                    run = subprocess.run(["bash","-e","-c",script],env=env,cwd=root,capture_output=True)
                    self.assertNotEqual(run.returncode, 0, run.stdout+run.stderr)
                    self.assertFalse((root / "invoked").exists())
                    (root / name).write_text(json.dumps(old))
            run = subprocess.run(["bash","-e","-c",script],env={**env,"ROUTE_EXPIRES":"1700000000000"},
                                 cwd=root,capture_output=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse((root / "invoked").exists())
            denial = json.dumps({"type": "error", "error": {"type": "provider.quota", "status": 429}})
            fallback_env = {**env, "ACTIVE_MODELS": env["ACTIVE_MODELS"] + ",openai/example"}
            for previous_work in (False, True):
                events = ([json.dumps({"type":"step_finish"})] if previous_work else []) + [denial]
                (root / "denial").write_text("\n".join(events))
                run = subprocess.run(["bash", "-e", "-c", script], env=fallback_env, cwd=root, capture_output=True)
                self.assertEqual(run.returncode == 0, not previous_work, run.stdout + run.stderr)
                self.assertEqual((root / "invoked").read_text().splitlines(),
                                 ["openrouter"] if previous_work else ["openrouter", "openai"])
                (root / "invoked").unlink()

    def run_fallback(self, **case):
        harness = r"""
        const data = JSON.parse(process.env.CASE);
        const outputs = {}, notices = [];
        const review = {
          id: data.reviewId ?? 100,
          user: {login: data.reviewer ?? 'copilot-pull-request-reviewer[bot]'},
          state: data.reviewState ?? 'COMMENTED',
          commit_id: data.reviewCommit ?? 'abc',
          body: data.reviewBody ?? 'Copilot was unable to review this pull request because the user who requested the review has insufficient remaining quota.',
        };
        const pr = {
          number: data.prNumber ?? 1,
          created_at: data.createdAt ?? '2026-01-01',
          state: data.prState ?? 'open',
          draft: Boolean(data.draft),
          head: {sha: data.headSha ?? 'abc', repo: data.fork ? {full_name: 'forker/repo'} : {full_name: 'owner/repo'}},
          base: {sha: data.baseSha ?? 'def', ref: data.baseRef ?? 'main'},
          labels: (data.labels ?? []).map(name => ({name})),
          requested_reviewers: (data.requestedReviewers ?? []).map(login => ({login})),
          user: {login: data.author ?? 'owner', type: data.authorType ?? 'User'},
          changed_files: 1,
          additions: 10,
          deletions: 2,
        };
        const payload = {
          action: data.action ?? 'completed',
          repository: {id: 42, private: Boolean(data.privateRepo), default_branch: 'main'},
          workflow_run: {
            conclusion: data.conclusion ?? 'success',
            event: data.wfEvent ?? 'pull_request_review',
            run_attempt: data.wfRunAttempt ?? 1,
            created_at: data.wfCreatedAt ?? '2026-01-01T00:05:00Z',
            head_sha: data.wfHeadSha ?? 'abc',
            head_repository: data.wfFork ? {full_name: 'forker/repo'} : {full_name: 'owner/repo'},
            pull_requests: data.wfPrs !== undefined ? data.wfPrs : [{number: pr.number}],
          },
        };
        const context = {eventName: data.eventName ?? 'workflow_run', payload, repo: {owner: 'owner', repo: 'repo'}};
        const github = {
          paginate: async fn => fn(),
          rest: {
            pulls: {
              get: async () => ({data: pr}),
              listReviews: async () => data.reviews ?? [review],
              listFiles: async () => [{filename: data.path ?? 'main.js'}],
            },
            issues: {
              listComments: async () => data.comments ?? [],
              listEvents: async () => data.events ?? [],
            },
            repos: {
              listPullRequestsAssociatedWithCommit: async () => data.associatedPrs ?? [pr],
              getCollaboratorPermissionLevel: async () => {
                if (data.permError) throw Error('404 Not Found');
                return {data: {permission: data.role ?? 'write', role_name: data.role ?? 'write'}};
              },
            },
          },
        };
        const core = {
          setOutput: (k, v) => { outputs[k] = v; },
          notice: msg => notices.push(msg),
        };
        (async () => {
        """
        script = harness + FALLBACK["with"]["script"] + """
        })().catch(e => { outputs.error = e.message; }).finally(() => console.log(JSON.stringify({outputs, notices})));
        """
        policy = case.get("policy") or {}
        env = dict(
            CASE=json.dumps(case),
            NUMBER=str(case.get("number", 1)),
            ROTATE="true" if case.get("rotate") else "false",
            POLICY=json.dumps(policy),
            AZURE="true" if case.get("azure", True) else "false",
            OPENAI="true" if case.get("openai", True) else "false",
            OPENROUTER="true" if case.get("openrouter", False) else "false",
            GITHUB_RUN_ATTEMPT=str(case.get("attempt", 1)),
            REVIEW_DISPATCH_CODE=str(DISPATCH_HELPER),
            PATH=os.environ["PATH"],
        )
        res = subprocess.run(["node", "-e", script], env=env, capture_output=True, text=True, check=True)
        return json.loads(res.stdout)

    def test_copilot_fallback_triggers_and_guards(self):
        # Happy path: same-repo maintainer PR where Copilot failed due to quota.
        res = self.run_fallback()
        self.assertEqual(res["outputs"], {
            "allowed": "true", "event": "pull_request_review", "prNumber": "1",
            "head": "abc", "baseRef": "main", "baseSha": "def",
        })

        # Silent-skip happy path: pull_request open/ready where Copilot was never requested and never reviewed.
        silent = self.run_fallback(wfEvent="pull_request", reviews=[], events=[])
        self.assertEqual(silent["outputs"], {
            "allowed": "true", "event": "pull_request", "prNumber": "1",
            "head": "abc", "baseRef": "main", "baseSha": "def",
        })

        # Resolves PR number via paginated commit lookup when workflow_run.pull_requests is empty.
        lookup = self.run_fallback(number=0, wfPrs=[])
        self.assertEqual(lookup["outputs"]["prNumber"], "1")
        self.assertEqual(lookup["outputs"]["allowed"], "true")

        # Earlier Copilot failure while draft does NOT block fallback once ready (as long as no custom review exists).
        ready_after_draft = self.run_fallback(reviews=[
            dict(id=100, user=dict(login="copilot-pull-request-reviewer[bot]"), state="COMMENTED",
                 commit_id="abc", body="Copilot was unable to review this pull request because the user who requested the review has insufficient remaining quota."),
            dict(id=105, user=dict(login="copilot-pull-request-reviewer[bot]"), state="COMMENTED",
                 commit_id="abc", body="Copilot was unable to review this pull request because the user who requested the review has insufficient remaining quota."),
        ])
        self.assertEqual(ready_after_draft["outputs"]["allowed"], "true")

        # All negative / fail-closed cases must skip cleanly without authorizing fallback.
        for label, overrides in [
            ("skipped_sentinel", dict(conclusion="skipped")),
            ("wrong_wf_event", dict(wfEvent="push")),
            ("upstream_wf_replay", dict(wfRunAttempt=2)),
            ("wf_fork_repo", dict(wfFork=True)),
            ("normal_copilot_review", dict(reviewBody="<!-- ccr-overview-v2 -->\n### Changes recommended")),
            ("silent_skip_copilot_requested", dict(wfEvent="pull_request", reviews=[], requestedReviewers=["Copilot"])),
            ("silent_skip_copilot_started", dict(wfEvent="pull_request", reviews=[], events=[
                dict(event="copilot_work_started", created_at="2026-01-01T00:05:10Z"),
            ])),
            ("silent_skip_copilot_already_reviewed", dict(wfEvent="pull_request", reviews=[
                dict(id=101, user=dict(login="copilot-pull-request-reviewer[bot]"), state="COMMENTED",
                     commit_id="abc", body="<!-- ccr-overview-v2 -->\n### Changes recommended"),
            ])),
            ("spoofed_reviewer", dict(reviewer="other-bot[bot]")),
            ("non_commented_state", dict(reviewState="APPROVED")),
            ("fork_pr", dict(fork=True)),
            ("draft_pr", dict(draft=True)),
            ("closed_pr", dict(prState="closed")),
            ("already_approved", dict(labels=["review:approved"])),
            ("bot_author", dict(author="dependabot[bot]", authorType="Bot")),
            ("perm_lookup_404", dict(permError=True)),
            ("non_maintainer_author", dict(role="read")),
            ("stale_commit", dict(reviewCommit="oldsha")),
            ("moved_head", dict(wfHeadSha="oldsha")),
            ("missing_wf_head_sha", dict(wfHeadSha="")),
            ("copilot_succeeded_after_failure", dict(reviews=[
                dict(id=100, user=dict(login="copilot-pull-request-reviewer[bot]"), state="COMMENTED",
                     commit_id="abc", body="Copilot was unable to review this pull request because the user who requested the review has insufficient remaining quota."),
                dict(id=101, user=dict(login="copilot-pull-request-reviewer[bot]"), state="COMMENTED",
                     commit_id="abc", body="<!-- ccr-overview-v2 -->\n### Changes recommended"),
            ])),
            ("replay_attempt", dict(attempt=2)),
            ("ambiguous_commit_lookup", dict(number=0, wfPrs=[], associatedPrs=[])),
            ("already_reviewed_meta", dict(comments=[
                dict(user=dict(login="github-actions[bot]"),
                     body='<h3>Code Review Summary</h3>\r\n<!-- pr-review-meta {"head":"abc","base":"main","baseSha":"def","verdict":"approved"} -->')
            ])),
            ("already_escalated_trust", dict(comments=[
                dict(user=dict(login="github-actions[bot]"),
                     body='<!-- pr-review:tradeoff -->\n<!-- pr-review-meta {"head":"abc","base":"main","verdict":"needs-changes","kind":"trust-boundary"} -->')
            ])),
        ]:
            with self.subTest(case=label):
                out = self.run_fallback(**overrides)["outputs"]
                self.assertEqual(out, {}, f"{label} unexpectedly produced outputs: {out}")

    def test_copilot_fallback_rotation_and_access_integration(self):
        self.assertIn("!inputs.rotate", FALLBACK["if"])

        # Access step still authorizes the existing non-rotation fallback.
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "output"
            env = dict(
                ROTATE="false",
                COPILOT_FALLBACK="true",
                FALLBACK_MODELS="",
                MODELS_INPUT="openai/gpt-6.3-astra,azure/gpt-6.2-sol",
                DELTA_MODELS_INPUT="azure/gpt-6.2-sol,openai/gpt-6.3-astra",
                GITHUB_OUTPUT=str(out_path),
                HAS_AZURE_KEY="true",
                HAS_AZURE_RESOURCE="true",
                HAS_OPENAI_KEY="false",
                HAS_OPENROUTER_KEY="false",
                HAS_OPENCODE_KEY="false",
            )
            subprocess.run(["bash", "-e", "-c", ACCESS["run"]], env=env, check=True)
            txt = out_path.read_text()
            self.assertIn("allowed=true", txt)
            self.assertIn("resolved_models=azure/gpt-6.2-sol", txt)
            self.assertIn("resolved_delta_models=azure/gpt-6.2-sol", txt)

        # Legacy fallback used the custom identity. Do not add a hosted vendor or
        # try to adopt the PR into rotation without reconciling its earlier evidence.
        fallback_comment = dict(
            user=dict(login="github-actions[bot]"),
            body='<h3>Code Review Summary</h3>\r\nReviewed HEAD: `abc`\r\n'
                 '<!-- pr-review-provenance:v1 {"trigger":"copilot_fallback"} -->\r\n'
                 '<!-- pr-review-advisory {"head":"abc","base":"main","baseSha":"def","verdict":"approved"} -->',
        )
        calls, out = self.run_route("sourcery", comments=[fallback_comment])
        self.assertIn("Unscheduled reviewer activity", out["error"])
        self.assertFalse(calls)

        _, custom_out = self.run_route("azure", comments=[fallback_comment])
        self.assertIn("Unscheduled reviewer activity", custom_out["error"])

        normal_custom = dict(
            user=dict(login="github-actions[bot]"),
            body='<h3>Code Review Summary</h3>\nReviewed HEAD: `abc`\n'
                 '<!-- pr-review-provenance:v1 {"trust":"platform_verified"} -->\n'
                 '<!-- pr-review-meta {"head":"abc","base":"main","verdict":"approved"} -->',
        )
        self.assert_blocked([normal_custom])

    def test_review_pin_skips_copilot_fallback_when_approved_or_already_reviewed(self):
        pin_script = next(s["with"]["script"] for s in WF["jobs"]["review"]["steps"] if s.get("id") == "pr")
        copilot_fail = dict(
            id=10, commit_id="abc", state="COMMENTED",
            user=dict(login="copilot-pull-request-reviewer[bot]"),
            body="Copilot was unable to review this pull request because the user who requested the review has insufficient remaining quota.",
        )
        copilot_ok = dict(
            id=11, commit_id="abc", state="COMMENTED",
            user=dict(login="copilot-pull-request-reviewer[bot]"),
            body="<!-- ccr-overview-v2 -->\n### Changes recommended",
        )
        for label, extra_env, pr_labels, reviews, comments, expected_skip in [
            ("approved_pr", dict(COPILOT_FALLBACK="true", FALLBACK_EVENT="pull_request_review"), [{"name": "review:approved"}], [copilot_fail], [], "true"),
            ("copilot_succeeded_before_review", dict(COPILOT_FALLBACK="true", FALLBACK_EVENT="pull_request_review"), [], [copilot_fail, copilot_ok], [], "true"),
            ("already_reviewed", dict(COPILOT_FALLBACK="true", FALLBACK_EVENT="pull_request_review"), [], [copilot_fail], [dict(user=dict(login="github-actions[bot]"),
                 body='<h3>Code Review Summary</h3>\n<!-- pr-review-meta {"head":"abc","base":"main","baseSha":"def","verdict":"needs-changes"} -->')], "true"),
            ("historic_vendor_label", dict(CENTRAL_TRIGGER="manual"), [{"name": "reviewer:heydeer"}], [], [], "false"),
            ("vendor_on_earlier_revision", dict(CENTRAL_TRIGGER="manual"), [{"name": "review:approved"}], [
                 {"user": {"login": "heydeer[bot]"}, "commit_id": "old", "state": "COMMENTED"}], [], "false"),
            ("clean_fallback", dict(COPILOT_FALLBACK="true", FALLBACK_EVENT="pull_request_review"), [], [copilot_fail], [], "false"),
            ("local_manual_caller_blocked", {}, [], [], [{"user": {"login": "github-actions[bot]"},
                "body": "<!-- mv2sa-assignment:42:1:v1:sourcery -->"}], "true"),
            ("local_manual_already_handled", {"EVENT_COMMENT_ID": "50"}, [], [], [
                {"id": 51, "user": {"login": "github-actions[bot]"},
                 "body": '<h3>Code Review Summary</h3>\n'
                         '<!-- pr-review-provenance:v1 {"handled_comment_id":50} -->\n'
                         '<!-- pr-review-meta {"head":"abc","base":"main","baseSha":"def","verdict":"approved"} -->'},
            ], "true"),
        ]:
            with self.subTest(case=label):
                harness = f"""
                const outputs = {{}}, dispatches = [];
                const context = {{repo: {{owner: 'owner', repo: 'repo'}}, payload: {{
                  repository: {{id:42,default_branch:'main'}}, comment: {{id:Number(process.env.EVENT_COMMENT_ID)}},
                }}}};
                const setTimeout = resolve => resolve();
                const pr = {{state: 'open', draft: false, head: {{sha: 'abc', ref: 'feat'}}, base: {{sha: 'def', ref: 'main'}}, labels: {json.dumps(pr_labels)}, requested_reviewers: []}};
                const reviews = {json.dumps(reviews)};
                const comments = {json.dumps(comments)};
                const github = {{
                  paginate: async fn => fn(),
                  rest: {{
                    pulls: {{get: async () => ({{data: pr}}), listReviews: async () => reviews}},
                    issues: {{listComments: async () => comments, listEvents: async () => []}},
                    repos: {{listCommitStatusesForRef: async () => []}},
                    actions: {{createWorkflowDispatch: async (arg) => {{
                      dispatches.push(arg.inputs["invalidate-approval"]);
                      pr.labels = pr.labels.filter(label => label.name !== "review:approved");
                    }}}},
                  }},
                }};
                const core = {{setOutput: (k, v) => {{ outputs[k] = v; }}, notice: () => {{}}}};
                (async () => {{
                """ + pin_script + """
                })().finally(() => console.log(JSON.stringify({outputs, dispatches})));
                """
                env = {
                    "PATH": os.environ["PATH"], "PR_NUMBER": "1", "ROTATE": "false", "COPILOT_FALLBACK": "false",
                    "FALLBACK_EVENT": "", "CENTRAL_TRIGGER_COMMENT_ID": "0",
                    "ROUTED_HEAD": "abc", "ROUTED_BASE_SHA": "def", "ROUTED_BASE_REF": "main",
                    "EXPECTED_HEAD": "abc", "EXPECTED_BASE_SHA": "def", "EXPECTED_BASE_REF": "main",
                    "GITHUB_RUN_ATTEMPT": "1", "ENABLE_REVIEW_GATE": "true",
                    "REVIEW_DISPATCH_CODE": str(DISPATCH_HELPER),
                    **extra_env,
                }
                res = subprocess.run(["node", "-e", harness], env=env, capture_output=True, text=True, check=True)
                data = json.loads(res.stdout)
                self.assertEqual(data["outputs"]["skip"], expected_skip)
                self.assertEqual(data["dispatches"], ["true"] if label == "vendor_on_earlier_revision" else [])

    def test_evidence_excludes_copilot_quota_stub_and_tags_fallback(self):
        collect = runpy.run_path("scripts/review-evidence.py")["collect"]
        pr = dict(head=dict(sha="H"), base=dict(sha="B", ref="main"), labels=[])
        reviews = [
            dict(
                id=10,
                commit_id="H",
                submitted_at="now",
                state="COMMENTED",
                user=dict(login="copilot-pull-request-reviewer[bot]", type="Bot"),
                body="Copilot was unable to review this pull request because the user who requested the review has insufficient remaining quota.",
            ),
            dict(
                id=11,
                commit_id="H",
                submitted_at="now",
                state="COMMENTED",
                user=dict(login="copilot-pull-request-reviewer[bot]", type="Bot"),
                body="<!-- ccr-overview-v2 -->\n### Changes recommended",
            ),
        ]
        meta = dict(head="H", base="main", baseSha="B", verdict="approved")
        comment = dict(
            id=20,
            created_at="now",
            updated_at="now",
            node_id="IC_kw_20",
            user=dict(login="reviewerbot[bot]"),
            body="<h3>Code Review Summary</h3>\r\n"
                 '<!-- pr-review-provenance:v1 {"head_sha":"H","trigger":"copilot_fallback"} -->\r\n'
                 "<!-- pr-review-meta " + json.dumps(meta) + " -->",
        )
        edit_statuses = json.dumps([{
            "data": {
                "repository": {
                    "pullRequest": {
                        "comments": {
                            "nodes": [{"id": "IC_kw_20", "lastEditedAt": None}],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        },
                    },
                },
            },
        }])
        with patch(
            "subprocess.check_output",
            side_effect=[
                json.dumps(pr),
                json.dumps([reviews]),
                "[]",
                json.dumps([[comment]]),
                edit_statuses,
            ],
        ):
            rows = collect("mv2sa/example", 1, review_bot="reviewerbot[bot]")["evidence"]
        self.assertEqual([r["id"] for r in rows], [11, 20])
        self.assertEqual(rows[1]["trigger"], "copilot_fallback")
