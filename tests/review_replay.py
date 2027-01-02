"""Run selected workflow steps against a small, durable GitHub fixture."""

from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

import test_central_review as central
import test_review_evidence as evidence
from test_coderabbit_pilot import STEP as QUALIFY_STEP
from test_review_failures import SCRIPT as INFERENCE_SCRIPT
from test_sensitive_review_gate import INTAKE_WF, PUBLICATION_HELPER, REVIEW_WF, make_review_body


DRIVER = Path(__file__).with_name("fixtures") / "review_replay.js"
SCRIPTS = {
    step["id"]: step["with"]["script"]
    for workflow in (INTAKE_WF, REVIEW_WF)
    for job in workflow["jobs"].values()
    for step in job.get("steps", [])
    if "id" in step and "script" in step.get("with", {})
}
for name, job, prefix in (
    ("review_failure", "review", "Record failed central review attempt"),
    ("gate_failure", "gate", "Post central gate failure attempt marker"),
):
    SCRIPTS[name] = next(step["with"]["script"] for step in REVIEW_WF["jobs"][job]["steps"]
                         if step.get("name", "").startswith(prefix))
SCRIPTS["qualify"] = QUALIFY_STEP["with"]["script"]
SCRIPTS["provenance"] = INTAKE_WF["jobs"]["provenance"]["steps"][0]["with"]["script"]
BOT = "github-actions[bot]"
APP_SLUG = "spell-decomposer"
APP = f"{APP_SLUG}[bot]"
COPILOT = "copilot-pull-request-reviewer[bot]"
HEAD, BASE, NEXT_HEAD = "a" * 40, "b" * 40, "c" * 40
GATE = "mv2sa/review-gate"
CREATED = datetime(2026, 1, 2, tzinfo=timezone.utc)
WORKFLOW_TREE = "1" * 40
NATIVE_RULE = {"type": "copilot_code_review", "parameters": {
    "review_on_push": False, "review_draft_pull_requests": False,
}}
REQUIRED_CHECK = {"type": "required_status_checks", "parameters": {
    "required_status_checks": [{"context": "Validate"}],
}}


def timestamp(milliseconds):
    return datetime.fromtimestamp(milliseconds / 1000, timezone.utc).isoformat().replace("+00:00", "Z")


def rotation_policy(*covered):
    return dict(enabled=True, reviewMode="advisory", start="2026-01-01T00:00:00Z",
                workflowTreeSha=WORKFLOW_TREE, requiredChecks=["Validate"],
                coveredUntil={provider: "2026-01-03T00:00:00Z" for provider in covered},
                qualified={provider: BOT for provider in covered})


class Replay:
    def __init__(self, *, draft=False, path="src/example.js", author="mv2sa", fork=False):
        repository = dict(id=42, name="example", full_name="mv2sa/example", owner={"login": "mv2sa"},
                          private=False, visibility="public", archived=False, fork=False, default_branch="main")
        pr = central.CentralReviewTests().make_pr(number=7, head=HEAD, base_sha=BASE, draft=draft,
                                                  author=author, created_at=CREATED.isoformat().replace("+00:00", "Z"),
                                                  repo_full="outsider/example" if fork else repository["full_name"])
        pr.update(additions=1, deletions=1, changed_files=1, body="Synthetic change",
                  author_association="OWNER" if author == "mv2sa" else "CONTRIBUTOR")
        pr["base"]["repo"] = repository
        self.state = dict(
            pr=pr, repository=repository, now=int(CREATED.timestamp() * 1000), nextId=100,
            comments=[], reviews=[], timeline=[], statuses=[], checks=[],
            files=[dict(filename=path, status="modified", additions=1, deletions=1, changes=2, patch="+change")],
            permissions={"mv2sa": "admin", "maintainer": "write", "outsider": "read"},
            rules=[NATIVE_RULE, REQUIRED_CHECK], workflowTree=WORKFLOW_TREE,
        )

    @property
    def pr(self):
        return self.state["pr"]

    @property
    def labels(self):
        return {label["name"] for label in self.pr["labels"]}

    def advance(self, seconds):
        self.state["now"] += seconds * 1000

    def _stamp(self):
        self.advance(1)
        self.state["nextId"] += 1
        return {"id": self.state["nextId"], "created_at": timestamp(self.state["now"])}

    def event(self, action, *, label=None, before=None):
        payload = dict(action=action, pull_request=deepcopy(self.pr))
        if label is not None:
            payload["label"] = {"name": label}
        if before is not None:
            payload["before"] = before
        return payload

    def set_draft(self, draft):
        if self.pr["draft"] == draft:
            raise AssertionError("Draft state must change before creating a new transition")
        self.pr["draft"] = draft
        action = "converted_to_draft" if draft else "ready_for_review"
        # The timeline records the platform change once, even if its webhook is replayed.
        self.state["timeline"].append(dict(self._stamp(), event=action, actor={"login": "mv2sa", "type": "User"}))
        return self.event(action)

    def label(self, name, actor="mv2sa", *, remove=False):
        action = "unlabeled" if remove else "labeled"
        if (name in self.labels) != remove:
            raise AssertionError(f"{action} needs a real label state change: {name}")
        if remove:
            self.pr["labels"] = [label for label in self.pr["labels"] if label["name"] != name]
        else:
            self.pr["labels"].append({"name": name})
        self.state["timeline"].append(dict(self._stamp(), event=action, label={"name": name},
                                          actor={"login": actor, "type": "Bot" if actor.endswith("[bot]") else "User"}))
        return self.event(action, label=name)

    def comment(self, actor, body):
        stamp = self._stamp()
        user = {"login": actor, "type": "Bot" if actor.endswith("[bot]") else "User"}
        issue = f"https://api.github.com/repos/{self.state['repository']['full_name']}/issues/{self.pr['number']}"
        self.state["comments"].append(dict(
            stamp,
            node_id=f"IC_kw_{stamp['id']}",
            user=user,
            issue_url=issue,
            updated_at=stamp["created_at"],
            body=body,
        ))
        self.state["timeline"].append(dict(stamp, event="commented", actor=user))
        return stamp["id"]

    def request(self, actor="maintainer"):
        return self.comment(actor, f"/review {self.pr['head']['sha']} {self.pr['base']['sha']}")

    def assessment(self, actor, text="Reviewed the change.", *, head=None, state="COMMENTED"):
        stamp = self._stamp()
        self.state["reviews"].append(dict(id=stamp["id"], submitted_at=stamp["created_at"],
                                          user={"login": actor, "type": "Bot" if actor.endswith("[bot]") else "User"},
                                          commit_id=head or self.pr["head"]["sha"], state=state, body=text))

    def snapshot(self):
        return dict(EXPECTED_HEAD=self.pr["head"]["sha"], EXPECTED_BASE_SHA=self.pr["base"]["sha"],
                    EXPECTED_BASE_REF=self.pr["base"]["ref"])

    def step(self, name, *, event=None, event_name="workflow_dispatch", run=19, env=None,
             fault=None, change=None, publisher=BOT, cwd=None, caller_repo=None):
        number = str(self.pr["number"])
        context = dict(repo=dict(owner="mv2sa", repo=caller_repo or self.state["repository"]["name"]),
                       serverUrl="https://github.com", eventName=event_name, payload=event or {}, runId=run)
        data = dict(state=self.state, script=SCRIPTS[name], context=context,
                    fault=fault, change=change, publisher=publisher)
        result = subprocess.run(
            ["node", str(DRIVER)], input=json.dumps(data), text=True, capture_output=True,
            env={"PATH": os.environ["PATH"], "PR_NUMBER": number, "NUMBER": number,
                 "GITHUB_RUN_ATTEMPT": "1", "REVIEW_DISPATCH_CODE": str(central.DISPATCH_HELPER),
                 **(env or {})}, cwd=cwd, timeout=10, check=True,
        )
        receipt = json.loads(result.stdout)
        self.state = receipt.pop("state")
        return receipt

    def intake(self, event=None, *, invalidate=False, enable_gate=True, **options):
        return self.step("sync", event=event, event_name="pull_request_target" if event else "workflow_dispatch",
                         env=dict(ENABLE_REVIEW_GATE=str(enable_gate).lower(), REQUIRE_ISSUE="false",
                                  INVALIDATE_APPROVAL=str(invalidate).lower(), REVIEW_BOT_LOGIN=APP,
                                  SENSITIVE_PATH_REGEX=INTAKE_WF[True]["workflow_call"]["inputs"]["sensitive-path-regex"]["default"]),
                         **options)

    def scan(self, policy=None, *, activity=(), **options):
        name, number = self.state["repository"]["name"], self.pr["number"]
        key = f"{name}#{number}"
        options.setdefault("workflowTree", self.state["workflowTree"])
        out = central.CentralReviewTests().run_scan(
            repos=[self.state["repository"]], prsByRepo={name: [self.pr]}, filesByPr={key: self.state["files"]},
            reviewsByPr={key: self.state["reviews"]}, commentsByPr={key: self.state["comments"]},
            eventsByPr={key: self.state["timeline"]}, rules=self.state["rules"],
            activityByRef={f"refs/heads/{self.pr['head']['ref']}": list(activity)},
            nowMs=self.state["now"], perms=self.state["permissions"], reviewBotLogin=APP,
            rotationPolicies={name: policy} if policy is not None else {}, **options,
        )["outputs"]
        if "error" in out:
            raise AssertionError(out["error"])
        return json.loads(out["targets"])

    def route(self, policy, *, target=None, protected=True, attempt=1, via_app=False, **options):
        target = target or dict(head_sha=self.pr["head"]["sha"], base_sha=self.pr["base"]["sha"],
                                base_ref=self.pr["base"]["ref"], comment_id=0)
        return self.step("route", publisher=APP if via_app else BOT, caller_repo=".github" if via_app else None, env=dict(
            CENTRAL_TRIGGER="rotation", ROTATION_PROTECTED=str(protected).lower(), ENABLE_REVIEW_GATE="false",
            GITHUB_RUN_ATTEMPT=str(attempt),
            TARGET_REPO=target.get("repo", self.state["repository"]["name"]) if via_app else "",
            APP_SLUG=APP_SLUG if via_app else "",
            CENTRAL_COMMENT_ID=str(target["comment_id"]), EXPECTED_HEAD=target["head_sha"],
            EXPECTED_BASE_SHA=target["base_sha"], EXPECTED_BASE_REF=target["base_ref"],
            REVIEW_BOT_LOGIN=APP if via_app else "", ROTATION_POLICIES=json.dumps({self.state["repository"]["name"]: policy}),
            AZURE="true", OPENAI="true", SENSITIVE_PATH_REGEX=r"^\.github/workflows/",
        ), **options)

    def pin_rotation(self, route, *, via_app=False, review_bot=None, **options):
        if review_bot is None:
            review_bot = APP if via_app else ""
        return self.step("pr", caller_repo=".github" if via_app else None, env=dict(
            ROTATE="true", ENABLE_REVIEW_GATE="false", ROUTED_HEAD=route["head"],
            TARGET_REPO=self.state["repository"]["name"] if via_app else "", REVIEW_BOT_LOGIN=review_bot,
            ROUTED_BASE_SHA=route["baseSha"], ROUTED_BASE_REF=route["baseRef"],
            ROUTE_REPO_ID=route["repoId"], ROUTE_EXPIRES=route["expires"],
            RECEIPT_ID=route["receiptId"], ALLOW_HIGH_RISK=route["allowHighRisk"],
            REQUEST_ID=route.get("requestId", ""), REQUESTER=route.get("requester", ""), REQUEST_BODY=route["command"],
        ), **options)

    def publish(self, pinned, *, markdown=None, provenance=None, sensitive=False, rotate=False, round_number=1,
                comment_id=0, progress_id=0, patch_text="", via_app=False, **options):
        head, base, ref = (pinned[key] for key in ("head_sha", "base_sha", "base_ref"))
        paths = [file["filename"] for file in self.state["files"]]
        if provenance is None:
            model = dict(provider="openai", model="example", effort="medium")
            provenance = dict(configured=[model], succeeded=model, attempts=[dict(model, outcome="succeeded",
                              failure_category=None, http_status=None, exit_code=0)])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ctx = root / ".review-context"
            ctx.mkdir()
            (ctx / "changed-paths.json").write_text(json.dumps(paths))
            (ctx / "sensitive-paths.json").write_text(json.dumps(paths if sensitive else []))
            (ctx / "pr.patch").write_text(patch_text)
            (root / "review-provenance.json").write_text(json.dumps(provenance))
            (root / "review-comment.md").write_text(markdown if markdown is not None else make_review_body(head=head, base=ref))
            return self.step("post", cwd=root, caller_repo=".github" if via_app else None, env=dict(
                RUNNER_TEMP=directory, REVIEW_PUBLICATION_CODE=str(PUBLICATION_HELPER),
                REVIEW_HEAD_SHA=head, BASE_SHA=base, BASE_REF=ref, DEFAULT_BRANCH="main",
                REVIEW_ROUND=str(round_number), REVIEW_MODE="full" if round_number == 1 else "delta",
                TARGET_REPO=self.state["repository"]["name"] if via_app else "",
                ROTATE=str(rotate).lower(), ENABLE_REVIEW_GATE=str(not rotate).lower(),
                HANDLED_COMMENT_ID=str(comment_id), PROGRESS_COMMENT_ID=str(progress_id),
            ), **options)

    def collect(self, *, review_bot=APP, unavailable=None):
        path = f"repos/{self.state['repository']['full_name']}"
        number = self.pr["number"]
        pr_path = f"{path}/pulls/{number}"
        comments = [
            {
                **comment,
                "node_id": comment.get("node_id") or f"IC_kw_{comment['id']}",
            }
            for comment in self.state["comments"]
        ]
        pages = {f"{pr_path}/reviews?per_page=100": self.state["reviews"],
                 f"{pr_path}/comments?per_page=100": [],
                 f"{path}/issues/{number}/comments?per_page=100": comments}

        def reply(args, **kwargs):
            if args[:3] == ["gh", "api", "graphql"]:
                nodes = [
                    {
                        "id": comment.get("node_id") or f"IC_kw_{comment['id']}",
                        "lastEditedAt": comment.get("last_edited_at"),
                    }
                    for comment in comments
                ]
                return json.dumps([{
                    "data": {
                        "repository": {
                            "pullRequest": {
                                "comments": {
                                    "nodes": nodes,
                                    "pageInfo": {
                                        "hasNextPage": False,
                                        "endCursor": None,
                                    },
                                },
                            },
                        },
                    },
                }])
            if args == ["gh", "api", pr_path]:
                return json.dumps(self.pr)
            rows = pages[args[-1]]
            if args[:-1] != ["gh", "api", "--paginate", "--slurp"]:
                raise AssertionError(f"Unexpected evidence call: {args}")
            if unavailable and args[-1].endswith(unavailable):
                raise subprocess.CalledProcessError(1, args)
            return json.dumps([rows[:1], rows[1:]])

        with patch("subprocess.check_output", side_effect=reply):
            return evidence.collect(self.state["repository"]["full_name"], number, review_bot=review_bot)

    def latest(self):
        return self.reconstruct()["latest"]

    def reconstruct(self, *, statuses=None):
        if statuses is None:
            statuses = self.state["statuses"]
        statuses = [status for status in statuses if status["sha"] == self.pr["head"]["sha"]]
        data = self.collect()
        if data["merged"]:
            # The synthetic merge is a squash with a known first parent.
            data["mergeBaseSha"] = self.pr["base"]["sha"]
        return evidence.reconstruct(data, statuses, self.state["timeline"])


def infer(replay, route, responses):
    """Run the workflow shell with a fake CLI, clock, and public GitHub reads."""
    repo = replay.state["repository"]["full_name"]
    number = str(replay.pr["number"])
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / ".review-context").mkdir()
        (root / ".review-context/focus.txt").touch()
        for name, body in {
            "date": 'case "$1" in +%s) echo "${CLOCK%???}";; +%s%3N) echo "$CLOCK";; *) exit 1;; esac',
            "curl": '''api="$GITHUB_API_URL/repos/$REVIEW_REPOSITORY"
case "${@: -1}" in
  "$api/pulls/$PR_NUMBER") cat pr.json;;
  "$api") cat repo.json;;
  "$api/issues/comments/$REQUEST_ID") cat request.json;;
  *) exit 1;;
esac''',
            "opencode": '''while [[ "$1" != -m ]]; do shift; done
provider="${2%%/*}"
echo "$2" >> invocations
cat "$provider.jsonl"
exit "$(cat "$provider.exit")"''',
        }.items():
            program = root / name
            program.write_text("#!/bin/bash\nset -eu\n" + body + "\n")
            program.chmod(0o700)
        (root / "repo.json").write_text(json.dumps(replay.state["repository"]))
        (root / "pr.json").write_text(json.dumps(replay.pr))
        if route.get("requestId"):
            request = next(comment for comment in replay.state["comments"] if str(comment["id"]) == route["requestId"])
            (root / "request.json").write_text(json.dumps(request))
        for provider, (exit_code, events) in responses.items():
            (root / f"{provider}.jsonl").write_text("\n".join(map(json.dumps, events)) + "\n")
            (root / f"{provider}.exit").write_text(str(exit_code))
        result = subprocess.run(["bash", "-e", "-c", INFERENCE_SCRIPT], cwd=root, text=True, capture_output=True,
                                timeout=10, env=dict(PATH=f"{root}:/usr/bin:/bin", RUNNER_TEMP=directory,
                                ROTATE="true", REVIEW_REPOSITORY=repo, GITHUB_API_URL="https://api.github.com",
                                CLOCK=str(replay.state["now"]), ROUTE_EXPIRES=route["expires"], ROUTE_REPO_ID=route["repoId"],
                                ALLOW_HIGH_RISK=route["allowHighRisk"], ACTIVE_MODELS=route["models"],
                                REQUEST_ID=route.get("requestId", ""), REQUESTER=route.get("requester", ""),
                                REQUEST_BODY=route["command"],
                                PR_NUMBER=number, REVIEW_HEAD_SHA=route["head"], BASE_REF=route["baseRef"],
                                BASE_SHA=route["baseSha"], REVIEW_ROUND="1", REVIEW_MODE="full",
                                AZURE_API_KEY="synthetic-azure", AZURE_RESOURCE_NAME="example", OPENAI_API_KEY="synthetic-openai"))
        attempts = root / "invocations"
        verdict = root / "review-comment.md"
        return (result, attempts.read_text().splitlines() if attempts.exists() else [],
                verdict.read_text() if verdict.exists() else None, json.loads((root / "review-provenance.json").read_text()))
