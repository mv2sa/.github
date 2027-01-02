"""Exercise centralized cross-repo PR discovery and review-bot actor support without network calls."""
import base64
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml


CENTRAL_WF = yaml.safe_load(Path(".github/workflows/central-pr-review.yml").read_text())
SCAN_STEP = next(s for s in CENTRAL_WF["jobs"]["discover"]["steps"] if s.get("id") == "scan")
PR_REVIEW_WF = yaml.safe_load(Path(".github/workflows/pr-review.yml").read_text())
FALLBACK_STEP = next(s for s in PR_REVIEW_WF["jobs"]["gate"]["steps"] if s.get("id") == "copilot_fallback")
DISPATCH_HELPER = Path("scripts/review-dispatch.cjs").resolve()


class CentralReviewTests(unittest.TestCase):
    def test_scan_uses_only_the_running_workflow_revision_for_routing_code(self):
        discover = CENTRAL_WF["jobs"]["discover"]
        steps = discover["steps"]
        source = next(step for step in steps if step.get("id") == "routing-source")
        self.assertEqual(discover["if"],
                         "github.repository == 'mv2sa/.github' && github.ref == 'refs/heads/main'")
        self.assertEqual(CENTRAL_WF["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", discover)
        self.assertEqual(source["if"], "steps.config.outputs.ready == 'true'")
        self.assertRegex(source["uses"], r"^actions/checkout@[0-9a-f]{40}$")
        self.assertEqual(source["with"], {
            "repository": "mv2sa/.github",
            "ref": "${{ github.workflow_sha || '0000000000000000000000000000000000000000' }}",
            "persist-credentials": False,
            "sparse-checkout": "/scripts/central-review-routing.cjs\n/scripts/review-dispatch.cjs\n",
            "sparse-checkout-cone-mode": False,
        })
        self.assertLess(steps.index(source), next(i for i, step in enumerate(steps)
                                                if step.get("id") == "app_token"))
        self.assertNotIn("always()", SCAN_STEP["if"])
        self.assertIn("require('./scripts/central-review-routing.cjs')", SCAN_STEP["with"]["script"])
        self.assertIn("require('./scripts/review-dispatch.cjs')", SCAN_STEP["with"]["script"])

    def test_worker_loads_dispatch_decisions_from_the_exact_called_revision(self):
        gate = PR_REVIEW_WF["jobs"]["gate"]["steps"]
        worker = PR_REVIEW_WF["jobs"]["review"]["steps"]
        gate_source, worker_source = (
            next(step for step in steps if step.get("id") == "dispatch-source") for steps in (gate, worker)
        )
        self.assertEqual(gate_source["env"], {"REVIEW_WORKFLOW_SHA": "${{ job.workflow_sha }}"})
        self.assertEqual(worker_source["env"], gate_source["env"])
        self.assertEqual(worker_source["run"], gate_source["run"])
        self.assertEqual(gate_source["if"], FALLBACK_STEP["if"])
        pin_step = next(step for step in worker if step.get("id") == "pr")
        checkout = next(step for step in worker if step.get("uses", "").startswith("actions/checkout@"))
        self.assertLess(gate.index(gate_source), gate.index(FALLBACK_STEP))
        self.assertLess(worker.index(worker_source), worker.index(pin_step))
        self.assertLess(worker.index(pin_step), worker.index(checkout))
        for step in (FALLBACK_STEP, pin_step):
            self.assertEqual(step["env"]["REVIEW_DISPATCH_CODE"], "${{ steps.dispatch-source.outputs.path }}")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            curl = root / "curl"
            curl.write_text('''#!/bin/bash
[[ "$1" == -q && "$*" != *--location* && "$*" != *--header* ]] || exit 99
[[ "${@: -1}" == "https://raw.githubusercontent.com/mv2sa/.github/$REVIEW_WORKFLOW_SHA/scripts/review-dispatch.cjs" ]] || exit 98
if [[ "$HTTP_STATUS" == 404 ]]; then exit 22; fi
cp "$FIXTURE" "${@: -4:1}"
printf '%s' "$HTTP_STATUS"
''')
            curl.chmod(0o755)
            output = root / "output"
            for sha, status, code in (("", "200", 1), ("main", "200", 1), ("a" * 40, "302", 1),
                                      ("a" * 40, "404", 22), ("a" * 40, "200", 0)):
                with self.subTest(sha=sha, status=status):
                    output.write_text("")
                    run = subprocess.run(["bash", "-e", "-c", worker_source["run"]], env=dict(
                        PATH=f"{root}:{os.environ['PATH']}", RUNNER_TEMP=temp, GITHUB_OUTPUT=str(output),
                        REVIEW_WORKFLOW_SHA=sha, HTTP_STATUS=status, FIXTURE=str(DISPATCH_HELPER),
                    ), capture_output=True, text=True)
                    self.assertEqual(run.returncode, code, run.stderr)
                    if code:
                        self.assertEqual(output.read_text(), "")
                    else:
                        path = Path(output.read_text().strip().removeprefix("path="))
                        self.assertEqual(path.parent.parent, root)
                        self.assertEqual(path.read_bytes(), DISPATCH_HELPER.read_bytes())

    def test_routing_decisions_can_run_without_github_or_environment(self):
        script = r"""
        const assert = require('node:assert/strict');
        const routing = require('./scripts/central-review-routing.cjs');
        assert.deepEqual(routing.parseReviewCommand(' /review full ASTRA π $HOME\r\n/ignored'), {
          commentBody: '/review full π $HOME', tierOverride: 'high',
        });
        assert.deepEqual(routing.tierFromRequest('routine', [{name: 'Security'}]),
          {tier: 'routine', reason: 'command:sol'});
        assert.equal(routing.tierFromRequest('', null), null);
        assert.deepEqual(routing.tierFromFiles([
          {filename: 'docs/old.md', previous_filename: 'src/auth.js'},
        ], 800, 10), {tier: 'high', reason: 'strict_risk_path'});
        assert.deepEqual(routing.tierFromFiles([{filename: 'src/main.js', additions: 800}], 800, 10),
          {tier: 'high', reason: 'prod_lines=800>=800'});
        const testPaths = ['src/tests/main.js', 'src/__tests__/main.js', 'src/TEST_main.PY',
          'src/main_test.go', 'src/main.spec.ts'];
        assert.deepEqual(routing.tierFromFiles(testPaths.map(filename => ({filename, additions: 800})), 800, 10),
          {tier: 'routine', reason: 'prod_lines=0,prod_files=0'});
        const productionPaths = ['src/contests/main.js', 'src/test_main.py.bak', 'src/main_test.go/data.js'];
        assert.deepEqual(routing.tierFromFiles(productionPaths.map(filename => ({filename, additions: 800})), 800, 10),
          {tier: 'high', reason: 'prod_lines=2400>=800'});
        assert.deepEqual(routing.orderModels('mv2sa/repo', 1, ['a#high'], ['a#high', 'b']), {
          models: 'a#high,b', delta_models: 'a#high,b',
        });
        assert.equal(routing.isBenchmarkPr('mv2sa/repo', 1, routing.parseBenchmarkPercent('')), false);
        assert.equal(routing.isBenchmarkPr('mv2sa/repo', 1, routing.parseBenchmarkPercent('101.5')), true);
        const repo = {name: 'repo', owner: {login: 'MV2SA'}, full_name: 'MV2SA/Repo', private: true};
        const filters = {ownerLower: 'mv2sa', allowPrivate: false, requestedRepo: 'REPO',
          allowSet: routing.parseRepoList('repo', 'mv2sa'), excludeSet: new Set()};
        assert.equal(routing.isEligibleRepo(repo, filters), false);
        assert.equal(routing.isEligibleRepo(repo, {...filters, allowPrivate: true}), true);
        assert.equal(routing.isEligibleRepo(repo, {...filters, allowPrivate: true,
          excludeSet: routing.parseRepoList('MV2SA/Repo', 'mv2sa')}), false);
        """
        subprocess.run(["node", "-e", script], check=True)

    def run_scan(self, **case):
        harness = r"""
        const data = JSON.parse(process.env.CASE);
        if (data.nowMs !== undefined) Date.now = () => data.nowMs;
        const outputs = {}, notices = [];
        const context = { repo: { owner: 'mv2sa', repo: '.github' } };
        const repos = data.repos ?? [
          { name: 'agent-toolkit', full_name: 'mv2sa/agent-toolkit', owner: { login: 'mv2sa' }, archived: false, fork: false },
          { name: 'fork-repo', full_name: 'mv2sa/fork-repo', owner: { login: 'mv2sa' }, archived: false, fork: true },
          { name: 'other-owner', full_name: 'someone/other-owner', owner: { login: 'someone' }, archived: false, fork: false },
        ];
        const prsByRepo = data.prsByRepo ?? {};
        const commentsByPr = data.commentsByPr ?? {};
        const reviewsByPr = data.reviewsByPr ?? {};
        const eventsByPr = data.eventsByPr ?? {};
        const filesByPr = data.filesByPr ?? {};
        const intakeByRepo = data.intakeByRepo ?? {};
        const perms = data.perms ?? { mv2sa: 'admin' };
        const github = {
          request: async (_route, {ref}) => {
            if (data.activityError) throw Error('activity unavailable');
            return {data: data.activityByRef?.[ref] ?? []};
          },
          paginate: async (fn, params) => typeof fn === 'function' ? fn(params) : data.rules ?? [
            {type:'copilot_code_review',parameters:{review_on_push:false,review_draft_pull_requests:false}},
            {type:'required_status_checks',parameters:{required_status_checks:[{context:'Validate'}]}},
          ],
          rest: {
            apps: {
              listReposAccessibleToInstallation: async () => repos,
            },
            pulls: {
              list: async ({ repo }) => prsByRepo[repo] ?? [],
              get: async ({ repo, pull_number }) => ({ data: (prsByRepo[repo] ?? []).find(p => p.number === pull_number) }),
              listFiles: async ({ repo, pull_number }) => filesByPr[`${repo}#${pull_number}`] ?? [],
              listReviews: async ({ repo, pull_number }) => reviewsByPr[`${repo}#${pull_number}`] ?? [],
            },
            issues: {
              listComments: async ({ repo, issue_number }) => (commentsByPr[`${repo}#${issue_number}`] ?? [])
                .map(comment => ({created_at:'2026-01-02',updated_at:'2026-01-02',...comment})),
              listEvents: async ({ repo, issue_number }) => eventsByPr[`${repo}#${issue_number}`] ?? [],
            },
            repos: {
              getCollaboratorPermissionLevel: async ({ username }) => {
                if (!(username in perms)) throw Error('404');
                return { data: { permission: perms[username], role_name: perms[username] } };
              },
              getBranch: async ({repo}) => ({data:{protected:true,commit:{sha:prsByRepo[repo][0].base.sha},
                protection:{required_status_checks:{contexts:data.classicChecks ?? []}}}}),
              getContent: async ({ repo, path }) => {
                if (path === '.github') return {data:[{path:'.github/workflows',type:'dir',sha:data.workflowTree || '1'.repeat(40)}]};
                if (!(repo in intakeByRepo)) throw Object.assign(Error('404'),{status:404});
                return { data: { content: Buffer.from(intakeByRepo[repo], 'utf8').toString('base64') } };
              },
            },
          },
        };
        const core = {
          setOutput: (k, v) => { outputs[k] = v; },
          notice: (msg) => notices.push(msg),
          warning: (msg) => notices.push(msg),
        };
        (async () => {
        """
        script = harness + SCAN_STEP["with"]["script"] + """
        })().catch(e => { outputs.error = e.message; }).finally(() => console.log(JSON.stringify({ outputs, notices })));
        """
        env = dict(
            CASE=json.dumps(case),
            REVIEW_BOT_LOGIN=case.get("reviewBotLogin", "mv2sa-pr-reviewer[bot]"),
            ALLOW_REPOS=case.get("allowRepos", ""),
            EXCLUDE_REPOS=case.get("excludeRepos", ""),
            ALLOW_PRIVATE_REPOS="true" if case.get("allowPrivate") else "false",
            ENABLE_GATE_DISPATCH="true" if case.get("enableGateDispatch") else "false",
            PR_REVIEW_ROUTINE_MODELS=case.get(
                "prReviewRoutineModels",
                "openai/gpt-6.2-sol#medium,azure/gpt-6.2-sol#medium",
            ),
            PR_REVIEW_HIGH_MODELS=case.get(
                "prReviewHighModels",
                "openai/gpt-6.3-astra#medium,azure/gpt-6.3-astra#medium",
            ),
            ASTRA_PROD_LINES=str(case.get("astraProdLines", 800)),
            ASTRA_PROD_FILES=str(case.get("astraProdFiles", 10)),
            BENCHMARK_PCT=str(case.get("benchmarkPct", 0)),
            ROTATION_POLICIES=json.dumps(case.get("rotationPolicies", {})),
            ROTATION_PROTECTED="false" if case.get("unprotected") else "true",
            INPUT_REPO=case.get("inputRepo", ""),
            INPUT_PR=str(case.get("inputPr", 0)),
            INPUT_COMMENT_BODY=case.get("inputCommentBody", "/review"),
            INPUT_FORCE="true" if case.get("inputForce") else "false",
            EVENT_NAME=case.get("eventName", "schedule"),
            ACTOR=case.get("actor", "mv2sa"),
            PATH=os.environ["PATH"],
        )
        res = subprocess.run(["node", "-e", script], env=env, capture_output=True, text=True, check=True)
        return json.loads(res.stdout)

    def make_pr(self, number=57, head="a" * 40, base_sha="b" * 40, base_ref="main",
                repo_full="mv2sa/agent-toolkit", author="mv2sa", draft=False,
                created_at="2026-01-01T00:00:00Z", labels=None, requested=None):
        return {
            "number": number,
            "state": "open",
            "draft": draft,
            "created_at": created_at,
            "head": {"sha": head, "ref": "feature", "repo": {"full_name": repo_full}},
            "base": {"sha": base_sha, "ref": base_ref},
            "user": {"login": author, "type": "User"},
            "labels": [{"name": l} for l in (labels or [])],
            "requested_reviewers": [{"login": r} for r in (requested or [])],
        }

    def test_central_caller_binds_environment_secrets_by_name(self):
        declared = PR_REVIEW_WF[True]["workflow_call"]["secrets"]
        self.assertEqual(
            CENTRAL_WF["jobs"]["review"]["secrets"],
            {name: "${{ secrets." + name + " }}" for name in declared},
        )

    def test_legacy_pr_comment_tokens_allow_writes_only_to_the_target_repo(self):
        for job, writer_name, token_id in (
            ("gate", "Claim the legacy reviewer before leaving the assignment lock", "app_token"),
            ("gate-failure", "Post central gate failure attempt marker", "gate_fail_token"),
        ):
            with self.subTest(writer=writer_name):
                steps = PR_REVIEW_WF["jobs"][job]["steps"]
                writer = next(step for step in steps if step.get("name") == writer_name)
                token_inputs = next(step["with"] for step in steps if step.get("id") == token_id)
                self.assertIn(f"steps.{token_id}.outputs.token", writer["with"]["github-token"])
                self.assertEqual(token_inputs["repositories"], "${{ inputs.target-repo }}")
                self.assertEqual(token_inputs["permission-pull-requests"], "write")

    def test_gate_failure_and_review_publication_share_the_pr_queue(self):
        jobs = PR_REVIEW_WF["jobs"]
        failure = jobs["gate-failure"]
        self.assertEqual(failure["needs"], "gate")
        self.assertIn("needs.gate.result == 'failure'", failure["if"])
        self.assertIn("central-pr-review.yml@refs/heads/main", failure["if"])
        self.assertEqual(failure["environment"], "central-review")
        self.assertEqual(failure["permissions"], {})
        self.assertEqual(failure["concurrency"], jobs["review"]["concurrency"])
        self.assertEqual(failure["concurrency"]["queue"], "max")
        self.assertNotEqual(failure["concurrency"]["group"], jobs["gate"]["concurrency"]["group"])

    def test_discover_picks_up_manual_review_and_deduplicates_after_bot_response(self):
        pr = self.make_pr()
        # Pending maintainer /review comment -> discovered as manual trigger (bounded to line 1).
        out = self.run_scan(
            enableGateDispatch=True,
            prsByRepo={"agent-toolkit": [pr]},
            commentsByPr={"agent-toolkit#57": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review full focus on auth\nsecond line ignored"},
            ]},
            intakeByRepo={"agent-toolkit": "on:\n  workflow_dispatch:\n"},
        )["outputs"]
        self.assertEqual(out["has_targets"], "true")
        targets = json.loads(out["targets"])
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["trigger"], "manual")
        self.assertEqual(targets[0]["comment_body"], "/review full focus on auth")
        self.assertEqual(targets[0]["comment_id"], 10)
        self.assertTrue(targets[0]["enable_review_gate"])

        # Reusable workflow_call-only pr-intake.yml (like mv2sa/.github) must NOT enable review-gate dispatch.
        reusable = self.run_scan(
            enableGateDispatch=True,
            prsByRepo={"agent-toolkit": [pr]},
            commentsByPr={"agent-toolkit#57": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
            ]},
            intakeByRepo={"agent-toolkit": "on:\n  workflow_call:\njobs:\n  x:\n    steps:\n      - run: echo workflow_dispatch\n"},
        )["outputs"]
        self.assertFalse(json.loads(reusable["targets"])[0]["enable_review_gate"])

        # Private repos and excluded repos cannot be bypassed via inputRepo.
        private_repo = {
            "name": "secret-repo", "full_name": "mv2sa/secret-repo",
            "owner": {"login": "mv2sa"}, "archived": False, "fork": False, "private": True,
        }
        self.assertEqual(self.run_scan(
            repos=[private_repo], inputRepo="secret-repo",
            prsByRepo={"secret-repo": [self.make_pr(repo_full="mv2sa/secret-repo")]},
        )["outputs"]["has_targets"], "false")
        self.assertEqual(self.run_scan(
            excludeRepos="mv2sa/agent-toolkit", inputRepo="agent-toolkit",
            prsByRepo={"agent-toolkit": [pr]},
        )["outputs"]["has_targets"], "false")

        # After central bot posts a review (or failed attempt) with higher comment id -> skipped,
        # but a concurrent request #11 arriving before failure #12 (commentId: 10) is NOT discarded.
        for marker in (
            f'<h3>Code Review Summary</h3>\n<!-- pr-review-provenance:v1 {{"handled_comment_id":10}} -->\n<!-- pr-review-meta {{"head":"{pr["head"]["sha"]}","base":"main","baseSha":"{pr["base"]["sha"]}","verdict":"approved"}} -->',
            f'Central automated PR review failed.\n<!-- pr-review-attempt {{"head":"{pr["head"]["sha"]}","base":"main","baseSha":"{pr["base"]["sha"]}","commentId":10}} -->',
        ):
            done = self.run_scan(
                prsByRepo={"agent-toolkit": [pr]},
                commentsByPr={"agent-toolkit#57": [
                    {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
                    {"id": 12, "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"}, "body": marker},
                ]},
            )["outputs"]
            self.assertEqual(done["has_targets"], "false")

            concurrent = self.run_scan(
                prsByRepo={"agent-toolkit": [pr]},
                commentsByPr={"agent-toolkit#57": [
                    {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
                    {"id": 11, "user": {"login": "mv2sa", "type": "User"}, "body": "/review full"},
                    {"id": 12, "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"}, "body": marker},
                ]},
            )["outputs"]
            self.assertEqual(concurrent["has_targets"], "true")
            self.assertEqual(json.loads(concurrent["targets"])[0]["comment_id"], 11)

    def test_discover_handles_copilot_failure_and_silent_skip_safely(self):
        pr = self.make_pr(number=58)
        # Explicit Copilot quota failure triggers copilot_fallback.
        quota = self.run_scan(
            prsByRepo={"agent-toolkit": [pr]},
            reviewsByPr={"agent-toolkit#58": [{
                "id": 99, "commit_id": pr["head"]["sha"], "state": "COMMENTED",
                "user": {"login": "copilot-pull-request-reviewer[bot]"},
                "body": "Copilot was unable to review this pull request because the user who requested the review has insufficient remaining quota.",
            }]},
            intakeByRepo={"agent-toolkit": "enable-review-gate: false\n"},
        )["outputs"]
        self.assertEqual(quota["has_targets"], "true")
        t = json.loads(quota["targets"])[0]
        self.assertEqual(t["trigger"], "copilot_fallback")
        self.assertFalse(t["enable_review_gate"])

        # A later push does not make first-round Copilot activity disappear.
        silent = self.run_scan(
            prsByRepo={"agent-toolkit": [pr]},
            eventsByPr={"agent-toolkit#58": [
                {"event": "copilot_work_started", "created_at": "2026-01-01T00:02:00Z"},
            ]},
        )["outputs"]
        self.assertEqual(silent["has_targets"], "false")

        # An old commit can be pushed after ready. Compare GitHub's push time,
        # and preserve the existing first-round fallback when it is witnessed.
        for pushed, expected in (("2025-12-31T23:59:59Z", "true"), ("2026-01-01T00:00:10Z", "false")):
            with self.subTest(pushed=pushed):
                out = self.run_scan(
                    prsByRepo={"agent-toolkit": [pr]},
                    activityByRef={"refs/heads/feature": [{"after": pr["head"]["sha"], "timestamp": pushed}]},
                )["outputs"]
                self.assertEqual(out["has_targets"], expected)
        self.assertEqual(self.run_scan(
            prsByRepo={"agent-toolkit": [pr]}, activityError=True,
        )["outputs"]["has_targets"], "false")

        # Fork PR, approved PR, Copilot active, or substantive Copilot review -> all skipped.
        for label, overrides in [
            ("fork_pr", dict(prsByRepo={"agent-toolkit": [self.make_pr(repo_full="external/agent-toolkit")]})),
            ("approved_pr", dict(prsByRepo={"agent-toolkit": [self.make_pr(labels=["review:approved"])]})),
            ("copilot_requested", dict(prsByRepo={"agent-toolkit": [self.make_pr(requested=["Copilot"])]})),
            ("copilot_succeeded", dict(
                prsByRepo={"agent-toolkit": [pr]},
                reviewsByPr={"agent-toolkit#58": [{
                    "id": 100, "commit_id": pr["head"]["sha"], "state": "COMMENTED",
                    "user": {"login": "copilot-pull-request-reviewer[bot]"},
                    "body": "<!-- ccr-overview-v2 -->\n### Approval recommended",
                }]},
            )),
            ("external_repo_rejected", dict(inputRepo="other-org/evil")),
        ]:
            with self.subTest(case=label):
                out = self.run_scan(**overrides)["outputs"]
                self.assertEqual(out["has_targets"], "false")

    def test_rotation_owns_new_ready_pr_without_using_legacy_fallback(self):
        repo = {"id": 42, "name": "agent-toolkit", "full_name": "mv2sa/agent-toolkit",
                "owner": {"login": "mv2sa"}, "private": False, "default_branch": "main"}
        policy = {"enabled": True, "start": "2026-01-01T00:00:00Z", "reviewMode": "advisory",
                  "workflowTreeSha": "1" * 40, "requiredChecks": ["Validate"]}
        pr = self.make_pr(number=57)
        for native in ("absent", "requested", "completed", "quota"):
            with self.subTest(native=native):
                ready = {**pr, "requested_reviewers": [{"login": "Copilot"}] if native == "requested" else []}
                native_review = {"user": {"login": "copilot-pull-request-reviewer[bot]"},
                                 "commit_id": pr["head"]["sha"], "state": "COMMENTED",
                                 "body": "Copilot was unable to review this pull request: quota." if native == "quota"
                                 else "Substantive assessment"}
                outputs = self.run_scan(
                    repos=[repo], prsByRepo={"agent-toolkit": [ready]}, benchmarkPct=100,
                    rotationPolicies={"agent-toolkit": policy},
                    reviewsByPr={"agent-toolkit#57": [native_review] if native in ("quota", "completed") else []},
                )["outputs"]
                [target] = json.loads(outputs["targets"])
                self.assertEqual(target["trigger"], "rotation")
                self.assertEqual(target["head_sha"], pr["head"]["sha"])
                self.assertEqual(target["base_sha"], pr["base"]["sha"])
                self.assertFalse(target["enable_review_gate"])

        for case, ready, settings in (
            ("draft", {**pr, "draft": True}, policy),
            ("paused", pr, {**policy, "enabled": False}),
            ("mandatory", pr, {**policy, "reviewMode": "required"}),
            ("pre-existing", {**pr, "created_at": "2025-12-31T23:59:59Z"}, policy),
            ("fork", self.make_pr(repo_full="external/agent-toolkit"), policy),
        ):
            with self.subTest(case=case):
                outputs = self.run_scan(
                    repos=[repo], prsByRepo={"agent-toolkit": [ready]}, benchmarkPct=100,
                    rotationPolicies={"agent-toolkit": settings},
                    reviewsByPr={"agent-toolkit#57": [{"commit_id": pr["head"]["sha"],
                                                     "state": "COMMENTED", "user": {"login": "Copilot"}}]},
                    eventsByPr={"agent-toolkit#57": [{"event": "copilot_work_started"}]},
                )["outputs"]
                self.assertEqual(outputs["has_targets"], "false")

        latest = {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"}
        for overrides in (
            {"classicChecks": ["mv2sa/review-gate"]}, {"unprotected": True},
            {"workflowTree": "2" * 40}, {"intakeByRepo": {"agent-toolkit": "on:\n  workflow_dispatch:\n"}},
        ):
            with self.subTest(admission=overrides):
                outputs = self.run_scan(
                    repos=[repo], prsByRepo={"agent-toolkit": [pr]}, rotationPolicies={"agent-toolkit": policy},
                    commentsByPr={"agent-toolkit#57": [latest]}, **overrides,
                )["outputs"]
                self.assertEqual(json.loads(outputs["targets"])[0]["trigger"], "manual")

    def test_rotation_receipts_prevent_legacy_force_and_later_automatic_review(self):
        repo = {"id": 42, "name": "agent-toolkit", "full_name": "mv2sa/agent-toolkit",
                "owner": {"login": "mv2sa"}, "private": False, "default_branch": "main"}
        policy = {"enabled": True, "start": "2026-01-01T00:00:00Z", "reviewMode": "advisory",
                  "workflowTreeSha": "1" * 40, "requiredChecks": ["Validate"]}
        pr = self.make_pr(labels=["reviewer:copilot", "reviewer:sourcery"])
        dispatch = {"id": 22, "user": {"login": "github-actions[bot]"},
                    "body": "<!-- mv2sa-dispatch:42:57:v1:sourcery:" + "a" * 64 + " -->\nDispatch recorded."}
        old = {"id": 21, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"}
        arguments = dict(repos=[repo], prsByRepo={"agent-toolkit": [pr]},
                         commentsByPr={"agent-toolkit#57": [old, dispatch]}, benchmarkPct=100)
        self.assertEqual(self.run_scan(
            **arguments, rotationPolicies={"agent-toolkit": policy},
        )["outputs"]["has_targets"], "false")
        # Pause or rollback cannot hand previous assignments to force, benchmark or fallback.
        self.assertEqual(self.run_scan(
            **arguments, inputForce=True, inputRepo="agent-toolkit", inputPr=57, eventName="workflow_dispatch",
        )["outputs"]["has_targets"], "false")
        # A new command against a different base does not authorize this comparison.
        bound = f"/review {pr['head']['sha']} {pr['base']['sha']}"
        fresh = {**old, "id": 23, "body": bound.replace(pr["base"]["sha"], "c" * 40)}
        arguments["commentsByPr"]["agent-toolkit#57"].append(fresh)
        self.assertEqual(self.run_scan(
            **arguments, rotationPolicies={"agent-toolkit": policy},
        )["outputs"]["has_targets"], "false")
        fresh["body"] = bound
        [target] = json.loads(self.run_scan(
            **arguments, rotationPolicies={"agent-toolkit": policy},
        )["outputs"]["targets"])
        self.assertEqual(target["trigger"], "rotation")
        self.assertEqual(target["comment_id"], 23)

    def test_existing_legacy_claim_is_not_moved_into_rotation(self):
        pr = self.make_pr()
        repo = {"id": 42, "name": "agent-toolkit", "full_name": "mv2sa/agent-toolkit",
                "owner": {"login": "mv2sa"}, "private": False, "default_branch": "main"}
        policy = {"enabled": True, "start": "2025-12-31", "reviewMode": "advisory",
                  "workflowTreeSha": "1" * 40, "requiredChecks": ["Validate"]}
        comments = [{"id": 10, "user": {"login": "github-actions[bot]"},
                     "body": "<!-- mv2sa-legacy-custom:42:57:v1 -->"},
                    {"id": 11, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"}]
        out = self.run_scan(repos=[repo], prsByRepo={"agent-toolkit": [pr]},
                            rotationPolicies={"agent-toolkit": policy},
                            commentsByPr={"agent-toolkit#57": comments})["outputs"]
        self.assertEqual(json.loads(out["targets"])[0]["trigger"], "manual")

    def test_qualification_reservation_fences_only_its_pr_from_legacy_benchmark(self):
        repo = {"id": 1494876355, "name": "agent-toolkit", "full_name": "mv2sa/agent-toolkit",
                "owner": {"login": "mv2sa"}, "private": False, "default_branch": "main"}
        prs = [self.make_pr(number=n) for n in (76, 77)]
        copilot = [{"user": {"login": "copilot-pull-request-reviewer[bot]"},
                    "commit_id": prs[0]["head"]["sha"], "state": "COMMENTED", "body": "Reviewed."}]
        out = self.run_scan(
            repos=[repo], prsByRepo={"agent-toolkit": prs}, benchmarkPct=100, reviewBotLogin="spell-decomposer[bot]",
            commentsByPr={"agent-toolkit#76": [{"id": 10, "user": {"login": "spell-decomposer[bot]"},
                "body": "<!-- mv2sa-assignment:1494876355:76:v1:coderabbit -->\nQualification only."}]},
            reviewsByPr={f"agent-toolkit#{pr['number']}": copilot for pr in prs},
        )["outputs"]
        targets = json.loads(out["targets"])
        self.assertEqual([(target["pr_number"], target["trigger"]) for target in targets], [(77, "benchmark")])

    def test_rotation_deferrals_leave_capacity_for_required_legacy_work(self):
        import hashlib
        from datetime import datetime, timezone
        now = datetime(2026, 1, 3, tzinfo=timezone.utc)
        timestamp = now.isoformat()
        now_ms = int(now.timestamp() * 1000)
        repos = [
            {"id": i, "name": name, "full_name": f"mv2sa/{name}", "owner": {"login": "mv2sa"},
             "private": False, "default_branch": "main"}
            for i, name in ((42, "advisory"), (43, "mandatory"))
        ]
        advisory = [self.make_pr(number=n, repo_full="mv2sa/advisory") for n in range(1, 6)]
        mandatory = self.make_pr(repo_full="mv2sa/mandatory", labels=["reviewer:codeant", "review:approved"])
        policy = {"enabled": True, "start": "2025-12-31", "reviewMode": "advisory",
                  "workflowTreeSha": "1" * 40, "requiredChecks": ["Validate"]}
        comments = {"mandatory#57": [{"id": 2, "user": {"login":"mv2sa", "type":"User"}, "body":"/review"}]}
        args = dict(repos=repos, prsByRepo={"advisory": advisory, "mandatory": [mandatory]},
                    rotationPolicies={"advisory": policy, "mandatory": policy}, commentsByPr=comments,
                    intakeByRepo={"mandatory": "on:\n  workflow_dispatch:\n"}, enableGateDispatch=True)
        first = json.loads(self.run_scan(nowMs=now_ms, **args)["outputs"]["targets"])
        self.assertTrue(all(target["repo"] == "advisory" for target in first))
        next_batch = json.loads(self.run_scan(nowMs=now_ms + 300000, **args)["outputs"]["targets"])
        self.assertEqual(next_batch[0]["repo"], "mandatory")
        for pr in advisory:
            digest = hashlib.sha256(json.dumps([pr["head"]["sha"], pr["base"]["sha"], "main"],
                                                separators=(",", ":")).encode()).hexdigest()
            comments[f"advisory#{pr['number']}"] = [{"id": 5, "created_at": timestamp,
                "user": {"login":"github-actions[bot]"},
                "body": f"<!-- mv2sa-rotation-deferred:42:{pr['number']}:v1:{digest} -->"}]
        [target] = json.loads(self.run_scan(nowMs=now_ms, **args)["outputs"]["targets"])
        self.assertEqual((target["repo"], target["trigger"], target["enable_review_gate"]),
                         ("mandatory", "manual", True))
        resumed = json.loads(self.run_scan(nowMs=now_ms + 1800000, **args)["outputs"]["targets"])
        self.assertTrue(any(target["trigger"] == "rotation" for target in resumed))

    def test_discover_rotates_round1_and_delta_models_deterministically_per_pr(self):
        seen_routine_round1 = set()
        seen_high_round1 = set()
        for num in range(1, 21):
            pr = self.make_pr(number=num)
            out = self.run_scan(
                prsByRepo={"agent-toolkit": [pr]},
                filesByPr={f"agent-toolkit#{num}": [{"filename": "src/ui.ts", "additions": 100, "deletions": 20}]},
                commentsByPr={f"agent-toolkit#{num}": [
                    {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
                ]},
            )["outputs"]
            target = json.loads(out["targets"])[0]
            self.assertEqual(target["tier"], "routine")
            r1 = target["models"].split(",")
            r2 = target["delta_models"].split(",")
            seen_routine_round1.add(",".join(r1[:2]))
            self.assertEqual(len(r1), 4)
            self.assertEqual(len(r2), 4)
            self.assertNotEqual(r1[0], r2[0], "Round 2+ must start with the alternate provider")
            self.assertEqual(set(r1[:2]), {"openai/gpt-6.2-sol#medium", "azure/gpt-6.2-sol#medium"})
            self.assertEqual(set(r1[2:]), {"openai/gpt-6.3-astra#medium", "azure/gpt-6.3-astra#medium"})
            self.assertEqual(set(r2[:2]), {"openai/gpt-6.2-sol#medium", "azure/gpt-6.2-sol#medium"})
            self.assertEqual(set(r2[2:]), {"openai/gpt-6.3-astra#medium", "azure/gpt-6.3-astra#medium"})

            # Same PR marked high-complexity uses Astra first, with Sol as cross-tier last-resort fallback.
            high_out = self.run_scan(
                prsByRepo={"agent-toolkit": [pr]},
                filesByPr={f"agent-toolkit#{num}": [{"filename": "src/engine.ts", "additions": 850, "deletions": 10}]},
                commentsByPr={f"agent-toolkit#{num}": [
                    {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
                ]},
            )["outputs"]
            ht = json.loads(high_out["targets"])[0]
            self.assertEqual(ht["tier"], "high")
            hr1 = ht["models"].split(",")
            hr2 = ht["delta_models"].split(",")
            seen_high_round1.add(",".join(hr1[:2]))
            self.assertEqual(hr1[0].split("/")[0], r1[0].split("/")[0])
            self.assertEqual(set(hr1[:2]), {"openai/gpt-6.3-astra#medium", "azure/gpt-6.3-astra#medium"})
            self.assertEqual(set(hr1[2:]), {"openai/gpt-6.2-sol#medium", "azure/gpt-6.2-sol#medium"})
            self.assertNotEqual(hr1[0], hr2[0])

        # Both provider orderings appear across PR numbers in both tiers.
        self.assertEqual(seen_routine_round1, {
            "openai/gpt-6.2-sol#medium,azure/gpt-6.2-sol#medium",
            "azure/gpt-6.2-sol#medium,openai/gpt-6.2-sol#medium",
        })
        self.assertEqual(seen_high_round1, {
            "openai/gpt-6.3-astra#medium,azure/gpt-6.3-astra#medium",
            "azure/gpt-6.3-astra#medium,openai/gpt-6.3-astra#medium",
        })

        # Noise (docs, lockfiles including Bun, snapshots) and test files (including Go _test.go)
        # do not inflate prod counters into Astra, and fractional thresholds < 1 fall back to defaults.
        noisy_pr = self.make_pr(number=42)
        noisy = json.loads(self.run_scan(
            astraProdLines=0.5,
            astraProdFiles=0.5,
            prsByRepo={"agent-toolkit": [noisy_pr]},
            filesByPr={"agent-toolkit#42": [
                {"filename": "package-lock.json", "additions": 3000, "deletions": 500},
                {"filename": "bun.lock", "additions": 1200, "deletions": 0},
                {"filename": "bun.lockb", "additions": 1200, "deletions": 0},
                {"filename": "docs/guide.md", "additions": 1200, "deletions": 0},
                {"filename": "tests/big.test.ts", "additions": 1500, "deletions": 0},
                {"filename": "pkg/engine_test.go", "additions": 1500, "deletions": 0},
                {"filename": "src/author.ts", "additions": 50, "deletions": 10},
                {"filename": "src/tokenizer.ts", "additions": 50, "deletions": 10},
                {"filename": "src/secretary.py", "additions": 50, "deletions": 10},
            ]},
            commentsByPr={"agent-toolkit#42": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
            ]},
        )["outputs"]["targets"])[0]
        self.assertEqual(noisy["tier"], "routine")

        # Strict risk paths (including compound names and renames into test directories),
        # >= 10 prod files, risk:high label, and /review astra override route to high;
        # /review sol overrides back to routine while stripping the tier keyword from focus text.
        for idx, file_entry in enumerate([
            {"filename": "src/auth/session.ts", "additions": 20, "deletions": 5},
            {"filename": "src/authn.ts", "additions": 10, "deletions": 2},
            {"filename": "src/authenticate.ts", "additions": 10, "deletions": 2},
            {"filename": "src/cryptographic.py", "additions": 10, "deletions": 2},
            {"filename": "src/tokens.ts", "additions": 10, "deletions": 2},
            {"filename": "tests/test_session.py", "previous_filename": "src/auth/session.py", "additions": 5, "deletions": 5},
        ], start=430):
            strict = json.loads(self.run_scan(
                prsByRepo={"agent-toolkit": [self.make_pr(number=idx)]},
                filesByPr={f"agent-toolkit#{idx}": [file_entry]},
                commentsByPr={f"agent-toolkit#{idx}": [
                    {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
                ]},
            )["outputs"]["targets"])[0]
            self.assertEqual(strict["tier"], "high", f"Expected high tier for {file_entry}")

        many_files = json.loads(self.run_scan(
            prsByRepo={"agent-toolkit": [self.make_pr(number=44)]},
            filesByPr={"agent-toolkit#44": [
                {"filename": f"src/m{i}.ts", "additions": 10, "deletions": 5} for i in range(10)
            ]},
            commentsByPr={"agent-toolkit#44": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
            ]},
        )["outputs"]["targets"])[0]
        self.assertEqual(many_files["tier"], "high")

        labeled = json.loads(self.run_scan(
            prsByRepo={"agent-toolkit": [self.make_pr(number=45, labels=["risk:high"])]},
            filesByPr={"agent-toolkit#45": [{"filename": "src/a.ts", "additions": 5, "deletions": 1}]},
            commentsByPr={"agent-toolkit#45": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
            ]},
        )["outputs"]["targets"])[0]
        self.assertEqual(labeled["tier"], "high")

        cmd_astra = json.loads(self.run_scan(
            prsByRepo={"agent-toolkit": [self.make_pr(number=46)]},
            filesByPr={"agent-toolkit#46": [{"filename": "src/a.ts", "additions": 5, "deletions": 1}]},
            commentsByPr={"agent-toolkit#46": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review full astra check locking"},
            ]},
        )["outputs"]["targets"])[0]
        self.assertEqual(cmd_astra["tier"], "high")
        self.assertEqual(cmd_astra["comment_body"], "/review full check locking")

        cmd_sol = json.loads(self.run_scan(
            prsByRepo={"agent-toolkit": [self.make_pr(number=47, labels=["risk:high"])]},
            filesByPr={"agent-toolkit#47": [{"filename": "src/auth/session.ts", "additions": 900, "deletions": 0}]},
            commentsByPr={"agent-toolkit#47": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review sol quick check"},
            ]},
        )["outputs"]["targets"])[0]
        self.assertEqual(cmd_sol["tier"], "routine")
        self.assertEqual(cmd_sol["comment_body"], "/review quick check")

        # Single-model configuration (when both tiers use the same single model) deduplicates cleanly.
        single = json.loads(self.run_scan(
            prReviewRoutineModels="azure/gpt-6.2-sol#medium",
            prReviewHighModels="azure/gpt-6.2-sol#medium",
            prsByRepo={"agent-toolkit": [self.make_pr(number=7)]},
            filesByPr={"agent-toolkit#7": [{"filename": "src/a.ts", "additions": 10, "deletions": 2}]},
            commentsByPr={"agent-toolkit#7": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
            ]},
        )["outputs"]["targets"])[0]
        self.assertEqual(single["models"], "azure/gpt-6.2-sol#medium")
        self.assertEqual(single["delta_models"], "azure/gpt-6.2-sol#medium")

        # Active in-progress comment (21 min ago, inside 22-min window) prevents duplicate concurrent dispatch;
        # stale progress comment (23 min ago, outside 22-min window) does not block retry.
        from datetime import datetime, timedelta, timezone
        now_utc = datetime.now(timezone.utc)
        inside_ts = (now_utc - timedelta(minutes=21)).strftime("%Y-%m-%dT%H:%M:%SZ")
        outside_ts = (now_utc - timedelta(minutes=23)).strftime("%Y-%m-%dT%H:%M:%SZ")
        prog_pr = self.make_pr(number=48)
        active_prog = self.run_scan(
            prsByRepo={"agent-toolkit": [prog_pr]},
            commentsByPr={"agent-toolkit#48": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
                {
                    "id": 11,
                    "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                    "body": f'Dissecting...\n<!-- pr-review-progress {{"head":"{prog_pr["head"]["sha"]}","base":"main","baseSha":"{prog_pr["base"]["sha"]}","commentId":10,"startedAt":"{inside_ts}"}} -->',
                },
            ]},
        )["outputs"]
        self.assertEqual(active_prog["has_targets"], "false")

        stale_prog = self.run_scan(
            prsByRepo={"agent-toolkit": [prog_pr]},
            commentsByPr={"agent-toolkit#48": [
                {"id": 10, "user": {"login": "mv2sa", "type": "User"}, "body": "/review"},
                {
                    "id": 11,
                    "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                    "body": f'Dissecting...\n<!-- pr-review-progress {{"head":"{prog_pr["head"]["sha"]}","base":"main","baseSha":"{prog_pr["base"]["sha"]}","commentId":10,"startedAt":"{outside_ts}"}} -->',
                },
            ]},
        )["outputs"]
        self.assertEqual(stale_prog["has_targets"], "true")

    def test_discover_samples_blind_benchmark_prs_when_copilot_succeeded(self):
        # At 20% benchmark rate across 100 PRs where Copilot succeeded, roughly 1-in-5 are sampled
        # deterministically with trigger='benchmark' and enable_review_gate=False.
        sampled = []
        for num in range(1, 101):
            pr = self.make_pr(number=num)
            out = self.run_scan(
                benchmarkPct=20,
                enableGateDispatch=True,
                prsByRepo={"agent-toolkit": [pr]},
                reviewsByPr={f"agent-toolkit#{num}": [{
                    "id": 100 + num, "commit_id": pr["head"]["sha"], "state": "COMMENTED",
                    "user": {"login": "copilot-pull-request-reviewer[bot]"},
                    "body": "<!-- ccr-overview-v2 -->\n### Approval recommended",
                }]},
                intakeByRepo={"agent-toolkit": "on:\n  workflow_dispatch:\n"},
            )["outputs"]
            if out["has_targets"] == "true":
                t = json.loads(out["targets"])[0]
                self.assertEqual(t["trigger"], "benchmark")
                self.assertEqual(t["head_sha"], pr["head"]["sha"])
                self.assertFalse(t["enable_review_gate"])
                sampled.append(num)
        self.assertGreaterEqual(len(sampled), 10)
        self.assertLessEqual(len(sampled), 35)

        # At 0% (or invalid fractional 0.5%), succeeded Copilot PRs are never sampled.
        sample_pr = self.make_pr(number=sampled[0])
        for pct in (0, 0.5, -5, "bad"):
            off = self.run_scan(
                benchmarkPct=pct,
                prsByRepo={"agent-toolkit": [sample_pr]},
                reviewsByPr={f"agent-toolkit#{sampled[0]}": [{
                    "id": 500, "commit_id": sample_pr["head"]["sha"], "state": "COMMENTED",
                    "user": {"login": "copilot-pull-request-reviewer[bot]"},
                    "body": "<!-- ccr-overview-v2 -->\n### Approval recommended",
                }]},
            )["outputs"]
            self.assertEqual(off["has_targets"], "false")

        # Repeat scan after Spell Decomposer posts an advisory benchmark review does not re-trigger.
        covered = self.run_scan(
            benchmarkPct=100,
            prsByRepo={"agent-toolkit": [sample_pr]},
            reviewsByPr={f"agent-toolkit#{sampled[0]}": [{
                "id": 500, "commit_id": sample_pr["head"]["sha"], "state": "COMMENTED",
                "user": {"login": "copilot-pull-request-reviewer[bot]"},
                "body": "<!-- ccr-overview-v2 -->\n### Approval recommended",
            }]},
            commentsByPr={f"agent-toolkit#{sampled[0]}": [{
                "id": 600, "user": {"login": "mv2sa-pr-reviewer[bot]", "type": "Bot"},
                "body": f'<h3>Code Review Summary</h3>\n<!-- pr-review-provenance:v1 {{"trigger":"benchmark"}} -->\n<!-- pr-review-advisory {{"head":"{sample_pr["head"]["sha"]}","base":"main","baseSha":"{sample_pr["base"]["sha"]}","verdict":"approved","benchmark":true}} -->',
            }]},
        )["outputs"]
        self.assertEqual(covered["has_targets"], "false")

        # pr-intake.yml must ignore benchmark advisory comments (even with needs-changes/tradeoff/evidence),
        # while still honoring normal non-benchmark advisory reviews.
        intake_wf = yaml.safe_load(Path(".github/workflows/pr-intake.yml").read_text())
        source = intake_wf["jobs"]["intake"]["steps"][0]["with"]["script"]
        parser = source[source.index("const latestReviewBotMeta ="):source.index("// Read latest non-pending")]
        script = """
        const assert = require('node:assert/strict');
        const listComments = async () => [
          { id: 1, created_at: 't1', user: { login: 'mv2sa-pr-reviewer[bot]' },
            body: '<h3>Code Review Summary</h3>\\n<!-- pr-review-provenance:v1 {"trigger":"copilot_fallback"} -->\\n<!-- pr-review-advisory {"head":"H","base":"main","verdict":"approved"} -->' },
          { id: 2, created_at: 't2', user: { login: 'mv2sa-pr-reviewer[bot]' },
            body: '<h3>Code Review Summary</h3>\\n<!-- pr-review-provenance:v1 {"trigger":"benchmark"} -->\\n<!-- pr-review-advisory {"head":"H","base":"main","verdict":"needs-changes","tradeoff":true,"needsEvidence":true,"benchmark":true} -->' },
          { id: 3, created_at: 't3', user: { login: 'mv2sa-pr-reviewer[bot]' },
            body: '<h3>Code Review Summary</h3>\\n<!-- pr-review-provenance:v1 {"trigger":"benchmark"} -->\\n<!-- pr-review-advisory {"head":"H","base":"main","verdict":"needs-changes","tradeoff":true} -->' },
        ];
        (async () => {
        """ + parser + """
          const res = await latestReviewBotMeta('H', 'main');
          assert.equal(res.id, 1);
          assert.equal(res.meta.verdict, 'approved');
          assert.equal(res.meta.advisory, true);
        })();
        """
        subprocess.run(
            ["node", "-e", script],
            env={**os.environ, "REVIEW_BOT_LOGIN": "mv2sa-pr-reviewer[bot]"},
            check=True,
        )

    def test_pr_intake_and_evidence_trust_optional_central_bot_login(self):
        intake_wf = yaml.safe_load(Path(".github/workflows/pr-intake.yml").read_text())
        source = intake_wf["jobs"]["intake"]["steps"][0]["with"]["script"]
        parser = source[source.index("const latestReviewBotMeta ="):source.index("// Read latest non-pending")]
        script = """
        const assert = require('node:assert/strict');
        const listComments = async () => [
          { id: 1, created_at: 'now', user: { login: 'mv2sa-pr-reviewer[bot]' },
            body: '<h3>Code Review Summary</h3>\\n<!-- pr-review-meta {"head":"H","base":"main","verdict":"approved"} -->' },
          { id: 2, created_at: 'now', user: { login: 'untrusted[bot]' },
            body: '<h3>Code Review Summary</h3>\\n<!-- pr-review-meta {"head":"H","base":"main","verdict":"needs-changes"} -->' },
        ];
        (async () => {
        """ + parser + """
          const res = await latestReviewBotMeta('H', 'main');
          assert.equal(res.id, 1);
          assert.equal(res.meta.verdict, 'approved');
        })();
        """
        subprocess.run(
            ["node", "-e", script],
            env={**os.environ, "REVIEW_BOT_LOGIN": "mv2sa-pr-reviewer[bot]"},
            check=True,
        )

        collect = runpy.run_path("scripts/review-evidence.py")["collect"]
        pr = dict(head=dict(sha="H"), base=dict(sha="B", ref="main"), labels=[])
        meta = dict(head="H", base="main", baseSha="B", verdict="approved")
        comment = dict(
            id=42,
            created_at="now",
            updated_at="now",
            node_id="IC_kw_42",
            user=dict(login="mv2sa-pr-reviewer[bot]"),
            body="<h3>Code Review Summary</h3>\n"
                 '<!-- pr-review-provenance:v1 {"head_sha":"H","trigger":"copilot_fallback"} -->\n'
                 "<!-- pr-review-meta " + json.dumps(meta) + " -->",
        )
        edit_statuses = json.dumps([{
            "data": {
                "repository": {
                    "pullRequest": {
                        "comments": {
                            "nodes": [{"id": "IC_kw_42", "lastEditedAt": None}],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        },
                    },
                },
            },
        }])
        with patch(
            "subprocess.check_output",
            side_effect=[json.dumps(pr), "[]", "[]", json.dumps([[comment]]), edit_statuses],
        ):
            rows = collect("mv2sa/example", 1, review_bot="mv2sa-pr-reviewer[bot]")["evidence"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["actor"], "custom")
        self.assertEqual(rows[0]["trigger"], "copilot_fallback")

    def test_central_copilot_fallback_gate_in_pr_review(self):
        harness = r"""
        const outputs = {}, notices = [];
        const context = { eventName: 'schedule', payload: {}, repo: { owner: 'mv2sa', repo: '.github' } };
        const pr = {
          number: 57, state: 'open', draft: false, created_at: '2026-01-01T00:00:00Z',
          head: { sha: 'abc', repo: { full_name: 'mv2sa/agent-toolkit' } },
          base: { sha: 'def', ref: 'main' },
          labels: [], requested_reviewers: [], user: { login: 'mv2sa', type: 'User' },
        };
        const github = {
          paginate: async fn => fn(),
          rest: {
            pulls: { get: async () => ({ data: pr }), listReviews: async () => [] },
            issues: { listComments: async () => [], listEvents: async () => [] },
            repos: { getCollaboratorPermissionLevel: async () => ({ data: { permission: 'admin', role_name: 'admin' } }) },
          },
        };
        const core = { setOutput: (k, v) => { outputs[k] = v; }, notice: m => notices.push(m) };
        (async () => {
        """ + FALLBACK_STEP["with"]["script"] + """
        })().catch(e => { outputs.error = e.message; }).finally(() => console.log(JSON.stringify({ outputs, notices })));
        """
        env = dict(
            PATH=os.environ["PATH"],
            NUMBER="57",
            ROTATE="false",
            TARGET_REPO="agent-toolkit",
            CENTRAL_TRIGGER="copilot_fallback",
            EXPECTED_HEAD="abc",
            EXPECTED_BASE_SHA="def",
            EXPECTED_BASE_REF="main",
            REVIEW_BOT_LOGIN="mv2sa-pr-reviewer[bot]",
            GITHUB_RUN_ATTEMPT="1",
            REVIEW_DISPATCH_CODE=str(DISPATCH_HELPER),
        )
        res = subprocess.run(["node", "-e", harness], env=env, capture_output=True, text=True, check=True)
        out = json.loads(res.stdout)["outputs"]
        self.assertEqual(out, {
            "allowed": "true",
            "event": "pull_request",
            "prNumber": "57",
            "head": "abc",
            "baseRef": "main",
            "baseSha": "def",
        })
