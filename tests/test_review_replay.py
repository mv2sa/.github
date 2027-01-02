"""Replay ordered GitHub events through the production review and intake steps."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import unittest

import yaml

import test_reconcile_review_gates as reconcile
from review_replay import APP, BASE, BOT, COPILOT, GATE, HEAD, NEXT_HEAD, WORKFLOW_TREE, Replay, infer, rotation_policy, timestamp
from test_coderabbit_pilot import READY_LABEL_SKIP
from test_pr_provenance import make_body, make_valid_payload
from test_sensitive_review_gate import make_review_body, run_trust_step


def fault(method, status=503, at=None):
    return dict(method=method, status=status, at=at)


def pin_values(replay):
    return dict(head_sha=replay.pr["head"]["sha"], base_sha=replay.pr["base"]["sha"], base_ref=replay.pr["base"]["ref"])


def review_env(pinned):
    return dict(REVIEW_HEAD_SHA=pinned["head_sha"], BASE_SHA=pinned["base_sha"], BASE_REF=pinned["base_ref"])


def review_records(replay, prefix):
    return [comment for comment in replay.state["comments"] if comment["body"].startswith(prefix)]


def watcher_event(head=HEAD, event="pull_request_review", conclusion="success"):
    return dict(action="completed", workflow_run=dict(
        conclusion=conclusion, event=event, head_sha=head, head_repository={"full_name": "mv2sa/example"},
        pull_requests=[{"number": 7}],
    ))


class ReviewReplayTests(unittest.TestCase):
    def effects(self, result):
        self.assertIsNone(result["error"], result)
        return result["effects"]

    def gate(self, replay, state, reason=None, *, head=None):
        head = head or replay.pr["head"]["sha"]
        matching = [s for s in replay.state["statuses"] if s["sha"] == head and s["context"] == GATE]
        self.assertTrue(matching, f"Missing {GATE} status for {head}")
        self.assertEqual(matching[-1]["state"], state, matching[-1])
        if reason is not None:
            self.assertIn(reason, matching[-1]["description"])

    def legacy_env(self, target):
        return dict(CENTRAL_TRIGGER=target["trigger"], TARGET_REPO=target["repo"], EXPECTED_HEAD=target["head_sha"],
                    EXPECTED_BASE_SHA=target["base_sha"], EXPECTED_BASE_REF=target["base_ref"],
                    COMMAND_ID=str(target["comment_id"]), CENTRAL_TRIGGER_COMMENT_ID=str(target["comment_id"]),
                    COMMENTER=target["commenter"], REVIEW_BOT_LOGIN=APP)

    def gate_failure_env(self, target):
        return dict(review_env(target), TARGET_REPO=target["repo"], TRIGGER=target["trigger"],
                    COMMENT_ID=str(target["comment_id"]), REVIEW_BOT_LOGIN=APP,
                    GATE_FAILED="true", PIN_INCOMPLETE="true")

    def test_findings_correction_and_authorized_review_through_intake(self):
        replay = Replay()
        replay.label("owner:keep")
        opened = replay.event("opened")
        self.assertEqual(self.effects(replay.intake(opened)), [
            ["status", GATE, HEAD, "pending"], ["label+", "size:XS"],
            ["label+", "review:needed"], ["status", GATE, HEAD, "failure"],
        ])
        replay.assessment(
            COPILOT,
            "### Changes requested\nP1: Validate the response before using it.",
        )
        self.assertEqual(replay.scan(), [])
        command = replay.request()
        [target] = replay.scan()
        self.assertEqual((target["trigger"], target["head_sha"], target["comment_id"]), ("manual", HEAD, command))
        legacy = self.legacy_env(target)
        claim = replay.step("claim", env=legacy, publisher=APP, caller_repo=".github")
        [effect] = self.effects(claim)
        self.assertEqual(effect[0], "comment")
        self.assertEqual(claim["outputs"]["allowed"], "true")
        first = replay.step("pr", env=legacy, caller_repo=".github")
        self.assertEqual(self.effects(first), [])
        self.assertEqual(first["outputs"]["skip"], "false")
        inline = [{"path": "src/example.js", "line": 1, "severity": "P1", "title": "Missing result",
                   "body": "Handle the missing result before returning."}]
        findings = (make_review_body(head=HEAD, verdict="needs-changes")
                    .replace("**Blockers:** 0 (0 P0 Critical, 0 P1 High)", "**Blockers:** 1 (0 P0 Critical, 1 P1 High)")
                    .replace("No technical blockers in this pass.", f"<!-- pr-review-inline {json.dumps(inline)} -->"))
        posted = replay.publish(first["outputs"], markdown=findings, comment_id=command, publisher=APP, via_app=True,
                                patch_text="diff --git a/src/example.js b/src/example.js\n"
                                           "--- a/src/example.js\n+++ b/src/example.js\n@@ -1 +1 @@\n-old\n+change\n")
        self.assertEqual([e[0] for e in self.effects(posted)], ["comment", "review", "dispatch"])
        self.assertEqual(posted["effects"][1], ["review", "COMMENT", HEAD])
        self.assertEqual(len(replay.collect()["hostedWrappers"]), 1)
        self.effects(replay.intake())
        self.gate(replay, "failure", "review:needs-changes")
        self.assertEqual(replay.labels, {"owner:keep", "size:XS", "review:needs-changes"})
        self.assertEqual(replay.scan(), [])
        duplicate = replay.step("pr", env=legacy, caller_repo=".github")
        self.assertEqual(self.effects(duplicate), [])
        self.assertEqual(duplicate["outputs"]["skip"], "true")

        replay.pr["head"]["sha"] = NEXT_HEAD
        pushed = replay.event("synchronize", before=HEAD)
        self.effects(replay.intake(pushed))
        self.assertEqual(self.effects(replay.intake(pushed)), [
            ["status", GATE, NEXT_HEAD, "pending"], ["status", GATE, NEXT_HEAD, "failure"],
        ])
        self.gate(replay, "failure", "review:needed")
        self.assertEqual(replay.scan(), [])  # First-round-only Copilot stays quiet.
        second_command = replay.request()
        [target] = replay.scan()
        self.assertEqual((target["head_sha"], target["comment_id"]), (NEXT_HEAD, second_command))
        self.assertEqual(self.effects(replay.step("claim", env=self.legacy_env(target), publisher=APP, caller_repo=".github")), [])
        second = replay.step("pr", env=self.legacy_env(target), caller_repo=".github")
        self.assertEqual(self.effects(second), [])
        self.assertEqual(second["outputs"]["skip"], "false")
        posted = replay.publish(second["outputs"], round_number=2, comment_id=second_command, publisher=APP, via_app=True)
        self.assertEqual(self.effects(posted)[1], ["dispatch", "pr-intake.yml", "main", {"pr-number": "7"}])
        self.effects(replay.intake())
        self.gate(replay, "success", "Approved")
        latest = replay.latest()
        self.assertTrue(latest["approvedOnFinal"])
        self.assertEqual([r["state"] for r in latest["finalRevision"]], ["approved"])
        self.assertEqual([r["head"] for r in latest["priorRevisions"]], [HEAD])
        self.assertNotIn("custom", {r["actor"] for r in replay.collect(review_bot=None)["evidence"]})
        self.assertEqual(len(review_records(replay, "<!-- mv2sa-legacy-custom:")), 1)
        self.assertEqual(replay.labels, {"owner:keep", "size:XS", "review:approved"})

    def test_legacy_claim_denial_is_not_execution_and_needs_a_new_request(self):
        replay = Replay()
        replay.assessment(COPILOT)
        command = replay.request()
        [target] = replay.scan()
        denied = replay.step("claim", env=self.legacy_env(target), publisher=APP, caller_repo=".github",
                             fault=fault("issues.createComment", status=403))
        self.assertIn("403", denied["error"])
        self.assertEqual(denied["effects"], [])
        self.assertNotIn("allowed", denied["outputs"])

        marker = replay.step("gate_failure", env=self.gate_failure_env(target),
                             publisher=APP, caller_repo=".github")
        self.assertEqual([e[0] for e in self.effects(marker)], ["comment"])
        self.assertIn("(gate failed)", replay.state["comments"][-1]["body"])
        self.assertEqual([row["actor"] for row in replay.collect()["evidence"]], [COPILOT])
        self.assertEqual(replay.scan(), [])
        command = replay.request()
        [target] = replay.scan()
        self.assertEqual(target["comment_id"], command)
        allowed = replay.step("claim", env=self.legacy_env(target), publisher=APP, caller_repo=".github")
        self.assertEqual([e[0] for e in self.effects(allowed)], ["comment"])
        self.assertEqual(allowed["outputs"]["allowed"], "true")

    def test_out_of_order_review_and_tradeoff_decisions(self):
        for first_name in ("review:approved", "human:tradeoff-approved"):
            with self.subTest(delivered_first=first_name):
                replay = Replay(path=".github/workflows/example.yml")
                old_needed = replay.label("review:needed", actor="maintainer")
                self.effects(replay.intake(replay.event("opened")))
                approvals = {
                    "review:approved": replay.label("review:approved", actor="maintainer"),
                    "human:tradeoff-approved": replay.label("human:tradeoff-approved"),
                }
                other = next(name for name in approvals if name != first_name)
                result = replay.intake(approvals[first_name], change={
                    "method": "pulls.get", "at": 2, "label": "owner:keep",
                })
                # The maintainer's unrelated label appears during the refresh.
                # Read the live label set after any removals made by the first phase.
                self.effects(result)
                self.gate(replay, "failure")
                self.effects(replay.intake(approvals[other]))
                self.gate(replay, "success", "(trade-off approved)")
                self.assertEqual(self.effects(replay.intake(old_needed)), [
                    ["status", GATE, HEAD, "pending"], ["status", GATE, HEAD, "success"],
                ])
                self.assertEqual(replay.labels, {"review:approved", "human:tradeoff-approved", "owner:keep", "size:XS"})

    def test_sensitive_technical_review_does_not_supply_human_signoff(self):
        path = ".github/workflows/example.yml"
        replay = Replay(path=path, author="outsider", fork=True)
        self.effects(replay.intake(replay.event("opened")))
        pinned = pin_values(replay)
        spoof = make_review_body(head=HEAD, tradeoff=True)
        replay.comment("outsider", spoof)
        replay.assessment("outsider", state="APPROVED")
        self.effects(replay.intake(replay.label("review:approved", actor="outsider")))
        self.gate(replay, "failure", "review:needed")
        self.assertEqual(replay.collect()["evidence"], [])

        trust = run_trust_step([path])
        self.assertEqual(trust["sensitivePaths"], [path])
        ready = replay.publish(pinned, sensitive=trust["outputs"]["sensitive_hit"] == "true", publisher=APP)
        self.assertEqual([e[0] for e in self.effects(ready)], ["comment", "dispatch"])
        self.effects(replay.intake())
        self.assertIn("review:approved", replay.labels)
        self.gate(replay, "failure", "human:tradeoff-review")
        self.effects(replay.intake(replay.label("human:tradeoff-approved", actor=APP)))
        self.gate(replay, "failure", "human:tradeoff-review")
        self.assertNotIn("human:tradeoff-approved", replay.labels)
        self.effects(replay.intake(replay.label("human:tradeoff-approved")))
        self.gate(replay, "success", "(trade-off approved)")

    def test_rapid_pushes_draft_close_reopen_and_stale_approval(self):
        replay = Replay()
        self.effects(replay.intake(replay.event("opened")))
        self.effects(replay.publish(pin_values(replay), publisher=APP))
        delayed_approval = replay.label("review:approved", actor="maintainer")
        self.effects(replay.intake(delayed_approval))
        self.gate(replay, "success")
        drafted = replay.set_draft(True)
        self.effects(replay.intake(drafted))
        self.gate(replay, "pending", "Draft PR")
        old_statuses = [s for s in replay.state["statuses"] if s["sha"] == HEAD]
        replay.pr["head"]["sha"] = NEXT_HEAD
        self.effects(replay.intake(replay.event("synchronize", before=HEAD)))
        self.assertNotIn("review:approved", replay.labels)
        replay.pr["head"]["sha"] = "d" * 40
        ready = replay.set_draft(False)
        latest = "e" * 40
        result = replay.intake(ready, change={"method": "pulls.get", "at": 2,
                                            "pr": {"head": {**replay.pr["head"], "sha": latest}}})
        self.assertEqual([e for e in self.effects(result) if e[0] == "status"], [
            ["status", GATE, "d" * 40, "pending"], ["status", GATE, latest, "pending"],
            ["status", GATE, latest, "failure"],
        ])
        self.effects(replay.intake(ready))  # Delayed ready job on the latest head.
        self.effects(replay.intake(delayed_approval))
        self.gate(replay, "failure", "review:needed")
        self.assertEqual([s for s in replay.state["statuses"] if s["sha"] == HEAD], old_statuses)
        self.assertFalse(replay.latest()["approvedOnFinal"])
        self.assertEqual(len(replay.latest()["staleApprovals"]), 1)

        interrupted = replay.intake(replay.event("edited"), change={
            "method": "pulls.get", "at": 2, "pr": {"state": "closed"},
        })
        self.assertEqual(self.effects(interrupted), [["status", GATE, latest, "pending"]])
        closed = replay.event("closed")
        prepared = replay.step("resolve", event=closed, event_name="pull_request_target",
                               env={"ENABLE_PROVENANCE_GATE": "true"})
        self.assertEqual(self.effects(prepared), [])
        self.assertEqual(prepared["outputs"]["pr_open"], "false")
        self.assertEqual(prepared["outputs"]["provenance_shas"], "[]")
        self.assertFalse(replay.collect()["merged"])
        self.assertEqual(replay.scan(), [])
        replay.pr["state"] = "open"
        self.effects(replay.intake(replay.event("reopened")))
        self.gate(replay, "failure", "review:needed")
        # The old Draft delivery can reach the writer after a newer Ready run.
        self.assertEqual(self.effects(replay.intake(drafted)), [
            ["status", GATE, latest, "pending"], ["status", GATE, latest, "failure"],
        ])
        self.assertIn("review:needed", replay.labels)

        # A newer ready transition can also arrive after the first live read.
        became_ready = replay.intake(replay.set_draft(True), change={
            "method": "pulls.get", "at": 2, "pr": {"draft": False},
        })
        self.assertEqual(self.effects(became_ready), [
            ["status", GATE, latest, "pending"], ["status", GATE, latest, "failure"],
        ])
        self.gate(replay, "failure", "review:needed")
        still_draft = replay.intake(replay.set_draft(True))
        self.assertIn(["label-", "review:needed"], self.effects(still_draft))
        self.gate(replay, "pending", "Draft PR")

    def test_changed_targets_refuse_delayed_publication(self):
        for change in ("head", "base sha", "base branch", "closed", "draft"):
            with self.subTest(change=change):
                replay = Replay()
                pinned = pin_values(replay)
                progress = replay.step("progress", env=review_env(pinned))
                [write] = self.effects(progress)
                self.assertEqual(write[0], "comment")
                if change == "head":
                    replay.pr["head"]["sha"] = NEXT_HEAD
                elif change == "base sha":
                    replay.pr["base"]["sha"] = "f" * 40
                elif change == "base branch":
                    replay.pr["base"]["ref"] = "release"
                elif change == "closed":
                    replay.pr["state"] = "closed"
                else:
                    replay.pr["draft"] = True
                posted = replay.publish(pinned, progress_id=write[1])
                if change in ("closed", "draft"):
                    self.assertEqual(self.effects(posted), [["delete", write[1]]])
                else:
                    self.assertIn("refusing to post stale verdict", posted["error"])
                    self.assertEqual(posted["effects"], [])
                self.assertEqual(replay.collect()["evidence"], [])
                self.assertEqual(replay.state["statuses"], [])

    def test_pending_status_and_durable_verdict_recover_after_api_failure(self):
        replay = Replay()
        self.effects(replay.intake(replay.event("opened")))
        post = replay.publish(pin_values(replay), publisher=APP, fault=fault("actions.createWorkflowDispatch"))
        self.assertIn("503", post["error"])
        self.assertEqual(post["outputs"]["posted"], "true")
        self.assertEqual(post["calls"]["actions.createWorkflowDispatch"], 3)
        self.assertEqual(post["effects"][1:], [["wait", 2000], ["wait", 4000], ["wait", 6000]])
        self.gate(replay, "failure", "review:needed")
        with self.assertRaises(subprocess.CalledProcessError):
            replay.collect(unavailable="issues/7/comments?per_page=100")

        failed = replay.intake(fault=fault("issues.listEventsForTimeline"))
        self.assertIn("503", failed["error"])
        self.assertEqual(failed["effects"], [["status", GATE, HEAD, "pending"]])
        self.gate(replay, "pending")
        self.assertIn("review:needed", replay.labels)
        self.effects(replay.intake())
        self.gate(replay, "success")

        blocked = replay.intake(invalidate=True, fault=fault("issues.removeLabel", status=403))
        self.assertIn("403", blocked["error"])
        self.assertEqual(blocked["effects"], [["status", GATE, HEAD, "pending"], ["status", GATE, HEAD, "failure"]])
        self.assertIn("review:approved", replay.labels)  # The revocation status was written first.
        self.gate(replay, "failure", "Re-review in progress")
        self.effects(replay.intake())
        self.gate(replay, "failure", "review:needed")
        self.assertNotIn("review:approved", replay.labels)
        self.assertEqual(len(replay.collect()["evidence"]), 1)  # No worker or republish on refresh.

    def test_approval_revocation_has_a_bounded_wait_before_rereview(self):
        replay = Replay()
        self.effects(replay.intake(replay.event("opened")))
        self.effects(replay.publish(pin_values(replay), publisher=APP))
        self.effects(replay.intake())
        self.gate(replay, "success")

        # The dispatched writer never completes. A worker must stop waiting and
        # leave the review unstarted. Its polling never revokes labels itself.
        timed_out = replay.step("pr")
        self.assertIn("Timed out waiting for pr-intake.yml to revoke", timed_out["error"])
        self.assertNotIn("skip", timed_out["outputs"])
        self.assertEqual(timed_out["effects"], [
            ["dispatch", "pr-intake.yml", "main", {"pr-number": "7", "invalidate-approval": "true"}],
            *([["wait", 3000]] * 20),
        ])
        self.assertEqual(len(replay.collect()["evidence"]), 1)
        self.effects(replay.intake(invalidate=True))
        self.gate(replay, "failure", "Re-review in progress")
        routed = replay.step("pr")
        self.assertEqual(self.effects(routed), [])
        self.assertEqual(routed["outputs"]["skip"], "false")

    def test_at_merge_coverage_and_required_status_are_independent(self):
        replay = Replay()
        self.effects(replay.intake(replay.event("opened")))
        self.effects(replay.publish(pin_values(replay), publisher=APP))
        self.effects(replay.intake())
        replay.advance(1)
        replay.pr.update(state="closed", merged_at=timestamp(replay.state["now"]), merge_commit_sha="d" * 40)
        before_merge = deepcopy(replay.state["statuses"])
        # A status webhook observed after merge cannot rewrite the at-merge result.
        replay.advance(1)
        replay.state["statuses"].append(dict(before_merge[-1], id=before_merge[-1]["id"] + 1,
                                            state="pending", created_at=timestamp(replay.state["now"])))
        data = replay.collect()
        repo = data["repo"]
        for statuses, expected in (
            (replay.state["statuses"], []),
            (replay.state["statuses"][-1:], [("review_gate_status_missing_at_merge", False, None)]),
        ):
            with self.subTest(status_evidence=len(statuses)):
                view = replay.reconstruct(statuses=statuses)
                self.assertTrue(view["atMerge"]["approvedOnFinal"])
                self.assertEqual(view["latest"]["gate"]["state"], "pending")
                item = reconcile.rec._evidence_entry(dict(data, reconstruction=view), 0)
                report = reconcile._evaluate(
                    [item], repo=repo,
                    policy=reconcile._policy(repo, gate="required", provenance="disabled"),
                    inventory=reconcile._inventory(reconcile._inventory_record(repo, gate="required", provenance="disabled")),
                )
                self.assertEqual(reconcile._codes(report, 7), expected)

    def test_sourcery_ready_assignment_trigger_cleanup_and_rereview(self):
        replay = Replay(draft=True, path="README.md")
        policy = rotation_policy("sourcery")
        self.assertEqual(replay.scan(policy), [])
        self.assertEqual(self.effects(replay.route(policy)), [])
        replay.set_draft(False)
        replay.assessment(COPILOT)
        replay.comment("coderabbitai[bot]", READY_LABEL_SKIP)
        [target] = replay.scan(policy)
        result = replay.route(policy, target=target)
        self.assertEqual([e[0] for e in self.effects(result)], ["label+", "comment", "comment", "label+", "label+", "comment"])
        self.assertEqual([e[1] for e in result["effects"] if e[0] == "label+"],
                         ["reviewer:copilot", "reviewer:sourcery", "sourcery-review"])
        self.assertNotIn("models", result["outputs"])
        self.assertEqual([r["actor"] for r in replay.collect()["evidence"]], [COPILOT])
        self.assertEqual(replay.scan(policy), [])
        self.assertEqual(self.effects(replay.route(policy, target=target)), [])
        vendor_webhook = replay.event("labeled", label="sourcery-review")
        self.assertEqual(self.effects(replay.intake(vendor_webhook, enable_gate=False)), [])
        self.assertEqual(self.effects(replay.intake(vendor_webhook, enable_gate=False)), [])
        replay.advance(180)
        replay.assessment("sourcery-ai[bot]")
        clean = replay.label("sourcery-review", actor="sourcery-ai[bot]", remove=True)
        self.assertEqual(self.effects(replay.intake(clean, enable_gate=False)), [])
        self.assertEqual(replay.labels, {"reviewer:copilot", "reviewer:sourcery"})

        replay.pr["head"]["sha"] = NEXT_HEAD
        self.assertEqual(replay.scan(policy), [])
        self.assertEqual(replay.latest()["finalRevision"], [])
        self.assertEqual([r["actor"] for r in replay.latest()["priorRevisions"][0]["reviews"]], [COPILOT, "sourcery-ai[bot]"])
        authorized = replay.request()
        [target2] = replay.scan(rotation_policy("heydeer", "sourcery"))
        self.assertEqual(target2["comment_id"], authorized)
        again = replay.route(rotation_policy("heydeer", "sourcery"), target=target2)
        self.assertEqual([e[0] for e in self.effects(again)], ["comment", "label+", "comment"])
        self.assertEqual(again["effects"][1], ["label+", "sourcery-review"])
        self.assertEqual(self.effects(replay.route(policy, target=target2)), [])
        self.assertEqual(len(review_records(replay, "<!-- mv2sa-assignment:")), 1)
        self.assertEqual(len(review_records(replay, "<!-- mv2sa-dispatch:")), 4)

    def test_retired_pilot_receipts_preserve_assignment_without_coverage(self):
        # Sanitized shapes from the historical reservation and dispatch. The
        # positive label could already have been delivered with a pending receipt.
        digest = "a2da989702ce16b12aa35da223be2c4c0133eb376a6eae526a012e65107fc350"
        seed = "1494876355:7:v1"
        for dispatch, labeled in ((None, False), ("pending", False), ("pending", True), ("recorded", True)):
            with self.subTest(dispatch=dispatch, labeled=labeled):
                replay = Replay(draft=True, path="README.md")
                repo = dict(replay.state["repository"], id=1494876355, name="agent-toolkit", full_name="mv2sa/agent-toolkit")
                replay.state["repository"] = replay.pr["base"]["repo"] = replay.pr["head"]["repo"] = repo
                replay.comment(APP, f"<!-- mv2sa-assignment:{seed}:coderabbit -->\n"
                               f"Initial revision: {digest}\nQualification only: mv2sa/.github#70.")
                self.assertEqual(replay.scan(), [])
                replay.set_draft(False)
                if dispatch:
                    replay.assessment(COPILOT)
                    message = (f"Label dispatch pending for {HEAD}." if dispatch == "pending" else
                               f"Dispatch recorded. Label applied to {HEAD}; verify vendor coverage separately.")
                    replay.comment(APP, f"<!-- mv2sa-dispatch:{seed}:coderabbit:{digest} -->\n{message} Run: 19")
                if labeled:
                    replay.label("reviewer:coderabbit", actor=APP)
                    replay.comment("coderabbitai[bot]", f"Reviewed `{HEAD}`. No blocking findings on the README change.")
                command = replay.request()
                persisted = deepcopy(replay.state)

                for trigger in ("manual", "copilot_fallback"):
                    late_claim = replay.step("claim", caller_repo=".github", publisher=APP, env=dict(
                        replay.snapshot(), CENTRAL_TRIGGER=trigger, TARGET_REPO="agent-toolkit",
                        REVIEW_BOT_LOGIN=APP, COMMENTER="maintainer", COMMAND_ID=str(command),
                    ))
                    self.assertEqual(self.effects(late_claim), [])
                    self.assertNotIn("allowed", late_claim["outputs"])
                policy = rotation_policy("sourcery")
                self.assertEqual(replay.scan(policy, intakeByRepo={"agent-toolkit": "on:\n  workflow_dispatch:\n"}), [])
                self.assertEqual(replay.scan(eventName="workflow_dispatch", inputRepo="agent-toolkit",
                                            inputPr=7, inputForce=True), [])
                self.assertEqual([r["actor"] for r in replay.collect()["evidence"]], [COPILOT] if dispatch else [])
                self.assertEqual(replay.state, persisted)
                self.assertNotIn("review:approved", replay.labels)

                replay.pr["head"]["sha"] = NEXT_HEAD
                self.assertEqual(replay.scan(), [])
                self.assertEqual(replay.latest()["finalRevision"], [])
                replay.pr["state"] = "closed"
                self.assertEqual(replay.scan(), [])

        # The real rotation guard still rejects an otherwise eligible new
        # assignment if a conversation assessment already exists.
        comparison = Replay(path="README.md")
        comparison.comment("coderabbitai[bot]", f"Reviewed `{HEAD}`. No blocking findings on the README change.")
        blocked = comparison.route(rotation_policy("sourcery"))
        self.assertIn("Unscheduled reviewer activity", blocked["error"])
        self.assertEqual(blocked["effects"], [])

    def test_heydeer_requires_a_live_authorized_fork_request(self):
        replay = Replay(author="outsider", fork=True)
        policy = rotation_policy("heydeer")
        auto = replay.route(policy)
        self.assertIn("Forks and external contributors", auto["error"])
        self.assertEqual(auto["effects"], [])
        self.assertEqual(replay.scan(policy), [])
        outsider = replay.request("outsider")
        target = dict(pin_values(replay), comment_id=outsider)
        denied = replay.route(policy, target=target)
        self.assertIn("maintainer must request", denied["error"])
        self.assertEqual(denied["effects"], [])

        request = replay.request("maintainer")
        target["comment_id"] = request
        self.assertEqual(replay.route(policy, target=target, protected=False)["effects"], [])
        dispatch = replay.route(policy, target=target)
        self.assertEqual([e[0] for e in self.effects(dispatch)], ["label+", "comment", "comment", "label+", "comment", "comment"])
        [sent] = review_records(replay, "@heydeer review standard")
        self.assertEqual(sent["user"]["login"], BOT)
        self.assertEqual(replay.collect()["evidence"], [])
        self.assertEqual(self.effects(replay.route(policy, target=target)), [])
        replay.advance(240)
        replay.assessment("heydeer[bot]")
        self.assertEqual([r["actor"] for r in replay.collect()["evidence"]], ["heydeer[bot]"])
        self.assertEqual(replay.scan(policy), [])
        self.assertEqual(replay.labels, {"reviewer:copilot", "reviewer:heydeer"})
        self.assertEqual(len(review_records(replay, "@heydeer review standard")), 1)

    def test_retired_assignment_fences_off_replacement(self):
        replay = Replay()
        replay.label("reviewer:codeant", actor=BOT)
        replay.label("no-ants-allowed")
        replay.assessment("codeant-ai[bot]")
        replay.pr["head"]["sha"] = NEXT_HEAD
        result = replay.route(rotation_policy("sourcery", "codeant"))
        self.assertIn("Ambiguous assignment history", result["error"])
        self.assertEqual(result["effects"], [])
        self.assertEqual(replay.labels, {"reviewer:codeant", "no-ants-allowed"})
        self.assertEqual(replay.latest()["priorRevisions"][0]["reviews"][0]["actor"], "codeant-ai[bot]")

    def test_restart_from_reservation_and_uncertain_dispatch(self):
        policy = rotation_policy("sourcery")
        for failure, reservations, trigger_count in (
            (fault("issues.createComment", at=1), 0, 0),  # No assignment yet.
            (fault("issues.createComment", at=2), 1, 0),  # Reserved, no trigger receipt.
            (fault("issues.addLabels", at=3), 1, 0),  # Pending receipt, trigger not confirmed.
            (fault("issues.createComment", at=3), 1, 1),  # Trigger sent, confirmation lost.
        ):
            with self.subTest(boundary=failure):
                replay = Replay()
                [target] = replay.scan(policy)
                failed = replay.route(policy, target=target, fault=failure)
                self.assertIn("503", failed["error"])
                self.assertEqual(len(review_records(replay, "<!-- mv2sa-assignment:")), reservations)
                self.assertEqual(failed["effects"].count(["label+", "sourcery-review"]), trigger_count)
                pending = review_records(replay, "<!-- mv2sa-dispatch:")
                if pending:
                    self.assertIn("Dispatch pending", pending[0]["body"])
                    self.assertEqual(replay.scan(policy), [])
                    # A job already queued before the failed run must also refrain from resending.
                    retry = replay.route(policy, target=target, run=20)
                    self.assertEqual([e[0] for e in self.effects(retry)], ["comment"])
                    self.assertIn("Dispatch unconfirmed", retry["notices"][0])
                else:
                    [recovered] = replay.scan(policy)
                    retry = replay.route(policy, target=recovered, run=20)
                    self.assertEqual(self.effects(retry).count(["label+", "sourcery-review"]), 1)
                self.assertEqual(len(review_records(replay, "<!-- mv2sa-assignment:")), 1)
                self.assertEqual(
                    len(review_records(replay, "<!-- mv2sa-dispatch:")),
                    2 if not pending else 1,
                )
                self.assertEqual(replay.scan(policy), [])
                self.assertEqual(replay.collect()["evidence"], [])
                self.assertEqual(replay.route(policy, target=target, attempt=2)["effects"], [])

    def test_copilot_failure_after_secondary_reservation_resumes_same_assignment(self):
        replay = Replay()
        policy = rotation_policy("sourcery")
        [target] = replay.scan(policy)
        interrupted = replay.route(policy, target=target, fault=fault("issues.createComment", at=2))
        self.assertIn("503", interrupted["error"])
        self.assertEqual(len(review_records(replay, "<!-- mv2sa-assignment:")), 1)
        self.assertEqual(review_records(replay, "<!-- mv2sa-dispatch:"), [])

        replay.assessment(
            COPILOT,
            "Copilot was unable to review this pull request because of a processing error.",
        )
        [resumed] = replay.scan(policy)
        self.assertEqual(resumed, target)
        dispatched = replay.route(policy, target=resumed, run=20)
        self.assertEqual(self.effects(dispatched).count(["label+", "sourcery-review"]), 1)
        self.assertEqual(len(review_records(replay, "<!-- mv2sa-assignment:")), 1)
        receipts = review_records(replay, "<!-- mv2sa-dispatch:")
        self.assertEqual(len(receipts), 2)
        self.assertIn("Dispatch pending", receipts[0]["body"])
        self.assertIn("Dispatch recorded.", receipts[1]["body"])
        self.assertEqual(replay.scan(policy), [])

    def test_head_changes_during_selection_forbid_stale_dispatch(self):
        for read, reservations, receipts in ((2, 0, 0), (4, 1, 1)):
            with self.subTest(live_read=read):
                replay = Replay()
                policy = rotation_policy("sourcery")
                [target] = replay.scan(policy)
                result = replay.route(policy, target=target, change={
                    "method": "pulls.get", "at": read, "pr": {"head": {**replay.pr["head"], "sha": NEXT_HEAD}},
                })
                self.assertIn("PR changed during selection", result["error"])
                self.assertNotIn(["label+", "sourcery-review"], result["effects"])
                self.assertEqual(len(review_records(replay, "<!-- mv2sa-assignment:")), reservations)
                self.assertEqual(len(review_records(replay, "<!-- mv2sa-dispatch:")), receipts)
                next_targets = replay.scan(policy)
                self.assertEqual([t["head_sha"] for t in next_targets], [] if receipts else [NEXT_HEAD])

    def test_exhausted_capacity_defers_and_resumes_after_cooldown(self):
        replay = Replay()
        exhausted = rotation_policy("sourcery")
        exhausted["coveredUntil"]["sourcery"] = "2026-01-02T00:15:00Z"
        [target] = replay.scan(exhausted)
        denied = replay.route(exhausted, target=target)
        self.assertIn("Secondary coverage unavailable", denied["error"])
        self.assertEqual(denied["effects"], [["label+", "reviewer:copilot"]])
        deferred = replay.step("defer", env=replay.snapshot())
        self.assertEqual([e[0] for e in self.effects(deferred)], ["comment"])
        self.assertEqual(review_records(replay, "<!-- mv2sa-assignment:"), [])
        restored = rotation_policy("sourcery")
        replay.advance(1799)
        self.assertEqual(replay.scan(restored), [])
        replay.advance(1)
        [ready] = replay.scan(restored)
        self.assertEqual(ready, target)  # Same comparison, no policy-driven switch.
        sent = replay.route(restored, target=ready, run=20)
        self.assertEqual(self.effects(sent).count(["label+", "sourcery-review"]), 1)
        self.assertEqual(replay.scan(restored), [])

    def test_cross_repository_rotation_qualifies_the_actual_sender(self):
        replay = Replay()
        policy = rotation_policy("sourcery")
        [target] = replay.scan(policy)
        denied = replay.route(policy, target=target, via_app=True)
        self.assertIn("Secondary coverage unavailable", denied["error"])
        self.assertEqual(denied["effects"], [["label+", "reviewer:copilot"]])
        app_policy = dict(policy, qualified={"sourcery": APP})
        [target] = replay.scan(app_policy)
        accepted = replay.route(app_policy, target=target, via_app=True)
        self.assertEqual(self.effects(accepted).count(["label+", "sourcery-review"]), 1)
        receipts = review_records(replay, "<!-- mv2sa-dispatch:")
        self.assertEqual(len(receipts), 2)
        self.assertTrue(all(receipt["user"]["login"] == APP for receipt in receipts))
        self.assertEqual(self.effects(replay.route(app_policy, target=target, via_app=True)), [])
        self.assertEqual(replay.scan(app_policy), [])

    def test_fixture_rejects_wrong_repository_and_pull_request_targets(self):
        for override, mismatch in (({"TARGET_REPO": "another-repo"}, "repository"), ({"NUMBER": "8"}, "PR number")):
            with self.subTest(mismatch=mismatch):
                replay = Replay()
                policy = dict(rotation_policy("sourcery"), qualified={"sourcery": APP})
                env = dict(replay.snapshot(), CENTRAL_TRIGGER="rotation", ROTATION_PROTECTED="true",
                           TARGET_REPO="example", APP_SLUG="spell-decomposer", REVIEW_BOT_LOGIN=APP,
                           ROTATION_POLICIES=json.dumps({"example": policy, "another-repo": policy}),
                           ENABLE_REVIEW_GATE="false")
                rejected = replay.step("route", publisher=APP, caller_repo=".github", env={**env, **override})
                self.assertIn(f"Unexpected {mismatch}", rejected["error"] or "")
                self.assertEqual(rejected["effects"], [])
                accepted = replay.step("route", publisher=APP, caller_repo=".github", env=env)
                self.assertEqual(self.effects(accepted).count(["label+", "sourcery-review"]), 1)

    def test_discovery_and_routing_share_the_audited_workflow_tree(self):
        replay = Replay()
        old_policy = rotation_policy("sourcery")
        [original] = replay.scan(old_policy)
        replay.state["workflowTree"] = "2" * 40
        self.assertEqual(replay.scan(old_policy), [])
        self.assertEqual(self.effects(replay.route(old_policy, target=original)), [])
        self.assertEqual(replay.scan(old_policy, workflowTree=WORKFLOW_TREE), [original])

        audited = dict(old_policy, workflowTreeSha="2" * 40)
        [target] = replay.scan(audited)
        self.assertEqual(target, original)
        sent = replay.route(audited, target=target)
        self.assertEqual(self.effects(sent).count(["label+", "sourcery-review"]), 1)

    def test_copilot_pending_absent_failure_and_late_success(self):
        replay = Replay()
        activity = [{"after": HEAD, "timestamp": "2026-01-01T23:59:50Z"}]
        self.assertEqual(replay.scan(activity=activity), [])  # Within the initial grace period.
        replay.advance(1800)
        replay.pr["requested_reviewers"] = [{"login": COPILOT}]
        self.assertEqual(replay.scan(activity=activity), [])
        watcher = watcher_event(event="pull_request")
        self.assertEqual(replay.step("copilot_fallback", event=watcher, event_name="workflow_run")["outputs"], {})
        replay.pr["requested_reviewers"] = []
        for name, text in (
            ("initial absence", None),
            ("quota", "Copilot was unable to review this pull request because remaining quota is insufficient."),
            ("failure", "Copilot was unable to review this pull request due to a processing error."),
        ):
            with self.subTest(copilot=name):
                if text:
                    replay.assessment(COPILOT, text)
                [target] = replay.scan(activity=activity)
                self.assertEqual((target["trigger"], target["head_sha"]), ("copilot_fallback", HEAD))
                signal = watcher_event(event="pull_request_review" if text else "pull_request")
                fallback = replay.step("copilot_fallback", event=signal, event_name="workflow_run")
                self.assertEqual(self.effects(fallback), [])
                self.assertEqual(fallback["outputs"]["allowed"], "true")
        self.assertEqual(len(replay.collect()["failures"]), 2)
        self.assertEqual(replay.collect()["evidence"], [])

        # Native Copilot completes while a previously selected fallback is queued.
        replay.assessment(COPILOT)
        pinned = replay.step("pr", env=dict(COPILOT_FALLBACK="true", FALLBACK_EVENT="pull_request_review",
                                           ROUTED_HEAD=HEAD, ROUTED_BASE_SHA=BASE, ROUTED_BASE_REF="main"))
        self.assertEqual(self.effects(pinned), [])
        self.assertEqual(pinned["outputs"]["skip"], "true")
        self.assertEqual(replay.scan(), [])
        replay.pr["head"]["sha"] = NEXT_HEAD
        self.assertEqual(replay.scan(activity=[{"after": NEXT_HEAD, "timestamp": "2026-01-02T00:30:40Z"}]), [])
        self.assertEqual(replay.step("copilot_fallback", event=watcher, event_name="workflow_run")["outputs"], {})
        self.assertEqual([r["actor"] for r in replay.collect()["evidence"]], [COPILOT])

    def test_overlapping_fallback_targets_consume_one_serialized_worker(self):
        for first in ("central", "watcher"):
            with self.subTest(first=first):
                replay = Replay()
                replay.assessment(COPILOT, "Copilot was unable to review this pull request: quota.")
                [target] = replay.scan()
                self.assertEqual((target["trigger"], target["head_sha"], target["base_sha"]),
                                 ("copilot_fallback", HEAD, BASE))
                central = self.legacy_env(target)
                legacy = {"REVIEW_BOT_LOGIN": APP}
                for candidate in (
                    replay.step("copilot_fallback", env=central, caller_repo=".github"),
                    replay.step("copilot_fallback", event=watcher_event(), event_name="workflow_run"),
                ):
                    self.assertEqual(self.effects(candidate), [])
                    self.assertEqual(candidate["outputs"], dict(allowed="true", event="pull_request_review",
                                     prNumber="7", head=HEAD, baseRef="main", baseSha=BASE))

                actor = APP if first == "central" else BOT
                first_env, second_env = (central, legacy) if first == "central" else (legacy, central)
                claim = replay.step("claim", env=first_env, publisher=actor)
                self.assertEqual([e[0] for e in self.effects(claim)], ["comment"])
                self.assertEqual(claim["outputs"]["allowed"], "true")
                self.assertEqual(self.effects(replay.step("claim", env=second_env)), [])

                pinned_env = dict(COPILOT_FALLBACK="true", FALLBACK_EVENT="pull_request_review",
                                  ROUTED_HEAD=HEAD, ROUTED_BASE_SHA=BASE, ROUTED_BASE_REF="main")
                pinned = replay.step("pr", env={**first_env, **pinned_env}, publisher=actor)
                self.assertEqual(self.effects(pinned), [])
                self.assertEqual(pinned["outputs"]["skip"], "false")
                progress = replay.step("progress", env=review_env(pinned["outputs"]), publisher=actor)
                [write] = self.effects(progress)
                published = replay.publish(pinned["outputs"], progress_id=write[1], publisher=actor)
                self.assertEqual([e[0] for e in self.effects(published)], ["comment", "delete", "dispatch"])
                self.assertNotIn("review:approved", replay.labels)

                # This is delivery under serialization. The API fixture doesn't
                # make central and downstream Actions concurrency groups shared.
                late = replay.step("pr", env={**second_env, **pinned_env}, run=20)
                self.assertEqual(late["outputs"]["skip"], "true")
                self.assertEqual(self.effects(late), [])
                self.assertEqual(replay.scan(), [])
                # The shared Actions login can suppress a duplicate without
                # being attributed as independently verified hosted coverage.
                collected = replay.collect()["evidence"]
                expected = [("custom", HEAD, True)] if actor == APP else []
                self.assertEqual([(r["actor"], r["head"], r["current"]) for r in collected], expected)
                self.assertEqual(replay.state["comments"][-1]["user"]["login"], actor)

    def test_gate_failure_does_not_mark_a_newer_comparison_attempted(self):
        replay = Replay()
        replay.assessment(COPILOT, "Copilot was unable to review this pull request: quota.")
        [selected] = replay.scan()
        env = self.gate_failure_env(selected)
        for changed in ({"base": {**replay.pr["base"], "sha": "d" * 40}},
                        {"head": {**replay.pr["head"], "sha": NEXT_HEAD}}, {"draft": True}, {"state": "closed"}):
            with self.subTest(change=changed):
                previous = deepcopy(replay.state)
                result = replay.step("gate_failure", env=env, publisher=APP, caller_repo=".github",
                                     change={"method": "pulls.get", "at": 1, "pr": changed})
                self.assertEqual(self.effects(result), [])
                if "base" in changed:
                    [new_target] = replay.scan()
                    self.assertEqual(new_target["base_sha"], changed["base"]["sha"])
                replay.state = previous

        result = replay.step("gate_failure", env=env, publisher=APP, caller_repo=".github")
        self.assertEqual([e[0] for e in self.effects(result)], ["comment"])
        self.assertEqual(replay.scan(), [])
        self.assertEqual(replay.collect()["evidence"], [])
        self.assertEqual(replay.state["statuses"], [])

    def test_dispatch_loader_failure_fences_only_its_verified_benchmark(self):
        workflow = yaml.safe_load(Path(".github/workflows/pr-review.yml").read_text())
        failure_step = next(step for step in workflow["jobs"]["review"]["steps"]
                            if step["name"].startswith("Record failed central review attempt"))
        self.assertIn("steps.dispatch-source.outcome == 'failure'", failure_step["if"])
        self.assertIn("steps.pr.outcome == 'failure'", failure_step["if"])
        self.assertEqual(failure_step["env"]["PIN_INCOMPLETE"], "${{ steps.pr.outputs.head_sha == '' }}")
        for key, output, fallback in (("REVIEW_HEAD_SHA", "head_sha", "expected-head"),
                                      ("BASE_SHA", "base_sha", "expected-base-sha"),
                                      ("BASE_REF", "base_ref", "expected-base-ref")):
            self.assertEqual(failure_step["env"][key], f"${{{{ steps.pr.outputs.{output} || inputs.{fallback} }}}}")

        replay = Replay()
        replay.assessment(COPILOT)
        [selected] = replay.scan(benchmarkPct=100)
        self.assertEqual((selected["trigger"], selected["head_sha"], selected["base_sha"], selected["base_ref"]),
                         ("benchmark", HEAD, BASE, "main"))
        pin_env = dict(self.legacy_env(selected), ENABLE_REVIEW_GATE="false")
        candidate = replay.step("pr", env=pin_env, caller_repo=".github")
        self.assertEqual(self.effects(candidate), [])
        self.assertEqual(candidate["outputs"]["skip"], "false")

        env = dict(review_env(selected), TRIGGER="benchmark", PIN_INCOMPLETE="true", TARGET_REPO="example")
        unbound = replay.step("review_failure", env={**env, "BASE_SHA": ""}, publisher=APP, caller_repo=".github")
        self.assertEqual(self.effects(unbound), [])
        for source_failed in ("true", "false"):
            with self.subTest(source_failed=source_failed):
                previous = deepcopy(replay.state)
                if source_failed == "false":
                    interrupted = replay.step("pr", env=pin_env, caller_repo=".github", fault=fault("pulls.listReviews"))
                    self.assertIn("503", interrupted["error"])
                    self.assertNotIn("head_sha", interrupted["outputs"])
                result = replay.step("review_failure", env={**env, "DISPATCH_SOURCE_FAILED": source_failed},
                                     publisher=APP, caller_repo=".github")
                self.assertEqual([e[0] for e in self.effects(result)], ["comment"])
                self.assertEqual(replay.scan(benchmarkPct=100), [])
                self.assertEqual([review["actor"] for review in replay.collect()["evidence"]], [COPILOT])
                self.assertEqual((replay.state["statuses"], replay.labels), ([], set()))
                duplicate = replay.step("gate_failure", env=self.gate_failure_env(selected),
                                        publisher=APP, caller_repo=".github", run=20)
                self.assertEqual(self.effects(duplicate), [])
                replay.state = previous

        replay.pr["base"]["sha"] = "d" * 40
        stale = replay.step("review_failure", env=env, publisher=APP, caller_repo=".github", run=20)
        self.assertEqual(self.effects(stale), [])
        [new_target] = replay.scan(benchmarkPct=100)
        self.assertEqual(new_target["base_sha"], replay.pr["base"]["sha"])
        old_pin = replay.step("pr", env=pin_env, caller_repo=".github")
        self.assertEqual(self.effects(old_pin), [])
        self.assertEqual(old_pin["outputs"]["skip"], "true")

    def test_late_automatic_setup_failures_cannot_supersede_a_completed_review(self):
        replay = Replay()
        replay.assessment(COPILOT, "Copilot was unable to review this pull request: quota.")
        [selected] = replay.scan()
        published = replay.publish(pin_values(replay), via_app=True, publisher=APP)
        self.assertEqual([write[0] for write in self.effects(published)], ["comment", "dispatch"])
        expected = deepcopy(replay.state)

        for reporter in ("gate_failure", "review_failure"):
            with self.subTest(reporter=reporter):
                replay.state = deepcopy(expected)
                env = self.gate_failure_env(selected)
                if reporter == "review_failure":
                    env.update(GATE_FAILED="false", DISPATCH_SOURCE_FAILED="true")
                result = replay.step(reporter, env=dict(
                    env, REVIEW_DISPATCH_CODE="/unavailable/review-dispatch.cjs",
                ), caller_repo=".github", publisher=APP)
                self.assertEqual(self.effects(result), [])
                self.assertEqual(replay.state, expected)
                [review] = replay.collect()["evidence"]
                self.assertEqual((review["actor"], review["head"], review["state"]), ("custom", HEAD, "approved"))

        replay.state = deepcopy(expected)
        replay.state["comments"][-1]["user"] = {"login": "outsider", "type": "User"}
        result = replay.step("gate_failure", env=self.gate_failure_env(selected), caller_repo=".github", publisher=APP)
        self.assertEqual([e[0] for e in self.effects(result)], ["comment"])

        replay.state = deepcopy(expected)
        command = replay.request()
        [manual] = replay.scan()
        self.assertEqual((manual["trigger"], manual["comment_id"]), ("manual", command))
        result = replay.step("gate_failure", env=self.gate_failure_env(manual), caller_repo=".github", publisher=APP)
        self.assertEqual([e[0] for e in self.effects(result)], ["comment"])
        self.assertIn(f'"commentId":{command}', replay.state["comments"][-1]["body"])

    def test_late_manual_failure_cannot_supersede_a_handled_request(self):
        replay = Replay()
        older = replay.request()
        command = replay.request()
        [selected] = replay.scan()
        self.assertEqual((selected["trigger"], selected["comment_id"]), ("manual", command))
        published = replay.publish(pin_values(replay), comment_id=command, via_app=True, publisher=APP)
        self.assertEqual([e[0] for e in self.effects(published)], ["comment", "dispatch"])
        completed = deepcopy(replay.state)

        for reporter in ("gate_failure", "review_failure"):
            for request_id in (older, command):
                with self.subTest(reporter=reporter, request_id=request_id):
                    replay.state = deepcopy(completed)
                    env = self.gate_failure_env({**selected, "comment_id": request_id})
                    if reporter == "review_failure":
                        env.update(GATE_FAILED="false", PIN_INCOMPLETE="false")
                    result = replay.step(reporter, env=env, publisher=APP, caller_repo=".github")
                    self.assertEqual(self.effects(result), [])
                    self.assertEqual(replay.state, completed)

        replay.state = deepcopy(completed)
        fresh = replay.request()
        [replacement] = replay.scan()
        self.assertEqual(replacement["comment_id"], fresh)
        env = self.gate_failure_env(replacement)
        failure = replay.step("gate_failure", env=env, publisher=APP, caller_repo=".github")
        self.assertEqual([e[0] for e in self.effects(failure)], ["comment"])
        self.assertIn(f'"commentId":{fresh}', replay.state["comments"][-1]["body"])
        self.assertEqual(self.effects(replay.step("gate_failure", env=env, publisher=APP, caller_repo=".github")), [])
        self.assertEqual(replay.scan(), [])

    def test_silent_later_push_is_not_a_missed_first_ready_review(self):
        replay = Replay()
        replay.advance(1800)
        replay.pr["head"]["sha"] = NEXT_HEAD
        self.assertEqual(replay.scan(activity=[{"after": NEXT_HEAD, "timestamp": "2026-01-02T00:30:00Z"}]), [])
        for conclusion in ("failure", "success"):
            with self.subTest(watcher_conclusion=conclusion):
                old = watcher_event(event="pull_request", conclusion=conclusion)
                result = replay.step("copilot_fallback", event=old, event_name="workflow_run")
                self.assertEqual(self.effects(result), [])
                self.assertEqual(result["outputs"], {})
        self.assertEqual(replay.collect()["evidence"], [])

    def test_first_round_copilot_pending_findings_and_explicit_rereview(self):
        initial_activity = [{"after": HEAD, "timestamp": "2026-01-01T23:59:50Z"}]

        absent = Replay()
        absent.advance(1800)
        [target] = absent.scan(activity=initial_activity)
        self.assertEqual((target["trigger"], target["head_sha"]), ("copilot_fallback", HEAD))

        actionable = Replay()
        actionable.assessment(
            COPILOT,
            "### Changes requested\nP1: Validate the response before using it.",
        )
        actionable.advance(1800)
        self.assertEqual(actionable.scan(activity=initial_activity), [])
        [completed] = actionable.collect()["evidence"]
        self.assertEqual((completed["head"], completed["state"], completed["current"]), (HEAD, "COMMENTED", True))
        actionable.pr["head"]["sha"] = NEXT_HEAD
        self.assertEqual(actionable.scan(activity=[{
            "after": NEXT_HEAD,
            "timestamp": timestamp(actionable.state["now"]),
        }]), [])
        [prior] = actionable.collect()["evidence"]
        self.assertEqual((prior["head"], prior["current"]), (HEAD, False))
        self.assertEqual(actionable.collect()["revisions"], [{
            "head": HEAD,
            "final": False,
            "reviews": [{"source": "review", "id": prior["id"]}],
        }])

        pending = Replay()
        pending.assessment(COPILOT, state="PENDING")
        pending.advance(1800)
        self.assertEqual(pending.scan(activity=initial_activity), [])
        pending_collected = pending.collect()
        self.assertEqual(pending_collected["evidence"], [])
        self.assertEqual(pending_collected["revisions"], [])
        self.assertEqual(
            [(review["commit_id"], review["state"]) for review in pending.state["reviews"]],
            [(HEAD, "PENDING")],
        )
        pending.pr["head"]["sha"] = NEXT_HEAD
        self.assertEqual(pending.scan(activity=[{
            "after": NEXT_HEAD,
            "timestamp": timestamp(pending.state["now"]),
        }]), [])

        rereview = Replay()
        rereview.assessment(COPILOT, "First-round assessment completed.", head=HEAD)
        rereview.set_draft(True)
        rereview.pr["head"]["sha"] = NEXT_HEAD
        rereview.set_draft(False)
        rereview.advance(1800)
        rereview.pr["requested_reviewers"] = [{"login": COPILOT}]
        rereview_activity = [{"after": NEXT_HEAD, "timestamp": "2026-01-02T00:00:02Z"}]
        self.assertEqual(rereview.scan(activity=rereview_activity), [])
        rereview.pr["requested_reviewers"] = []
        rereview.assessment(COPILOT, "Later-head assessment completed.", head=NEXT_HEAD)
        self.assertEqual(rereview.scan(activity=rereview_activity), [])
        self.assertEqual(
            [(review["head"], review["state"], review["current"]) for review in rereview.collect()["evidence"]],
            [(HEAD, "COMMENTED", False), (NEXT_HEAD, "COMMENTED", True)],
        )

        failed_rereview = Replay()
        failed_rereview.assessment(COPILOT, "First-round assessment completed.", head=HEAD)
        failed_rereview.pr["head"]["sha"] = NEXT_HEAD
        failed_rereview.pr["requested_reviewers"] = [{"login": COPILOT}]
        self.assertEqual(failed_rereview.scan(), [])
        failed_rereview.pr["requested_reviewers"] = []
        failed_rereview.assessment(
            COPILOT,
            "Copilot was unable to review this pull request because of a processing error.",
            head=NEXT_HEAD,
        )
        [target] = failed_rereview.scan()
        self.assertEqual((target["trigger"], target["head_sha"]), ("copilot_fallback", NEXT_HEAD))

    def test_draft_push_before_ready_is_eligible_for_first_ready_fallback(self):
        replay = Replay(draft=True)
        replay.advance(60)
        replay.pr["head"]["sha"] = NEXT_HEAD
        draft_push = [{"after": NEXT_HEAD, "timestamp": timestamp(replay.state["now"])}]
        self.assertEqual(replay.scan(activity=draft_push), [])
        ready = replay.set_draft(False)
        self.assertEqual(replay.scan(activity=draft_push), [])  # New grace period at Ready.
        self.effects(replay.intake(ready))
        self.effects(replay.intake(ready))
        replay.advance(1800)

        targets = replay.scan(activity=draft_push)
        self.assertEqual(len(targets), 1)
        [target] = targets
        self.assertEqual((target["trigger"], target["head_sha"]), ("copilot_fallback", NEXT_HEAD))
        [transition] = [event for event in replay.state["timeline"] if event["event"] == "ready_for_review"]
        self.assertEqual(transition["created_at"], "2026-01-02T00:01:01Z")

    def test_rotation_fences_central_watcher_and_manual_legacy_paths(self):
        replay = Replay()
        policy = rotation_policy("sourcery")
        [target] = replay.scan(policy)
        self.effects(replay.route(policy, target=target))
        replay.assessment(COPILOT, "Copilot was unable to review this pull request: quota.")
        comment = replay.request()
        self.assertEqual(replay.scan(policy), [])
        self.assertEqual(replay.scan(eventName="workflow_dispatch", inputRepo="example", inputPr=7, inputForce=True), [])
        watcher = yaml.safe_load(Path("examples/copilot-review-watcher.yml").read_text())
        self.assertEqual(watcher["permissions"], {})
        self.assertNotIn("synchronize", watcher[True]["pull_request"]["types"])
        observed = replay.step("copilot_fallback", event=watcher_event(), event_name="workflow_run")
        self.assertEqual(self.effects(observed), [])
        self.assertEqual(observed["outputs"]["allowed"], "true")
        for trigger in ("copilot_fallback", "manual"):
            claim = replay.step("claim", env=dict(
                replay.snapshot(), CENTRAL_TRIGGER=trigger, COMMAND_ID=str(comment), COMMENTER="maintainer",
            ))
            self.assertEqual(self.effects(claim), [])
            self.assertNotIn("allowed", claim["outputs"])
        self.assertEqual(len(review_records(replay, "<!-- mv2sa-assignment:")), 1)
        self.assertEqual(len(review_records(replay, "<!-- mv2sa-dispatch:")), 2)
        self.assertEqual(review_records(replay, "<!-- mv2sa-legacy-custom:"), [])

    def test_custom_fallback_is_one_assignment_and_failed_execution_stays_incomplete(self):
        quota = {"type": "error", "error": {"type": "provider.quota", "status": 429}}
        answer = make_review_body(head=HEAD)
        response = {"type": "text", "part": {"messageID": "synthetic", "text": answer}}
        policy = dict(rotation_policy("azure", "openai"), creditExpiry={"azure": "2026-01-02T12:00:00Z"})
        for case in ("declined before work", "error after work", "expired", "publication denied",
                     "no coverage", "incomplete verdict", "App-owned receipt"):
            with self.subTest(case=case):
                replay = Replay()
                command = replay.request()
                [target] = replay.scan(policy)
                via_app = case == "App-owned receipt"
                sender = APP if via_app else BOT
                routed = replay.route(policy, target=target, via_app=via_app)
                self.assertEqual([e[0] for e in self.effects(routed)], ["label+", "comment", "comment", "label+", "comment"])
                route = routed["outputs"]
                self.assertIn("unique receipt owned by this run", replay.pin_rotation(route, run=20, via_app=via_app)["error"])
                if via_app:
                    unknown = replay.pin_rotation(route, via_app=True, review_bot="unknown[bot]")
                    self.assertIn("unique receipt owned by this run", unknown["error"])
                    self.assertEqual(unknown["effects"], [])
                pin = replay.pin_rotation(route, via_app=via_app)
                self.assertEqual(self.effects(pin), [])
                self.assertEqual(pin["outputs"]["skip"], "false")
                pinned = pin["outputs"]
                progress = replay.step("progress", env=dict(review_env(pinned), TARGET_REPO="example" if via_app else ""),
                                       publisher=sender, caller_repo=".github" if via_app else None)
                [progress_write] = self.effects(progress)
                self.assertIn("already exists", replay.pin_rotation(route, via_app=via_app)["error"])
                self.assertEqual(replay.scan(policy), [])
                first = [{"type": "step_finish"}, quota] if case == "error after work" else [quota]
                if case == "expired":
                    replay.advance(86400)
                next_response = response
                if case == "incomplete verdict":
                    next_response = {"type": "text", "part": {"messageID": "synthetic", "text": make_review_body(
                        head=HEAD, verdict="incomplete", coverage="INCOMPLETE")}}
                run, invocations, markdown, provenance = infer(replay, route, {"azure": (1, first), "openai": (0, [next_response])})
                expected = {"expired": [], "error after work": ["azure/gpt-6.2-sol#xhigh"]}.get(
                    case, ["azure/gpt-6.2-sol#xhigh", "openai/gpt-6.3-astra#medium"])
                self.assertEqual(invocations, expected, run.stdout + run.stderr)
                if case in ("expired", "error after work"):
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    self.assertIsNone(markdown)
                else:
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                    if case == "no coverage":
                        markdown = make_review_body(head=HEAD, include_coverage_field=False)
                    posted = replay.publish(pinned, markdown=markdown, provenance=provenance, rotate=True, publisher=sender,
                                            via_app=via_app,
                                            comment_id=command, progress_id=progress_write[1],
                                            fault=fault("issues.createComment", status=403) if case == "publication denied" else None)
                    if case == "publication denied":
                        self.assertIn("403", posted["error"])
                        self.assertEqual(posted["effects"], [])
                    elif case == "no coverage":
                        self.assertIn("requires explicit coverage", posted["error"])
                        self.assertEqual(posted["effects"], [])
                    else:
                        self.assertEqual([e[0] for e in self.effects(posted)], ["comment", "delete", "label+"])
                        if via_app:
                            [row] = replay.collect()["evidence"]
                            self.assertEqual((row["trigger"], row["handledCommentId"], row["provenance"]),
                                             ("rotation", command, "present"))
                            self.assertEqual([a["outcome"] for a in row["route"]["attempts"]], ["failed", "succeeded"])
                            self.assertEqual(row["coverage"], "COMPLETE")
                            self.assertEqual(replay.collect(review_bot=None)["evidence"], [])
                        else:
                            # The shared Actions identity is not a dedicated review publisher.
                            self.assertEqual(replay.collect()["evidence"], [])
                        self.assertFalse(replay.latest()["approvedOnFinal"])
                        replay.pr["base"]["sha"] = "d" * 40
                        if via_app:
                            self.assertIs(replay.collect()["evidence"][0]["current"], False)
                        else:
                            self.assertEqual(replay.collect()["evidence"], [])
                if case in ("expired", "error after work", "publication denied", "no coverage"):
                    report = replay.step("review_failure", env=dict(
                        review_env(pinned), TRIGGER="rotation", RECEIPT_ID=route["receiptId"],
                        COMMENT_ID=str(command), PROGRESS_COMMENT_ID=str(progress_write[1]),
                    ))
                    self.assertEqual([e[0] for e in self.effects(report)], ["delete", "comment"])
                    self.assertIn("INCOMPLETE", replay.state["comments"][-1]["body"])
                    self.assertEqual(replay.collect()["evidence"], [])
                self.assertEqual(replay.scan(policy), [])
                self.assertEqual(replay.state["statuses"], [])
                self.assertEqual({label for label in replay.labels if label.startswith("reviewer:")},
                                 {"reviewer:copilot", "reviewer:custom"})

    def test_self_intake_does_not_promote_author_claim_to_approval(self):
        replay = Replay(draft=True)
        caller = yaml.safe_load(Path(".github/workflows/self-intake.yml").read_text())
        settings = caller["jobs"]["provenance"]["with"]
        self.assertIs(settings["provenance-only"], True)
        self.assertIs(settings["enable-review-gate"], False)
        payload = make_valid_payload()
        payload["current"].update(head_sha=HEAD, merge_base_sha=BASE, observed_base_sha=BASE)
        replay.pr["body"] = make_body(payload, short_sha=HEAD[:7])
        for draft, expected in ((True, "pending"), (False, "success")):
            event = replay.event("opened") if draft else replay.set_draft(False)
            resolved = replay.step("resolve", event=event, event_name="pull_request_target",
                                   env={"ENABLE_PROVENANCE_GATE": "true"})
            self.assertEqual(self.effects(resolved), [])
            self.assertEqual(json.loads(resolved["outputs"]["provenance_shas"]), [HEAD])
            result = replay.step("provenance", env={"TARGET_HEAD_SHA": HEAD,
                "PROVENANCE_SCOPE": settings["provenance-scope"], "PROVENANCE_ENFORCEMENT": settings["provenance-enforcement"]})
            effects = self.effects(result)
            self.assertEqual(effects[-1], ["status", "mv2sa/pr-provenance", HEAD, expected])
            self.assertTrue(all(e[:3] == ["status", "mv2sa/pr-provenance", HEAD] for e in effects))
            if not draft:
                self.assertIn("OK v1 sha256:", replay.state["statuses"][-1]["description"])
        self.assertEqual(replay.labels, set())
        self.assertEqual(replay.collect()["evidence"], [])
        self.assertFalse(replay.latest()["approvedOnFinal"])


if __name__ == "__main__":
    unittest.main()
