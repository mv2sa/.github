"""Focused offline regression tests for scripts/reconcile-review-gates.py (item 1.4)."""

from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timezone
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "reconcile-review-gates.py"
CATALOG_PATH = ROOT / "policy" / "catalog.json"
REPLAY_PATH = ROOT / "examples" / "reconcile-agent-toolkit-replay.json"
HEAD = "e" * 40
SENTINEL = object()


def _load_module():
    spec = importlib.util.spec_from_file_location("reconcile_review_gates", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rec = _load_module()


def _policy(repo="mv2sa/agent-toolkit", *, gate="advisory", provenance="advisory",
            per_repo="disabled", copilot=True, central=True, required_approvals=0):
    prov = {"effective_mode": provenance}
    if provenance != "disabled":
        prov["scope"] = "maintainers"
    return {"schema_version": 1, "policy_id": "fixture-policy", "repositories": {repo: {
        "checks": {"required_contexts": ["validate"], "strict_policy": False},
        "protection": {
            "protected": True, "deletion_blocked": True, "non_fast_forward_blocked": True,
            "pull_request_required": True, "required_approving_review_count": required_approvals,
            "dismiss_stale_reviews_on_push": False, "required_review_thread_resolution": True},
        "pins": {"required_workflows": ["pr-intake.yml"], "allow_local": False,
                 "require_step_action_pins": True, "sha_pinning_required": True},
        "reviewers": {
            "copilot": {"enabled": copilot, "review_on_push": False, "review_draft_pull_requests": False},
            "review_gate": {"effective_mode": gate}, "provenance": prov,
            "per_repo_review": {"mode": per_repo}, "central_review": {"policy_eligible": central}},
    }}}


def _inventory_record(repo="mv2sa/agent-toolkit", *, gate="advisory", provenance="advisory",
                      per_repo="disabled", copilot=True, central=True, required_approvals=0,
                      gate_rule_status="known"):
    rule = {"status": gate_rule_status, "enabled": copilot, "review_draft_pull_requests": False,
            "review_on_push": False}
    if gate_rule_status != "known":
        rule["reason"] = "unknown_observation"
    return {
        "repo": repo, "visibility": "public", "default_branch": "main",
        "is_archived": False, "is_fork": False,
        "branch_rules": {
            "classic_protection": {"configured": False, "status": "known"}, "default_branch": "main",
            "effective_rules": {
                "active_ruleset_ids": [1], "deletion_blocked": True, "non_fast_forward_blocked": True,
                "pull_request_required": True, "required_approving_review_count": required_approvals,
                "dismiss_stale_reviews_on_push": False, "required_review_thread_resolution": True},
            "protected": True,
            "rulesets": [{"id": 1, "name": "Protect main", "target": "branch",
                          "enforcement": "active", "source_type": "Repository"}],
            "rulesets_status": "known", "status": "known"},
        "required_checks": {
            "contexts": ["validate"], "do_not_enforce_on_create": False,
            "requires_pr_provenance": provenance == "required", "requires_review_gate": gate == "required",
            "status": "known", "strict_policy": False},
        "provenance": {"enabled": provenance != "disabled", "effective_mode": provenance,
                       "scope": "maintainers" if provenance != "disabled" else None,
                       "status_check": "required" if provenance == "required" else "not_required"},
        "copilot": {
            "account_allowance": {"reason": "not_exposed_by_api", "status": "unknown"},
            "instructions_files": {"has_copilot_instructions": True, "has_instructions_dir": False},
            "ruleset_rule": rule},
        "reviewers": {
            "central_review": {"app_installed": "unknown", "effective_mode": "unknown",
                               "policy_eligible": central},
            "per_repo_review": {"active_watcher_workflows": [], "callers": [], "mode": per_repo,
                                "variables": {}, "watcher_workflows": []},
            "review_gate": {"caller_file": ".github/workflows/pr-intake.yml",
                            "configured_emitted": gate != "disabled", "effective_mode": gate,
                            "emitted": gate != "disabled", "executable": True, "review_bot_login": None,
                            "status_check": "required" if gate == "required" else "not_required"},
            "vendor_configs": {"app_installations": {"reason": "requires_github_app_auth",
                                                     "status": "unknown"},
                               "config_files": [], "config_files_status": "known"}},
        "workflows": {
            "actions_permissions": {"allowed_actions": "all", "can_approve_pull_request_reviews": False,
                                    "default_workflow_permissions": "read", "enabled": True,
                                    "pull_request_target_event_policy": {"reason": "not_exposed_by_api",
                                                                         "status": "unknown"},
                                    "sha_pinning_required": True, "status": "known"},
            "complete": True, "files_status": "known", "parse_errors": [], "pin_summary": "current",
            "reusable_callers": [{
                "caller_file": ".github/workflows/pr-intake.yml", "job": "intake", "job_disabled": False,
                "pin_status": "current", "ref": HEAD, "ref_kind": "sha", "target_workflow": "pr-intake.yml",
                "uses": "mv2sa/.github/.github/workflows/pr-intake.yml@" + HEAD}],
            "step_actions_total": 1, "step_actions_unpinned": 0, "workflow_files": ["pr-intake.yml"]},
        "unknowns": [],
    }


def _inventory(record=None, **kwargs):
    return {
        "schema_version": 1, "generated_at": "2026-01-03T00:00:00Z", "owner": "mv2sa",
        "scope": "public-participating", "selection": "explicit", "central_review": {"head_sha": HEAD},
        "repositories": [] if record is None else [record or _inventory_record(**kwargs)],
        "discovery_unknowns": [],
    }


def _status(context, state, description, at, creator="github-actions[bot]", id=None):
    out = {"context": context, "state": state, "description": description,
           "created_at": at, "creator": {"login": creator}}
    if id is not None:
        out["id"] = id
    return out


def _label_event(event, name, at, id=None):
    out = {"event": event, "label": {"name": name}, "created_at": at}
    if id is not None:
        out["id"] = id
    return out


def _raw_entry(number=1, *, repo="mv2sa/agent-toolkit", merged_at="2026-01-02T00:00:00Z", merged=True,
               head="a" * 40, labels=None, gate=SENTINEL, provenance=SENTINEL, approved=False,
               missing=None, absent_gates=None, changed=None, status_history=None, label_events=None,
               label_history_complete=None):
    if labels is None:
        labels = ["review:approved"]
    if gate is SENTINEL:
        gate = {"state": "success", "at": "2026-01-01T23:00:00Z",
                "description": f"#{number}@main | Approved — Review gate passed"}
    if provenance is SENTINEL:
        provenance = {"state": "success", "at": "2026-01-01T23:00:00Z",
                      "description": f"#{number}@main | OK v1 sha256:abcdef123456 | ai_assisted/auto_collected",
                      "witnessFinalized": True, "supersededByOtherPr": False}
    entry = {
        "repo": repo, "number": number, "head": head, "merged": merged, "mergedAt": merged_at,
        "reconstruction": {
            "merged": True,
            "atMerge": {"labels": labels, "gate": gate, "provenance": provenance,
                        "approvedOnFinal": approved},
            "missing": missing or [], "absentGates": absent_gates or [],
            "changedSinceMerge": changed or []},
        "status_history": status_history or [], "label_events": label_events or [],
    }
    if label_history_complete is not None:
        entry["label_history_complete"] = label_history_complete
    return entry


def _entry(number=1, **kwargs):
    return rec._evidence_entry(_raw_entry(number, **kwargs), number)


def _evaluate(entries, *, policy=None, inventory=None, repo="mv2sa/agent-toolkit",
              window_start=None, window_end=None, complete=False, live=False, evaluated_at=None,
              collection_started_at=None, attestation=None):
    if complete and attestation is None and window_start is not None and window_end is not None:
        attestation = {
            "start": rec._fmt_ts(window_start), "end": rec._fmt_ts(window_end),
            "repositories": [repo.lower()],
        }
    return rec.evaluate_reconciliation(
        policy or _policy(repo), inventory or _inventory(_inventory_record(repo)), entries,
        evidence_source="live_collection" if live else "offline_bundle", requested_repos=[repo],
        window_start=window_start, window_end=window_end, window_attestation=attestation,
        evaluated_at=evaluated_at or datetime(2026, 1, 3, tzinfo=timezone.utc),
        collection_started_at=collection_started_at)


def _codes(report, number):
    item = next(pr for pr in report["pull_requests"] if pr["number"] == number)
    return [(d["code"], d["explained"], d["explanation_code"]) for d in item["discrepancies"]]


def _failure_gate(number=1, description=None):
    return {"state": "failure", "at": "2026-01-01T23:00:00Z",
            "description": description or f"#{number}@main | Blocked by: review:needed"}


class ReplayFixtureTests(unittest.TestCase):
    def test_replay_fixture_accounts_for_toolkit_43_45_47(self):
        entries, attestation = rec._validate_bundle(json.loads(REPLAY_PATH.read_text()))
        policy = rec.RP.materialize_catalog(json.loads(CATALOG_PATH.read_text()))
        report = rec.evaluate_reconciliation(
            policy, _inventory(_inventory_record("mv2sa/agent-toolkit")), entries,
            evidence_source="offline_bundle", requested_repos=["mv2sa/agent-toolkit"],
            evaluated_at=datetime(2026, 12, 31, 4, 0, tzinfo=timezone.utc))
        self.assertIsNone(attestation)
        self.assertEqual(report["repositories"][0]["status"], "reconciled")
        self.assertEqual(
            (report["summary"]["prs_evaluated"], report["summary"]["discrepancies_explained"],
             report["summary"]["discrepancies_unexplained"], report["summary"]["mode_discrepancies"]),
            (3, 6, 0, 0))
        self.assertEqual(_codes(report, 43), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge"),
            ("review_label_gate_mismatch", True, "gate_status_predates_review_label_change")])
        for number in (45, 47):
            self.assertEqual(_codes(report, number), [
                ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge"),
                ("advisory_would_fail_status", True, "superseded_by_clean_status_before_merge")])
            self.assertEqual(
                next(o["explanation_code"] for o in report["observations"]
                     if o["scope"] == f"mv2sa/agent-toolkit#{number}"
                     and o["code"] == "no_verified_decision_approval_at_merge"),
                "zero_required_approving_reviews")
        self.assertIn("at_merge_state_excludes_post_merge_changes", json.dumps(report["observations"]))
        self.assertFalse(report["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])
        self.assertIn("observation_window_undeclared", report["stricter_enforcement"]["blocking_reasons"])
        self.assertFalse(report["stricter_enforcement"]["policy_or_settings_changed"])
        markdown = rec.format_markdown(report)
        self.assertIn("mv2sa/agent-toolkit#43", markdown)
        self.assertIn("gate_status_predates_review_label_change", markdown)
        rendered = json.dumps(report)
        self.assertNotIn("Advisory (would fail):", rendered)
        self.assertNotIn("Approved — Review gate passed", rendered)

    def test_cli_offline_replay_json_and_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            inventory_path = Path(tmp) / "inventory.json"
            inventory_path.write_text(json.dumps(_inventory(_inventory_record())))
            args = ["--catalog", str(CATALOG_PATH), "--inventory", str(inventory_path),
                    "--evidence", str(REPLAY_PATH), "--repo", "mv2sa/agent-toolkit"]
            for fmt in ("json", "markdown"):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(rec.main(args + ["--format", fmt]), 0)
                if fmt == "json":
                    self.assertEqual(json.loads(out.getvalue())["summary"]["discrepancies_unexplained"], 0)
                else:
                    self.assertIn("# Review Mode Reconciliation", out.getvalue())


class ModeReconciliationTests(unittest.TestCase):
    def test_reconciled_required_advisory_disabled_modes(self):
        for gate, prov in (("advisory", "advisory"), ("required", "required"), ("disabled", "disabled")):
            report = _evaluate([], policy=_policy(gate=gate, provenance=prov),
                               inventory=_inventory(_inventory_record(gate=gate, provenance=prov)))
            self.assertEqual(report["repositories"][0]["status"], "reconciled")
            self.assertEqual(report["summary"]["mode_discrepancies"], 0)

    def test_mode_drift_indeterminate_and_missing_inventory(self):
        policy = _policy()
        drifted = _evaluate([_entry(1)], policy=policy,
                            inventory=_inventory(_inventory_record(gate="required")))
        self.assertEqual(drifted["repositories"][0]["status"], "drift")
        self.assertEqual(drifted["repositories"][0]["fields"]["review_gate_mode"],
                         {"intended": "advisory", "observed": "required", "status": "drift"})
        mode_disp = [d for d in drifted["discrepancies"] if d["source"] == "mode_reconciliation"]
        self.assertEqual(len(mode_disp), 1)
        self.assertEqual(mode_disp[0]["code"], "reviewer_mode_drift")
        self.assertEqual(mode_disp[0]["details"], {
            "field": "reviewers.review_gate.effective_mode", "expected": "advisory", "actual": "required"})
        self.assertEqual(drifted["summary"]["discrepancies_unexplained"], 1)
        unknown = _evaluate([_entry(1)], policy=policy,
                            inventory=_inventory(_inventory_record(gate="unknown")))
        self.assertEqual(unknown["repositories"][0]["status"], "indeterminate")
        self.assertEqual(unknown["pull_requests"][0]["status"], "clean")
        self.assertEqual(unknown["discrepancies"][0]["code"], "reviewer_mode_indeterminate")
        missing = _evaluate([_entry(1)], policy=policy, inventory=_inventory(None))
        self.assertEqual(missing["repositories"][0]["status"], "missing_from_inventory")
        self.assertEqual(missing["summary"]["discrepancies_unexplained"], 1)
        self.assertEqual(missing["pull_requests"][0]["status"], "clean")
        copilot = _evaluate([_entry(1)], policy=policy,
                            inventory=_inventory(_inventory_record(copilot=False)))
        self.assertEqual(copilot["repositories"][0]["fields"]["copilot_enabled"]["status"], "drift")
        self.assertFalse(copilot["repositories"][0]["fields"]["copilot_enabled"]["observed"])
        unknown_copilot = _evaluate(
            [_entry(1)], policy=policy, inventory=_inventory(_inventory_record(gate_rule_status="unknown")))
        self.assertEqual(unknown_copilot["repositories"][0]["fields"]["copilot_enabled"]["status"],
                         "indeterminate")

    def test_required_and_disabled_evidence_modes_fail_closed(self):
        req_policy = _policy(gate="required", provenance="required")
        req_inv = _inventory(_inventory_record(gate="required", provenance="required"))
        failed = _raw_entry(1, labels=["review:needed"], gate=_failure_gate(1),
                            provenance={"state": "failure", "at": "2026-01-01T23:00:00Z",
                                        "description": "#1@main | Invalid provenance"})
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(failed, 0)], policy=req_policy,
                                          inventory=req_inv), 1), [
            ("review_gate_not_success_at_merge", False, None),
            ("provenance_not_success_at_merge", False, None)])
        missing = _raw_entry(2, labels=["review:needed"], gate=None, provenance=None,
                             missing=["review_gate_status_at_merge", "provenance_status_at_merge"])
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(missing, 0)], policy=req_policy,
                                          inventory=req_inv), 2), [
            ("review_gate_status_missing_at_merge", False, None),
            ("provenance_status_missing_at_merge", False, None)])
        dis_policy = _policy(gate="disabled", provenance="disabled")
        dis_inv = _inventory(_inventory_record(gate="disabled", provenance="disabled"))
        clean = _raw_entry(3, labels=[], gate=None, provenance=None)
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(clean, 0)], policy=dis_policy,
                                          inventory=dis_inv), 3), [])
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(_raw_entry(4), 0)], policy=dis_policy,
                                          inventory=dis_inv), 4), [
            ("review_gate_status_present_in_disabled_mode", False, None),
            ("provenance_status_present_in_disabled_mode", False, None)])
        advisory = _raw_entry(5, labels=["review:needed"], gate=_failure_gate(5),
                              provenance={"state": "failure", "at": "2026-01-01T23:00:00Z",
                                          "description": "#5@main | Invalid"})
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(advisory, 0)]), 5), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge"),
            ("provenance_not_success_at_merge", True, "advisory_provenance_allows_nonblocking_merge")])

    def test_partial_policy_marks_required_modes_indeterminate(self):
        for missing in ("review_gate", "provenance"):
            policy = _policy()
            del policy["repositories"]["mv2sa/agent-toolkit"]["reviewers"][missing]
            report = _evaluate([_entry(1)], policy=policy)
            self.assertEqual(report["repositories"][0]["status"], "indeterminate")
            field = "review_gate_mode" if missing == "review_gate" else "provenance_mode"
            self.assertEqual(report["repositories"][0]["fields"][field]["status"], "indeterminate")
            self.assertEqual(report["repositories"][0]["fields"][field]["reason"],
                             "intended_mode_undeclared")
            self.assertIn(("reviewer_mode_indeterminate", False, None),
                          [(d["code"], d["explained"], d["explanation_code"])
                           for d in report["repositories"][0]["discrepancies"]])
            code = "review_gate_mode_undeclared" if missing == "review_gate" else "provenance_mode_undeclared"
            self.assertIn((code, False, None), _codes(report, 1))
            self.assertGreater(report["summary"]["discrepancies_unexplained"], 0)
            self.assertFalse(report["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])
            window = _evaluate([_entry(1)], policy=policy,
                               window_start=datetime(2026, 1, 1, tzinfo=timezone.utc),
                               window_end=datetime(2026, 1, 2, 23, 59, tzinfo=timezone.utc),
                               complete=True)
            self.assertIn("mode_reconciliation_not_clean",
                          window["stricter_enforcement"]["blocking_reasons"])

    def test_advisory_required_check_requires_successful_delivery(self):
        policy = _policy(provenance="advisory_required_check")
        inv = _inventory(_inventory_record(provenance="advisory_required_check"))
        failed = _raw_entry(1, labels=["review:approved"], provenance={
            "state": "failure", "at": "2026-01-01T23:00:00Z", "description": "#1@main | Invalid"})
        report = _evaluate([rec._evidence_entry(failed, 0)], policy=policy, inventory=inv)
        self.assertIn(("provenance_not_success_at_merge", False, None), _codes(report, 1))
        pending = _raw_entry(2, labels=["review:approved"], provenance={
            "state": "pending", "at": "2026-01-01T23:00:00Z",
            "description": "#2 | Evaluating PR provenance..."})
        self.assertIn(("provenance_not_success_at_merge", False, None),
                      _codes(_evaluate([rec._evidence_entry(pending, 0)], policy=policy,
                                       inventory=inv), 2))


class EvidenceAccountingTests(unittest.TestCase):
    def test_label_gate_mismatch_requires_relevant_label_event(self):
        gate = _failure_gate(1)
        base = _raw_entry(1, labels=["review:approved"], gate=gate)
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(base, 0)]), 1), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge"),
            ("review_label_gate_mismatch", False, None)])
        irrelevant = copy.deepcopy(base)
        irrelevant["label_events"] = [_label_event("labeled", "human:tradeoff-approved", "2026-01-01T23:30:00Z")]
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(irrelevant, 0)]), 1))
        relevant = copy.deepcopy(base)
        relevant["label_events"] = [
            _label_event("labeled", "review:approved", "2026-01-01T23:30:00Z"),
            _label_event("unlabeled", "review:needed", "2026-01-01T23:30:01Z")]
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(relevant, 0)]), 1), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge"),
            ("review_label_gate_mismatch", True, "gate_status_predates_review_label_change")])
        stale_success = _raw_entry(2, labels=["review:needed"], gate={
            "state": "success", "at": "2026-01-01T23:00:00Z",
            "description": "#2@main | Approved — Review gate passed"},
            label_events=[
                _label_event("labeled", "review:needed", "2026-01-01T23:10:00Z"),
                _label_event("unlabeled", "review:approved", "2026-01-01T23:10:01Z")])
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(stale_success, 0)]), 2))
        conflict = _raw_entry(3, labels=["review:approved", "review:needed"], gate=_failure_gate(3))
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(conflict, 0)]), 3), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge"),
            ("conflicting_review_state_labels_at_merge", False, None)])

    def test_advisory_would_fail_at_merge_and_status_history(self):
        at_merge = _raw_entry(1, labels=["review:needed"], gate=_failure_gate(1), provenance={
            "state": "success", "at": "2026-01-01T23:00:00Z",
            "description": "#1@main | Advisory (would fail): stale head_sha",
            "witnessFinalized": True, "supersededByOtherPr": False})
        self.assertIn(("provenance_advisory_would_fail_at_merge", False, None),
                      _codes(_evaluate([rec._evidence_entry(at_merge, 0)]), 1))
        superseded = _raw_entry(2, labels=["review:needed"], gate=_failure_gate(2), status_history=[
            _status("mv2sa/pr-provenance", "success", "#2@main | Advisory (would fail): stale head_sha",
                    "2026-01-01T22:00:00Z"),
            _status("mv2sa/pr-provenance", "success", "#2@main | OK v1 sha256:abcdef123456",
                    "2026-01-01T22:05:00Z")])
        self.assertIn(("advisory_would_fail_status", True, "superseded_by_clean_status_before_merge"),
                      _codes(_evaluate([rec._evidence_entry(superseded, 0)]), 2))
        unresolved = _raw_entry(3, labels=["review:needed"], gate=_failure_gate(3), status_history=[
            _status("mv2sa/pr-provenance", "success", "#3@main | Advisory (would fail): stale head_sha",
                    "2026-01-01T22:00:00Z", id=1),
            _status("mv2sa/pr-provenance", "success", "#3@main | OK v1 sha256:abcdef123456",
                    "2026-01-02T00:05:00Z", id=2),
            _status("mv2sa/pr-provenance", "success", "#3@main | Advisory (would fail): stale head_sha",
                    "2026-01-01T22:00:00Z", creator="untrusted[bot]", id=3)])
        self.assertIn(("advisory_would_fail_status", False, None),
                      _codes(_evaluate([rec._evidence_entry(unresolved, 0)]), 3))
        req_superseded = copy.deepcopy(superseded)
        at = req_superseded["reconstruction"]["atMerge"]
        at["gate"] = {"state": "success", "at": "2026-01-01T23:00:00Z",
                      "description": "#2@main | Approved — Review gate passed"}
        at["labels"] = ["review:approved"]
        at["provenance"] = {"state": "success", "at": "2026-01-01T23:00:00Z",
                            "description": "#2@main | OK v1 sha256:abcdef123456",
                            "witnessFinalized": True, "supersededByOtherPr": False}
        report = _evaluate([rec._evidence_entry(req_superseded, 0)],
                           policy=_policy(gate="required", provenance="required"),
                           inventory=_inventory(_inventory_record(gate="required", provenance="required")))
        self.assertIn(("advisory_would_fail_status", False, None), _codes(report, 2))

    def test_blocker_and_negative_assertions_and_conflicts(self):
        missing_blocker = _raw_entry(1, labels=["review:needs-changes"], gate=_failure_gate(1))
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(missing_blocker, 0)]), 1))
        negative_desc = _failure_gate(2, "#2@main | Blocked by: missing review:approved")
        negative = _raw_entry(2, labels=["review:approved"], gate=negative_desc)
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(negative, 0)]), 2))
        negative_explained = copy.deepcopy(negative)
        negative_explained["label_events"] = [
            _label_event("labeled", "review:approved", "2026-01-01T23:30:00Z")]
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(negative_explained, 0)]), 2))
        conflict_no_gate = _raw_entry(3, labels=["review:needed", "review:needs-changes"], gate=None)
        self.assertIn(("conflicting_review_state_labels_at_merge", False, None),
                      _codes(_evaluate([rec._evidence_entry(conflict_no_gate, 0)]), 3))
        conflict_pending = _raw_entry(4, labels=["review:approved", "review:needed"], gate={
            "state": "pending", "at": "2026-01-01T23:00:00Z",
            "description": "#4@main | Evaluating PR review gate..."})
        self.assertIn(("conflicting_review_state_labels_at_merge", False, None),
                      _codes(_evaluate([rec._evidence_entry(conflict_pending, 0)]), 4))
        conflict_tradeoff = _raw_entry(
            5, labels=["human:tradeoff-review", "human:tradeoff-approved"],
            gate={"state": "success", "at": "2026-01-01T23:00:00Z",
                  "description": "#5@main | Approved — Review gate passed"})
        self.assertIn(("conflicting_review_state_labels_at_merge", False, None),
                      _codes(_evaluate([rec._evidence_entry(conflict_tradeoff, 0)]), 5))
        needs_issue = _failure_gate(6, "#6@main | Blocked by: needs:issue")
        needs_issue_events = _raw_entry(6, labels=["review:approved"], gate=needs_issue, label_events=[
            _label_event("unlabeled", "needs:issue", "2026-01-01T23:30:00Z")])
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(needs_issue_events, 0)]), 6))
        code_approved = _failure_gate(7, "#7@main | Code approved; blocked by: human:tradeoff-review")
        missing_approval = _raw_entry(7, labels=["review:needed", "human:tradeoff-review"], gate=code_approved)
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(missing_approval, 0)]), 7))
        removed_approval = copy.deepcopy(missing_approval)
        removed_approval["label_events"] = [
            _label_event("unlabeled", "review:approved", "2026-01-01T23:30:00Z")]
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(removed_approval, 0)]), 7))
        approved_tradeoff = _raw_entry(
            8, labels=["review:approved", "human:tradeoff-review"],
            gate=_failure_gate(8, "#8@main | Code approved; blocked by: human:tradeoff-review"))
        self.assertNotIn("review_label_gate_mismatch",
                         [d["code"] for d in _evaluate([rec._evidence_entry(approved_tradeoff, 0)])["pull_requests"][0]["discrepancies"]])
        conflict_assertion = _raw_entry(
            9, labels=["review:needed", "review:needs-changes"],
            gate=_failure_gate(9, "#9@main | Blocked by: review:needed, needs:issue"),
            label_events=[_label_event("unlabeled", "needs:issue", "2026-01-01T22:00:00Z")])
        codes = _codes(_evaluate([rec._evidence_entry(conflict_assertion, 0)]), 9)
        self.assertIn(("conflicting_review_state_labels_at_merge", False, None), codes)
        self.assertIn(("review_label_gate_mismatch", False, None), codes)
        unknown_issue = _raw_entry(
            10, labels=["review:approved"], gate=_failure_gate(10, "#10@main | Blocked by: needs:issue"))
        self.assertEqual(
            _codes(_evaluate([rec._evidence_entry(unknown_issue, 0)]), 10),
            [("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge")])

    def test_workflow_unverified_and_tradeoff_assertions(self):
        matching = _raw_entry(13, labels=["review:approved"], gate=_failure_gate(
            13, "#13@main | Blocked by: unverified review:approved"))
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(matching, 0)]), 13), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge")])
        missing = _raw_entry(14, labels=["review:needed"], gate=_failure_gate(
            14, "#14@main | Blocked by: unverified review:approved, review:needed"))
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(missing, 0)]), 14))
        removed = copy.deepcopy(missing)
        removed["label_events"] = [
            _label_event("unlabeled", "review:approved", "2026-01-01T23:30:00Z", id=1)]
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(removed, 0)]), 14))
        tradeoff_match = _raw_entry(
            15, labels=["review:approved", "human:tradeoff-approved"],
            gate=_failure_gate(15, "#15@main | Code approved; blocked by: unverified human:tradeoff-approved"))
        self.assertNotIn("review_label_gate_mismatch",
                         [d["code"] for d in _evaluate([rec._evidence_entry(tradeoff_match, 0)])["pull_requests"][0]["discrepancies"]])
        tradeoff_missing = _raw_entry(
            16, labels=["review:approved"],
            gate=_failure_gate(16, "#16@main | Code approved; blocked by: unverified human:tradeoff-approved"))
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(tradeoff_missing, 0)]), 16))
        tradeoff_removed = copy.deepcopy(tradeoff_missing)
        tradeoff_removed["label_events"] = [
            _label_event("unlabeled", "human:tradeoff-approved", "2026-01-01T23:30:00Z", id=2)]
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(tradeoff_removed, 0)]), 16))
        success_gate = {"state": "success", "at": "2026-01-01T23:00:00Z",
                        "description": "#17@main | Approved — Review gate passed (trade-off approved)"}
        suffix_match = _raw_entry(17, labels=["review:approved", "human:tradeoff-approved"], gate=success_gate)
        self.assertEqual(_codes(_evaluate([rec._evidence_entry(suffix_match, 0)]), 17), [])
        suffix_missing = _raw_entry(17, labels=["review:approved"], gate=success_gate)
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(suffix_missing, 0)]), 17))
        suffix_removed = copy.deepcopy(suffix_missing)
        suffix_removed["label_events"] = [
            _label_event("unlabeled", "human:tradeoff-approved", "2026-01-01T23:30:00Z", id=3)]
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(suffix_removed, 0)]), 17))
        failure_suffix = _raw_entry(
            18, labels=["review:needed"],
            gate=_failure_gate(18, "#18@main | Blocked by: review:needed (trade-off approved)"))
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(failure_suffix, 0)]), 18))
        failure_suffix_present = _raw_entry(
            18, labels=["review:needed", "human:tradeoff-approved"],
            gate=_failure_gate(18, "#18@main | Blocked by: review:needed (trade-off approved)"))
        self.assertNotIn("review_label_gate_mismatch",
                         [d["code"] for d in _evaluate([rec._evidence_entry(failure_suffix_present, 0)])["pull_requests"][0]["discrepancies"]])
        conflict_review = _raw_entry(19, labels=["review:needed"], gate=_failure_gate(
            19, "#19@main | Blocked by: conflicting review labels (review:needed, review:approved)"))
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(conflict_review, 0)]), 19))
        conflict_review_removed = copy.deepcopy(conflict_review)
        conflict_review_removed["label_events"] = [
            _label_event("unlabeled", "review:approved", "2026-01-01T23:30:00Z", id=4)]
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(conflict_review_removed, 0)]), 19))
        conflict_tradeoff = _raw_entry(
            20, labels=["review:approved", "human:tradeoff-review"],
            gate=_failure_gate(20, "#20@main | Blocked by: conflicting trade-off labels (human:tradeoff-review, human:tradeoff-approved)"))
        self.assertIn(("review_label_gate_mismatch", False, None),
                      _codes(_evaluate([rec._evidence_entry(conflict_tradeoff, 0)]), 20))
        conflict_tradeoff_removed = copy.deepcopy(conflict_tradeoff)
        conflict_tradeoff_removed["label_events"] = [
            _label_event("unlabeled", "human:tradeoff-approved", "2026-01-01T23:30:00Z", id=5)]
        self.assertIn(("review_label_gate_mismatch", True, "gate_status_predates_review_label_change"),
                      _codes(_evaluate([rec._evidence_entry(conflict_tradeoff_removed, 0)]), 20))

    def test_same_second_ids_order_statuses_and_labels(self):
        advisory = _status("mv2sa/pr-provenance", "success",
                           "#11@main | Advisory (would fail): stale head_sha",
                           "2026-01-01T22:00:00Z", id=10)
        clean = _status("mv2sa/pr-provenance", "success",
                        "#11@main | OK v1 sha256:abcdef123456", "2026-01-01T22:00:00Z", id=11)
        ordered = _raw_entry(11, labels=["review:needed"], gate=_failure_gate(11),
                             status_history=[advisory, clean])
        self.assertIn(("advisory_would_fail_status", True, "superseded_by_clean_status_before_merge"),
                      _codes(_evaluate([rec._evidence_entry(ordered, 0)]), 11))
        reversed_pair = _raw_entry(11, labels=["review:needed"], gate=_failure_gate(11), status_history=[
            {**clean, "id": 10}, {**advisory, "id": 11}])
        self.assertIn(("advisory_would_fail_status", False, None),
                      _codes(_evaluate([rec._evidence_entry(reversed_pair, 0)]), 11))
        events = [
            _label_event("labeled", "needs:issue", "2026-01-01T22:00:00Z", id=1),
            _label_event("unlabeled", "needs:issue", "2026-01-01T22:00:00Z", id=2),
            _label_event("labeled", "needs:issue", "2026-01-01T22:00:00Z", id=3),
        ]
        reapplied = _raw_entry(12, labels=["review:approved"], gate=_failure_gate(
            12, "#12@main | Blocked by: needs:issue"), label_events=events)
        entry = rec._evidence_entry(reapplied, 0)
        self.assertIn("needs:issue", entry["reconstruction"]["atMerge"]["labels"])
        self.assertEqual(_codes(_evaluate([entry]), 12), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge")])
        removed = _raw_entry(12, labels=["review:approved"], gate=_failure_gate(
            12, "#12@main | Blocked by: needs:issue"), label_events=[
            _label_event("labeled", "needs:issue", "2026-01-01T22:00:00Z", id=1),
            _label_event("labeled", "needs:issue", "2026-01-01T22:00:00Z", id=2),
            _label_event("unlabeled", "needs:issue", "2026-01-01T22:00:00Z", id=3),
        ])
        self.assertNotIn("needs:issue", rec._evidence_entry(removed, 0)["reconstruction"]["atMerge"]["labels"])

    def test_witness_finalization_and_unrelated_statuses(self):
        unfinalized = _raw_entry(1, provenance={
            "state": "success", "at": "2026-01-01T23:00:00Z",
            "description": "#1@main | OK v1 sha256:abcdef123456",
            "witnessFinalized": False, "supersededByOtherPr": False})
        self.assertIn(("provenance_witness_unfinalized", False, None),
                      _codes(_evaluate([rec._evidence_entry(unfinalized, 0)]), 1))
        missing_gap = _raw_entry(2, missing=["provenance_witness_unfinalized"])
        self.assertIn(("provenance_witness_unfinalized", False, None),
                      _codes(_evaluate([rec._evidence_entry(missing_gap, 0)]), 2))
        unrelated_supersede = _raw_entry(3, labels=["review:needed"], gate=_failure_gate(3), status_history=[
            _status("mv2sa/pr-provenance", "success", "#3@main | Advisory (would fail): stale head_sha",
                    "2026-01-01T22:00:00Z"),
            _status("mv2sa/pr-provenance", "success", "#99@main | OK v1 sha256:abcdef123456",
                    "2026-01-01T22:05:00Z")])
        self.assertIn(("advisory_would_fail_status", False, None),
                      _codes(_evaluate([rec._evidence_entry(unrelated_supersede, 0)]), 3))

    def test_observations_account_for_post_merge_and_approval_state(self):
        report = _evaluate([_entry(1, approved=False, changed=["provenance", "gate"])])
        obs = {(o["scope"], o["code"]): o["explanation_code"] for o in report["observations"]}
        scope = "mv2sa/agent-toolkit#1"
        self.assertEqual(obs[(scope, "post_merge_state_changed")],
                         "at_merge_state_excludes_post_merge_changes")
        self.assertEqual(obs[(scope, "no_verified_decision_approval_at_merge")],
                         "zero_required_approving_reviews")


class ObservationWindowTests(unittest.TestCase):
    START = datetime(2026, 1, 1, tzinfo=timezone.utc)
    END = datetime(2026, 1, 2, 23, 59, tzinfo=timezone.utc)
    AFTER = datetime(2026, 1, 3, tzinfo=timezone.utc)

    def _past_entry(self, number, *, gate=None):
        at = "2025-12-30T23:00:00Z"
        return _entry(
            number, merged_at="2025-12-31T00:00:00Z", labels=["review:approved"],
            gate=gate or {"state": "success", "at": at,
                          "description": f"#{number}@main | Approved — Review gate passed"},
            provenance={"state": "success", "at": at,
                        "description": f"#{number}@main | OK v1 sha256:abcdef123456",
                        "witnessFinalized": True, "supersededByOtherPr": False})

    def test_window_must_be_declared_closed_complete_and_clean(self):
        entry = _entry(1)
        undeclared = _evaluate([entry], evaluated_at=self.AFTER)
        self.assertFalse(undeclared["observation_window"]["declared"])
        self.assertEqual(undeclared["stricter_enforcement"]["blocking_reasons"], ["observation_window_undeclared"])
        unattested = _evaluate([entry], window_start=self.START, window_end=self.END,
                               complete=False, evaluated_at=self.AFTER)
        self.assertFalse(unattested["observation_window"]["complete"])
        self.assertIn("observation_window_completeness_unattested",
                      unattested["stricter_enforcement"]["blocking_reasons"])
        eligible = _evaluate([entry], window_start=self.START, window_end=self.END,
                             complete=True, evaluated_at=self.AFTER)
        self.assertTrue(eligible["observation_window"]["complete"])
        self.assertTrue(eligible["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])
        self.assertEqual(eligible["stricter_enforcement"]["blocking_reasons"], [])
        self.assertFalse(eligible["stricter_enforcement"]["policy_or_settings_changed"])
        live = _evaluate([entry], window_start=self.START, window_end=self.END,
                         complete=False, live=True, evaluated_at=self.AFTER)
        self.assertTrue(live["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])

    def test_window_blocks_future_empty_unexplained_and_mode_drift(self):
        entry = _entry(1)
        future = _evaluate([entry], window_start=self.START,
                           window_end=datetime(2026, 1, 5, tzinfo=timezone.utc),
                           complete=True, evaluated_at=self.AFTER)
        self.assertIn("observation_window_not_closed", future["stricter_enforcement"]["blocking_reasons"])
        empty = _evaluate([self._past_entry(2)], window_start=self.START,
                          window_end=self.END, complete=True, evaluated_at=self.AFTER)
        self.assertIn("no_prs_in_window", empty["stricter_enforcement"]["blocking_reasons"])
        self.assertEqual(empty["observation_window"]["prs_outside_window_count"], 1)
        bad_inside = _evaluate([_entry(3, labels=["review:approved"], gate=_failure_gate(3))],
                               window_start=self.START, window_end=self.END,
                               complete=True, evaluated_at=self.AFTER)
        self.assertIn("unexplained_discrepancies_in_window",
                      bad_inside["stricter_enforcement"]["blocking_reasons"])
        self.assertEqual(bad_inside["observation_window"]["unexplained_discrepancies_in_window"], 1)
        explained = _entry(4, labels=["review:needed"], gate=_failure_gate(4))
        outside = self._past_entry(5, gate={
            "state": "failure", "at": "2025-12-30T23:00:00Z",
            "description": "#5@main | Blocked by: review:needed"})
        mixed = _evaluate([explained, outside], window_start=self.START, window_end=self.END,
                          complete=True, evaluated_at=self.AFTER)
        self.assertTrue(mixed["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])
        self.assertEqual(mixed["stricter_enforcement"]["blocking_reasons"], [])
        self.assertEqual(mixed["summary"]["discrepancies_unexplained"], 1)
        self.assertEqual(mixed["summary"]["outside_window_unexplained_discrepancies"], 1)
        drift = _evaluate([entry], policy=_policy(), inventory=_inventory(_inventory_record(gate="required")),
                          window_start=self.START, window_end=self.END, complete=True, evaluated_at=self.AFTER)
        self.assertIn("mode_reconciliation_not_clean", drift["stricter_enforcement"]["blocking_reasons"])
        self.assertFalse(drift["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])

    def test_offline_attestation_must_cover_window_and_repositories(self):
        entry = _entry(1)
        narrower = _evaluate([entry], window_start=self.START, window_end=self.END, complete=True,
                             attestation={"start": "2026-01-01T12:00:00Z", "end": "2026-01-02T23:59:00Z",
                                          "repositories": ["mv2sa/agent-toolkit"]},
                             evaluated_at=self.AFTER)
        self.assertIn("offline_window_not_covered_by_attestation",
                      narrower["observation_window"]["completeness_reasons"])
        self.assertIn("observation_window_attestation_not_covered",
                      narrower["stricter_enforcement"]["blocking_reasons"])
        self.assertFalse(narrower["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])
        wrong_repo = _evaluate([entry], window_start=self.START, window_end=self.END, complete=True,
                               attestation={"start": "2025-12-31T00:00:00Z", "end": "2026-01-03T00:00:00Z",
                                            "repositories": ["mv2sa/other"]},
                               evaluated_at=self.AFTER)
        self.assertIn("offline_window_repositories_not_covered",
                      wrong_repo["observation_window"]["completeness_reasons"])
        self.assertIn("observation_window_repositories_not_covered",
                      wrong_repo["stricter_enforcement"]["blocking_reasons"])
        wider = _evaluate([entry], window_start=self.START, window_end=self.END, complete=True,
                          attestation={"start": "2025-12-31T00:00:00Z", "end": "2026-01-03T00:00:00Z",
                                       "repositories": ["mv2sa/agent-toolkit"]},
                          evaluated_at=self.AFTER)
        self.assertTrue(wider["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])

    def test_offline_scope_defaults_to_all_enrolled_repositories(self):
        policy = _policy("mv2sa/agent-toolkit")
        policy["repositories"]["mv2sa/second"] = copy.deepcopy(
            policy["repositories"]["mv2sa/agent-toolkit"])
        inventory = _inventory(_inventory_record("mv2sa/agent-toolkit"))
        inventory["repositories"].append(_inventory_record("mv2sa/second", gate="required"))
        entry = _entry(1)
        attestation = {"start": "2026-01-01T00:00:00Z", "end": "2026-01-03T00:00:00Z",
                       "repositories": ["mv2sa/agent-toolkit", "mv2sa/second"]}
        report = rec.evaluate_reconciliation(
            policy, inventory, [entry], evidence_source="offline_bundle", requested_repos=None,
            window_start=self.START, window_end=self.END, window_attestation=attestation,
            evaluated_at=self.AFTER)
        self.assertEqual(report["summary"]["repositories_evaluated"], 2)
        self.assertIn("mv2sa/second", report["observation_window"]["unreconciled_repositories"])
        self.assertIn("mode_reconciliation_not_clean",
                      report["stricter_enforcement"]["blocking_reasons"])
        self.assertFalse(report["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])
        narrow_attestation = {**attestation, "repositories": ["mv2sa/agent-toolkit"]}
        narrow = rec.evaluate_reconciliation(
            policy, inventory, [entry], evidence_source="offline_bundle", requested_repos=None,
            window_start=self.START, window_end=self.END, window_attestation=narrow_attestation,
            evaluated_at=self.AFTER)
        self.assertIn("offline_window_repositories_not_covered",
                      narrow["observation_window"]["completeness_reasons"])
        self.assertFalse(narrow["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])

    def test_window_must_close_before_collection_starts(self):
        report = _evaluate([_entry(1)], window_start=self.START, window_end=self.END,
                           complete=True, live=True, evaluated_at=self.AFTER,
                           collection_started_at=datetime(2026, 1, 2, 23, 58, tzinfo=timezone.utc))
        self.assertIn("window_end_after_collection_start",
                      report["observation_window"]["completeness_reasons"])
        self.assertIn("observation_window_not_closed",
                      report["stricter_enforcement"]["blocking_reasons"])
        self.assertFalse(report["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])


class LiveCollectionAndValidationTests(unittest.TestCase):
    START, END = "2026-01-01T00:00:00Z", "2026-01-02T23:59:00Z"

    def _write_inputs(self, tmp, policy=None, inventory=None):
        policy_path, inventory_path = Path(tmp) / "policy.json", Path(tmp) / "inventory.json"
        policy_path.write_text(json.dumps(policy or _policy()))
        inventory_path.write_text(json.dumps(inventory or _inventory(_inventory_record())))
        return str(policy_path), str(inventory_path)

    def test_live_window_cli_collects_read_only_prs(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path, inventory_path = self._write_inputs(tmp)
            collected = _entry(7, merged_at="2026-01-02T00:00:00Z")
            out = io.StringIO()
            with mock.patch.object(rec, "_list_live_prs", return_value=[7]) as list_prs, \
                    mock.patch.object(rec, "_live_collect_entry", return_value=collected) as collect_pr:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    code = rec.main(["--policy", policy_path, "--inventory", inventory_path,
                                     "--repo", "mv2sa/agent-toolkit", "--window-start", self.START,
                                     "--window-end", self.END, "--format", "json"])
            self.assertEqual(code, 0)
            report = json.loads(out.getvalue())
            self.assertEqual(report["evidence_source"], "live_collection")
            self.assertTrue(report["observation_window"]["complete"])
            self.assertEqual(report["observation_window"]["prs_in_window"], ["mv2sa/agent-toolkit#7"])
            self.assertTrue(report["stricter_enforcement"]["eligible_to_consider_stricter_enforcement"])
            list_prs.assert_called_once()
            collect_pr.assert_called_once_with("mv2sa/agent-toolkit", 7, None)

    def test_live_listing_filters_window_and_bounds(self):
        pages = [
            {"number": 1, "merged_at": "2026-01-01T00:00:00Z"},
            {"number": 2, "merged_at": "2026-01-03T00:00:00Z"},
            {"number": 3, "merged_at": None},
            {"number": 4, "merged_at": "2026-01-02T23:59:00Z"},
            {"number": 5, "merged_at": "2025-12-31T23:59:59Z"}]
        with mock.patch.object(rec.REV, "pages", return_value=pages):
            self.assertEqual(
                rec._list_live_prs("mv2sa/agent-toolkit", rec._parse_ts(self.START, "start"),
                                   rec._parse_ts(self.END, "end")), [1, 4])
        for malformed in (
            ["not-a-dict"], [{"merged_at": "2026-01-01T00:00:00Z"}],
            [{"number": 0, "merged_at": "2026-01-01T00:00:00Z"}],
            [{"number": 1}], [{"number": 1, "merged_at": 5}],
        ):
            with mock.patch.object(rec.REV, "pages", return_value=malformed):
                with self.assertRaises(RuntimeError):
                    rec._list_live_prs("mv2sa/agent-toolkit", rec._parse_ts(self.START, "start"),
                                       rec._parse_ts(self.END, "end"))

    def test_live_collection_preserves_witness_metadata(self):
        evidence = {
            "head": "a" * 40, "merged": True, "mergedAt": "2026-01-02T00:00:00Z",
            "mergeCommit": "c" * 40, "commits": 1, "baseSha": "b" * 40, "baseRef": "main",
        }
        reconstruction = {
            "merged": True,
            "atMerge": {
                "labels": ["review:approved"],
                "gate": {"state": "success", "at": "2026-01-01T23:00:00Z",
                         "description": "#1@main | Approved — Review gate passed"},
                "provenance": {
                    "state": "success", "at": "2026-01-01T23:00:00Z",
                    "description": "#1@main | OK v1 sha256:abcdef123456",
                    "witnessFinalized": False, "supersededByOtherPr": True},
                "approvedOnFinal": False,
            },
            "missing": ["provenance_witness_unfinalized"], "absentGates": [],
            "changedSinceMerge": [],
        }
        with mock.patch.object(rec.REV, "collect", return_value=evidence), \
                mock.patch.object(rec.REV, "_merge_base_sha", return_value="b" * 40), \
                mock.patch.object(rec.REV, "pages", return_value=[]), \
                mock.patch.object(rec.REV, "reconstruct", return_value=reconstruction):
            entry = rec._live_collect_entry("mv2sa/agent-toolkit", 1, None)
        prov = entry["reconstruction"]["atMerge"]["provenance"]
        self.assertIs(prov["witness_finalized"], False)
        self.assertIs(prov["superseded_by_other_pr"], True)
        report = _evaluate([entry])
        self.assertIn(("provenance_witness_unfinalized", False, None), _codes(report, 1))

    def test_live_collection_reconstructs_needs_issue_from_events(self):
        evidence = {
            "head": "a" * 40, "merged": True, "mergedAt": "2026-01-02T00:00:00Z",
            "mergeCommit": "c" * 40, "commits": 1, "baseSha": "b" * 40, "baseRef": "main",
        }
        reconstruction = {
            "merged": True,
            "atMerge": {
                "labels": ["review:approved"],
                "gate": {"state": "failure", "at": "2026-01-01T23:00:00Z",
                         "description": "#1@main | Blocked by: needs:issue"},
                "provenance": {
                    "state": "success", "at": "2026-01-01T23:00:00Z",
                    "description": "#1@main | OK v1 sha256:abcdef123456",
                    "witnessFinalized": True, "supersededByOtherPr": False},
                "approvedOnFinal": False,
            },
            "missing": [], "absentGates": [], "changedSinceMerge": [],
        }
        events = [{"event": "labeled", "label": {"name": "needs:issue"},
                   "created_at": "2026-01-01T22:00:00Z"}]
        with mock.patch.object(rec.REV, "collect", return_value=evidence), \
                mock.patch.object(rec.REV, "_merge_base_sha", return_value="b" * 40), \
                mock.patch.object(rec.REV, "pages", side_effect=[[], events]), \
                mock.patch.object(rec.REV, "reconstruct", return_value=reconstruction):
            entry = rec._live_collect_entry("mv2sa/agent-toolkit", 1, None)
        self.assertIn("needs:issue", entry["reconstruction"]["atMerge"]["labels"])
        self.assertEqual(entry["label_events"][0]["label"]["name"], "needs:issue")
        self.assertEqual(_codes(_evaluate([entry]), 1), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge")])

    def test_live_collection_absent_issue_label_is_known_absent(self):
        evidence = {
            "head": "a" * 40, "merged": True, "mergedAt": "2026-01-02T00:00:00Z",
            "mergeCommit": "c" * 40, "commits": 1, "baseSha": "b" * 40, "baseRef": "main",
        }
        reconstruction = {
            "merged": True,
            "atMerge": {
                "labels": ["review:approved"],
                "gate": {"state": "failure", "at": "2026-01-01T23:00:00Z",
                         "description": "#1@main | Blocked by: needs:issue"},
                "provenance": {
                    "state": "success", "at": "2026-01-01T23:00:00Z",
                    "description": "#1@main | OK v1 sha256:abcdef123456",
                    "witnessFinalized": True, "supersededByOtherPr": False},
                "approvedOnFinal": False,
            },
            "missing": [], "absentGates": [], "changedSinceMerge": [],
        }
        with mock.patch.object(rec.REV, "collect", return_value=evidence), \
                mock.patch.object(rec.REV, "_merge_base_sha", return_value="b" * 40), \
                mock.patch.object(rec.REV, "pages", return_value=[]), \
                mock.patch.object(rec.REV, "reconstruct", return_value=reconstruction):
            entry = rec._live_collect_entry("mv2sa/agent-toolkit", 1, None)
        self.assertTrue(entry["label_history_complete"])
        self.assertEqual(_codes(_evaluate([entry]), 1), [
            ("review_gate_not_success_at_merge", True, "advisory_review_gate_allows_nonblocking_merge"),
            ("review_label_gate_mismatch", False, None)])

    def test_live_failures_are_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path, inventory_path = self._write_inputs(tmp)
            err = io.StringIO()
            with mock.patch.object(rec, "_live_collect_entry",
                                   side_effect=RuntimeError("live evidence collection failed")):
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    code = rec.main(["--policy", policy_path, "--inventory", inventory_path,
                                     "--repo", "mv2sa/agent-toolkit", "--pr", "7"])
            self.assertEqual(code, 1)
            self.assertIn("ERROR: live evidence collection failed", err.getvalue())

    def test_bundle_and_cli_validation_fail_closed(self):
        base = {"schema_version": 1, "prs": [_raw_entry(1)]}
        self.assertEqual(rec._validate_bundle(base)[0][0]["number"], 1)
        valid_att = {"start": "2026-01-01T00:00:00Z", "end": "2026-01-03T00:00:00Z",
                     "repositories": ["mv2sa/agent-toolkit"]}
        self.assertEqual(rec._validate_bundle({**base, "window_complete": valid_att})[1]["repositories"],
                         ["mv2sa/agent-toolkit"])
        for bundle in ({**base, "unsupported": True}, {**base, "schema_version": 2}, {**base, "prs": []},
                       {**base, "prs": [1]}, {"schema_version": 1, "prs": [_raw_entry(1), _raw_entry(1)]},
                       {**base, "window_complete": True},
                       {**base, "window_complete": {"start": valid_att["start"], "end": valid_att["end"]}},
                       {**base, "window_complete": {**valid_att, "start": valid_att["end"]}},
                       {**base, "window_complete": {**valid_att, "repositories": []}},
                       {**base, "window_complete": {**valid_att, "repositories": ["bad"]}},
                       {**base, "window_complete": {**valid_att,
                                                    "repositories": ["mv2sa/a", "MV2SA/A"]}}):
            with self.assertRaises(rec.InputError):
                rec._validate_bundle(bundle)
        bad_entries = [
            _raw_entry(1, merged=False), _raw_entry(1, head="not-a-sha"),
            _raw_entry(1, merged_at="2026-01-02 00:00:00"),
            _raw_entry(1, merged_at="2026-01-02T00:00:00+01:00"), _raw_entry(1, labels="review:approved"),
            _raw_entry(1, gate={"state": "weird", "at": "2026-01-01T23:00:00Z"}),
            _raw_entry(1, gate={"state": "success", "description": "missing at"}),
            _raw_entry(1, gate={"state": "success", "at": "2026-01-03T00:00:00Z"}),
            _raw_entry(1, status_history=[{"context": "mv2sa/review-gate", "state": "success",
                                           "created_at": "2026-01-01T23:00:00Z"}]),
            _raw_entry(1, label_events=[{"event": "closed", "label": "review:approved",
                                         "created_at": "2026-01-01T23:00:00Z"}]),
            _raw_entry(1, label_history_complete="yes"),
            _raw_entry(1, status_history=[
                _status("mv2sa/review-gate", "pending", "#1@main | p1", "2026-01-01T22:00:00Z"),
                _status("mv2sa/review-gate", "failure", "#1@main | f", "2026-01-01T22:00:00Z")]),
            _raw_entry(1, label_events=[
                _label_event("labeled", "needs:issue", "2026-01-01T22:00:00Z"),
                _label_event("unlabeled", "needs:issue", "2026-01-01T22:00:00Z")])]
        reconstructed_mismatch = _raw_entry(1)
        reconstructed_mismatch["reconstruction"]["finalHead"] = "f" * 40
        reconstructed_mismatch["reconstruction"]["mergedAt"] = "2026-01-02T00:00:01Z"
        bad_entries.extend([reconstructed_mismatch])
        for raw in bad_entries:
            with self.assertRaises(rec.InputError):
                rec._evidence_entry(raw, 0)
        good = _raw_entry(1)
        good["reconstruction"]["finalHead"] = good["head"]
        good["reconstruction"]["mergedAt"] = good["mergedAt"]
        self.assertEqual(rec._evidence_entry(good, 0)["number"], 1)
        with tempfile.TemporaryDirectory() as tmp:
            policy_path, inventory_path = self._write_inputs(tmp)
            dup = Path(tmp) / "dup.json"
            dup.write_text('{"schema_version": 1, "schema_version": 1, "prs": []}')
            evidence = Path(tmp) / "evidence.json"
            evidence.write_text(json.dumps({"schema_version": 1, "prs": [_raw_entry(1, repo="mv2sa/other")]}))
            cases = [
                (["--policy", policy_path, "--inventory", inventory_path, "--evidence", str(evidence),
                  "--repo", "mv2sa/agent-toolkit"], "outside requested repository scope"),
                (["--policy", policy_path, "--inventory", inventory_path, "--evidence", str(dup)],
                 "duplicate JSON key"),
                (["--policy", policy_path, "--inventory", inventory_path, "--repo", "mv2sa/unlisted",
                  "--pr", "1"], "not enrolled in policy"),
                (["--policy", policy_path, "--inventory", inventory_path, "--repo", "mv2sa/agent-toolkit",
                  "--pr", "1", "--window-start", self.START, "--window-end", self.END], "cannot be combined"),
                (["--policy", policy_path, "--inventory", inventory_path, "--repo", "mv2sa/agent-toolkit",
                  "--window-start", self.START], "provided together"),
                (["--policy", policy_path, "--inventory", inventory_path,
                  "--window-start", self.START, "--window-end", self.END], "at least one --repo")]
            for args, expected in cases:
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    try:
                        code = rec.main(args)
                    except SystemExit as exc:
                        code = exc.code
                self.assertNotEqual(code, 0)
                self.assertIn(expected, err.getvalue())
            with self.assertRaises(ValueError):
                rec._read_json("/etc/passwd", "policy")

    def test_fail_on_unexplained_exit_code_and_read_only_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_path, inventory_path = self._write_inputs(tmp)
            evidence = Path(tmp) / "evidence.json"
            evidence.write_text(json.dumps({"schema_version": 1, "prs": [
                _raw_entry(1, labels=["review:approved"], gate=_failure_gate(1))]}))
            base = ["--policy", policy_path, "--inventory", inventory_path, "--evidence", str(evidence)]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(rec.main(base), 0)
                self.assertEqual(rec.main(base + ["--fail-on-unexplained"]), 1)
        source = SCRIPT_PATH.read_text()
        for forbidden in ("--method POST", "--method PATCH", "--method PUT", "--method DELETE"):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
