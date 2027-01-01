"""Focused offline regression tests for scripts/report-drift.py (item 1.3)."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "report-drift.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("report_drift", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


dr = _load_module()
INV = dr.INV

HEAD_SHA = "a" * 40
STALE_SHA = "b" * 40
OTHER_SHA = "c" * 40


def _meta(
    name: str,
    *,
    default_branch: str = "main",
    private: bool = False,
) -> dict:
    return {
        "name": name,
        "full_name": f"acme/{name}",
        "default_branch": default_branch,
        "private": private,
        "visibility": "private" if private else "public",
        "archived": False,
        "fork": False,
    }


def _ruleset(rule_id: int, name: str = "Protect main") -> tuple[list[dict], dict]:
    return (
        [
            {
                "id": rule_id,
                "name": name,
                "target": "branch",
                "enforcement": "active",
                "source_type": "Repository",
            }
        ],
        {str(rule_id): {"id": rule_id, "bypass_actors": [], "conditions": {}}},
    )


def _branch_rules(
    rule_id: int,
    *,
    contexts: list[str],
    strict: bool,
    copilot: bool = True,
    copilot_push: bool = False,
    copilot_draft: bool = False,
    deletion: bool = True,
    non_fast_forward: bool = True,
    pull_request: bool = True,
    review_count: int = 0,
    dismiss_stale: bool = False,
    thread_resolution: bool = True,
) -> list[dict]:
    rules: list[dict] = []
    if deletion:
        rules.append({"type": "deletion", "ruleset_id": rule_id})
    if non_fast_forward:
        rules.append({"type": "non_fast_forward", "ruleset_id": rule_id})
    if pull_request:
        rules.append(
            {
                "type": "pull_request",
                "ruleset_id": rule_id,
                "parameters": {
                    "required_approving_review_count": review_count,
                    "dismiss_stale_reviews_on_push": dismiss_stale,
                    "required_review_thread_resolution": thread_resolution,
                    "require_extra_approval_for_unattributed_changes": False,
                    "allowed_merge_methods": ["squash"],
                },
            }
        )
    rules.append(
        {
            "type": "required_status_checks",
            "ruleset_id": rule_id,
            "parameters": {
                "strict_required_status_checks_policy": strict,
                "do_not_enforce_on_create": False,
                "required_status_checks": [{"context": ctx} for ctx in contexts],
            },
        }
    )
    if copilot:
        rules.append(
            {
                "type": "copilot_code_review",
                "ruleset_id": rule_id,
                "parameters": {
                    "review_on_push": copilot_push,
                    "review_draft_pull_requests": copilot_draft,
                },
            }
        )
    return rules


def _repo_entry(
    name: str,
    *,
    branch_rules: object,
    rulesets: object,
    ruleset_details: dict | None = None,
    branch_protection: dict | None = None,
    actions_permissions: dict | None = None,
    actions_variables: list | None = None,
    actions_secret_names: list | None = None,
    actions_workflows: list | None = None,
    files: dict | None = None,
    private: bool = False,
    head_sha: str | None = None,
) -> dict:
    entry = {
        "meta": _meta(name, private=private),
        "branch_rules": branch_rules,
        "rulesets": rulesets,
        "ruleset_details": ruleset_details or {},
        "branch_protection": branch_protection
        or {"__error__": {"status": 404, "message": "Branch not protected"}},
        "actions_permissions": actions_permissions
        or {"enabled": True, "allowed_actions": "all", "sha_pinning_required": True},
        "actions_workflow_permissions": {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        "actions_variables": actions_variables or [],
        "actions_secret_names": actions_secret_names or [],
        "actions_workflows": actions_workflows or [],
        "files": files or {},
    }
    if head_sha:
        entry["head_sha"] = head_sha
    return entry


def _pr_intake_workflow(
    *,
    ref: str = HEAD_SHA,
    enable_review_gate: bool = True,
    enable_provenance_gate: bool = True,
    enforcement: str = "strict",
    scope: str = "maintainers",
    review_bot_login: str | None = "acme-reviewer[bot]",
    extra_unpinned_step: bool = False,
) -> str:
    lines = [
        "name: PR intake",
        "on: pull_request_target",
        "jobs:",
        "  intake:",
        f"    uses: acme/.github/.github/workflows/pr-intake.yml@{ref}",
        "    with:",
        f"      enable-review-gate: {str(enable_review_gate).lower()}",
        f"      enable-provenance-gate: {str(enable_provenance_gate).lower()}",
        f"      provenance-enforcement: {enforcement}",
        f"      provenance-scope: {scope}",
    ]
    if review_bot_login is not None:
        lines.append(f"      review-bot-login: {review_bot_login}")
    if extra_unpinned_step:
        lines.extend(
            [
                "  build:",
                "    runs-on: ubuntu-latest",
                "    steps:",
                "      - uses: actions/checkout@v4",
            ]
        )
    return "\n".join(lines) + "\n"


def _pr_review_workflow(*, ref: str = HEAD_SHA, rotate: bool = False) -> str:
    return (
        "name: PR review\n"
        "on: issue_comment\n"
        "jobs:\n"
        "  review:\n"
        f"    uses: acme/.github/.github/workflows/pr-review.yml@{ref}\n"
        "    with:\n"
        f"      rotate: {str(rotate).lower()}\n"
        "      convergence-cap: 4\n"
    )


def _snapshot() -> dict:
    dot_rulesets, dot_details = _ruleset(1)
    clean_rulesets, clean_details = _ruleset(10)
    drift_rulesets, drift_details = _ruleset(11)
    return {
        "repos": {
            "acme/.github": _repo_entry(
                ".github",
                head_sha=HEAD_SHA,
                branch_rules=_branch_rules(
                    1,
                    contexts=["Validate"],
                    strict=False,
                    copilot=True,
                    pull_request=False,
                ),
                rulesets=dot_rulesets,
                ruleset_details=dot_details,
                actions_variables=[
                    {"name": "CENTRAL_REVIEW_APP_CLIENT_ID", "value": "Iv23testclientid"},
                    {"name": "CENTRAL_REVIEW_BENCHMARK_PCT", "value": "20"},
                    {"name": "CENTRAL_REVIEW_EXCLUDE_REPOS", "value": "excluded-central"},
                    {"name": "PR_REVIEW_ROUTINE_MODELS", "value": "openai/model-a#medium"},
                    {"name": "PR_REVIEW_HIGH_MODELS", "value": "openai/model-b#medium"},
                ],
                actions_secret_names=["CENTRAL_REVIEW_APP_PRIVATE_KEY"],
                actions_workflows=[
                    {"path": ".github/workflows/central-pr-review.yml", "state": "active"},
                    {"path": ".github/workflows/self-intake.yml", "state": "active"},
                ],
                files={
                    ".github/workflows/central-pr-review.yml": (
                        "name: Central PR review\n"
                        "on: workflow_dispatch\n"
                        "jobs:\n"
                        "  discover:\n"
                        "    runs-on: ubuntu-latest\n"
                    ),
                    ".github/workflows/self-intake.yml": (
                        "name: Maintainer PR provenance\n"
                        "on: pull_request_target\n"
                        "jobs:\n"
                        "  provenance:\n"
                        "    uses: ./.github/workflows/pr-intake.yml\n"
                        "    with:\n"
                        "      provenance-only: true\n"
                        "      enable-provenance-gate: true\n"
                        "      provenance-enforcement: advisory\n"
                        "      provenance-scope: maintainers\n"
                        "      enable-review-gate: false\n"
                    )
                },
            ),
            "acme/app-clean": _repo_entry(
                "app-clean",
                branch_rules=_branch_rules(
                    10,
                    contexts=["validate", "mv2sa/review-gate", "mv2sa/pr-provenance"],
                    strict=True,
                    copilot=True,
                ),
                rulesets=clean_rulesets,
                ruleset_details=clean_details,
                actions_workflows=[
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                    {"path": ".github/workflows/pr-review.yml", "state": "active"},
                ],
                files={
                    ".github/copilot-instructions.md": "# instructions\n",
                    ".github/workflows/pr-intake.yml": _pr_intake_workflow(),
                    ".github/workflows/pr-review.yml": _pr_review_workflow(),
                },
            ),
            "acme/app-drift": _repo_entry(
                "app-drift",
                branch_rules=_branch_rules(
                    11,
                    contexts=["old-ci"],
                    strict=False,
                    copilot=False,
                    deletion=False,
                    pull_request=False,
                ),
                rulesets=drift_rulesets,
                ruleset_details=drift_details,
                actions_permissions={
                    "enabled": True,
                    "allowed_actions": "all",
                    "sha_pinning_required": False,
                },
                actions_workflows=[
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                    {"path": ".github/workflows/pr-review.yml", "state": "disabled_manually"},
                ],
                files={
                    ".github/workflows/pr-intake.yml": _pr_intake_workflow(
                        ref=STALE_SHA,
                        enable_review_gate=False,
                        enable_provenance_gate=True,
                        enforcement="advisory",
                        extra_unpinned_step=True,
                    ),
                    ".github/workflows/pr-review.yml": _pr_review_workflow(ref="main"),
                },
            ),
            "acme/unknown-private": _repo_entry(
                "unknown-private",
                private=True,
                branch_rules={
                    "__error__": {
                        "status": 403,
                        "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                    }
                },
                rulesets={
                    "__error__": {
                        "status": 403,
                        "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                    }
                },
                branch_protection={
                    "__error__": {
                        "status": 403,
                        "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                    }
                },
                actions_workflows=[
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                ],
                files={".github/workflows/pr-intake.yml": _pr_intake_workflow()},
            ),
            "acme/excluded-central": _repo_entry(
                "excluded-central",
                branch_rules=[],
                rulesets=[],
                actions_workflows=[
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                ],
                files={".github/workflows/pr-intake.yml": _pr_intake_workflow()},
            ),
            "acme/incomplete-pins": _repo_entry(
                "incomplete-pins",
                branch_rules=[],
                rulesets=[],
                actions_workflows=[
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                ],
                files={
                    ".github/workflows/pr-intake.yml": _pr_intake_workflow(),
                    ".github/workflows/broken.yml": "name: [unclosed yaml\n",
                },
            ),
            "acme/unmanaged-repo": _repo_entry(
                "unmanaged-repo",
                branch_rules=[],
                rulesets=[],
                actions_workflows=[
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                ],
                files={".github/workflows/pr-intake.yml": _pr_intake_workflow()},
            ),
        }
    }


def _clean_repo_policy() -> dict:
    return {
        "checks": {
            "required_contexts": ["validate", "mv2sa/review-gate", "mv2sa/pr-provenance"],
            "strict_policy": True,
        },
        "protection": {
            "protected": True,
            "deletion_blocked": True,
            "non_fast_forward_blocked": True,
            "pull_request_required": True,
            "required_approving_review_count": 0,
            "dismiss_stale_reviews_on_push": False,
            "required_review_thread_resolution": True,
        },
        "pins": {
            "required_workflows": ["pr-intake.yml", "pr-review.yml"],
            "allow_local": False,
            "require_step_action_pins": True,
            "sha_pinning_required": True,
        },
        "reviewers": {
            "copilot": {
                "enabled": True,
                "review_on_push": False,
                "review_draft_pull_requests": False,
            },
            "review_gate": {
                "effective_mode": "required",
                "review_bot_login": "acme-reviewer[bot]",
            },
            "provenance": {"effective_mode": "required", "scope": "maintainers"},
            "per_repo_review": {"mode": "manual_caller"},
            "central_review": {"policy_eligible": True},
        },
    }


def _policy() -> dict:
    return {
        "schema_version": 1,
        "policy_id": "fixture-policy",
        "repositories": {
            "acme/.github": {
                "checks": {"required_contexts": ["Validate"], "strict_policy": False},
                "protection": {
                    "protected": True,
                    "deletion_blocked": True,
                    "non_fast_forward_blocked": True,
                    "pull_request_required": False,
                },
                "pins": {
                    "required_workflows": ["pr-intake.yml"],
                    "allow_local": True,
                    "require_step_action_pins": False,
                    "sha_pinning_required": True,
                },
                "reviewers": {
                    "copilot": {
                        "enabled": True,
                        "review_on_push": False,
                        "review_draft_pull_requests": False,
                    },
                    "review_gate": {"effective_mode": "disabled"},
                    "provenance": {"effective_mode": "advisory", "scope": "maintainers"},
                    "per_repo_review": {"mode": "disabled"},
                    "central_review": {"policy_eligible": True},
                },
            },
            "acme/app-clean": _clean_repo_policy(),
            "acme/app-drift": {
                **_clean_repo_policy(),
                "pins": {
                    "required_workflows": ["pr-intake.yml", "pr-review.yml", "issue-triage.yml"],
                    "allow_local": False,
                    "require_step_action_pins": True,
                    "sha_pinning_required": True,
                },
                "reviewers": {
                    **_clean_repo_policy()["reviewers"],
                },
            },
            "acme/unknown-private": {
                "checks": {"required_contexts": ["validate"], "strict_policy": True},
                "protection": {"protected": True, "deletion_blocked": True},
            },
            "acme/excluded-central": {
                "reviewers": {
                    "central_review": {
                        "policy_eligible": False,
                        "ineligible_reason": "in_excludelist",
                    }
                }
            },
            "acme/incomplete-pins": {
                "pins": {
                    "required_workflows": ["pr-intake.yml", "pr-review.yml"],
                    "require_step_action_pins": True,
                }
            },
        },
    }


def _collect(snapshot: dict) -> dict:
    client = INV.SnapshotClient(snapshot)
    return INV.collect_inventory(
        client,
        owner="acme",
        repos=sorted(snapshot["repos"]),
        scope="participating",
        generated_at="2026-12-30T00:00:00Z",
    )


class ReportDriftTests(unittest.TestCase):
    def test_clean_repositories_have_no_drift_or_indeterminate_entries(self):
        policy = {
            "schema_version": 1,
            "policy_id": "clean-fixture",
            "repositories": {
                "acme/.github": _policy()["repositories"]["acme/.github"],
                "acme/app-clean": _clean_repo_policy(),
                "acme/excluded-central": _policy()["repositories"]["acme/excluded-central"],
            },
        }
        inventory = _collect(_snapshot())
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        by_repo = {item["repo"]: item for item in report["repositories"]}

        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "clean")
        self.assertEqual(report["summary"]["drift_count"], 0)
        self.assertEqual(report["summary"]["indeterminate_count"], 0)
        self.assertEqual(report["summary"]["repositories_evaluated"], 3)
        self.assertEqual(report["summary"]["repositories_with_drift"], 0)
        for repo in ("acme/.github", "acme/app-clean", "acme/excluded-central"):
            self.assertEqual(by_repo[repo]["status"], "clean")
            self.assertEqual(by_repo[repo]["drift"], [])
            self.assertEqual(by_repo[repo]["indeterminate"], [])
        self.assertIn("acme/app-drift", report["unmanaged_repositories"])
        self.assertEqual(report["missing_repositories"], [])
        self.assertTrue(report["policy_digest"].startswith("sha256:"))

        # Deterministic canonical digest and report output.
        report_again = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        self.assertEqual(report, report_again)

    def test_detects_drift_in_checks_protection_pins_and_reviewer_activation(self):
        inventory = _collect(_snapshot())
        report = dr.evaluate_drift(inventory, _policy(), evaluated_at="2026-12-30T00:00:00Z")
        by_repo = {item["repo"]: item for item in report["repositories"]}

        self.assertEqual(report["status"], "drift")
        self.assertEqual(
            report["summary"]["drift_counts_by_area"],
            {"checks": 2, "protection": 5, "pins": 5, "reviewers": 6},
        )
        self.assertEqual(report["summary"]["drift_count"], 18)

        app_drift = by_repo["acme/app-drift"]
        self.assertEqual(app_drift["status"], "drift")
        fields = [item["field"] for item in app_drift["drift"]]
        self.assertEqual(
            fields,
            [
                "checks.required_contexts",
                "checks.strict_policy",
                "protection.deletion_blocked",
                "protection.pull_request_required",
                "protection.dismiss_stale_reviews_on_push",
                "protection.required_review_thread_resolution",
                "protection.required_approving_review_count",
                "pins.required_workflows",
                "pins.reusable_callers",
                "pins.reusable_callers",
                "pins.step_actions_unpinned",
                "pins.sha_pinning_required",
                "reviewers.copilot.enabled",
                "reviewers.copilot.review_on_push",
                "reviewers.copilot.review_draft_pull_requests",
                "reviewers.review_gate.effective_mode",
                "reviewers.provenance.effective_mode",
                "reviewers.per_repo_review.mode",
            ],
        )
        drift_by_field: dict[str, list[dict]] = {}
        for item in app_drift["drift"]:
            drift_by_field.setdefault(item["field"], []).append(item)

        context_drift = drift_by_field["checks.required_contexts"][0]
        self.assertEqual(context_drift["details"]["missing"], ["mv2sa/pr-provenance", "mv2sa/review-gate", "validate"])
        self.assertEqual(context_drift["details"]["unexpected"], ["old-ci"])
        self.assertEqual(drift_by_field["checks.strict_policy"][0]["actual"], False)
        self.assertEqual(drift_by_field["pins.required_workflows"][0]["details"]["missing"], ["issue-triage.yml"])

        pin_callers = drift_by_field["pins.reusable_callers"]
        self.assertEqual(
            sorted(item["actual"] for item in pin_callers),
            ["stale", "unpinned"],
        )
        self.assertEqual(
            sorted(item["details"]["target_workflow"] for item in pin_callers),
            ["pr-intake.yml", "pr-review.yml"],
        )
        self.assertEqual(drift_by_field["pins.step_actions_unpinned"][0]["actual"], 1)
        self.assertEqual(drift_by_field["pins.sha_pinning_required"][0]["actual"], False)
        self.assertEqual(
            drift_by_field["reviewers.review_gate.effective_mode"][0]["actual"], "disabled"
        )
        self.assertEqual(
            drift_by_field["reviewers.provenance.effective_mode"][0]["actual"], "advisory"
        )
        self.assertEqual(
            drift_by_field["reviewers.per_repo_review.mode"][0]["actual"], "disabled"
        )
        self.assertEqual(drift_by_field["reviewers.copilot.enabled"][0]["actual"], False)

        self.assertEqual(by_repo["acme/app-clean"]["status"], "clean")
        self.assertEqual(by_repo["acme/.github"]["status"], "clean")
        self.assertEqual(by_repo["acme/excluded-central"]["status"], "clean")

    def test_unknown_and_incomplete_observations_stay_indeterminate_not_drift(self):
        inventory = _collect(_snapshot())
        report = dr.evaluate_drift(inventory, _policy(), evaluated_at="2026-12-30T00:00:00Z")
        by_repo = {item["repo"]: item for item in report["repositories"]}

        unknown_private = by_repo["acme/unknown-private"]
        self.assertEqual(unknown_private["drift"], [])
        self.assertEqual(unknown_private["status"], "indeterminate")
        unknown_fields = {item["field"]: item["reason"] for item in unknown_private["indeterminate"]}
        self.assertEqual(
            unknown_fields,
            {
                "checks.required_contexts": "plan_restricted",
                "checks.strict_policy": "plan_restricted",
                "protection.protected": "plan_restricted",
                "protection.deletion_blocked": "plan_restricted",
            },
        )

        incomplete = by_repo["acme/incomplete-pins"]
        self.assertEqual(incomplete["drift"], [])
        self.assertEqual(incomplete["status"], "indeterminate")
        incomplete_reasons = {item["field"]: item["reason"] for item in incomplete["indeterminate"]}
        self.assertEqual(
            incomplete_reasons,
            {
                "pins.required_workflows": "workflows_incomplete",
                "pins.reusable_callers": "workflows_incomplete",
                "pins.step_actions_unpinned": "workflows_incomplete",
            },
        )
        coverage = next(
            item for item in incomplete["indeterminate"] if item["field"] == "pins.reusable_callers"
        )
        self.assertEqual(coverage["details"], {"parse_errors": ["broken.yml"]})

        # Unknown central review eligibility is also indeterminate, never drift.
        policy = {
            "schema_version": 1,
            "repositories": {"acme/app-clean": {"reviewers": {"central_review": {"policy_eligible": True}}}},
        }
        mutated = copy.deepcopy(inventory)
        for record in mutated["repositories"]:
            if record["repo"] == "acme/app-clean":
                record["reviewers"]["central_review"]["policy_eligible"] = "unknown"
        central_report = dr.evaluate_drift(mutated, policy)
        self.assertEqual(central_report["summary"]["drift_count"], 0)
        item = central_report["repositories"][0]
        self.assertEqual(item["status"], "indeterminate")
        self.assertEqual(
            item["indeterminate"][0]["field"], "reviewers.central_review.policy_eligible"
        )
        self.assertEqual(item["indeterminate"][0]["reason"], "unknown_observation")

    def test_incomplete_workflow_scan_is_indeterminate_even_when_observed_callers_are_clean(self):
        inventory = _collect(_snapshot())
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/incomplete-pins": {
                    "pins": {"required_workflows": ["pr-intake.yml"]}
                }
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["drift"], [])
        self.assertEqual(item["status"], "indeterminate")
        self.assertEqual(
            {(entry["field"], entry["reason"]) for entry in item["indeterminate"]},
            {("pins.reusable_callers", "workflows_incomplete")},
        )
        self.assertEqual(item["indeterminate"][0]["details"], {"parse_errors": ["broken.yml"]})

        # Confirmed drift is retained alongside incomplete-coverage uncertainty.
        snapshot = _snapshot()
        snapshot["repos"]["acme/incomplete-pins"]["files"][".github/workflows/pr-intake.yml"] = (
            _pr_intake_workflow(ref=STALE_SHA)
        )
        partial_inventory = _collect(snapshot)
        partial_report = dr.evaluate_drift(partial_inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        partial = partial_report["repositories"][0]
        self.assertEqual(partial["status"], "drift")
        self.assertEqual([entry["field"] for entry in partial["drift"]], ["pins.reusable_callers"])
        self.assertEqual(partial["drift"][0]["actual"], "stale")
        self.assertIn(
            ("pins.reusable_callers", "workflows_incomplete"),
            {(entry["field"], entry["reason"]) for entry in partial["indeterminate"]},
        )

    def test_incomplete_scan_retains_confirmed_unpinned_step_action_drift(self):
        snapshot = _snapshot()
        snapshot["repos"]["acme/incomplete-pins"]["files"][".github/workflows/pr-intake.yml"] = (
            _pr_intake_workflow(extra_unpinned_step=True)
        )
        inventory = _collect(snapshot)
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/incomplete-pins": {
                    "pins": {
                        "required_workflows": ["pr-intake.yml"],
                        "require_step_action_pins": True,
                    }
                }
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["status"], "drift")
        self.assertEqual(
            [(entry["field"], entry["expected"], entry["actual"]) for entry in item["drift"]],
            [("pins.step_actions_unpinned", 0, 1)],
        )
        self.assertIn(
            ("pins.step_actions_unpinned", "workflows_incomplete"),
            {(entry["field"], entry["reason"]) for entry in item["indeterminate"]},
        )
        self.assertIn(
            ("pins.reusable_callers", "workflows_incomplete"),
            {(entry["field"], entry["reason"]) for entry in item["indeterminate"]},
        )

    def test_compound_unknown_review_mode_is_indeterminate_not_drift(self):
        snapshot = _snapshot()
        snapshot["repos"]["acme/unknown-watcher"] = _repo_entry(
            "unknown-watcher",
            branch_rules=[],
            rulesets=[],
            actions_workflows=[
                {"path": ".github/workflows/pr-review.yml", "state": "active"},
                {"path": ".github/workflows/copilot-review-watcher.yml", "state": "active"},
            ],
            files={
                ".github/workflows/pr-review.yml": (
                    "name: PR review\n"
                    "on: issue_comment\n"
                    "jobs:\n"
                    "  review:\n"
                    f"    uses: acme/.github/.github/workflows/pr-review.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      rotate: ${{ vars.ROTATE_UNKNOWN }}\n"
                ),
                ".github/workflows/copilot-review-watcher.yml": (
                    "name: Copilot review watcher\n"
                    "on: pull_request_review\n"
                    "jobs:\n"
                    "  watch:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: echo watch\n"
                ),
            },
        )
        inventory = _collect(snapshot)
        record = next(r for r in inventory["repositories"] if r["repo"] == "acme/unknown-watcher")
        self.assertEqual(record["reviewers"]["per_repo_review"]["mode"], "unknown+copilot_watcher")
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/unknown-watcher": {
                    "reviewers": {
                        "per_repo_review": {"mode": "rotation_caller+copilot_watcher"}
                    }
                }
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["drift"], [])
        self.assertEqual(item["status"], "indeterminate")
        self.assertEqual(
            [(entry["field"], entry["reason"]) for entry in item["indeterminate"]],
            [("reviewers.per_repo_review.mode", "unknown_observation")],
        )

    def test_public_scope_redacts_missing_repository_identifiers_in_json_and_markdown(self):
        snapshot = _snapshot()
        inventory = INV.collect_inventory(
            INV.SnapshotClient(snapshot),
            owner="acme",
            repos=sorted(snapshot["repos"]),
            scope="public-participating",
            generated_at="2026-12-30T00:00:00Z",
        )
        policy = {
            "schema_version": 1,
            "policy_id": "public-scope-fixture",
            "repositories": {
                "acme/app-clean": _clean_repo_policy(),
                "acme/hidden-private-repo": {
                    "checks": {"required_contexts": ["validate"], "strict_policy": True}
                },
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        self.assertEqual(report["inventory_scope"], "public-participating")
        self.assertEqual(report["status"], "indeterminate")
        self.assertEqual(report["summary"]["missing_from_inventory_count"], 1)
        self.assertEqual(
            report["missing_repositories"],
            [{"repo": "<redacted>", "reason": "not_in_inventory", "redacted": True}],
        )
        self.assertNotIn("hidden-private-repo", json.dumps(report))
        markdown = dr.format_markdown(report)
        self.assertNotIn("hidden-private-repo", markdown)
        self.assertIn("Policy repositories missing from inventory", markdown)
        self.assertIn("identifier redacted in public scope", markdown)
        self.assertEqual(report["repositories"][0]["status"], "clean")

    def test_duplicate_json_keys_are_rejected_for_policy_and_inventory_inputs(self):
        inventory = _collect(_snapshot())
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            inventory_path = tmp_path / "inventory.json"
            inventory_path.write_text(json.dumps(inventory), encoding="utf-8")
            duplicate_policies = [
                (
                    '{"schema_version":1,"repositories":{'
                    '"acme/app-clean":{"checks":{"strict_policy":false}},'
                    '"acme/app-clean":{"checks":{"strict_policy":true}}}}'
                ),
                (
                    '{"schema_version":1,"repositories":{'
                    '"acme/app-clean":{"checks":{"strict_policy":false,"strict_policy":true}}}}'
                ),
            ]
            for index, raw_policy in enumerate(duplicate_policies):
                policy_path = tmp_path / f"duplicate-policy-{index}.json"
                policy_path.write_text(raw_policy, encoding="utf-8")
                stdout = io.StringIO()
                stderr = io.StringIO()
                with mock.patch("sys.stdout", stdout), contextlib.redirect_stderr(stderr):
                    rc = dr.main(
                        ["--policy", str(policy_path), "--inventory", str(inventory_path)]
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("invalid policy", stderr.getvalue())
                self.assertIn("duplicate JSON key", stderr.getvalue())

            valid_policy = tmp_path / "policy.json"
            valid_policy.write_text(
                json.dumps({"schema_version": 1, "repositories": {}}), encoding="utf-8"
            )
            duplicate_inventory = tmp_path / "duplicate-inventory.json"
            duplicate_inventory.write_text(
                '{"schema_version":1,"repositories":[],"repositories":[]}', encoding="utf-8"
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc_inventory = dr.main(
                    ["--policy", str(valid_policy), "--inventory", str(duplicate_inventory)]
                )
            self.assertEqual(rc_inventory, 1)
            self.assertIn("duplicate JSON key", stderr.getvalue())

    def test_public_scope_rejects_inconsistent_inventory_and_redacts_policy_diagnostics(self):
        snapshot = _snapshot()
        public_inventory = INV.collect_inventory(
            INV.SnapshotClient(snapshot),
            owner="acme",
            repos=sorted(snapshot["repos"]),
            scope="public-participating",
            generated_at="2026-12-30T00:00:00Z",
        )
        inconsistent = copy.deepcopy(public_inventory)
        inconsistent["repositories"].append(
            {
                "repo": "acme/secret-snapshot-repo",
                "visibility": "private",
                "required_checks": {"status": "known", "contexts": ["ci"], "strict_policy": False},
            }
        )
        valid_policy = {"schema_version": 1, "repositories": {}}
        bad_nested_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/app-clean": _clean_repo_policy(),
                "acme/secret-nested-repo": {"checks": {"strict_policy": True, "typo": True}},
            },
        }
        duplicate_case_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/secret-case-repo": {"checks": {"strict_policy": True}},
                "ACME/SECRET-CASE-REPO": {"checks": {"strict_policy": False}},
            },
        }
        duplicate_raw_policy = (
            '{"schema_version":1,"repositories":{'
            '"acme/app-clean":{"checks":{"strict_policy":true}},'
            '"acme/secret-duplicate-repo":{"checks":{"strict_policy":true}},'
            '"acme/secret-duplicate-repo":{"checks":{"strict_policy":false}}}}'
        )
        misplaced_policy = {
            "schema_version": 1,
            "repositories": {},
            "acme/secret-misplaced-repo": {"checks": {"strict_policy": True}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            valid_policy_path = tmp_path / "valid-policy.json"
            inconsistent_path = tmp_path / "inconsistent-inventory.json"
            public_path = tmp_path / "public-inventory.json"
            nested_path = tmp_path / "nested-policy.json"
            case_path = tmp_path / "case-policy.json"
            raw_path = tmp_path / "raw-policy.json"
            misplaced_path = tmp_path / "misplaced-policy.json"
            valid_policy_path.write_text(json.dumps(valid_policy), encoding="utf-8")
            inconsistent_path.write_text(json.dumps(inconsistent), encoding="utf-8")
            public_path.write_text(json.dumps(public_inventory), encoding="utf-8")
            nested_path.write_text(json.dumps(bad_nested_policy), encoding="utf-8")
            case_path.write_text(json.dumps(duplicate_case_policy), encoding="utf-8")
            raw_path.write_text(duplicate_raw_policy, encoding="utf-8")
            misplaced_path.write_text(json.dumps(misplaced_policy), encoding="utf-8")

            for fmt in ("json", "markdown"):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with mock.patch("sys.stdout", stdout), contextlib.redirect_stderr(stderr):
                    rc = dr.main(
                        [
                            "--policy",
                            str(valid_policy_path),
                            "--inventory",
                            str(inconsistent_path),
                            "--scope",
                            "public-participating",
                            "--format",
                            fmt,
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("not confirmed public", stderr.getvalue())
                self.assertNotIn("secret-snapshot-repo", stderr.getvalue())

            for policy_path, expected_error in (
                (nested_path, "invalid policy"),
                (case_path, "invalid policy"),
                (raw_path, "invalid policy"),
                (misplaced_path, "invalid policy"),
            ):
                for fmt in ("json", "markdown"):
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    with mock.patch("sys.stdout", stdout), contextlib.redirect_stderr(stderr):
                        rc = dr.main(
                            [
                                "--policy",
                                str(policy_path),
                                "--inventory",
                                str(public_path),
                                "--scope",
                                "public-participating",
                                "--format",
                                fmt,
                            ]
                        )
                    self.assertEqual(rc, 1)
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertIn(expected_error, stderr.getvalue())
                    for secret in (
                        "secret-nested-repo",
                        "secret-case-repo",
                        "SECRET-CASE-REPO",
                        "secret-duplicate-repo",
                        "secret-misplaced-repo",
                    ):
                        self.assertNotIn(secret, stderr.getvalue())

    def test_unavailable_ruleset_listing_preserves_confirmed_protection_drift(self):
        snapshot = _snapshot()
        snapshot["repos"]["acme/ruleset-listing-error"] = _repo_entry(
            "ruleset-listing-error",
            branch_rules=_branch_rules(
                33,
                contexts=["ci"],
                strict=False,
                copilot=False,
                deletion=False,
                non_fast_forward=True,
                pull_request=False,
            ),
            rulesets={"__error__": {"status": 403, "message": "Forbidden"}},
        )
        inventory = _collect(snapshot)
        record = next(r for r in inventory["repositories"] if r["repo"] == "acme/ruleset-listing-error")
        self.assertEqual(record["branch_rules"]["status"], "unknown")
        self.assertEqual(record["branch_rules"]["rulesets_status"], "unknown")
        self.assertIsInstance(record["branch_rules"]["effective_rules"], dict)
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/ruleset-listing-error": {
                    "protection": {
                        "protected": True,
                        "deletion_blocked": True,
                        "non_fast_forward_blocked": True,
                    }
                }
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["status"], "drift")
        self.assertEqual(
            [(entry["field"], entry["expected"], entry["actual"]) for entry in item["drift"]],
            [("protection.deletion_blocked", True, False)],
        )
        self.assertEqual(item["indeterminate"], [])

    def test_partial_inventory_records_are_indeterminate_not_drift_or_clean(self):
        minimal_inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [{"repo": "acme/partial", "visibility": "public"}],
        }
        full_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/partial": {
                    "checks": {"required_contexts": ["validate"], "strict_policy": True},
                    "protection": {
                        "protected": True,
                        "deletion_blocked": True,
                        "required_approving_review_count": 0,
                    },
                    "pins": {
                        "required_workflows": ["pr-intake.yml"],
                        "require_step_action_pins": True,
                        "sha_pinning_required": True,
                    },
                    "reviewers": {
                        "copilot": {"enabled": True, "review_on_push": False},
                        "review_gate": {"effective_mode": "required"},
                        "provenance": {"effective_mode": "required"},
                        "per_repo_review": {"mode": "manual_caller"},
                        "central_review": {"policy_eligible": True},
                    },
                }
            },
        }
        report = dr.evaluate_drift(minimal_inventory, full_policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["drift"], [])
        self.assertEqual(item["status"], "indeterminate")
        self.assertEqual(report["summary"]["drift_count"], 0)
        self.assertEqual(report["summary"]["indeterminate_count"], 15)
        self.assertEqual(
            {entry["reason"] for entry in item["indeterminate"]}, {"missing_observation"}
        )
        self.assertTrue(
            {entry["area"] for entry in item["indeterminate"]}
            == {"checks", "protection", "pins", "reviewers"}
        )

        # complete=True without reusable_callers must not produce a false clean pin result.
        pins_inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {
                    "repo": "acme/pins-partial",
                    "visibility": "public",
                    "workflows": {
                        "complete": True,
                        "step_actions_unpinned": 0,
                        "actions_permissions": {
                            "status": "known",
                            "sha_pinning_required": True,
                        },
                    },
                }
            ],
        }
        pins_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/pins-partial": {
                    "pins": {
                        "required_workflows": ["pr-intake.yml"],
                        "require_step_action_pins": True,
                        "sha_pinning_required": True,
                    }
                }
            },
        }
        pins_report = dr.evaluate_drift(pins_inventory, pins_policy, evaluated_at="2026-12-30T00:00:00Z")
        pins_item = pins_report["repositories"][0]
        self.assertEqual(pins_item["drift"], [])
        self.assertEqual(pins_item["status"], "indeterminate")
        self.assertEqual(
            {(entry["field"], entry["reason"]) for entry in pins_item["indeterminate"]},
            {
                ("pins.required_workflows", "missing_observation"),
                ("pins.reusable_callers", "missing_observation"),
            },
        )

        # Explicit null values from the collector remain observable, not missing.
        null_protection_inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {
                    "repo": "acme/null-known",
                    "visibility": "public",
                    "branch_rules": {
                        "status": "known",
                        "protected": True,
                        "effective_rules": {
                            "deletion_blocked": False,
                            "required_approving_review_count": None,
                        },
                    },
                    "reviewers": {
                        "review_gate": {
                            "effective_mode": "required",
                            "review_bot_login": None,
                        }
                    },
                    "provenance": {"effective_mode": "advisory", "scope": None},
                }
            ],
        }
        null_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/null-known": {
                    "protection": {"deletion_blocked": True, "required_approving_review_count": 0},
                    "reviewers": {
                        "review_gate": {
                            "effective_mode": "required",
                            "review_bot_login": "acme[bot]",
                        },
                        "provenance": {"effective_mode": "advisory", "scope": "maintainers"},
                    },
                }
            },
        }
        null_report = dr.evaluate_drift(
            null_protection_inventory, null_policy, evaluated_at="2026-12-30T00:00:00Z"
        )
        null_item = null_report["repositories"][0]
        self.assertEqual(null_item["status"], "drift")
        self.assertEqual(
            {(entry["field"], entry["actual"]) for entry in null_item["drift"]},
            {
                ("protection.deletion_blocked", False),
                ("protection.required_approving_review_count", None),
                ("reviewers.review_gate.review_bot_login", None),
                ("reviewers.provenance.scope", None),
            },
        )
        self.assertEqual(null_item["indeterminate"], [])

    def test_incomplete_caller_entries_preserve_drift_and_indeterminate_identity(self):
        # complete=True with an unidentified current caller must not confirm a missing required workflow.
        unknown_identity_inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {
                    "repo": "acme/callers-unknown-identity",
                    "visibility": "public",
                    "workflows": {
                        "complete": True,
                        "reusable_callers": [{"pin_status": "current"}],
                    },
                }
            ],
        }
        unknown_identity_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/callers-unknown-identity": {
                    "pins": {"required_workflows": ["pr-intake.yml"]}
                }
            },
        }
        report = dr.evaluate_drift(
            unknown_identity_inventory, unknown_identity_policy, evaluated_at="2026-12-30T00:00:00Z"
        )
        item = report["repositories"][0]
        self.assertEqual(item["drift"], [])
        self.assertEqual(item["status"], "indeterminate")
        self.assertEqual(
            {(entry["field"], entry["reason"]) for entry in item["indeterminate"]},
            {
                ("pins.required_workflows", "missing_observation"),
                ("pins.reusable_callers", "missing_observation"),
            },
        )
        coverage = next(
            entry for entry in item["indeterminate"] if entry["field"] == "pins.reusable_callers"
        )
        self.assertEqual(coverage.get("details"), {"missing_identity": 1})

        # A non-dict caller entry must not suppress confirmed stale drift from a valid sibling.
        mixed_inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {
                    "repo": "acme/callers-mixed",
                    "visibility": "public",
                    "workflows": {
                        "complete": True,
                        "reusable_callers": [
                            "not-a-caller-object",
                            {
                                "caller_file": ".github/workflows/pr-intake.yml",
                                "job": "intake",
                                "target_workflow": "pr-intake.yml",
                                "ref_kind": "sha",
                                "ref": STALE_SHA,
                                "pin_status": "stale",
                            },
                        ],
                    },
                }
            ],
        }
        mixed_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/callers-mixed": {"pins": {"allow_local": False}}
            },
        }
        mixed_report = dr.evaluate_drift(
            mixed_inventory, mixed_policy, evaluated_at="2026-12-30T00:00:00Z"
        )
        mixed_item = mixed_report["repositories"][0]
        self.assertEqual(mixed_item["status"], "drift")
        self.assertEqual(
            [(entry["field"], entry["actual"]) for entry in mixed_item["drift"]],
            [("pins.reusable_callers", "stale")],
        )
        self.assertEqual(
            mixed_item["drift"][0]["details"]["target_workflow"], "pr-intake.yml"
        )
        self.assertEqual(
            {(entry["field"], entry["reason"]) for entry in mixed_item["indeterminate"]},
            {("pins.reusable_callers", "missing_observation")},
        )
        self.assertEqual(
            mixed_item["indeterminate"][0].get("details"), {"invalid_callers": 1}
        )

    def test_missing_caller_identity_with_approved_revision_is_indeterminate(self):
        inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {
                    "repo": "acme/callers-approved-identity",
                    "visibility": "public",
                    "workflows": {
                        "complete": True,
                        "reusable_callers": [
                            {
                                "caller_file": ".github/workflows/pr-intake.yml",
                                "job": "intake",
                                "ref_kind": "sha",
                                "ref": STALE_SHA,
                                "pin_status": "stale",
                            },
                            {
                                "caller_file": ".github/workflows/issue-triage.yml",
                                "job": "triage",
                                "target_workflow": "issue-triage.yml",
                                "ref_kind": "sha",
                                "ref": OTHER_SHA,
                                "pin_status": "stale",
                            },
                        ],
                    },
                }
            ],
        }
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/callers-approved-identity": {
                    "pins": {
                        "approved_workflow_revisions": {
                            "pr-intake.yml": [STALE_SHA],
                        }
                    }
                }
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["status"], "drift")
        self.assertEqual(
            [(entry["field"], entry["actual"]) for entry in item["drift"]],
            [("pins.reusable_callers", "stale")],
        )
        self.assertEqual(
            item["drift"][0]["details"]["target_workflow"], "issue-triage.yml"
        )
        ambiguous = [
            entry
            for entry in item["indeterminate"]
            if entry["field"] == "pins.reusable_callers"
            and entry.get("details", {}).get("approval_ambiguous") is True
        ]
        self.assertEqual(len(ambiguous), 1)
        self.assertEqual(ambiguous[0]["reason"], "missing_observation")
        self.assertEqual(ambiguous[0]["details"]["ref"], STALE_SHA)
        self.assertIsNone(ambiguous[0]["details"]["target_workflow"])

    def test_caller_decision_matrix_against_approval_maps(self):
        def caller(**overrides):
            base = {
                "caller_file": ".github/workflows/pr-intake.yml",
                "job": "intake",
                "target_workflow": "pr-intake.yml",
                "pin_status": "current",
                "ref_kind": "sha",
                "ref": STALE_SHA,
            }
            base.update(overrides)
            return {key: value for key, value in base.items() if value is not dr.MISSING}

        def outcome(entry, *, approved=None, allow_local=False):
            return dr._classify_caller(
                entry,
                approved_revisions=approved,
                allow_local=allow_local,
                complete=True,
                incomplete_reason="workflows_incomplete",
                source_head_unknown=False,
            )["outcome"]

        approval_maps = {
            "absent": None,
            "empty": {},
            "exact": {"pr-intake.yml": [STALE_SHA]},
            "different": {"pr-intake.yml": [OTHER_SHA]},
            "other_workflow": {"issue-triage.yml": [STALE_SHA]},
        }
        for map_name, approved in approval_maps.items():
            self.assertEqual(outcome(caller(), approved=approved), "clean", map_name)

        stale = caller(pin_status="stale")
        self.assertEqual(outcome(stale, approved=approval_maps["exact"]), "clean")
        for map_name in ("absent", "empty", "different", "other_workflow"):
            self.assertEqual(
                outcome(stale, approved=approval_maps[map_name]),
                "drift",
                map_name,
            )

        unknown = caller(pin_status="unknown")
        self.assertEqual(outcome(unknown, approved=approval_maps["exact"]), "clean")
        for map_name in ("absent", "empty", "different", "other_workflow"):
            self.assertEqual(
                outcome(unknown, approved=approval_maps[map_name]),
                "indeterminate",
                map_name,
            )

        local = caller(pin_status="local", ref_kind="local", ref=None)
        self.assertEqual(outcome(local, allow_local=True), "clean")
        self.assertEqual(outcome(local, allow_local=False), "drift")
        self.assertEqual(outcome(caller(pin_status="local", ref_kind="local", ref="x")), "indeterminate")

        unpinned = caller(pin_status="unpinned", ref_kind="tag_or_branch", ref="v1")
        for approved in approval_maps.values():
            self.assertEqual(outcome(unpinned, approved=approved), "drift")
        self.assertEqual(
            outcome(caller(pin_status="unpinned", ref_kind="sha", ref=STALE_SHA)),
            "indeterminate",
        )
        self.assertEqual(
            outcome(caller(pin_status="unpinned", ref_kind="tag_or_branch", ref=STALE_SHA)),
            "indeterminate",
        )

        missing_identity = caller(target_workflow=dr.MISSING)
        self.assertEqual(
            outcome(missing_identity, approved=approval_maps["exact"]),
            "indeterminate",
        )
        invalid_identity = caller(target_workflow="not-a-workflow")
        self.assertEqual(outcome(invalid_identity, approved=approval_maps["exact"]), "indeterminate")

        for field, value in (
            ("pin_status", dr.MISSING),
            ("pin_status", "unexpected"),
            ("pin_status", []),
            ("pin_status", None),
            ("ref_kind", dr.MISSING),
            ("ref_kind", []),
            ("ref_kind", None),
            ("ref", dr.MISSING),
            ("ref", []),
            ("ref", {}),
            ("ref", True),
            ("ref", ""),
            ("ref", "invalid-token"),
        ):
            with self.subTest(field=field, value=value):
                entry = caller(**{field: value})
                self.assertEqual(outcome(entry, approved=approval_maps["exact"]), "indeterminate")

        self.assertEqual(
            outcome(caller(target_workflow=dr.MISSING), approved=None),
            "indeterminate",
        )
        self.assertEqual(
            outcome(caller(pin_status="stale", target_workflow=dr.MISSING), approved=approval_maps["exact"]),
            "indeterminate",
        )

    def test_adversarial_caller_evidence_mutations_with_sibling_in_both_orders(self):
        sibling = {
            "caller_file": ".github/workflows/sibling.yml",
            "job": "sibling",
            "target_workflow": "sibling.yml",
            "pin_status": "stale",
            "ref_kind": "sha",
            "ref": OTHER_SHA,
        }
        base_mutated = {
            "caller_file": ".github/workflows/mutated.yml",
            "job": "mutated",
            "target_workflow": "pr-intake.yml",
            "pin_status": "stale",
            "ref_kind": "sha",
            "ref": STALE_SHA,
        }
        mutations = [
            ("target_workflow", dr.MISSING),
            ("target_workflow", None),
            ("target_workflow", []),
            ("target_workflow", {}),
            ("target_workflow", True),
            ("target_workflow", ""),
            ("target_workflow", "invalid-token"),
            ("pin_status", dr.MISSING),
            ("pin_status", None),
            ("pin_status", []),
            ("pin_status", {}),
            ("pin_status", True),
            ("pin_status", ""),
            ("pin_status", "invalid-token"),
            ("ref_kind", dr.MISSING),
            ("ref_kind", None),
            ("ref_kind", []),
            ("ref_kind", {}),
            ("ref_kind", True),
            ("ref_kind", ""),
            ("ref_kind", "invalid-token"),
            ("ref", dr.MISSING),
            ("ref", None),
            ("ref", []),
            ("ref", {}),
            ("ref", True),
            ("ref", ""),
            ("ref", "invalid-token"),
        ]
        approval_maps = [
            None,
            {},
            {"pr-intake.yml": [STALE_SHA]},
            {"issue-triage.yml": [STALE_SHA]},
        ]
        checked = 0
        for field, value in mutations:
            mutated = dict(base_mutated)
            if value is dr.MISSING:
                mutated.pop(field, None)
            else:
                mutated[field] = value
            for approved in approval_maps:
                for complete in (True, False):
                    for caller_order in ((mutated, sibling), (sibling, mutated)):
                        with self.subTest(
                            field=field,
                            value=value,
                            approved=approved,
                            complete=complete,
                            order=[c["caller_file"] for c in caller_order],
                        ):
                            inventory = {
                                "schema_version": 1,
                                "scope": "participating",
                                "repositories": [
                                    {
                                        "repo": "acme/caller-stress",
                                        "visibility": "public",
                                        "workflows": {
                                            "complete": complete,
                                            "reusable_callers": list(caller_order),
                                        },
                                    }
                                ],
                            }
                            policy = {
                                "schema_version": 1,
                                "repositories": {
                                    "acme/caller-stress": {
                                        "pins": {
                                            "required_workflows": [
                                                "pr-intake.yml",
                                                "sibling.yml",
                                            ],
                                        }
                                    }
                                },
                            }
                            if approved is not None:
                                policy["repositories"]["acme/caller-stress"]["pins"][
                                    "approved_workflow_revisions"
                                ] = approved
                            report = dr.evaluate_drift(inventory, policy)
                            item = report["repositories"][0]
                            self.assertEqual(item["status"], "drift")
                            self.assertEqual(len(item["drift"]), 1)
                            self.assertEqual(item["drift"][0]["actual"], "stale")
                            self.assertEqual(
                                item["drift"][0]["details"]["target_workflow"], "sibling.yml"
                            )
                            self.assertTrue(
                                any(
                                    entry["field"] == "pins.reusable_callers"
                                    and isinstance(entry.get("details"), dict)
                                    and entry["details"].get("caller_file")
                                    == ".github/workflows/mutated.yml"
                                    for entry in item["indeterminate"]
                                )
                            )
                            required_unknown = [
                                entry
                                for entry in item["indeterminate"]
                                if entry["field"] == "pins.required_workflows"
                            ]
                            if field == "target_workflow":
                                self.assertTrue(required_unknown)
                            else:
                                self.assertEqual(required_unknown, [])
                            json.dumps(report, sort_keys=True)
                            markdown = dr.format_markdown(report)
                            self.assertIn("acme/caller-stress", markdown)
                            checked += 1
        self.assertEqual(checked, len(mutations) * len(approval_maps) * 2 * 2)

    def test_observed_workflow_basenames_remain_observable_and_report_drift(self):
        valid_names = ["_build.yml", "build+test.yml", "ci test.yaml", "构建.yml", "rocket🚀.yml"]
        for workflow_name in valid_names:
            with self.subTest(workflow=workflow_name):
                caller_base = {
                    "caller_file": f".github/workflows/{workflow_name}",
                    "job": "build",
                    "target_workflow": workflow_name,
                }
                unpinned_inventory = {
                    "schema_version": 1,
                    "scope": "participating",
                    "repositories": [
                        {
                            "repo": "acme/observed-unpinned",
                            "visibility": "public",
                            "workflows": {
                                "complete": True,
                                "reusable_callers": [
                                    {
                                        **caller_base,
                                        "ref_kind": "tag_or_branch",
                                        "ref": "main",
                                        "pin_status": "unpinned",
                                    }
                                ],
                            },
                        }
                    ],
                }
                unpinned_policy = {
                    "schema_version": 1,
                    "repositories": {
                        "acme/observed-unpinned": {"pins": {"allow_local": False}}
                    },
                }
                report = dr.evaluate_drift(
                    unpinned_inventory, unpinned_policy, evaluated_at="2026-12-30T00:00:00Z"
                )
                item = report["repositories"][0]
                self.assertEqual(item["status"], "drift")
                self.assertEqual(
                    [(entry["field"], entry["actual"]) for entry in item["drift"]],
                    [("pins.reusable_callers", "unpinned")],
                )
                self.assertEqual(
                    item["drift"][0]["details"]["target_workflow"], workflow_name
                )
                self.assertEqual(item["indeterminate"], [])

                stale_inventory = {
                    "schema_version": 1,
                    "scope": "participating",
                    "repositories": [
                        {
                            "repo": "acme/observed-stale",
                            "visibility": "public",
                            "workflows": {
                                "complete": True,
                                "reusable_callers": [
                                    {
                                        **caller_base,
                                        "ref_kind": "sha",
                                        "ref": STALE_SHA,
                                        "pin_status": "stale",
                                    }
                                ],
                            },
                        }
                    ],
                }
                stale_policy = {
                    "schema_version": 1,
                    "repositories": {
                        "acme/observed-stale": {
                            "pins": {
                                "approved_workflow_revisions": {
                                    "issue-triage.yml": [STALE_SHA],
                                }
                            }
                        }
                    },
                }
                stale_report = dr.evaluate_drift(
                    stale_inventory, stale_policy, evaluated_at="2026-12-30T00:00:00Z"
                )
                stale_item = stale_report["repositories"][0]
                self.assertEqual(stale_item["status"], "drift")
                self.assertEqual(
                    [(entry["field"], entry["actual"]) for entry in stale_item["drift"]],
                    [("pins.reusable_callers", "stale")],
                )
                self.assertEqual(
                    stale_item["drift"][0]["details"]["target_workflow"], workflow_name
                )
                self.assertEqual(stale_item["indeterminate"], [])

        invalid_names = [
            "",
            ".yml",
            "..yml",
            "/build.yml",
            "sub/build.yml",
            "build\\test.yml",
            "build.txt",
            "bad\x00.yml",
            "bad\n.yml",
        ]
        for workflow_name in invalid_names:
            with self.subTest(invalid_workflow=workflow_name):
                result = dr._classify_caller(
                    {
                        "caller_file": ".github/workflows/build.yml",
                        "job": "build",
                        "target_workflow": workflow_name,
                        "pin_status": "unpinned",
                        "ref_kind": "tag_or_branch",
                        "ref": "main",
                    },
                    approved_revisions=None,
                    allow_local=False,
                    complete=True,
                    incomplete_reason=None,
                    source_head_unknown=False,
                )
                self.assertEqual(result["outcome"], "indeterminate")

    def test_missing_effective_protection_field_is_indeterminate_not_false_drift(self):
        inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {
                    "repo": "acme/partial-branch",
                    "visibility": "public",
                    "branch_rules": {
                        "status": "known",
                        "protected": True,
                        "effective_rules": {"deletion_blocked": False},
                    },
                }
            ],
        }
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/partial-branch": {
                    "protection": {
                        "protected": True,
                        "deletion_blocked": True,
                        "required_approving_review_count": 0,
                    }
                }
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["status"], "drift")
        self.assertEqual(
            [(entry["field"], entry["actual"]) for entry in item["drift"]],
            [("protection.deletion_blocked", False)],
        )
        self.assertEqual(
            [(entry["field"], entry["reason"]) for entry in item["indeterminate"]],
            [("protection.required_approving_review_count", "missing_observation")],
        )

    def test_approved_workflow_revisions_accept_declared_pins_and_reject_invalid(self):
        inventory = _collect(_snapshot())
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/app-drift": {
                    "pins": {
                        "approved_workflow_revisions": {
                            "pr-intake.yml": [STALE_SHA],
                        }
                    }
                }
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        item = report["repositories"][0]
        self.assertEqual(item["status"], "drift")
        self.assertEqual(
            [(entry["field"], entry["actual"]) for entry in item["drift"]],
            [("pins.reusable_callers", "unpinned")],
        )
        self.assertEqual(item["drift"][0]["details"]["target_workflow"], "pr-review.yml")
        self.assertEqual(item["indeterminate"], [])

        for bad_revisions in (
            {"pr-intake.yml": []},
            {"pr-intake.yml": ["not-a-sha"]},
            {"../pr-intake.yml": [STALE_SHA]},
            {"pr-intake.yml": [STALE_SHA, STALE_SHA]},
        ):
            with self.subTest(approved_workflow_revisions=bad_revisions):
                with self.assertRaises(dr.PolicyError):
                    dr.validate_policy(
                        {
                            "schema_version": 1,
                            "repositories": {
                                "acme/app": {
                                    "pins": {"approved_workflow_revisions": bad_revisions}
                                }
                            },
                        }
                    )

    def test_central_review_exclusion_drift_and_missing_policy_repo(self):
        inventory = _collect(_snapshot())
        policy = {
            "schema_version": 1,
            "repositories": {
                "acme/excluded-central": {
                    "reviewers": {"central_review": {"policy_eligible": True}}
                },
                "acme/not-in-inventory": {"checks": {"strict_policy": True}},
            },
        }
        report = dr.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        self.assertEqual(report["status"], "drift")
        self.assertEqual(
            [item["field"] for item in report["repositories"][0]["drift"]],
            ["reviewers.central_review.policy_eligible"],
        )
        self.assertEqual(
            report["repositories"][0]["drift"][0]["expected"], True
        )
        self.assertEqual(report["repositories"][0]["drift"][0]["actual"], False)
        self.assertEqual(
            report["missing_repositories"],
            [{"repo": "acme/not-in-inventory", "reason": "not_in_inventory"}],
        )
        self.assertEqual(report["summary"]["missing_from_inventory_count"], 1)
        self.assertIn("acme/app-drift", report["unmanaged_repositories"])

        # A policy repo absent from inventory alone is indeterminate coverage, not drift.
        only_missing = {
            "schema_version": 1,
            "repositories": {"acme/not-in-inventory": {"checks": {"strict_policy": True}}},
        }
        missing_report = dr.evaluate_drift(inventory, only_missing)
        self.assertEqual(missing_report["status"], "indeterminate")
        self.assertEqual(missing_report["summary"]["drift_count"], 0)
        self.assertEqual(missing_report["summary"]["repositories_evaluated"], 0)
        self.assertEqual(len(missing_report["unmanaged_repositories"]), len(inventory["repositories"]))

    def test_policy_validation_rejects_unknown_keys_and_invalid_values(self):
        valid = {"schema_version": 1, "repositories": {"acme/app": {"checks": {"strict_policy": True}}}}
        normalized = dr.validate_policy(valid)
        self.assertEqual(normalized["repositories"]["acme/app"]["checks"]["strict_policy"], True)

        bad_policies = [
            {**valid, "unexpected": True},
            {**valid, "schema_version": 2},
            {**valid, "repositories": []},
            {"schema_version": 1, "repositories": {"bad slug": {"checks": {"strict_policy": True}}}},
            {
                "schema_version": 1,
                "repositories": {
                    "acme/app": {"checks": {"strict_policy": True, "typo": False}},
                },
            },
            {
                "schema_version": 1,
                "repositories": {
                    "acme/app": {"protection": {"required_approving_review_count": True}},
                },
            },
            {
                "schema_version": 1,
                "repositories": {
                    "acme/app": {"reviewers": {"review_gate": {"effective_mode": "sometimes"}}},
                },
            },
            {
                "schema_version": 1,
                "repositories": {
                    "acme/app": {"reviewers": {"per_repo_review": {"mode": "maybe"}}},
                },
            },
            {
                "schema_version": 1,
                "repositories": {
                    "acme/app": {
                        "reviewers": {
                            "central_review": {
                                "policy_eligible": True,
                                "ineligible_reason": "in_excludelist",
                            }
                        }
                    },
                },
            },
            {
                "schema_version": 1,
                "repositories": {
                    "acme/app": {
                        "pins": {"required_workflows": ["../evil.yml"]},
                    },
                },
            },
            {
                "schema_version": 1,
                "repositories": {
                    "acme/app": {"checks": {"required_contexts": ["dup", "dup"]}},
                },
            },
            {
                "schema_version": 1,
                "repositories": {
                    "Acme/App": {"checks": {"strict_policy": True}},
                    "acme/app": {"checks": {"strict_policy": False}},
                },
            },
            {
                "schema_version": 1,
                "repositories": {"acme/app": {}},
            },
        ]
        for policy in bad_policies:
            with self.subTest(policy=policy):
                with self.assertRaises(dr.PolicyError):
                    dr.validate_policy(policy)

    def test_inventory_validation_rejects_malformed_inputs(self):
        for inventory in (
            [],
            {"schema_version": 1},
            {"schema_version": 2, "repositories": []},
            {"schema_version": 1, "repositories": {}},
            {"schema_version": 1, "repositories": [{"repo": "bad slug"}]},
        ):
            with self.subTest(inventory=inventory):
                with self.assertRaises(ValueError):
                    dr.validate_inventory(inventory)

        duplicate = {
            "schema_version": 1,
            "repositories": [
                {"repo": "acme/app"},
                {"repo": "ACME/APP"},
            ],
        }
        with self.assertRaises(ValueError):
            dr.evaluate_drift(
                duplicate,
                {"schema_version": 1, "repositories": {"acme/app": {"checks": {"strict_policy": True}}}},
            )

    def test_markdown_report_contains_sections_and_escaped_values(self):
        inventory = _collect(_snapshot())
        report = dr.evaluate_drift(inventory, _policy(), evaluated_at="2026-12-30T00:00:00Z")
        markdown = dr.format_markdown(report)
        self.assertIn("# Repository Rules Drift Report", markdown)
        self.assertIn("**Status:** `drift`", markdown)
        self.assertIn("checks=2, protection=5, pins=5, reviewers=6", markdown)
        self.assertIn("## Drift details", markdown)
        self.assertIn("### `acme/app-drift`", markdown)
        self.assertIn("**`checks.required_contexts`**", markdown)
        self.assertIn("## Indeterminate checks", markdown)
        self.assertIn("### `acme/unknown-private`", markdown)
        self.assertIn("`plan_restricted`", markdown)
        self.assertIn("## Unmanaged inventory repositories", markdown)
        self.assertIn("- `acme/unmanaged-repo`", markdown)

    def test_cli_inventory_file_json_markdown_and_fail_on_drift(self):
        snapshot = _snapshot()
        inventory = _collect(snapshot)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            policy_path = tmp_path / "policy.json"
            inventory_path = tmp_path / "inventory.json"
            policy_path.write_text(json.dumps(_policy()), encoding="utf-8")
            inventory_path.write_text(json.dumps(inventory), encoding="utf-8")

            stdout = io.StringIO()
            with mock.patch("sys.stdout", stdout):
                rc = dr.main(
                    [
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(inventory_path),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout.getvalue())
            self.assertEqual(parsed["status"], "drift")
            self.assertEqual(parsed["summary"]["drift_count"], 18)

            stdout_md = io.StringIO()
            with mock.patch("sys.stdout", stdout_md):
                rc_md = dr.main(
                    [
                        "--policy",
                        str(policy_path),
                        "--inventory",
                        str(inventory_path),
                        "--format",
                        "markdown",
                        "--fail-on-drift",
                    ]
                )
            self.assertEqual(rc_md, 1)
            self.assertIn("# Repository Rules Drift Report", stdout_md.getvalue())

            clean_policy = {
                "schema_version": 1,
                "policy_id": "clean-fixture",
                "repositories": {
                    "acme/.github": _policy()["repositories"]["acme/.github"],
                    "acme/app-clean": _clean_repo_policy(),
                },
            }
            clean_path = tmp_path / "clean.json"
            clean_path.write_text(json.dumps(clean_policy), encoding="utf-8")
            stdout_clean = io.StringIO()
            with mock.patch("sys.stdout", stdout_clean):
                rc_clean = dr.main(
                    [
                        "--policy",
                        str(clean_path),
                        "--inventory",
                        str(inventory_path),
                        "--fail-on-drift",
                    ]
                )
            self.assertEqual(rc_clean, 0)
            self.assertEqual(json.loads(stdout_clean.getvalue())["status"], "clean")

    def test_cli_inventory_scope_mismatch_rejected_and_public_scope_accepted(self):
        snapshot = _snapshot()
        participating_inventory = _collect(snapshot)
        public_inventory = INV.collect_inventory(
            INV.SnapshotClient(snapshot),
            owner="acme",
            repos=sorted(snapshot["repos"]),
            scope="public-participating",
            generated_at="2026-12-30T00:00:00Z",
        )
        private_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/unknown-private": {"checks": {"strict_policy": True}},
            },
        }
        public_policy = {
            "schema_version": 1,
            "repositories": {
                "acme/app-clean": _clean_repo_policy(),
                "acme/hidden-private-repo": {
                    "checks": {"required_contexts": ["validate"], "strict_policy": True}
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            participating_path = tmp_path / "participating.json"
            public_path = tmp_path / "public.json"
            private_policy_path = tmp_path / "private-policy.json"
            public_policy_path = tmp_path / "public-policy.json"
            participating_path.write_text(json.dumps(participating_inventory), encoding="utf-8")
            public_path.write_text(json.dumps(public_inventory), encoding="utf-8")
            private_policy_path.write_text(json.dumps(private_policy), encoding="utf-8")
            public_policy_path.write_text(json.dumps(public_policy), encoding="utf-8")

            for fmt in ("json", "markdown"):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with mock.patch("sys.stdout", stdout), contextlib.redirect_stderr(stderr):
                    rc = dr.main(
                        [
                            "--policy",
                            str(private_policy_path),
                            "--inventory",
                            str(participating_path),
                            "--scope",
                            "public-participating",
                            "--format",
                            fmt,
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("incompatible", stderr.getvalue())
                self.assertNotIn("unknown-private", stderr.getvalue())

            for fmt in ("json", "markdown"):
                stdout = io.StringIO()
                with mock.patch("sys.stdout", stdout):
                    rc = dr.main(
                        [
                            "--policy",
                            str(public_policy_path),
                            "--inventory",
                            str(public_path),
                            "--scope",
                            "public-participating",
                            "--format",
                            fmt,
                        ]
                    )
                self.assertEqual(rc, 0)
                rendered = stdout.getvalue()
                self.assertNotIn("hidden-private-repo", rendered)
                self.assertNotIn("unknown-private", rendered)
                if fmt == "json":
                    parsed = json.loads(rendered)
                    self.assertEqual(parsed["inventory_scope"], "public-participating")
                    self.assertEqual(parsed["summary"]["missing_from_inventory_count"], 1)
                    self.assertEqual(parsed["missing_repositories"][0]["repo"], "<redacted>")
                else:
                    self.assertIn("identifier redacted in public scope", rendered)

    def test_cli_stdin_snapshot_is_offline_and_does_not_mutate(self):
        snapshot = _snapshot()
        with tempfile.TemporaryDirectory() as tmp:
            policy_path = Path(tmp) / "policy.json"
            policy_path.write_text(json.dumps(_policy()), encoding="utf-8")
            stdout = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(json.dumps(snapshot))), mock.patch(
                "sys.stdout", stdout
            ), mock.patch.object(
                INV, "GhApiClient", side_effect=AssertionError("live client must not be used")
            ):
                rc = dr.main(
                    [
                        "--policy",
                        str(policy_path),
                        "--owner",
                        "acme",
                        "--stdin-snapshot",
                        "--format",
                        "json",
                    ]
                )
        self.assertEqual(rc, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["status"], "drift")
        self.assertEqual(parsed["summary"]["repositories_evaluated"], 6)
        self.assertIn("acme/unmanaged-repo", parsed["unmanaged_repositories"])

    def test_cli_errors_and_mutually_exclusive_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    dr.main(
                        [
                            "--policy",
                            str(tmp_path / "policy.json"),
                            "--inventory",
                            str(tmp_path / "inventory.json"),
                            "--stdin-snapshot",
                        ]
                    )
            self.assertNotEqual(ctx.exception.code, 0)

            bad_policy = tmp_path / "bad.json"
            bad_policy.write_text(
                json.dumps({"schema_version": 1, "repositories": {"acme/app": {"checks": {"typo": True}}}}),
                encoding="utf-8",
            )
            inventory_file = tmp_path / "inventory.json"
            inventory_file.write_text(
                json.dumps({"schema_version": 1, "repositories": []}),
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = dr.main(
                    ["--policy", str(bad_policy), "--inventory", str(inventory_file)]
                )
            self.assertEqual(rc, 1)
            self.assertIn("invalid policy", stderr.getvalue())

            with self.assertRaises(ValueError):
                dr._read_input_text("/etc/passwd")
            with self.assertRaises(ValueError):
                dr._read_input_text(str(tmp_path / "does-not-exist.json"))

    def test_no_policy_mutation_capability_is_imported_or_emitted(self):
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        for forbidden in ("--method POST", "--method PUT", "--method PATCH", "--method DELETE", "issues.create", "pulls.create"):
            self.assertNotIn(forbidden, source)
        self.assertNotIn("workflow_dispatch", source)
        self.assertNotIn("schedule:", source)

    def test_cli_workflow_compatibility_extension_preserves_pin_drift(self):
        base_wf = (
            "name: Reusable\n"
            "on:\n"
            "  workflow_call:\n"
            "    inputs:\n"
            "      pr-number:\n"
            "        required: true\n"
            "        type: number\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  run:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps: []\n"
        )
        rev_snapshot = {
            "schema_version": 1,
            "commits": {
                STALE_SHA: {
                    "parents": [],
                    "files": {".github/workflows/pr-intake.yml": base_wf, "README.md": "v1\n"},
                },
                HEAD_SHA: {
                    "parents": [STALE_SHA],
                    "files": {".github/workflows/pr-intake.yml": base_wf, "README.md": "v2\n"},
                },
            },
        }
        compat_catalog = {
            "schema_version": 1,
            "catalog_id": "test-compat",
            "owner": "acme",
            "source_repo": "acme/.github",
            "workflows": {
                "pr-intake.yml": {
                    "path": ".github/workflows/pr-intake.yml",
                    "dependencies": [],
                    "assessed_through": HEAD_SHA,
                    "supported_revisions": [],
                    "changes": [],
                }
            },
        }
        inventory = {
            "schema_version": 1,
            "generated_at": "2027-01-01T00:00:00Z",
            "owner": "acme",
            "scope": "public-participating",
            "central_review": {"source_repo": "acme/.github", "head_sha": HEAD_SHA, "unknowns": []},
            "repositories": [
                {
                    "repo": "acme/app",
                    "visibility": "public",
                    "workflows": {
                        "complete": True,
                        "files_status": "known",
                        "reusable_callers": [
                            {
                                "caller_file": ".github/workflows/pr-intake.yml",
                                "job": "intake",
                                "target_workflow": "pr-intake.yml",
                                "uses": f"acme/.github/.github/workflows/pr-intake.yml@{STALE_SHA}",
                                "ref_kind": "sha",
                                "ref": STALE_SHA,
                                "pin_status": "stale",
                                "job_disabled": False,
                                "executable": True,
                                "caller_interface": {
                                    "with": {"pr-number": {"kind": "literal", "value": 1}},
                                    "secrets": {"mode": "none", "names": []},
                                    "permissions": {"mode": "explicit", "scopes": {"contents": "read"}},
                                    "triggers": {"pull_request_target": ["opened", "synchronize"]},
                                    "referenced_outputs": [],
                                },
                            }
                        ],
                        "step_actions_unpinned": 0,
                        "actions_permissions": {"sha_pinning_required": True, "default_workflow_permissions": "read"},
                    },
                    "unknowns": [],
                }
            ],
            "discovery_unknowns": [],
        }
        policy = {
            "schema_version": 1,
            "policy_id": "test-policy",
            "repositories": {
                "acme/app": {
                    "pins": {
                        "required_workflows": ["pr-intake.yml"],
                        "allow_local": False,
                        "require_step_action_pins": True,
                        "sha_pinning_required": True,
                    }
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            p_file = tmp_path / "policy.json"
            i_file = tmp_path / "inventory.json"
            c_file = tmp_path / "compat.json"
            r_file = tmp_path / "revs.json"
            p_file.write_text(json.dumps(policy), encoding="utf-8")
            i_file.write_text(json.dumps(inventory), encoding="utf-8")
            c_file.write_text(json.dumps(compat_catalog), encoding="utf-8")
            r_file.write_text(json.dumps(rev_snapshot), encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = dr.main(
                    [
                        "--policy",
                        str(p_file),
                        "--inventory",
                        str(i_file),
                        "--scope",
                        "public-participating",
                        "--workflow-compatibility",
                        str(c_file),
                        "--revision-snapshot",
                        str(r_file),
                        "--fail-on-drift",
                    ]
                )
            # Existing stale pin drift must NOT be suppressed even though compatibility is keep_pin!
            self.assertEqual(rc, 1)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "drift")
            self.assertEqual(payload["summary"]["drift_count"], 1)
            wc_section = payload["workflow_compatibility"]
            self.assertEqual(wc_section["status"], "clean")
            self.assertEqual(wc_section["callers"][0]["revision_freshness"], "repo_stale_workflow_current")
            self.assertEqual(wc_section["callers"][0]["compatibility"], "compatible_unchanged")
            self.assertEqual(wc_section["callers"][0]["migration_recommendation"], "keep_pin")
            self.assertEqual(wc_section["callers"][0]["policy_drift_status"], "drift")

            stdout_md = io.StringIO()
            with contextlib.redirect_stdout(stdout_md):
                rc_md = dr.main(
                    [
                        "--policy",
                        str(p_file),
                        "--inventory",
                        str(i_file),
                        "--scope",
                        "public-participating",
                        "--workflow-compatibility",
                        str(c_file),
                        "--revision-snapshot",
                        str(r_file),
                        "--format",
                        "markdown",
                    ]
                )
            self.assertEqual(rc_md, 0)
            md = stdout_md.getvalue()
            self.assertIn("# Repository Rules Drift Report", md)
            self.assertIn("## Workflow Revision Compatibility Report", md)
            self.assertIn("`keep_pin`", md)

            # Passing --target-rev without --workflow-compatibility must fail CLI validation.
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    dr.main(["--policy", str(p_file), "--inventory", str(i_file), "--target-rev", HEAD_SHA])
            self.assertNotEqual(ctx.exception.code, 0)

    def test_output_traversal_exhaustion_preserves_missing_required_workflow_drift_and_exit_code(self):
        deep_nested = "[" * 40 + "'${{ needs.intake.outputs.hidden }}'" + "]" * 40
        snap = {
            "repos": {
                "acme/.github": {"meta": _meta(".github"), "head_sha": HEAD_SHA, "actions_variables": [], "actions_secret_names": []},
                "acme/deep-app": {
                    "meta": _meta("deep-app"),
                    "branch_rules": [],
                    "rulesets": [],
                    "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
                    "actions_permissions": {"enabled": True, "sha_pinning_required": True},
                    "actions_workflow_permissions": {"default_workflow_permissions": "read"},
                    "actions_workflows": [{"path": ".github/workflows/pr-intake.yml", "state": "active"}],
                    "actions_variables": [],
                    "files": {
                        ".github/workflows/pr-intake.yml": (
                            "name: PR intake\n"
                            "on: pull_request_target\n"
                            "jobs:\n"
                            "  intake:\n"
                            f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                            "  other:\n"
                            "    runs-on: ubuntu-latest\n"
                            f"    env: {{payload: {deep_nested}}}\n"
                        )
                    },
                },
            }
        }
        policy = {
            "schema_version": 1,
            "policy_id": "test-policy",
            "repositories": {
                "acme/deep-app": {
                    "pins": {"required_workflows": ["pr-intake.yml", "pr-review.yml"]}
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            p_file = Path(tmp) / "policy.json"
            p_file.write_text(json.dumps(policy), encoding="utf-8")
            stdout = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(json.dumps(snap))), contextlib.redirect_stdout(stdout):
                rc = dr.main(
                    [
                        "--policy",
                        str(p_file),
                        "--owner",
                        "acme",
                        "--scope",
                        "public-participating",
                        "--stdin-snapshot",
                        "--fail-on-drift",
                    ]
                )
            self.assertEqual(rc, 1)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "drift")
            repo_res = payload["repositories"][0]
            self.assertEqual([d["field"] for d in repo_res["drift"]], ["pins.required_workflows"])
            self.assertEqual(repo_res["drift"][0]["details"], {"missing": ["pr-review.yml"]})


if __name__ == "__main__":
    unittest.main()
