"""Focused regression tests for scripts/inventory-rules.py using sanitized fixtures."""

from __future__ import annotations

import contextlib
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

import yaml


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "inventory-rules.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("inventory_rules", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


inv = _load_module()

HEAD_SHA = "a" * 40
OLD_SHA = "b" * 40
OTHER_SHA = "c" * 40


def _make_repo_meta(
    name: str,
    *,
    owner: str = "acme",
    default_branch: str = "main",
    private: bool = False,
    archived: bool = False,
    fork: bool = False,
) -> dict:
    return {
        "name": name,
        "full_name": f"{owner}/{name}",
        "default_branch": default_branch,
        "private": private,
        "visibility": "private" if private else "public",
        "archived": archived,
        "fork": fork,
    }


def _sanitized_snapshot() -> dict:
    """Build a synthetic multi-repo snapshot covering known, unprotected,
    plan-restricted private, self-intake, stale/unpinned, dynamic expressions,
    per-repo review callers, and non-participating/archived/fork repos."""
    return {
        "repos": {
            "acme/.github": {
                "meta": _make_repo_meta(".github"),
                "head_sha": HEAD_SHA,
                "branch_rules": [
                    {"type": "deletion", "ruleset_id": 1},
                    {"type": "non_fast_forward", "ruleset_id": 1},
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "strict_required_status_checks_policy": False,
                            "do_not_enforce_on_create": False,
                            "required_status_checks": [{"context": "Validate"}],
                        },
                        "ruleset_id": 1,
                    },
                    {
                        "type": "copilot_code_review",
                        "parameters": {"review_on_push": False, "review_draft_pull_requests": False},
                        "ruleset_id": 1,
                    },
                ],
                "rulesets": [
                    {
                        "id": 1,
                        "name": "Protect main",
                        "target": "branch",
                        "enforcement": "active",
                        "source_type": "Repository",
                    }
                ],
                "ruleset_details": {
                    "1": {"id": 1, "bypass_actors": [], "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}}}
                },
                "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
                "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": True},
                "actions_workflow_permissions": {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                },
                "actions_variables": [
                    {"name": "CENTRAL_REVIEW_APP_CLIENT_ID", "value": "Iv23testclientid"},
                    {"name": "CENTRAL_REVIEW_BENCHMARK_PCT", "value": "20"},
                    {"name": "CENTRAL_REVIEW_EXCLUDE_REPOS", "value": "excluded-pub,private-research"},
                    {"name": "PR_REVIEW_ROUTINE_MODELS", "value": "openai/model-a#medium"},
                    {"name": "PR_REVIEW_HIGH_MODELS", "value": "openai/model-b#medium"},
                ],
                "actions_secret_names": ["CENTRAL_REVIEW_APP_PRIVATE_KEY", "OPENAI_API_KEY"],
                "actions_workflows": [
                    {"path": ".github/workflows/self-intake.yml", "state": "active"},
                    {"path": ".github/workflows/review-pilot.yml", "state": "active"},
                    {"path": ".github/workflows/central-pr-review.yml", "state": "active"},
                ],
                "files": {
                    ".github/workflows/self-intake.yml": (
                        "name: Self intake\n"
                        "on: pull_request_target\n"
                        "jobs:\n"
                        "  provenance:\n"
                        "    uses: ./.github/workflows/pr-intake.yml\n"
                        "    with:\n"
                        "      pr-number: ${{ github.event.pull_request.number }}\n"
                        "      provenance-only: true\n"
                        "      enable-provenance-gate: true\n"
                        "      provenance-enforcement: advisory\n"
                        "      provenance-scope: maintainers\n"
                        "      enable-review-gate: false\n"
                    ),
                    ".github/workflows/review-pilot.yml": (
                        "name: Manual review pilot\n"
                        "on: issue_comment\n"
                        "jobs:\n"
                        "  pilot:\n"
                        f"    uses: acme/.github/.github/workflows/pr-review.yml@{OLD_SHA}\n"
                        "    with:\n"
                        "      rotate: true\n"
                        "      enable-review-gate: false\n"
                    ),
                    ".github/workflows/central-pr-review.yml": (
                        "name: Central PR review\n"
                        "on: workflow_dispatch\n"
                        "jobs:\n"
                        "  review:\n"
                        "    uses: ./.github/workflows/pr-review.yml\n"
                        "    with:\n"
                        "      target-repo: ${{ matrix.target.repo }}\n"
                    ),
                },
            },
            "acme/app-strict": {
                "meta": _make_repo_meta("app-strict"),
                "branch_rules": [
                    {"type": "deletion", "ruleset_id": 10},
                    {"type": "non_fast_forward", "ruleset_id": 10},
                    {
                        "type": "pull_request",
                        "parameters": {
                            "required_approving_review_count": 0,
                            "dismiss_stale_reviews_on_push": False,
                            "required_review_thread_resolution": True,
                            "require_extra_approval_for_unattributed_changes": True,
                            "allowed_merge_methods": ["squash"],
                        },
                        "ruleset_id": 10,
                    },
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "strict_required_status_checks_policy": True,
                            "do_not_enforce_on_create": False,
                            "required_status_checks": [
                                {"context": "validate"},
                                {"context": "mv2sa/review-gate"},
                                {"context": "mv2sa/pr-provenance"},
                            ],
                        },
                        "ruleset_id": 10,
                    },
                    {
                        "type": "copilot_code_review",
                        "parameters": {"review_on_push": False, "review_draft_pull_requests": False},
                        "ruleset_id": 10,
                    },
                ],
                "rulesets": [
                    {"id": 10, "name": "Protect main", "target": "branch", "enforcement": "active", "source_type": "Repository"}
                ],
                "ruleset_details": {"10": {"id": 10, "bypass_actors": [], "conditions": {}}},
                "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
                "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
                "actions_workflow_permissions": {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                },
                "actions_variables": [
                    {"name": "PR_REVIEW_MODELS", "value": "openai/model-b,azure/model-a"},
                    {
                        "name": "REVIEW_POLICY",
                        "value": json.dumps(
                            {
                                "enabled": True,
                                "start": "2026-12-01T00:00:00Z",
                                "frontier": True,
                                "weights": {"custom": 50, "coderabbit": 50, "sourcery": 0, "badbool": True},
                            }
                        ),
                    },
                ],
                "actions_workflows": [
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                    {"path": ".github/workflows/pr-review.yml", "state": "active"},
                    {"path": ".github/workflows/copilot-review-watcher.yml", "state": "active"},
                ],
                "files": {
                    ".github/copilot-instructions.md": "# instructions\n",
                    ".github/instructions/security.instructions.md": "# sec\n",
                    ".github/local-merge-policy.json": "{}\n",
                    ".coderabbit.yaml": "reviews:\n  auto_review:\n    enabled: false\n",
                    ".github/workflows/pr-intake.yml": (
                        "name: PR intake\n"
                        "on: pull_request_target\n"
                        "jobs:\n"
                        "  intake:\n"
                        f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                        "    with:\n"
                        "      enable-provenance-gate: true\n"
                        "      provenance-enforcement: strict\n"
                        "      review-bot-login: acme-reviewer[bot]\n"
                    ),
                    ".github/workflows/pr-review.yml": (
                        "name: PR review\n"
                        "on: issue_comment\n"
                        "jobs:\n"
                        "  review:\n"
                        f"    uses: acme/.github/.github/workflows/pr-review.yml@{HEAD_SHA}\n"
                        "    with:\n"
                        "      convergence-cap: 4\n"
                    ),
                    ".github/workflows/copilot-review-watcher.yml": (
                        "name: Copilot review watcher\n"
                        "on: pull_request_review\n"
                        "jobs:\n"
                        "  watch:\n"
                        "    runs-on: ubuntu-latest\n"
                        "    steps:\n"
                        "      - uses: actions/checkout@v4\n"
                    ),
                },
            },
            "acme/unprotected-ext": {
                "meta": _make_repo_meta("unprotected-ext"),
                "branch_rules": [],
                "rulesets": [],
                "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
                "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
                "actions_workflow_permissions": {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                },
                "actions_variables": [],
                "actions_workflows": [
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                ],
                "files": {
                    ".github/workflows/pr-intake.yml": (
                        "name: PR intake\n"
                        "on: pull_request_target\n"
                        "jobs:\n"
                        "  intake:\n"
                        "    uses: acme/.github/.github/workflows/pr-intake.yml@main\n"
                        "    with:\n"
                        "      enable-provenance-gate: ${{ vars.ENABLE_PROV }}\n"
                    )
                },
            },
            "acme/excluded-pub": {
                "meta": _make_repo_meta("excluded-pub", default_branch="master"),
                "branch_rules": [
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "strict_required_status_checks_policy": False,
                            "required_status_checks": [{"context": "ci"}],
                        },
                        "ruleset_id": 20,
                    }
                ],
                "rulesets": [
                    {"id": 20, "name": "Protect master", "target": "branch", "enforcement": "active", "source_type": "Repository"}
                ],
                "ruleset_details": {"20": {"id": 20, "bypass_actors": [], "conditions": {}}},
                "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
                "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
                "actions_workflow_permissions": {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                },
                "actions_variables": [],
                "actions_workflows": [
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                ],
                "files": {
                    ".github/workflows/pr-intake.yml": (
                        "name: PR intake\n"
                        "on: pull_request_target\n"
                        "jobs:\n"
                        "  intake:\n"
                        f"    uses: acme/.github/.github/workflows/pr-intake.yml@{OTHER_SHA}\n"
                        "    with:\n"
                        "      enable-provenance-gate: true\n"
                        "      provenance-enforcement: advisory\n"
                    )
                },
            },
            "acme/private-research": {
                "meta": _make_repo_meta("private-research", private=True),
                "branch_rules": {
                    "__error__": {
                        "status": 403,
                        "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                    }
                },
                "rulesets": {
                    "__error__": {
                        "status": 403,
                        "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                    }
                },
                "branch_protection": {
                    "__error__": {
                        "status": 403,
                        "message": "Upgrade to GitHub Pro or make this repository public to enable this feature.",
                    }
                },
                "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
                "actions_workflow_permissions": {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                },
                "actions_variables": [],
                "actions_workflows": [
                    {"path": ".github/workflows/pr-intake.yml", "state": "active"},
                ],
                "files": {
                    ".github/workflows/pr-intake.yml": (
                        "name: PR intake\n"
                        "on: pull_request_target\n"
                        "jobs:\n"
                        "  intake:\n"
                        f"    uses: acme/.github/.github/workflows/pr-intake.yml@{OLD_SHA}\n"
                    )
                },
            },
            "acme/non-participating": {
                "meta": _make_repo_meta("non-participating", private=True),
                "files": {".github/workflows/ci.yml": "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n"},
            },
            "acme/retired-repo": {
                "meta": _make_repo_meta("retired-repo", archived=True),
                "files": {},
            },
            "acme/upstream-fork": {
                "meta": _make_repo_meta("upstream-fork", fork=True),
                "files": {},
            },
        }
    }


class InventoryRulesTests(unittest.TestCase):
    def test_canonical_defaults_match_reusable_workflows(self):
        intake = yaml.safe_load((ROOT / ".github/workflows/pr-intake.yml").read_text(encoding="utf-8"))
        intake_inputs = intake[True]["workflow_call"]["inputs"]
        for key, expected in inv.PR_INTAKE_DEFAULTS.items():
            self.assertEqual(
                intake_inputs[key]["default"],
                expected,
                f"PR_INTAKE_DEFAULTS[{key!r}] drifted from pr-intake.yml",
            )

        review = yaml.safe_load((ROOT / ".github/workflows/pr-review.yml").read_text(encoding="utf-8"))
        review_inputs = review[True]["workflow_call"]["inputs"]
        for key, expected in inv.PR_REVIEW_DEFAULTS.items():
            self.assertEqual(
                review_inputs[key]["default"],
                expected,
                f"PR_REVIEW_DEFAULTS[{key!r}] drifted from pr-review.yml",
            )

    def test_participating_inventory_known_and_unknown_semantics(self):
        client = inv.SnapshotClient(_sanitized_snapshot())
        result = inv.collect_inventory(
            client,
            owner="acme",
            scope="participating",
            generated_at="2026-12-30T00:00:00Z",
        )

        self.assertEqual(result["schema_version"], 1)
        by_repo = {r["repo"]: r for r in result["repositories"]}
        self.assertEqual(
            set(by_repo),
            {
                "acme/.github",
                "acme/app-strict",
                "acme/excluded-pub",
                "acme/private-research",
                "acme/unprotected-ext",
            },
        )
        self.assertEqual(result["summary"]["skipped"]["archived"], 1)
        self.assertEqual(result["summary"]["skipped"]["fork"], 1)
        self.assertEqual(result["summary"]["skipped"]["non_participating"], 1)
        self.assertTrue(
            any(u["field"] == "participation.central_app_only_repos" for u in result["discovery_unknowns"])
        )

        dot_gh = by_repo["acme/.github"]
        self.assertEqual(dot_gh["provenance"]["effective_mode"], "advisory")
        self.assertTrue(dot_gh["provenance"]["provenance_only"])
        self.assertEqual(dot_gh["reviewers"]["review_gate"]["emitted"], False)
        self.assertEqual(dot_gh["reviewers"]["review_gate"]["effective_mode"], "disabled")
        self.assertEqual(dot_gh["reviewers"]["per_repo_review"]["mode"], "rotation_caller")
        self.assertEqual(dot_gh["workflows"]["pin_summary"], "stale")
        self.assertEqual(dot_gh["copilot"]["ruleset_rule"]["enabled"], True)

        strict = by_repo["acme/app-strict"]
        self.assertTrue(strict["branch_rules"]["protected"])
        self.assertEqual(strict["provenance"]["effective_mode"], "required")
        self.assertEqual(strict["reviewers"]["review_gate"]["effective_mode"], "required")
        self.assertEqual(strict["reviewers"]["review_gate"]["review_bot_login"], "acme-reviewer[bot]")
        self.assertEqual(strict["reviewers"]["per_repo_review"]["mode"], "manual_caller+copilot_watcher")
        self.assertEqual(
            strict["reviewers"]["per_repo_review"]["variables"]["review_policy"]["weighted_reviewers"],
            ["coderabbit", "custom"],
        )
        self.assertEqual(strict["workflows"]["pin_summary"], "current")
        self.assertEqual(strict["workflows"]["step_actions_unpinned"], 1)
        self.assertEqual(
            strict["reviewers"]["vendor_configs"]["config_files"],
            [".coderabbit.yaml", ".github/local-merge-policy.json"],
        )
        self.assertTrue(strict["copilot"]["instructions_files"]["has_copilot_instructions"])
        self.assertTrue(strict["copilot"]["instructions_files"]["has_instructions_dir"])
        self.assertEqual(strict["reviewers"]["central_review"]["policy_eligible"], True)
        self.assertEqual(strict["reviewers"]["central_review"]["app_installed"], "unknown")
        self.assertEqual(strict["reviewers"]["central_review"]["effective_mode"], "unknown")

        unprot = by_repo["acme/unprotected-ext"]
        self.assertEqual(unprot["branch_rules"]["status"], "known")
        self.assertIs(unprot["branch_rules"]["protected"], False)
        self.assertEqual(unprot["required_checks"]["status"], "known")
        self.assertEqual(unprot["required_checks"]["contexts"], [])
        self.assertEqual(unprot["copilot"]["ruleset_rule"]["status"], "known")
        self.assertIs(unprot["copilot"]["ruleset_rule"]["enabled"], False)
        self.assertEqual(unprot["workflows"]["pin_summary"], "unpinned")
        self.assertEqual(unprot["provenance"]["enabled"], "unknown")
        self.assertEqual(unprot["provenance"]["effective_mode"], "unknown")
        self.assertEqual(unprot["reviewers"]["review_gate"]["effective_mode"], "advisory")

        excl = by_repo["acme/excluded-pub"]
        self.assertEqual(excl["reviewers"]["central_review"]["policy_eligible"], False)
        self.assertEqual(excl["reviewers"]["central_review"]["ineligible_reason"], "in_excludelist")
        self.assertEqual(excl["reviewers"]["central_review"]["effective_mode"], "disabled")
        self.assertEqual(excl["provenance"]["effective_mode"], "advisory")
        self.assertEqual(excl["workflows"]["pin_summary"], "stale")

        priv = by_repo["acme/private-research"]
        self.assertEqual(priv["branch_rules"]["status"], "unknown")
        self.assertEqual(priv["branch_rules"]["reason"], "plan_restricted")
        self.assertEqual(priv["branch_rules"]["protected"], "unknown")
        self.assertEqual(priv["required_checks"]["status"], "unknown")
        self.assertEqual(priv["required_checks"]["reason"], "plan_restricted")
        self.assertEqual(priv["copilot"]["ruleset_rule"]["status"], "unknown")
        self.assertEqual(priv["copilot"]["ruleset_rule"]["enabled"], "unknown")
        self.assertEqual(priv["reviewers"]["review_gate"]["emitted"], True)
        self.assertEqual(priv["reviewers"]["review_gate"]["effective_mode"], "unknown")
        self.assertEqual(priv["provenance"]["enabled"], False)
        self.assertEqual(priv["provenance"]["effective_mode"], "unknown")
        self.assertEqual(priv["reviewers"]["central_review"]["policy_eligible"], False)
        self.assertEqual(priv["reviewers"]["central_review"]["ineligible_reason"], "private_repo_excluded")
        self.assertEqual(priv["workflows"]["pin_summary"], "stale")

    def test_public_participating_enforced_for_both_discovery_and_explicit_repo(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/.github"]["actions_variables"].append(
            {"name": "CENTRAL_REVIEW_REPOS", "value": "app-strict,private-research"}
        )
        for repo, app_id in (("app-strict", 41), ("private-research", 99)):
            snap["repos"][f"acme/{repo}"]["branch_rules"] = [{
                "type": "required_status_checks",
                "parameters": {"required_status_checks": [{"context": "Validate", "integration_id": app_id}]},
            }]
        expected_observations = [
            {"repo": "acme/app-strict", "base_ref": "main", "context": "Validate", "app_id": 41, "source": "ruleset"},
        ]
        client = inv.SnapshotClient(snap)

        # Discovery mode
        disc = inv.collect_inventory(
            client,
            owner="acme",
            scope="public-participating",
            generated_at="2026-12-30T00:00:00Z",
        )
        self.assertNotIn("private-research", json.dumps(disc))
        self.assertEqual(disc["required_check_app_observations"], expected_observations)
        self.assertNotIn("non-participating", json.dumps(disc))
        self.assertEqual(disc["central_review"]["allow_repos"], ["acme/app-strict"])
        self.assertEqual(disc["central_review"]["exclude_repos"], ["acme/excluded-pub"])
        self.assertEqual(disc["central_review"]["non_public_filter_entries_redacted"], 2)

        # Explicit --repo mode with --scope public-participating must also filter private repos and redact filters.
        stdout = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(json.dumps(snap))), mock.patch("sys.stdout", stdout):
            rc = inv.main(
                [
                    "--owner",
                    "acme",
                    "--scope",
                    "public-participating",
                    "--repo",
                    "acme/app-strict",
                    "--repo",
                    "acme/private-research",
                    "--stdin-snapshot",
                ]
            )
        self.assertEqual(rc, 0)
        raw_out = stdout.getvalue()
        self.assertNotIn("private-research", raw_out)
        parsed = json.loads(raw_out)
        self.assertEqual(parsed["required_check_app_observations"], expected_observations)
        self.assertEqual(parsed["scope"], "public-participating")
        self.assertEqual(parsed["selection"], "explicit")
        self.assertEqual([r["repo"] for r in parsed["repositories"]], ["acme/app-strict"])
        self.assertEqual(parsed["summary"]["skipped"]["private_filtered"], 1)
        self.assertEqual(parsed["central_review"]["allow_repos"], ["acme/app-strict"])
        self.assertEqual(parsed["central_review"]["exclude_repos"], [])

    def test_classic_only_and_stricter_classic_protection_merge_into_effective_rules(self):
        snap = _sanitized_snapshot()
        # 1. Classic-only repo with disabled and tag rulesets present.
        snap["repos"]["acme/classic-only"] = {
            "meta": _make_repo_meta("classic-only"),
            "branch_rules": [],
            "rulesets": [
                {"id": 301, "name": "Disabled rule", "target": "branch", "enforcement": "disabled", "source_type": "Repository"},
                {"id": 302, "name": "Protect tags", "target": "tag", "enforcement": "active", "source_type": "Repository"},
            ],
            "ruleset_details": {
                "301": {"id": 301, "bypass_actors": [], "conditions": {}},
                "302": {"id": 302, "conditions": {}},  # omitted bypass_actors -> unknown!
            },
            "branch_protection": {
                "required_status_checks": {"strict": True, "contexts": ["classic-ci"]},
                "required_pull_request_reviews": {
                    "required_approving_review_count": 2,
                    "dismiss_stale_reviews": True,
                },
                "required_conversation_resolution": {"enabled": True},
                "allow_deletions": {"enabled": False},
                "allow_force_pushes": {"enabled": False},
                "enforce_admins": {"enabled": True},
            },
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "files": {},
        }
        # 2. Stricter classic alongside weaker ruleset.
        snap["repos"]["acme/stricter-classic"] = {
            "meta": _make_repo_meta("stricter-classic"),
            "branch_rules": [
                {
                    "type": "pull_request",
                    "ruleset_id": 401,
                    "parameters": {
                        "required_approving_review_count": 1,
                        "dismiss_stale_reviews_on_push": False,
                        "required_review_thread_resolution": False,
                        "allowed_merge_methods": ["squash"],
                    },
                }
            ],
            "rulesets": [
                {"id": 401, "name": "Weak ruleset", "target": "branch", "enforcement": "active", "source_type": "Repository"}
            ],
            "ruleset_details": {"401": {"id": 401, "bypass_actors": [], "conditions": {}}},
            "branch_protection": {
                "required_pull_request_reviews": {
                    "required_approving_review_count": 3,
                    "dismiss_stale_reviews": True,
                },
                "required_conversation_resolution": {"enabled": True},
                "allow_deletions": {"enabled": False},
                "allow_force_pushes": {"enabled": False},
            },
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "files": {},
        }

        res = inv.collect_inventory(
            inv.SnapshotClient(snap),
            owner="acme",
            repos=["acme/classic-only", "acme/stricter-classic"],
        )
        by_repo = {r["repo"]: r for r in res["repositories"]}

        co = by_repo["acme/classic-only"]
        eff_co = co["branch_rules"]["effective_rules"]
        self.assertTrue(co["branch_rules"]["protected"])
        self.assertTrue(eff_co["pull_request_required"])
        self.assertEqual(eff_co["required_approving_review_count"], 2)
        self.assertTrue(eff_co["dismiss_stale_reviews_on_push"])
        self.assertTrue(eff_co["required_review_thread_resolution"])
        self.assertTrue(eff_co["deletion_blocked"])
        self.assertTrue(eff_co["non_fast_forward_blocked"])
        # Omitted bypass_actors must stay unknown (while explicit [] is 0).
        rs_by_id = {rs["id"]: rs for rs in co["branch_rules"]["rulesets"]}
        self.assertEqual(rs_by_id[301]["bypass_actor_count"], 0)
        self.assertEqual(rs_by_id[302]["bypass_actor_count"], "unknown")
        self.assertTrue(
            any(u["field"] == "branch_rules.rulesets.302.bypass_actors" for u in co["unknowns"])
        )
        # Markdown must show ONLY "classic", never "Disabled rule" or "Protect tags".
        self.assertEqual(inv._fmt_rules(co), "classic")

        sc = by_repo["acme/stricter-classic"]
        eff_sc = sc["branch_rules"]["effective_rules"]
        self.assertEqual(eff_sc["required_approving_review_count"], 3)
        self.assertTrue(eff_sc["dismiss_stale_reviews_on_push"])
        self.assertTrue(eff_sc["required_review_thread_resolution"])
        self.assertTrue(eff_sc["deletion_blocked"])
        self.assertTrue(eff_sc["non_fast_forward_blocked"])
        self.assertEqual(inv._fmt_rules(sc), "Weak ruleset, classic")

    def test_disabled_actions_workflow_or_job_not_classified_as_active_emitter(self):
        snap = _sanitized_snapshot()
        # Case A: Actions disabled on repo while mv2sa/review-gate is required -> required_without_emitter.
        snap["repos"]["acme/actions-off"] = {
            "meta": _make_repo_meta("actions-off"),
            "branch_rules": [
                {
                    "type": "required_status_checks",
                    "ruleset_id": 50,
                    "parameters": {
                        "required_status_checks": [
                            {"context": "mv2sa/review-gate"},
                            {"context": "mv2sa/pr-provenance"},
                        ]
                    },
                }
            ],
            "rulesets": [{"id": 50, "name": "Protect main", "target": "branch", "enforcement": "active", "source_type": "Repository"}],
            "ruleset_details": {"50": {"id": 50, "bypass_actors": [], "conditions": {}}},
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": False, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "files": {
                ".github/workflows/pr-intake.yml": (
                    "name: PR intake\n"
                    "on: pull_request_target\n"
                    "jobs:\n"
                    "  intake:\n"
                    f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      enable-review-gate: true\n"
                    "      enable-provenance-gate: true\n"
                    "      provenance-enforcement: strict\n"
                ),
                ".github/workflows/pr-review.yml": (
                    "name: PR review\n"
                    "on: issue_comment\n"
                    "jobs:\n"
                    "  review:\n"
                    f"    uses: acme/.github/.github/workflows/pr-review.yml@{HEAD_SHA}\n"
                ),
            },
        }
        # Case B: Individually disabled workflow + statically disabled job (if: false).
        snap["repos"]["acme/wf-disabled"] = {
            "meta": _make_repo_meta("wf-disabled"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_workflows": [
                {"path": ".github/workflows/pr-intake.yml", "state": "disabled_manually"},
                {"path": ".github/workflows/pr-review.yml", "state": "active"},
            ],
            "actions_variables": [],
            "files": {
                ".github/workflows/pr-intake.yml": (
                    "name: PR intake\n"
                    "on: pull_request_target\n"
                    "jobs:\n"
                    "  intake:\n"
                    f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      enable-review-gate: true\n"
                    "      enable-provenance-gate: true\n"
                ),
                ".github/workflows/pr-review.yml": (
                    "name: PR review\n"
                    "on: issue_comment\n"
                    "jobs:\n"
                    "  review:\n"
                    "    if: false\n"
                    f"    uses: acme/.github/.github/workflows/pr-review.yml@{HEAD_SHA}\n"
                ),
            },
        }

        res = inv.collect_inventory(
            inv.SnapshotClient(snap),
            owner="acme",
            repos=["acme/actions-off", "acme/wf-disabled"],
        )
        by_repo = {r["repo"]: r for r in res["repositories"]}

        off = by_repo["acme/actions-off"]
        self.assertIs(off["reviewers"]["review_gate"]["configured_emitted"], True)
        self.assertIs(off["reviewers"]["review_gate"]["emitted"], False)
        self.assertEqual(off["reviewers"]["review_gate"]["inactive_reason"], "actions_disabled")
        self.assertEqual(off["reviewers"]["review_gate"]["effective_mode"], "required_without_emitter")
        self.assertIs(off["provenance"]["configured_enabled"], True)
        self.assertIs(off["provenance"]["enabled"], False)
        self.assertEqual(off["provenance"]["effective_mode"], "required_without_emitter")
        self.assertEqual(off["reviewers"]["per_repo_review"]["mode"], "disabled")

        wfd = by_repo["acme/wf-disabled"]
        self.assertIs(wfd["reviewers"]["review_gate"]["emitted"], False)
        self.assertEqual(wfd["reviewers"]["review_gate"]["inactive_reason"], "workflow_disabled_manually")
        self.assertEqual(wfd["reviewers"]["review_gate"]["effective_mode"], "disabled")
        self.assertIs(wfd["provenance"]["enabled"], False)
        self.assertEqual(wfd["provenance"]["effective_mode"], "disabled")
        self.assertEqual(wfd["reviewers"]["per_repo_review"]["mode"], "disabled")
        self.assertEqual(wfd["reviewers"]["per_repo_review"]["callers"][0]["inactive_reason"], "job_if_false")

    def test_incomplete_workflow_and_invalid_yaml_date_do_not_abort_inventory(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/broken-wf"] = {
            "meta": _make_repo_meta("broken-wf"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "files": {
                ".github/workflows/pr-intake.yml": "name: [unclosed yaml\n",
                ".github/workflows/bad-date.yml": "name: BadDate\nenv:\n  DAY: 2026-02-30\njobs: {}\n",
            },
        }
        client = inv.SnapshotClient(snap)

        # Discovery must continue across other repos despite invalid-date ValueError and syntax error.
        disc = inv.collect_inventory(client, owner="acme", scope="participating")
        self.assertEqual(disc["summary"]["skipped"]["workflow_inspection_unknown"], 1)
        self.assertIn("acme/app-strict", [r["repo"] for r in disc["repositories"]])
        self.assertTrue(
            any(u["field"] == "discovery.acme/broken-wf.workflows.bad-date.yml" for u in disc["discovery_unknowns"])
        )

        # Explicit inventory records parse errors without coercing to disabled/none.
        explicit = inv.collect_inventory(client, owner="acme", repos=["acme/broken-wf"])
        rec = explicit["repositories"][0]
        self.assertEqual(rec["participation"]["participating"], "unknown")
        self.assertFalse(rec["workflows"]["complete"])
        self.assertEqual(rec["workflows"]["parse_errors"], ["bad-date.yml", "pr-intake.yml"])
        self.assertEqual(rec["workflows"]["pin_summary"], "unknown")
        self.assertEqual(rec["provenance"]["enabled"], "unknown")
        self.assertEqual(rec["provenance"]["effective_mode"], "unknown")
        self.assertEqual(rec["reviewers"]["review_gate"]["emitted"], "unknown")
        self.assertEqual(rec["reviewers"]["review_gate"]["effective_mode"], "unknown")
        self.assertEqual(rec["reviewers"]["per_repo_review"]["mode"], "unknown")

    def test_gh_api_client_preserves_discovery_warning_on_public_fallback(self):
        client = inv.GhApiClient()
        responses = {
            "user": inv.ApiResult(ok=True, data={"login": "acme"}, status=200),
            "user/repos?affiliation=owner&per_page=100": inv.ApiResult(
                ok=False, status=500, reason="api_error", detail="Internal Server Error"
            ),
            "users/acme/repos?type=owner&per_page=100": inv.ApiResult(
                ok=True, data=[_make_repo_meta("app-strict")], status=200
            ),
        }

        def fake_exec(path, *, paginate=False):
            res = responses[path]
            if paginate and res.ok and isinstance(res.data, list):
                return inv.ApiResult(ok=True, data=[res.data], status=res.status)
            return res

        with mock.patch.object(client, "_exec_gh_get", side_effect=fake_exec):
            res = client.list_owner_repos("acme")

        self.assertTrue(res.ok)
        self.assertEqual(len(res.data), 1)
        self.assertTrue(any(w["field"] == "owner_repos.private_enumeration" for w in res.warnings))

    def test_multiple_rulesets_and_generic_404_is_unknown(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/multi-rules"] = {
            "meta": _make_repo_meta("multi-rules"),
            "branch_rules": [
                {
                    "type": "pull_request",
                    "ruleset_id": 100,
                    "parameters": {
                        "required_approving_review_count": 1,
                        "dismiss_stale_reviews_on_push": False,
                        "required_review_thread_resolution": True,
                        "allowed_merge_methods": ["merge", "squash"],
                    },
                },
                {
                    "type": "pull_request",
                    "ruleset_id": 101,
                    "parameters": {
                        "required_approving_review_count": 2,
                        "dismiss_stale_reviews_on_push": True,
                        "required_review_thread_resolution": False,
                        "allowed_merge_methods": ["squash", "rebase"],
                    },
                },
                {
                    "type": "required_status_checks",
                    "ruleset_id": 100,
                    "parameters": {
                        "strict_required_status_checks_policy": True,
                        "do_not_enforce_on_create": True,
                        "required_status_checks": [{"context": "check-a", "integration_id": 41}],
                    },
                },
                {
                    "type": "required_status_checks",
                    "ruleset_id": 101,
                    "parameters": {
                        "strict_required_status_checks_policy": False,
                        "do_not_enforce_on_create": False,
                        "required_status_checks": [
                            {"context": "check-a", "integration_id": 41},
                            {"context": "check-a", "integration_id": 42},
                            {"context": "check-b", "integration_id": True},
                            {"context": "check-b", "integration_id": "42"},
                        ],
                    },
                },
                {
                    "type": "copilot_code_review",
                    "ruleset_id": 100,
                    "parameters": {"review_on_push": False, "review_draft_pull_requests": False},
                },
                {
                    "type": "copilot_code_review",
                    "ruleset_id": 101,
                    "parameters": {"review_on_push": True, "review_draft_pull_requests": False},
                },
            ],
            "rulesets": [
                {"id": 100, "name": "Org rule", "target": "branch", "enforcement": "active", "source_type": "Organization"},
                {"id": 101, "name": "Repo rule", "target": "branch", "enforcement": "active", "source_type": "Repository"},
                {"id": 102, "name": "Disabled rule", "target": "branch", "enforcement": "disabled", "source_type": "Repository"},
            ],
            "ruleset_details": {
                "100": {"id": 100, "bypass_actors": [], "conditions": {}},
                "101": {"id": 101, "bypass_actors": [], "conditions": {}},
                "102": {"id": 102, "bypass_actors": [], "conditions": {}},
            },
            "branch_protection": {
                "required_status_checks": {
                    "strict": True,
                    "contexts": ["classic-ci"],
                    "checks": [{"context": "classic-ci", "app_id": 43}, {"context": "classic-ci", "app_id": -1}],
                },
                "required_pull_request_reviews": {"required_approving_review_count": 1, "dismiss_stale_reviews": False},
                "enforce_admins": {"enabled": True},
            },
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": True},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "files": {},
        }
        snap["repos"]["acme/generic-404"] = {
            "meta": _make_repo_meta("generic-404"),
            "branch_rules": [{
                "type": "required_status_checks",
                "parameters": {"required_status_checks": [
                    {"context": "check-c", "integration_id": 44},
                    {"context": "gh" + "p_" + "X" * 32, "integration_id": 45},
                ]},
            }],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Not Found"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "files": {},
        }

        repos = ["acme/multi-rules", "acme/generic-404"]
        without_ids = deepcopy(snap)
        for slug in repos:
            fixture = without_ids["repos"][slug]
            for rule in fixture["branch_rules"]:
                for check in rule["parameters"].get("required_status_checks", []):
                    check.pop("integration_id", None)
            for check in fixture["branch_protection"].get("required_status_checks", {}).get("checks", []):
                check.pop("app_id", None)
        legacy = inv.collect_inventory(inv.SnapshotClient(without_ids), owner="acme", repos=repos)
        res = inv.collect_inventory(inv.SnapshotClient(snap), owner="acme", repos=repos)
        self.assertNotIn("required_check_app_observations", legacy)
        self.assertEqual(res["repositories"], legacy["repositories"])
        self.assertEqual(res["required_check_app_observations"], [
            {"repo": "acme/generic-404", "base_ref": "main", "context": "check-c", "app_id": 44, "source": "ruleset"},
            {"repo": "acme/multi-rules", "base_ref": "main", "context": "check-a", "app_id": 41, "source": "ruleset"},
            {"repo": "acme/multi-rules", "base_ref": "main", "context": "check-a", "app_id": 42, "source": "ruleset"},
            {"repo": "acme/multi-rules", "base_ref": "main", "context": "classic-ci", "app_id": 43,
             "source": "classic_protection"},
        ])
        by_repo = {r["repo"]: r for r in res["repositories"]}

        multi = by_repo["acme/multi-rules"]
        eff = multi["branch_rules"]["effective_rules"]
        self.assertEqual(eff["required_approving_review_count"], 2)
        self.assertTrue(eff["dismiss_stale_reviews_on_push"])
        self.assertTrue(eff["required_review_thread_resolution"])
        self.assertEqual(eff["allowed_merge_methods"], ["squash"])
        self.assertTrue(multi["required_checks"]["strict_policy"])
        self.assertFalse(multi["required_checks"]["do_not_enforce_on_create"])
        self.assertEqual(multi["required_checks"]["contexts"], ["check-a", "check-b", "classic-ci"])
        self.assertTrue(multi["copilot"]["ruleset_rule"]["review_on_push"])
        md = inv.format_markdown(res)
        self.assertIn("Org rule, Repo rule, classic", md)
        self.assertNotIn("Disabled rule", md)

        g404 = by_repo["acme/generic-404"]
        self.assertEqual(g404["branch_rules"]["classic_protection"]["status"], "unknown")
        self.assertEqual(g404["branch_rules"]["effective_rules"], "unknown")
        self.assertEqual(g404["branch_rules"]["status"], "unknown")
        self.assertEqual(g404["required_checks"]["status"], "unknown")

    def test_multi_caller_ranking_prefers_active_over_unknown_or_disabled(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/multi-caller"] = {
            "meta": _make_repo_meta("multi-caller"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "actions_workflows": [
                {"path": ".github/workflows/a-first.yml", "state": "active"},
                {"path": ".github/workflows/z-second.yml", "state": "active"},
            ],
            "files": {
                ".github/workflows/a-first.yml": (
                    "name: First\n"
                    "on: pull_request_target\n"
                    "jobs:\n"
                    "  intake:\n"
                    f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      enable-review-gate: false\n"
                    "      enable-provenance-gate: ${{ vars.DYNAMIC }}\n"
                ),
                ".github/workflows/z-second.yml": (
                    "name: Second\n"
                    "on: pull_request_target\n"
                    "jobs:\n"
                    "  intake:\n"
                    f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      enable-review-gate: true\n"
                    "      enable-provenance-gate: true\n"
                    "      provenance-enforcement: advisory\n"
                ),
            },
        }
        client = inv.SnapshotClient(snap)
        res = inv.collect_inventory(client, owner="acme", repos=["acme/multi-caller"])
        rec = res["repositories"][0]
        self.assertEqual(rec["provenance"]["caller_file"], ".github/workflows/z-second.yml")
        self.assertIs(rec["provenance"]["enabled"], True)
        self.assertEqual(rec["provenance"]["effective_mode"], "advisory")
        self.assertEqual(rec["reviewers"]["review_gate"]["caller_file"], ".github/workflows/z-second.yml")
        self.assertIs(rec["reviewers"]["review_gate"]["emitted"], True)
        self.assertEqual(rec["reviewers"]["review_gate"]["effective_mode"], "advisory")

    def test_required_without_emitter_detected(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/unprotected-ext"]["branch_rules"] = [
            {
                "type": "required_status_checks",
                "parameters": {
                    "required_status_checks": [
                        {"context": "mv2sa/review-gate"},
                        {"context": "mv2sa/pr-provenance"},
                    ]
                },
                "ruleset_id": 99,
            }
        ]
        snap["repos"]["acme/unprotected-ext"]["files"][".github/workflows/pr-intake.yml"] = (
            "name: PR intake\n"
            "on: pull_request_target\n"
            "jobs:\n"
            "  intake:\n"
            f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
            "    with:\n"
            "      enable-review-gate: false\n"
            "      enable-provenance-gate: false\n"
        )
        client = inv.SnapshotClient(snap)
        result = inv.collect_inventory(client, owner="acme", repos=["acme/unprotected-ext"])
        rec = result["repositories"][0]
        self.assertEqual(rec["reviewers"]["review_gate"]["effective_mode"], "required_without_emitter")
        self.assertEqual(rec["provenance"]["effective_mode"], "required_without_emitter")

    def test_central_vars_unknown_and_non_finite_benchmark_pct(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/.github"]["actions_variables"] = {"__error__": {"status": 403, "message": "Forbidden"}}
        res = inv.collect_inventory(inv.SnapshotClient(snap), owner="acme", repos=["acme/app-strict"])
        self.assertEqual(res["central_review"]["allow_repos"], "unknown")
        self.assertEqual(res["central_review"]["exclude_repos"], "unknown")
        self.assertEqual(res["central_review"]["routine_models"], "unknown")
        self.assertEqual(res["central_review"]["high_models"], "unknown")
        self.assertEqual(res["repositories"][0]["reviewers"]["central_review"]["policy_eligible"], "unknown")

        self.assertEqual(inv._parse_benchmark_pct("inf"), 0)
        self.assertEqual(inv._parse_benchmark_pct("nan"), 0)
        self.assertEqual(inv._parse_benchmark_pct("25.9"), 25)

    def test_central_discovery_uses_environment_secret_metadata(self):
        for environment_names, repo_names, expected in (
            (["CENTRAL_REVIEW_APP_PRIVATE_KEY"], [], True),
            ([], ["CENTRAL_REVIEW_APP_PRIVATE_KEY"], True),
            ([], [], False),
            ({"__error__": {"status": 403, "message": "Forbidden"}}, [], "unknown"),
        ):
            with self.subTest(environment_names=environment_names, repo_names=repo_names):
                snapshot = _sanitized_snapshot()
                central = snapshot["repos"]["acme/.github"]
                central["files"][".github/workflows/central-pr-review.yml"] += (
                    "  discover:\n"
                    "    environment: central-review\n"
                )
                central["actions_secret_names"] = repo_names
                central["environment_secret_names"] = {"central-review": environment_names}
                result = inv.collect_inventory(inv.SnapshotClient(snapshot), owner="acme", repos=["acme/app-strict"])
                self.assertEqual(result["central_review"]["has_private_key_secret"], expected)
                self.assertEqual(result["central_review"]["workflow_ready"], expected)
                self.assertEqual(result["repositories"][0]["reviewers"]["central_review"]["policy_eligible"], expected)

    def test_central_discovery_does_not_guess_a_dynamic_environment(self):
        snapshot = _sanitized_snapshot()
        central = snapshot["repos"]["acme/.github"]
        central["files"][".github/workflows/central-pr-review.yml"] += (
            "  discover:\n"
            "    environment: ${{ vars.REVIEW_ENVIRONMENT }}\n"
        )
        result = inv.collect_inventory(inv.SnapshotClient(snapshot), owner="acme", repos=["acme/app-strict"])
        self.assertEqual(result["central_review"]["workflow_ready"], "unknown")

    def test_error_extraction_prefers_stderr_over_partial_stdout_json(self):
        status, msg = inv._extract_http_status_and_message(
            '[{"name":"SECRET_VAR","value":"sensitive"}]',
            "gh: API rate limit exceeded (HTTP 403)\n",
        )
        self.assertEqual(status, 403)
        self.assertNotIn("sensitive", msg)
        self.assertIn("API rate limit exceeded", msg)

    def test_api_path_validator_blocks_flag_and_traversal_injection(self):
        self.assertEqual(inv._validate_api_path("repos/acme/app/rulesets?per_page=100"), "repos/acme/app/rulesets?per_page=100")
        for bad in ("--field=x", "-X", "repos/../admin", "repos/a b"):
            with self.assertRaises(ValueError):
                inv._validate_api_path(bad)

    def test_privacy_redaction_and_markdown_rendering(self):
        leaked = "Token ghp_abcdefghijklmnopqrstuvwxyz123456 failed at /home/alice/secret/file.txt"
        cleaned = inv.sanitize_detail(leaked)
        assert cleaned is not None
        self.assertNotIn("ghp_", cleaned)
        self.assertNotIn("/home/alice", cleaned)
        self.assertIn("<redacted-token>", cleaned)
        self.assertIn("<redacted-path>", cleaned)

        client = inv.SnapshotClient(_sanitized_snapshot())
        result = inv.collect_inventory(
            client,
            owner="acme",
            scope="participating",
            generated_at="2026-12-30T00:00:00Z",
        )
        md = inv.format_markdown(result)
        self.assertIn("# Repository Rules Inventory (`@acme`)", md)
        self.assertIn("`acme/.github`", md)
        self.assertIn("`acme/private-research`", md)
        self.assertIn("unknown (plan_restricted)", md)
        self.assertIn("## Unknown / inaccessible settings", md)
        self.assertIn("`participation.central_app_only_repos`: `requires_github_app_auth` (1)", md)

        j1 = json.dumps(result, indent=2, sort_keys=True)
        result2 = inv.collect_inventory(
            client,
            owner="acme",
            scope="participating",
            generated_at="2026-12-30T00:00:00Z",
        )
        j2 = json.dumps(result2, indent=2, sort_keys=True)
        self.assertEqual(j1, j2)

    def test_cli_stdin_snapshot_writes_json_and_markdown(self):
        snap_text = json.dumps(_sanitized_snapshot())
        stdout_json = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(snap_text)), mock.patch("sys.stdout", stdout_json):
            rc = inv.main(
                [
                    "--owner",
                    "acme",
                    "--scope",
                    "public-participating",
                    "--stdin-snapshot",
                ]
            )
        self.assertEqual(rc, 0)
        parsed = json.loads(stdout_json.getvalue())
        self.assertEqual(parsed["summary"]["public_count"], 4)

        stdout_md = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(snap_text)), mock.patch("sys.stdout", stdout_md):
            rc2 = inv.main(
                [
                    "--owner",
                    "acme",
                    "--scope",
                    "participating",
                    "--format",
                    "markdown",
                    "--stdin-snapshot",
                ]
            )
        self.assertEqual(rc2, 0)
        self.assertIn("| `acme/app-strict` |", stdout_md.getvalue())

    def test_cli_rejects_invalid_repo_slug(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                inv.main(["--repo", "bad/repo/extra"])
        self.assertNotEqual(ctx.exception.code, 0)

    def test_public_scope_suppresses_timeout_diagnostic_and_requires_positive_public_visibility(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/secret-timeout"] = {
            "meta": {
                "__error__": {
                    "reason": "api_error",
                    "detail": "Command ['gh', 'api', 'repos/acme/secret-timeout'] timed out after 30 seconds",
                }
            }
        }
        # Missing private bool with visibility=private, internal visibility, contradictory visibility, and missing fields.
        snap["repos"]["acme/priv-vis-only"] = {
            "meta": {"name": "priv-vis-only", "full_name": "acme/priv-vis-only", "default_branch": "main", "visibility": "private"},
            "files": {},
        }
        snap["repos"]["acme/internal-repo"] = {
            "meta": {"name": "internal-repo", "full_name": "acme/internal-repo", "default_branch": "main", "private": False, "visibility": "internal"},
            "files": {},
        }
        snap["repos"]["acme/missing-vis"] = {
            "meta": {"name": "missing-vis", "full_name": "acme/missing-vis", "default_branch": "main"},
            "files": {},
        }
        snap["repos"]["acme/.github"]["actions_variables"].append(
            {
                "name": "CENTRAL_REVIEW_REPOS",
                "value": "app-strict,priv-vis-only,internal-repo,missing-vis",
            }
        )

        # Discovery path must exclude all unconfirmed/non-public repos and redact them from central filters.
        disc = inv.collect_inventory(inv.SnapshotClient(snap), owner="acme", scope="public-participating")
        disc_json = json.dumps(disc)
        for hidden in ("secret-timeout", "priv-vis-only", "internal-repo", "missing-vis"):
            self.assertNotIn(hidden, disc_json)
        self.assertEqual(disc["central_review"]["allow_repos"], ["acme/app-strict"])

        # Explicit path must suppress repository-specific timeout diagnostic and filter unconfirmed visibility.
        exp = inv.collect_inventory(
            inv.SnapshotClient(snap),
            owner="acme",
            scope="public-participating",
            repos=["acme/app-strict", "acme/secret-timeout", "acme/priv-vis-only", "acme/internal-repo", "acme/missing-vis"],
        )
        exp_json = json.dumps(exp)
        for hidden in ("secret-timeout", "priv-vis-only", "internal-repo", "missing-vis"):
            self.assertNotIn(hidden, exp_json)
        self.assertEqual([r["repo"] for r in exp["repositories"]], ["acme/app-strict"])
        self.assertEqual(exp["summary"]["skipped"]["private_filtered"], 3)
        self.assertEqual(exp["discovery_unknowns"], [{"field": "repo.explicit_lookup", "reason": "api_error"}])

    def test_missing_snapshot_workflow_states_stay_unknown_and_disabled_watcher_excluded(self):
        snap = _sanitized_snapshot()
        # Omit actions_workflows -> activation must stay unknown (not promoted to active).
        snap["repos"]["acme/no-states"] = {
            "meta": _make_repo_meta("no-states"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_variables": [],
            "files": {
                ".github/workflows/pr-intake.yml": (
                    "name: PR intake\n"
                    "on: pull_request_target\n"
                    "jobs:\n"
                    "  intake:\n"
                    f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      enable-review-gate: true\n"
                )
            },
        }
        # Registered active watcher workflow whose only job has if: false must NOT contribute active watcher mode.
        snap["repos"]["acme/disabled-watcher"] = {
            "meta": _make_repo_meta("disabled-watcher"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_workflows": [
                {"path": ".github/workflows/copilot-review-watcher.yml", "state": "active"},
            ],
            "actions_variables": [],
            "files": {
                ".github/workflows/copilot-review-watcher.yml": (
                    "name: Copilot review watcher\n"
                    "on: pull_request_review\n"
                    "jobs:\n"
                    "  watch:\n"
                    "    if: false\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps: []\n"
                )
            },
        }

        res = inv.collect_inventory(
            inv.SnapshotClient(snap),
            owner="acme",
            repos=["acme/no-states", "acme/disabled-watcher"],
        )
        by_repo = {r["repo"]: r for r in res["repositories"]}

        ns = by_repo["acme/no-states"]
        self.assertEqual(ns["workflows"]["activation_states_status"], "unknown")
        self.assertEqual(ns["reviewers"]["review_gate"]["executable"], "unknown")
        self.assertEqual(ns["reviewers"]["review_gate"]["emitted"], "unknown")
        self.assertEqual(ns["reviewers"]["review_gate"]["effective_mode"], "unknown")

        dw = by_repo["acme/disabled-watcher"]
        self.assertEqual(dw["reviewers"]["per_repo_review"]["watcher_workflows"], ["copilot-review-watcher.yml"])
        self.assertEqual(dw["reviewers"]["per_repo_review"]["active_watcher_workflows"], [])
        self.assertEqual(dw["reviewers"]["per_repo_review"]["mode"], "disabled")

    def test_reusable_caller_interface_metadata_and_activation_preserved(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/iface-demo"] = {
            "meta": _make_repo_meta("iface-demo"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": True},
            "actions_workflow_permissions": {
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            "actions_workflows": [
                {"path": ".github/workflows/intake.yml", "state": "active"},
                {"path": ".github/workflows/review.yml", "state": "disabled_manually"},
            ],
            "actions_variables": [],
            "files": {
                ".github/workflows/intake.yml": (
                    "name: Intake\n"
                    "on:\n"
                    "  pull_request_target:\n"
                    "    types: [opened, synchronize, closed]\n"
                    "  workflow_dispatch:\n"
                    "permissions:\n"
                    "  contents: read\n"
                    "jobs:\n"
                    "  call-intake:\n"
                    f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      pr-number: ${{ github.event.pull_request.number }}\n"
                    "      provenance-only: true\n"
                    "      soft-size-limit: 4000\n"
                    "      allowed-media-prefixes: /home/user/local-leak\n"
                    "    secrets:\n"
                    "      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n"
                    "    permissions:\n"
                    "      contents: read\n"
                    "      statuses: write\n"
                    "  downstream:\n"
                    "    needs: call-intake\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: echo ${{ needs.call-intake.outputs.verdict }}\n"
                ),
                ".github/workflows/review.yml": (
                    "name: Review\n"
                    "on: [issue_comment]\n"
                    "permissions: read-all\n"
                    "jobs:\n"
                    "  review:\n"
                    f"    uses: acme/.github/.github/workflows/pr-review.yml@{OLD_SHA}\n"
                    "    secrets: inherit\n"
                ),
            },
        }
        res = inv.collect_inventory(inv.SnapshotClient(snap), owner="acme", repos=["acme/iface-demo"])
        rec = res["repositories"][0]
        by_job = {c["job"]: c for c in rec["workflows"]["reusable_callers"]}

        ci_intake = by_job["call-intake"]["caller_interface"]
        self.assertEqual(ci_intake["with"]["pr-number"]["kind"], "expression")
        self.assertEqual(ci_intake["with"]["provenance-only"], {"kind": "literal", "value": True})
        self.assertEqual(ci_intake["with"]["soft-size-limit"], {"kind": "literal", "value": 4000})
        self.assertEqual(ci_intake["with"]["allowed-media-prefixes"], {"kind": "redacted_literal"})
        self.assertNotIn("/home/user", str(ci_intake["with"]["allowed-media-prefixes"]))
        self.assertEqual(ci_intake["secrets"], {"mode": "explicit", "names": ["OPENAI_API_KEY"]})
        self.assertNotIn("secrets.OPENAI_API_KEY", json.dumps(ci_intake["secrets"]))
        self.assertEqual(
            ci_intake["permissions"],
            {"mode": "explicit", "scopes": {"contents": "read", "statuses": "write"}},
        )
        self.assertEqual(
            ci_intake["triggers"],
            {"pull_request_target": ["closed", "opened", "synchronize"], "workflow_dispatch": []},
        )
        self.assertEqual(ci_intake["referenced_outputs"], ["verdict"])
        self.assertIs(by_job["call-intake"]["executable"], True)

        ci_review = by_job["review"]["caller_interface"]
        self.assertEqual(ci_review["secrets"], {"mode": "inherit"})
        self.assertEqual(ci_review["permissions"], {"mode": "read-all"})
        self.assertEqual(ci_review["triggers"], {"issue_comment": []})
        self.assertIs(by_job["review"]["executable"], False)
        self.assertEqual(by_job["review"]["inactive_reason"], "workflow_disabled_manually")

    def test_cyclic_yaml_anchors_alias_dag_and_deep_nesting_are_bounded(self):
        snap = _sanitized_snapshot()
        # 1. Self-referencing YAML anchor + exponential alias fan-out ("billion laughs") must finish cleanly.
        alias_lines = ["    env:", "      a0: &a0 ['x', 'x']"]
        for i in range(1, 22):
            alias_lines.append(f"      a{i}: &a{i} [*a{i - 1}, *a{i - 1}]")
        cyclic_wf = (
            "name: Cyclic\n"
            "on: pull_request_target\n"
            "jobs:\n"
            "  intake:\n"
            f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
            "  other:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: echo ${{ needs.intake.outputs.out1 }}\n"
            "    with: &cycle\n"
            "      self: *cycle\n"
            + "\n".join(alias_lines)
            + "\n"
        )
        # 2. Deeply nested non-aliased list (> MAX_OUTPUT_WALK_DEPTH) triggers yaml_complexity_limit gracefully.
        deep_nested = "[" * 40 + "'${{ needs.intake.outputs.hidden }}'" + "]" * 40
        deep_wf = (
            "name: Deep\n"
            "on: pull_request_target\n"
            "jobs:\n"
            "  intake:\n"
            f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
            "  other:\n"
            "    runs-on: ubuntu-latest\n"
            f"    env: {{payload: {deep_nested}}}\n"
        )
        snap["repos"]["acme/yaml-stress"] = {
            "meta": _make_repo_meta("yaml-stress"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": True},
            "actions_workflow_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "actions_workflows": [
                {"path": ".github/workflows/cyclic.yml", "state": "active"},
                {"path": ".github/workflows/deep.yml", "state": "active"},
            ],
            "actions_variables": [],
            "files": {
                ".github/workflows/cyclic.yml": cyclic_wf,
                ".github/workflows/deep.yml": deep_wf,
            },
        }
        res = inv.collect_inventory(inv.SnapshotClient(snap), owner="acme", repos=["acme/yaml-stress"])
        rec = res["repositories"][0]
        by_file = {c["caller_file"]: c for c in rec["workflows"]["reusable_callers"]}
        self.assertEqual(by_file[".github/workflows/cyclic.yml"]["caller_interface"]["referenced_outputs"], ["out1"])
        self.assertNotIn("referenced_outputs", by_file[".github/workflows/deep.yml"]["caller_interface"])
        # Output traversal exhaustion must NOT mark workflow discovery incomplete or break legacy drift checks.
        self.assertEqual(rec["workflows"]["parse_errors"], [])
        self.assertIs(rec["workflows"]["complete"], True)
        self.assertTrue(any(u["reason"] == "yaml_complexity_limit" for u in rec["unknowns"]))

    def test_verbatim_whitespace_literals_prose_non_false_positive_and_workflow_call_output_reexports(self):
        snap = _sanitized_snapshot()
        snap["repos"]["acme/wrapper-app"] = {
            "meta": _make_repo_meta("wrapper-app"),
            "branch_rules": [],
            "rulesets": [],
            "branch_protection": {"__error__": {"status": 404, "message": "Branch not protected"}},
            "actions_permissions": {"enabled": True, "allowed_actions": "all", "sha_pinning_required": True},
            "actions_workflow_permissions": {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False},
            "actions_workflows": [{"path": ".github/workflows/wrapper.yml", "state": "active"}],
            "actions_variables": [],
            "files": {
                ".github/workflows/wrapper.yml": (
                    "name: Wrapper\n"
                    "on:\n"
                    "  workflow_call:\n"
                    "    outputs:\n"
                    "      exported:\n"
                    "        description: Re-exports jobs result safely\n"
                    "        value: ${{ jobs.intake.outputs.reexported }}\n"
                    "jobs:\n"
                    "  intake:\n"
                    f"    uses: acme/.github/.github/workflows/pr-intake.yml@{HEAD_SHA}\n"
                    "    with:\n"
                    "      spaced: 'a  b'\n"
                    "  plain:\n"
                    "    needs: intake\n"
                    "    if: needs.intake.result == 'success' && 'needs work' != ''\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: echo 'this step needs review'\n"
                )
            },
        }
        res = inv.collect_inventory(inv.SnapshotClient(snap), owner="acme", repos=["acme/wrapper-app"])
        ci = res["repositories"][0]["workflows"]["reusable_callers"][0]["caller_interface"]
        self.assertEqual(ci["with"]["spaced"], {"kind": "literal", "value": "a  b"})
        self.assertEqual(ci["referenced_outputs"], ["reexported"])


if __name__ == "__main__":
    unittest.main()
