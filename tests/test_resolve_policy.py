"""Focused offline regression tests for scripts/resolve-policy.py (item 1.2)."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "resolve-policy.py"
CATALOG_PATH = ROOT / "policy" / "catalog.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("resolve_policy", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


rp = _load_module()
DR = rp.DR


def _base_defaults() -> dict:
    return {
        "checks": {
            "required_contexts": ["mv2sa/review-gate"],
            "strict_policy": False,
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
            "required_workflows": ["pr-intake.yml"],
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
            "review_gate": {"effective_mode": "required"},
            "provenance": {"effective_mode": "advisory", "scope": "maintainers"},
            "per_repo_review": {"mode": "disabled"},
            "central_review": {"policy_eligible": True},
        },
    }


def _catalog() -> dict:
    infrastructure = _base_defaults()
    applications = _base_defaults()
    extensions = _base_defaults()
    extensions["pins"]["required_workflows"] = ["pr-intake.yml"]
    research = _base_defaults()
    research["checks"]["required_contexts"] = []
    research["protection"]["required_review_thread_resolution"] = False
    research["reviewers"]["copilot"] = {"enabled": False}
    research["reviewers"]["review_gate"] = {"effective_mode": "advisory"}
    research["reviewers"]["central_review"] = {"policy_eligible": False}
    profile = _base_defaults()
    profile["checks"]["required_contexts"] = []
    profile["protection"] = {
        "protected": True,
        "deletion_blocked": True,
        "non_fast_forward_blocked": True,
        "pull_request_required": False,
    }
    profile["reviewers"]["copilot"] = {"enabled": False}
    profile["reviewers"]["review_gate"] = {"effective_mode": "disabled"}
    return {
        "schema_version": 1,
        "policy_id": "fixture-intended-policy",
        "categories": {
            "infrastructure": {
                "description": "Shared account defaults and tooling.",
                "enrollment": "active",
                "defaults": infrastructure,
            },
            "applications": {
                "description": "Production applications.",
                "enrollment": "active",
                "defaults": applications,
            },
            "extensions": {
                "description": "Companion and extension integrations.",
                "enrollment": "active",
                "defaults": extensions,
            },
            "research": {
                "description": "Exploratory research repositories.",
                "enrollment": "active",
                "defaults": research,
            },
            "profile": {
                "description": "Account profile repository.",
                "enrollment": "active",
                "defaults": profile,
            },
            "retired": {
                "description": "Retired repositories are represented but never enrolled.",
                "enrollment": "excluded",
            },
        },
        "repositories": {
            "acme/infra-default": {"category": "infrastructure"},
            "acme/infra-exception": {
                "category": "infrastructure",
                "exceptions": {
                    "checks": {"required_contexts": ["ci"]},
                    "pins": {
                        "required_workflows": ["pr-review.yml", "pr-intake.yml"],
                        "allow_local": True,
                    },
                    "reviewers": {
                        "copilot": {
                            "enabled": False,
                            "review_on_push": None,
                            "review_draft_pull_requests": None,
                        },
                        "review_gate": {"effective_mode": "disabled"},
                    },
                },
            },
            "acme/app": {"category": "applications"},
            "acme/ext": {
                "category": "extensions",
                "exceptions": {
                    "reviewers": {"per_repo_review": {"mode": "manual_caller"}}
                },
            },
            "acme/research": {"category": "research"},
            "acme/profile": {"category": "profile"},
        },
        "retired_repositories": {
            "acme/retired-old": {
                "category": "retired",
                "reason": "archived",
                "replaced_by": "acme/app",
            }
        },
    }


class ResolvePolicyTests(unittest.TestCase):
    def test_materializes_explicit_repositories_with_category_defaults_and_exceptions(self):
        catalog = _catalog()
        original = copy.deepcopy(catalog)
        policy = rp.materialize_catalog(catalog)
        self.assertEqual(catalog, original)

        self.assertEqual(set(policy), {"schema_version", "policy_id", "repositories"})
        self.assertEqual(policy["schema_version"], 1)
        self.assertEqual(policy["policy_id"], "fixture-intended-policy")
        self.assertEqual(
            sorted(policy["repositories"]),
            [
                "acme/app",
                "acme/ext",
                "acme/infra-default",
                "acme/infra-exception",
                "acme/profile",
                "acme/research",
            ],
        )
        self.assertNotIn("acme/retired-old", policy["repositories"])
        self.assertNotIn("acme/unlisted", policy["repositories"])

        infra = policy["repositories"]["acme/infra-default"]
        self.assertEqual(infra["checks"]["required_contexts"], ["mv2sa/review-gate"])
        self.assertEqual(infra["pins"]["required_workflows"], ["pr-intake.yml"])
        self.assertTrue(infra["protection"]["protected"])
        self.assertEqual(infra["reviewers"]["copilot"]["enabled"], True)

        exception = policy["repositories"]["acme/infra-exception"]
        self.assertEqual(exception["checks"]["required_contexts"], ["ci"])
        self.assertEqual(
            exception["pins"]["required_workflows"], ["pr-intake.yml", "pr-review.yml"]
        )
        self.assertTrue(exception["pins"]["allow_local"])
        self.assertTrue(exception["pins"]["require_step_action_pins"])
        self.assertEqual(exception["reviewers"]["copilot"], {"enabled": False})
        self.assertEqual(exception["reviewers"]["review_gate"]["effective_mode"], "disabled")
        self.assertEqual(exception["reviewers"]["provenance"]["effective_mode"], "advisory")
        self.assertTrue(exception["reviewers"]["central_review"]["policy_eligible"])

        app = policy["repositories"]["acme/app"]
        self.assertEqual(app["checks"]["required_contexts"], ["mv2sa/review-gate"])
        self.assertEqual(app["pins"]["required_workflows"], ["pr-intake.yml"])
        self.assertEqual(app["reviewers"]["review_gate"]["effective_mode"], "required")

        extension = policy["repositories"]["acme/ext"]
        self.assertEqual(extension["reviewers"]["per_repo_review"]["mode"], "manual_caller")
        self.assertEqual(extension["reviewers"]["copilot"]["enabled"], True)

        research = policy["repositories"]["acme/research"]
        self.assertEqual(research["checks"]["required_contexts"], [])
        self.assertFalse(research["protection"]["required_review_thread_resolution"])
        self.assertFalse(research["reviewers"]["copilot"]["enabled"])
        self.assertEqual(research["reviewers"]["review_gate"]["effective_mode"], "advisory")
        self.assertFalse(research["reviewers"]["central_review"]["policy_eligible"])

        profile = policy["repositories"]["acme/profile"]
        self.assertEqual(profile["checks"]["required_contexts"], [])
        self.assertEqual(
            profile["protection"],
            {
                "protected": True,
                "deletion_blocked": True,
                "non_fast_forward_blocked": True,
                "pull_request_required": False,
            },
        )
        self.assertFalse(profile["reviewers"]["copilot"]["enabled"])
        self.assertEqual(profile["reviewers"]["review_gate"]["effective_mode"], "disabled")

        self.assertEqual(policy, rp.materialize_catalog(catalog))
        self.assertEqual(DR.validate_policy(policy), policy)
        self.assertTrue(DR.policy_digest(policy).startswith("sha256:"))

    def test_categories_alone_never_enroll_repositories(self):
        catalog = _catalog()
        catalog["repositories"] = {}
        catalog["retired_repositories"] = {}
        policy = rp.materialize_catalog(catalog)
        self.assertEqual(policy["repositories"], {})
        self.assertEqual(policy["policy_id"], "fixture-intended-policy")

        catalog = _catalog()
        catalog["repositories"] = {}
        policy_with_retired_only = rp.materialize_catalog(catalog)
        self.assertEqual(policy_with_retired_only["repositories"], {})
        self.assertNotIn("acme/retired-old", policy_with_retired_only["repositories"])

    def test_retired_repositories_are_represented_separately_from_active_enrollment(self):
        catalog = _catalog()
        catalog["repositories"]["acme/retired-old"] = {"category": "applications"}
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["retired_repositories"]["acme/retired-old"]["exceptions"] = {}
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["retired_repositories"]["acme/retired-old"]["category"] = "applications"
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        del catalog["retired_repositories"]["acme/retired-old"]["reason"]
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["retired_repositories"]["acme/retired-old"]["replaced_by"] = "acme/app/extra"
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["retired_repositories"]["ACME/Infra-Default"] = {
            "category": "retired",
            "reason": "archived",
        }
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["retired_repositories"]["acme/retired-copy"] = {
            "category": "retired",
            "reason": "archived",
        }
        catalog["retired_repositories"]["ACME/Retired-Copy"] = {
            "category": "retired",
            "reason": "archived",
        }
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

    def test_categories_schema_requires_canonical_six_and_explicit_enrollment_modes(self):
        catalog = _catalog()
        del catalog["categories"]["research"]
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["categories"]["security"] = copy.deepcopy(catalog["categories"]["applications"])
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["categories"]["applications"]["enrollment"] = "excluded"
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["categories"]["applications"]["enrollment"] = "active"
        del catalog["categories"]["applications"]["defaults"]
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["categories"]["retired"]["enrollment"] = "active"
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["categories"]["retired"]["defaults"] = _base_defaults()
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

        catalog = _catalog()
        catalog["repositories"]["acme/inactive"] = {"category": "retired"}
        with self.assertRaises(rp.CatalogError):
            rp.materialize_catalog(catalog)

    def test_catalog_and_policy_validation_reject_unknown_keys_and_invalid_values(self):
        cases = []
        catalog = _catalog()
        catalog["unexpected"] = True
        cases.append(("unknown top-level key", catalog))

        catalog = _catalog()
        catalog["schema_version"] = 2
        cases.append(("wrong schema version", catalog))

        catalog = _catalog()
        catalog["schema_version"] = True
        cases.append(("boolean schema version", catalog))

        catalog = _catalog()
        catalog["policy_id"] = "bad policy id"
        cases.append(("invalid policy id", catalog))

        catalog = _catalog()
        catalog["categories"]["applications"]["description"] = ""
        cases.append(("empty category description", catalog))

        catalog = _catalog()
        catalog["categories"]["applications"]["defaults"]["protection"]["protected"] = "yes"
        cases.append(("invalid category default", catalog))

        catalog = _catalog()
        catalog["categories"]["applications"]["defaults"]["checks"]["bogus"] = True
        cases.append(("unknown default policy field", catalog))

        catalog = _catalog()
        catalog["categories"]["applications"]["extra"] = True
        cases.append(("unknown category key", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/app"]["exceptions"] = []
        cases.append(("non-object exceptions", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/app"]["exceptions"] = {
            "reviewers": {"copilot": {"enabled": "false"}}
        }
        cases.append(("invalid exception value", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/app"]["exceptions"] = {"bogus": {"x": True}}
        cases.append(("unknown exception area", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/app"]["exceptions"] = {"bogus": None}
        cases.append(("removing a field that is not inherited", catalog))

        catalog = _catalog()
        catalog["categories"]["infrastructure"]["defaults"]["checks"]["required_contexts"] = [
            "Validate"
        ]
        cases.append(("required gate without required context", catalog))

        catalog = _catalog()
        catalog["categories"]["applications"]["defaults"]["reviewers"]["review_gate"] = {
            "effective_mode": "advisory"
        }
        cases.append(("non-required gate with required context", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/app"]["exceptions"] = {
            "reviewers": {"review_gate": {"effective_mode": "disabled"}}
        }
        cases.append(("exception creates incompatible gate pair", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/app"]["reason"] = "archived"
        cases.append(("retired-only field on active entry", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/app"] = {"category": "applications", "extra": True}
        cases.append(("unknown repository entry key", catalog))

        catalog = _catalog()
        catalog["repositories"]["acme/bad slug"] = {"category": "applications"}
        cases.append(("invalid repository slug", catalog))

        catalog = _catalog()
        catalog["repositories"]["ACME/APP"] = {"category": "applications"}
        cases.append(("duplicate repository slug case-insensitively", catalog))

        catalog = _catalog()
        catalog["retired_repositories"]["acme/retired-old"]["extra"] = True
        cases.append(("unknown retired entry key", catalog))

        for label, value in cases:
            with self.subTest(label=label):
                with self.assertRaises(rp.CatalogError):
                    rp.materialize_catalog(value)

    def test_validation_diagnostics_do_not_echo_repository_identifiers(self):
        for exceptions in (
            {"checks": {"unsupported": True}},
            {"acme/secret-repo": None},
            {"reviewers": {"acme/secret-repo": None}},
        ):
            with self.subTest(exceptions=exceptions):
                catalog = _catalog()
                catalog["repositories"]["acme/secret-repo"] = {
                    "category": "applications",
                    "exceptions": copy.deepcopy(exceptions),
                }
                with self.assertRaises(rp.CatalogError) as ctx:
                    rp.materialize_catalog(catalog)
                message = str(ctx.exception)
                self.assertNotIn("secret-repo", message)
                self.assertNotIn("acme/", message)

    def test_committed_catalog_materializes_public_enrollments_and_retired_entries(self):
        raw_text = CATALOG_PATH.read_text(encoding="utf-8")
        catalog = DR._decode_json_no_duplicates(raw_text, label="catalog")
        policy = rp.materialize_catalog(catalog)
        self.assertEqual(policy["policy_id"], "mv2sa-intended-policy")
        self.assertEqual(
            sorted(policy["repositories"]),
            [
                "mv2sa/.github",
                "mv2sa/agent-toolkit",
                "mv2sa/agent-toolkit-companion",
                "mv2sa/gaia-terrarium-tracker",
                "mv2sa/mv2sa",
                "mv2sa/omos-queues",
                "mv2sa/openchamber-agent-task-timeline",
                "mv2sa/openchamber-codex-reset-forecast",
            ],
        )
        self.assertEqual(
            sorted(catalog["categories"]),
            sorted(rp.CATEGORY_NAMES),
        )
        self.assertGreaterEqual(len(catalog["retired_repositories"]), 1)
        for slug, entry in catalog["retired_repositories"].items():
            self.assertEqual(entry["category"], "retired")
            self.assertTrue(entry["reason"])
            self.assertNotIn(slug.lower(), policy["repositories"])
        for slug, entry in catalog["repositories"].items():
            self.assertIn(entry["category"], rp.ACTIVE_CATEGORIES)
            self.assertIn(slug.lower(), policy["repositories"])

        self.assertEqual(catalog["repositories"]["mv2sa/.github"]["category"], "infrastructure")
        self.assertEqual(
            catalog["repositories"]["mv2sa/gaia-terrarium-tracker"]["category"], "applications"
        )
        self.assertEqual(catalog["repositories"]["mv2sa/mv2sa"]["category"], "profile")
        extensions = [
            slug
            for slug, entry in catalog["repositories"].items()
            if entry["category"] == "extensions"
        ]
        self.assertEqual(len(extensions), 4)
        github = policy["repositories"]["mv2sa/.github"]
        self.assertTrue(github["pins"]["allow_local"])
        self.assertEqual(github["reviewers"]["review_gate"]["effective_mode"], "disabled")
        self.assertEqual(github["reviewers"]["per_repo_review"]["mode"], "rotation_caller")
        gaia = policy["repositories"]["mv2sa/gaia-terrarium-tracker"]
        self.assertEqual(
            gaia["checks"]["required_contexts"],
            ["Public PR feedback (advisory)", "mv2sa/review-gate"],
        )
        self.assertEqual(gaia["reviewers"]["per_repo_review"]["mode"], "manual_caller")
        profile = policy["repositories"]["mv2sa/mv2sa"]
        self.assertFalse(profile["protection"]["pull_request_required"])
        self.assertEqual(profile["reviewers"]["review_gate"]["effective_mode"], "disabled")
        for slug in (
            "mv2sa/omos-queues",
            "mv2sa/openchamber-agent-task-timeline",
            "mv2sa/openchamber-codex-reset-forecast",
        ):
            self.assertEqual(policy["repositories"][slug]["checks"]["required_contexts"], ["Check"])
            self.assertEqual(
                policy["repositories"][slug]["reviewers"]["review_gate"]["effective_mode"],
                "disabled",
            )
        self.assertEqual(
            policy["repositories"]["mv2sa/agent-toolkit-companion"]["checks"]["required_contexts"],
            [],
        )

        inherited = copy.deepcopy(catalog)
        inherited["repositories"] = {"acme/infra-inherited": {"category": "infrastructure"}}
        inherited["retired_repositories"] = {}
        inherited_policy = rp.materialize_catalog(inherited)
        infra_inherited = inherited_policy["repositories"]["acme/infra-inherited"]
        self.assertEqual(infra_inherited["checks"]["required_contexts"], ["mv2sa/review-gate"])
        self.assertEqual(infra_inherited["reviewers"]["review_gate"]["effective_mode"], "required")

    def test_copilot_disabled_exception_produces_no_copilot_drift(self):
        policy = rp.materialize_catalog(_catalog())
        self.assertEqual(
            policy["repositories"]["acme/infra-exception"]["reviewers"]["copilot"],
            {"enabled": False},
        )
        inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {
                    "repo": "acme/infra-exception",
                    "visibility": "public",
                    "copilot": {
                        "ruleset_rule": {
                            "status": "known",
                            "enabled": False,
                            "review_on_push": None,
                            "review_draft_pull_requests": None,
                        }
                    },
                }
            ],
        }
        report = DR.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        entry = next(
            item for item in report["repositories"] if item["repo"] == "acme/infra-exception"
        )
        copilot_drifts = [
            item for item in entry["drift"] if item["field"].startswith("reviewers.copilot.")
        ]
        self.assertEqual(copilot_drifts, [])

    def test_materialized_policy_integrates_with_report_drift_and_retired_stays_unmanaged(self):
        policy = rp.materialize_catalog(_catalog())
        inventory = {
            "schema_version": 1,
            "scope": "participating",
            "repositories": [
                {"repo": "acme/app", "visibility": "public"},
                {"repo": "acme/retired-old", "visibility": "public"},
                {"repo": "acme/unlisted", "visibility": "public"},
            ],
        }
        report = DR.evaluate_drift(inventory, policy, evaluated_at="2026-12-30T00:00:00Z")
        self.assertEqual(report["policy_id"], "fixture-intended-policy")
        self.assertTrue(report["policy_digest"].startswith("sha256:"))
        evaluated = {item["repo"] for item in report["repositories"]}
        self.assertNotIn("acme/retired-old", evaluated)
        self.assertNotIn("acme/unlisted", evaluated)
        self.assertIn("acme/retired-old", report["unmanaged_repositories"])
        self.assertIn("acme/unlisted", report["unmanaged_repositories"])
        self.assertIn("acme/app", evaluated)

    def test_cli_outputs_materialized_policy_and_handles_errors(self):
        catalog = _catalog()
        with tempfile.TemporaryDirectory(dir=tempfile.gettempdir()) as tmp:
            path = Path(tmp) / "catalog.json"
            path.write_text(json.dumps(catalog), encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = rp.main(["--catalog", str(path)])
            self.assertEqual(code, 0)
            self.assertEqual(stderr.getvalue(), "")
            self.assertEqual(json.loads(stdout.getvalue()), rp.materialize_catalog(catalog))

            bad = _catalog()
            bad["repositories"]["acme/secret-repo"] = {
                "category": "applications",
                "exceptions": {"checks": {"unsupported": True}},
            }
            bad_path = Path(tmp) / "bad.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = rp.main(["--catalog", str(bad_path)])
            self.assertEqual(code, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("ERROR:", stderr.getvalue())
            self.assertNotIn("secret-repo", stderr.getvalue())

            for index, exceptions in enumerate(
                (
                    {"acme/secret-repo": None},
                    {"reviewers": {"acme/secret-repo": None}},
                )
            ):
                removal_bad = _catalog()
                removal_bad["repositories"]["acme/app"]["exceptions"] = exceptions
                removal_path = Path(tmp) / f"removal-bad-{index}.json"
                removal_path.write_text(json.dumps(removal_bad), encoding="utf-8")
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = rp.main(["--catalog", str(removal_path)])
                self.assertEqual(code, 1)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("ERROR:", stderr.getvalue())
                self.assertNotIn("secret-repo", stderr.getvalue())

            duplicate_path = Path(tmp) / "duplicate.json"
            duplicate_path.write_text(
                '{"schema_version": 1, "schema_version": 1}', encoding="utf-8"
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = rp.main(["--catalog", str(duplicate_path)])
            self.assertEqual(code, 1)
            self.assertIn("duplicate", stderr.getvalue())

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = rp.main(["--catalog", str(Path(tmp) / "missing.json")])
            self.assertEqual(code, 1)
            self.assertIn("ERROR:", stderr.getvalue())

        if os.path.isfile("/etc/hosts"):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = rp.main(["--catalog", "/etc/hosts"])
            self.assertEqual(code, 1)
            self.assertIn("ERROR:", stderr.getvalue())

        stderr = io.StringIO()
        with mock.patch.object(
            DR,
            "_read_input_text",
            side_effect=OSError("Permission denied: '/tmp/acme/secret-repo/catalog.json'"),
        ):
            with contextlib.redirect_stderr(stderr):
                code = rp.main(["--catalog", "/tmp/acme/secret-repo/catalog.json"])
        self.assertEqual(code, 1)
        self.assertEqual(stderr.getvalue(), "ERROR: unable to read catalog file\n")
        self.assertNotIn("secret-repo", stderr.getvalue())
        self.assertNotIn("/tmp", stderr.getvalue())

    def test_resolver_has_no_network_or_repository_mutation_capability(self):
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        for token in (
            "subprocess",
            "urllib",
            "http.client",
            "requests",
            "socket",
            "os.system",
            "gh api",
            "PATCH",
            "DELETE",
        ):
            self.assertNotIn(token, source)


if __name__ == "__main__":
    unittest.main()
