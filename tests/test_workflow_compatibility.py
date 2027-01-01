"""Focused offline regression tests for scripts/workflow-compatibility.py (item 5.4)."""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "workflow-compatibility.py"
COMMITTED_COMPAT_PATH = ROOT / "policy" / "workflow-compatibility.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("workflow_compatibility", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


wc = _load_module()
DR = wc.DR

SHA_1, SHA_2, SHA_3, SHA_4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
SHA_MISSING, SHA_DIVERGED = "9" * 40, "d" * 40

WF_V1 = (
    "name: Reusable intake\non:\n  workflow_call:\n    inputs:\n"
    "      pr-number: {required: true, type: number}\n"
    "      provenance-only: {required: false, type: boolean, default: false}\n"
    "      soft-size-limit: {required: false, type: number, default: 4000}\n"
    "      legacy-flag: {required: false, type: string, default: 'off'}\n"
    "    secrets:\n      API_KEY: {required: false}\n"
    "    outputs:\n      verdict: {value: '${{ jobs.run.outputs.verdict }}'}\n"
    "permissions: {contents: read, issues: write}\n"
    "jobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
)

WF_V2_OPTIONAL = WF_V1.replace(
    "      legacy-flag: {required: false, type: string, default: 'off'}\n",
    "      legacy-flag: {required: false, type: string, default: 'off'}\n"
    "      extra-opt: {required: false, type: boolean, default: false}\n",
).replace("steps: []", "steps: [{run: echo v2}]")

WF_V3_DEFAULT_CHANGED = WF_V1.replace("default: 4000", "default: 2000")

WF_V4_BREAKING = (
    "name: Reusable intake\non:\n  workflow_call:\n    inputs:\n"
    "      pr-number: {required: true, type: number}\n"
    "      provenance-only: {required: false, type: boolean, default: false}\n"
    "      soft-size-limit: {required: false, type: string, default: '4000'}\n"
    "      new-required-token: {required: true, type: string}\n"
    "    secrets:\n      API_KEY: {required: true}\n"
    "    outputs: {}\n"
    "permissions: {contents: read, issues: write, statuses: write}\n"
    "jobs:\n  run:\n    runs-on: ubuntu-latest\n    environment: prod-review\n    steps: [{run: echo v4}]\n"
)


def _caller(
    *,
    caller_file: str = ".github/workflows/pr-intake.yml",
    job: str = "intake",
    target_workflow: str = "pr-intake.yml",
    ref_kind: str = "sha",
    ref: str | None = SHA_1,
    pin_status: str = "stale",
    job_disabled: bool = False,
    executable: object = True,
    inactive_reason: str | None = None,
    with_map: dict | None = None,
    secrets: dict | None = None,
    permissions: dict | None = None,
    triggers: dict | None = None,
    referenced_outputs: list[str] | None = None,
    include_interface: bool = True,
) -> dict:
    uses = (
        f"./.github/workflows/{target_workflow}"
        if ref_kind == "local"
        else f"acme/.github/.github/workflows/{target_workflow}@{ref}"
    )
    entry: dict = {
        "caller_file": caller_file, "job": job, "target_workflow": target_workflow, "uses": uses,
        "ref_kind": ref_kind, "ref": ref, "pin_status": pin_status,
        "job_disabled": job_disabled, "executable": executable, "inactive_reason": inactive_reason,
    }
    if include_interface:
        entry["caller_interface"] = {
            "with": with_map if with_map is not None else {"pr-number": {"kind": "literal", "value": 42}},
            "secrets": secrets if secrets is not None else {"mode": "none", "names": []},
            "permissions": permissions if permissions is not None else {"mode": "explicit", "scopes": {"contents": "read", "issues": "write"}},
            "triggers": triggers if triggers is not None else {"pull_request_target": ["closed", "opened", "reopened", "synchronize"]},
            "referenced_outputs": list(referenced_outputs or []),
        }
    return entry


def _inventory(repos: list[dict], *, head_sha: str = SHA_2, scope: str = "public-participating") -> dict:
    return {
        "schema_version": 1, "generated_at": "2027-01-01T00:00:00Z", "owner": "acme", "scope": scope,
        "central_review": {"source_repo": "acme/.github", "head_sha": head_sha, "unknowns": []},
        "repositories": repos, "discovery_unknowns": [],
    }


def _repo_record(
    repo: str, callers: list[dict], *, complete: bool = True, default_wf_perms: str = "read",
    visibility: str = "public", is_archived: bool = False,
) -> dict:
    return {
        "repo": repo, "visibility": visibility, "is_archived": is_archived, "is_fork": False,
        "workflows": {
            "complete": complete, "files_status": "known", "parse_errors": [] if complete else ["broken.yml"],
            "reusable_callers": callers, "step_actions_unpinned": 0,
            "actions_permissions": {"enabled": True, "sha_pinning_required": True, "default_workflow_permissions": default_wf_perms},
        },
        "unknowns": [],
    }


def _policy(repo_pins: dict[str, dict]) -> dict:
    return {"schema_version": 1, "policy_id": "fixture-policy", "repositories": {s: {"pins": c} for s, c in repo_pins.items()}}


def _compat_catalog(workflows: dict[str, dict]) -> dict:
    return {"schema_version": 1, "catalog_id": "fixture-compat", "owner": "acme", "source_repo": "acme/.github", "workflows": workflows}


def _wf_spec(
    *, path: str = ".github/workflows/pr-intake.yml", dependencies: list[str] | None = None,
    assessed_through: str | None = None, supported_revisions: list[dict] | None = None, changes: list[dict] | None = None,
) -> dict:
    spec: dict = {"path": path, "dependencies": list(dependencies or []), "supported_revisions": list(supported_revisions or []), "changes": list(changes or [])}
    if assessed_through is not None:
        spec["assessed_through"] = assessed_through
    return spec


def _change(
    cid: str, sha: str, summary: str, impact: str, necessity: str, older_compat: str,
    categories: list[str], evidence: list[str], **extra,
) -> dict:
    return {
        "id": cid, "commit_sha": sha, "summary": summary, "impact": impact,
        "migration_necessity": necessity, "compatibility_of_older_revisions": older_compat,
        "categories": categories, "evidence": evidence, **extra,
    }


def _rev_source(commits: dict[str, dict]) -> wc.SnapshotRevisionSource:
    return wc.SnapshotRevisionSource({"schema_version": 1, "commits": commits})


class WorkflowCompatibilityTests(unittest.TestCase):
    def test_committed_catalog_validates_against_live_git_repo(self):
        raw = DR._decode_json_no_duplicates(COMMITTED_COMPAT_PATH.read_text(encoding="utf-8"), label="compatibility catalog")
        validated = wc.validate_compatibility_catalog(raw)
        self.assertEqual(sorted(validated["workflows"]), ["issue-triage.yml", "pr-intake.yml", "pr-review.yml"])

        git_src = wc.GitRevisionSource(ROOT)
        head = git_src.resolve_rev("HEAD")
        self.assertIsNotNone(head)
        assert head is not None
        for wf_name, spec in validated["workflows"].items():
            self.assertIsNotNone(git_src.get_blob_sha(head, spec["path"]), f"{wf_name} missing at HEAD")
            for dep in spec["dependencies"]:
                self.assertIsNotNone(git_src.get_blob_sha(head, dep), f"{dep} missing at HEAD")

        # Validate historical commit references whenever running in a full-history clone (CI checkout is shallow by default).
        if not git_src.is_shallow():
            self.assertEqual(wc.validate_catalog_against_revisions(validated, git_src), [])
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = wc.main(["--validate-only", "--compatibility", str(COMMITTED_COMPAT_PATH)])
            self.assertEqual(rc, 0)
            parsed = json.loads(stdout.getvalue())
            self.assertTrue(parsed["valid"])
            self.assertEqual(parsed["catalog_id"], "mv2sa-workflow-compatibility")

        # Always exercise --validate-only deterministically offline against a complete snapshot regardless of clone depth.
        with tempfile.TemporaryDirectory() as tmp:
            cat_file = Path(tmp) / "cat.json"
            rev_file = Path(tmp) / "rev.json"
            cat_file.write_text(json.dumps(_compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_1)})), encoding="utf-8")
            rev_file.write_text(json.dumps({"schema_version": 1, "refs": {"HEAD": SHA_1}, "commits": {SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}}}}), encoding="utf-8")
            stdout_off = io.StringIO()
            with contextlib.redirect_stdout(stdout_off):
                rc_off = wc.main(["--validate-only", "--compatibility", str(cat_file), "--revision-snapshot", str(rev_file)])
            self.assertEqual(rc_off, 0)
            self.assertTrue(json.loads(stdout_off.getvalue())["valid"])

    def test_current_and_unrelated_central_repo_changes_do_not_recommend_migration(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1, "README.md": "v1"}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V1, "README.md": "v2", "scripts/unrelated.py": "ok\n"}},
        })
        catalog = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_1)})
        inv = _inventory([
            _repo_record("acme/current-repo", [_caller(ref=SHA_2, pin_status="current")]),
            _repo_record("acme/unchanged-stale-repo", [_caller(ref=SHA_1, pin_status="stale")]),
            _repo_record("acme/approved-unchanged-repo", [_caller(ref=SHA_1, pin_status="stale")]),
        ], head_sha=SHA_2)
        policy = _policy({
            "acme/current-repo": {"required_workflows": ["pr-intake.yml"]},
            "acme/unchanged-stale-repo": {"required_workflows": ["pr-intake.yml"]},
            "acme/approved-unchanged-repo": {"required_workflows": ["pr-intake.yml"], "approved_workflow_revisions": {"pr-intake.yml": [SHA_1]}},
        })
        report = wc.evaluate_workflow_compatibility(
            inv, compatibility_catalog=catalog, policy=policy, rev_source=revs,
            inventory_source="synthetic_fixture", evaluated_at="2027-01-01T00:00:00Z",
        )
        by_repo = {c["repo"]: c for c in report["callers"]}

        self.assertEqual(by_repo["acme/current-repo"]["revision_freshness"], "current")
        self.assertEqual(by_repo["acme/current-repo"]["compatibility"], "compatible_unchanged")
        self.assertEqual(by_repo["acme/current-repo"]["migration_recommendation"], "keep_pin")
        self.assertEqual(by_repo["acme/current-repo"]["policy_drift_status"], "clean")

        # Repo-wide stale revision vs behaviorally unchanged workflow: drift stays "drift", recommendation is keep_pin.
        stale = by_repo["acme/unchanged-stale-repo"]
        self.assertEqual(stale["effective_pin_status"], "stale")
        self.assertEqual(stale["revision_freshness"], "repo_stale_workflow_current")
        self.assertIs(stale["workflow_file_changed"], False)
        self.assertEqual(stale["relevant_source_revision"], SHA_1)
        self.assertEqual(stale["compatibility"], "compatible_unchanged")
        self.assertEqual(stale["migration_recommendation"], "keep_pin")
        self.assertEqual(stale["policy_approval_status"], "not_approved")
        self.assertEqual(stale["policy_drift_status"], "drift")

        approved = by_repo["acme/approved-unchanged-repo"]
        self.assertEqual(approved["policy_approval_status"], "approved_exception")
        self.assertEqual(approved["policy_drift_status"], "clean")
        self.assertEqual(approved["migration_recommendation"], "keep_pin")
        self.assertEqual(report["status"], "clean")
        self.assertEqual(report["summary"]["policy_pin_drift_count"], 1)

    def test_optional_upgrade_and_approved_revision_still_detects_required_fix(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL + "# required fix\n"}},
        })
        catalog = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_3,
                supported_revisions=[{
                    "commit_sha": SHA_2, "status": "supported",
                    "applies_when": {"inputs": {"provenance-only": True}},
                    "rationale": "SHA_3 affects only full intake callers.", "evidence": ["acme/.github#99"],
                }],
                changes=[
                    _change("opt-feature-2", SHA_2, "Optional flag added.", "optional_feature", "optional", "compatible_missing_optional", ["inputs"], ["acme/.github#98"]),
                    _change("req-fix-3", SHA_3, "Required fix in full intake.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#99"], applies_when={"inputs": {"provenance-only": False}}),
                ],
            )
        })
        prov_with = {"pr-number": {"kind": "literal", "value": 1}, "provenance-only": {"kind": "literal", "value": True}}
        inv = _inventory([
            _repo_record("acme/prov-only-old", [_caller(ref=SHA_1, with_map=prov_with)]),
            _repo_record("acme/prov-only-supported", [_caller(ref=SHA_2, with_map=prov_with)]),
            _repo_record("acme/approved-missing-required", [_caller(ref=SHA_1)]),
        ], head_sha=SHA_3)
        policy = _policy({
            "acme/prov-only-old": {"required_workflows": ["pr-intake.yml"]},
            "acme/prov-only-supported": {"required_workflows": ["pr-intake.yml"]},
            "acme/approved-missing-required": {"required_workflows": ["pr-intake.yml"], "approved_workflow_revisions": {"pr-intake.yml": [SHA_1]}},
        })
        report = wc.evaluate_workflow_compatibility(
            inv, compatibility_catalog=catalog, policy=policy, rev_source=revs, inventory_source="synthetic_fixture"
        )
        by_repo = {c["repo"]: c for c in report["callers"]}

        self.assertEqual(by_repo["acme/prov-only-old"]["compatibility"], "compatible_missing_optional")
        self.assertEqual(by_repo["acme/prov-only-old"]["migration_recommendation"], "optional_upgrade")
        self.assertEqual([c["id"] for c in by_repo["acme/prov-only-old"]["relevant_behavior_changes"]], ["opt-feature-2"])

        self.assertTrue(by_repo["acme/prov-only-supported"]["intentionally_supported_revision"])
        self.assertEqual(by_repo["acme/prov-only-supported"]["compatibility"], "compatible")
        self.assertEqual(by_repo["acme/prov-only-supported"]["migration_recommendation"], "keep_pin")

        # Policy approval must NOT conceal an applicable required_fix.
        app = by_repo["acme/approved-missing-required"]
        self.assertEqual(app["policy_approval_status"], "approved_exception")
        self.assertEqual(app["policy_drift_status"], "clean")
        self.assertEqual(app["compatibility"], "incompatible_missing_required")
        self.assertEqual(app["migration_recommendation"], "migration_required")

    def test_structural_incompatibilities_inputs_secrets_permissions_outputs_triggers_environments(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_4: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V4_BREAKING}},
        })
        catalog = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_4,
                changes=[_change(
                    "breaking-v4", SHA_4, "Breaking contract update.", "breaking_caller_change",
                    "review_required", "compatible", ["inputs", "secrets", "permissions", "outputs", "triggers"],
                    ["acme/.github#400"], required_triggers={"pull_request_target": ["closed", "synchronize"]},
                )],
            )
        })
        broken = _caller(
            ref=SHA_1,
            with_map={
                "pr-number": {"kind": "literal", "value": "not-a-number"},
                "legacy-flag": {"kind": "literal", "value": "on"},
                "soft-size-limit": {"kind": "expression", "expression": "${{ vars.LIMIT }}"},
            },
            secrets={"mode": "explicit", "names": ["OBSOLETE_SECRET"]},
            permissions={"mode": "explicit", "scopes": {"contents": "read", "issues": "write"}},
            triggers={"pull_request_target": []},
            referenced_outputs=["verdict"],
        )
        compliant = _caller(
            job="compliant", ref=SHA_1,
            with_map={
                "pr-number": {"kind": "literal", "value": 10},
                "new-required-token": {"kind": "literal", "value": "tok"},
                "soft-size-limit": {"kind": "literal", "value": "4000"},
            },
            secrets={"mode": "inherit"},
            permissions={"mode": "explicit", "scopes": {"contents": "read", "issues": "write", "statuses": "write"}},
            triggers={"pull_request_target": ["closed", "opened", "synchronize"]},
        )
        report = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/break-test", [broken, compliant])], head_sha=SHA_4),
            compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture",
        )
        by_job = {c["job"]: c for c in report["callers"]}

        b_rec = by_job["intake"]
        self.assertEqual(b_rec["compatibility"], "incompatible_caller_requirements")
        self.assertEqual(b_rec["migration_recommendation"], "review_required_before_migration")
        diff_kinds = {d["kind"] for d in b_rec["interface_differences"]}
        for expected in (
            "removed_input_used_by_caller", "input_type_incompatible", "input_type_changed_with_expression",
            "missing_required_input", "missing_required_secret", "removed_secret_passed_by_caller",
            "insufficient_permissions", "removed_output_referenced_by_caller",
            "environment_binding_added", "missing_required_trigger_types",
        ):
            self.assertIn(expected, diff_kinds)
        self.assertEqual([d["kind"] for d in by_job["compliant"]["interface_differences"] if d["severity"] == "breaking"], [])
        self.assertIn("newly_required_secret_inherited", {d["kind"] for d in by_job["compliant"]["interface_differences"]})

    def test_changed_default_distinguishes_omitted_vs_overridden_caller_input(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_3: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V3_DEFAULT_CHANGED}},
        })
        catalog = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_3)})
        omitted = _caller(job="omits-default", ref=SHA_1)
        overridden = _caller(
            job="overrides-default", ref=SHA_1,
            with_map={"pr-number": {"kind": "literal", "value": 42}, "soft-size-limit": {"kind": "literal", "value": 4000}},
        )
        report = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/defaults", [omitted, overridden])], head_sha=SHA_3),
            compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture",
        )
        by_job = {c["job"]: c for c in report["callers"]}

        self.assertEqual(by_job["omits-default"]["compatibility"], "compatible_with_behavior_differences")
        self.assertEqual(by_job["omits-default"]["migration_recommendation"], "review_required_before_migration")
        self.assertEqual([d["kind"] for d in by_job["omits-default"]["interface_differences"]], ["default_value_changed_for_omitted_input"])

        self.assertEqual(by_job["overrides-default"]["compatibility"], "compatible")
        self.assertEqual(by_job["overrides-default"]["migration_recommendation"], "keep_pin")
        self.assertEqual([d["kind"] for d in by_job["overrides-default"]["interface_differences"]], ["default_value_changed_overridden_by_caller"])

    def test_dependency_change_and_missing_dependency_declaration(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/shared.py": "V=1\n"}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/shared.py": "V=2\n"}},
        })
        inv = _inventory([_repo_record("acme/dep-app", [_caller(ref=SHA_1)])], head_sha=SHA_2)

        cat_declared = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                dependencies=["scripts/shared.py"], assessed_through=SHA_2,
                changes=[_change("shared-dep-fix", SHA_2, "Fixed shared script.", "required_fix", "required", "incompatible_missing_required", ["dependencies"], ["acme/.github#501"])],
            )
        })
        c_decl = wc.evaluate_workflow_compatibility(inv, compatibility_catalog=cat_declared, rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
        self.assertEqual(c_decl["revision_freshness"], "dependency_changed")
        self.assertIs(c_decl["workflow_file_changed"], False)
        self.assertEqual(c_decl["changed_dependencies"], ["scripts/shared.py"])
        self.assertEqual(c_decl["relevant_source_revision"], SHA_2)
        self.assertEqual(c_decl["migration_recommendation"], "migration_required")

        cat_unassessed = _compat_catalog({"pr-intake.yml": _wf_spec(dependencies=["scripts/shared.py"], assessed_through=SHA_1)})
        c_unass = wc.evaluate_workflow_compatibility(inv, compatibility_catalog=cat_unassessed, rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
        self.assertEqual(c_unass["compatibility"], "unknown")
        self.assertEqual(c_unass["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("unassessed_dependency_changes", {u["code"] for u in c_unass["uncertainty"]})

        c_md = wc.evaluate_workflow_compatibility(inv, compatibility_catalog=_compat_catalog({}), rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
        self.assertEqual(c_md["compatibility"], "unknown")
        self.assertEqual(c_md["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("missing_dependency_declaration", {u["code"] for u in c_md["uncertainty"]})

    def test_multiple_callers_multiple_revisions_mutable_local_disabled_and_retired(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},
        })
        compat = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                supported_revisions=[{"commit_sha": SHA_1, "status": "deprecated", "rationale": "Scheduled retirement.", "evidence": ["acme/.github#600"]}],
                changes=[_change("opt-v2", SHA_2, "Optional v2 feature.", "optional_feature", "optional", "compatible_missing_optional", ["inputs"], ["acme/.github#601"])],
            )
        })
        raw_policy_catalog = {
            "schema_version": 1, "policy_id": "fixture-cat",
            "categories": {
                **{n: {"description": n, "enrollment": "active", "defaults": {"pins": {"required_workflows": ["pr-intake.yml"], "allow_local": False}}} for n in ("infrastructure", "applications", "extensions", "research", "profile")},
                "retired": {"description": "retired", "enrollment": "excluded"},
            },
            "repositories": {
                "acme/multi": {"category": "applications"},
                "acme/local-allowed": {"category": "infrastructure", "exceptions": {"pins": {"allow_local": True}}},
                "acme/local-disallowed": {"category": "extensions"},
            },
            "retired_repositories": {"acme/old-retired": {"category": "retired", "reason": "archived"}},
        }
        inv = _inventory([
            _repo_record("acme/multi", [
                _caller(job="current-job", ref=SHA_2, pin_status="current"),
                _caller(job="older-job", ref=SHA_1, pin_status="stale"),
                _caller(job="mutable-job", ref_kind="tag_or_branch", ref="main", pin_status="unpinned"),
                _caller(job="disabled-job", ref=SHA_1, job_disabled=True, executable=False, inactive_reason="job_if_false"),
            ]),
            _repo_record("acme/local-allowed", [_caller(ref_kind="local", ref=None, pin_status="local")]),
            _repo_record("acme/local-disallowed", [_caller(ref_kind="local", ref=None, pin_status="local")]),
            _repo_record("acme/old-retired", [_caller(ref_kind="tag_or_branch", ref="main", pin_status="unpinned")]),
            _repo_record("acme/unmanaged", [_caller(ref=SHA_2, pin_status="current")]),
        ], head_sha=SHA_2)
        report = wc.evaluate_workflow_compatibility(
            inv, compatibility_catalog=compat, policy_catalog=raw_policy_catalog, rev_source=revs, inventory_source="synthetic_fixture"
        )
        by_key = {(c["repo"], c["job"]): c for c in report["callers"]}

        self.assertEqual(by_key[("acme/multi", "current-job")]["migration_recommendation"], "keep_pin")
        self.assertEqual(by_key[("acme/multi", "older-job")]["migration_recommendation"], "optional_upgrade")
        self.assertTrue(any("deprecated" in p.lower() for p in by_key[("acme/multi", "older-job")]["known_prerequisites"]))
        self.assertEqual(by_key[("acme/multi", "mutable-job")]["reference_immutability"], "mutable")
        self.assertEqual(by_key[("acme/multi", "mutable-job")]["migration_recommendation"], "migration_required")
        self.assertEqual(by_key[("acme/multi", "disabled-job")]["migration_recommendation"], "not_applicable")
        self.assertEqual(by_key[("acme/multi", "disabled-job")]["compatibility"], "compatible_missing_optional")
        self.assertEqual(by_key[("acme/local-allowed", "intake")]["migration_recommendation"], "not_applicable")
        self.assertEqual(by_key[("acme/local-disallowed", "intake")]["migration_recommendation"], "migration_required")
        self.assertEqual(by_key[("acme/old-retired", "intake")]["policy_approval_status"], "retired_excluded")
        self.assertEqual(by_key[("acme/old-retired", "intake")]["migration_recommendation"], "not_applicable")
        self.assertEqual([r["repo"] for r in report["retired_repositories_observed"]], ["acme/old-retired"])
        self.assertEqual(report["unmanaged_repositories_observed"], ["acme/unmanaged"])

    def test_unknowns_partial_snapshots_missing_commits_diverged_and_contradictions(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V4_BREAKING}},
            SHA_DIVERGED: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
        })
        contradictory_catalog = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                supported_revisions=[{"commit_sha": SHA_1, "status": "supported", "rationale": "Stale claim", "evidence": ["acme/.github#1"]}],
                changes=[_change("must-fix", SHA_2, "Unconditional required fix.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#2"])],
            )
        })
        inv = _inventory([
            _repo_record("acme/missing-commit", [_caller(ref=SHA_MISSING)]),
            _repo_record("acme/diverged-commit", [_caller(ref=SHA_DIVERGED)]),
            _repo_record("acme/partial-snapshot", [_caller(ref=SHA_1, include_interface=False)], complete=False),
            _repo_record(
                "acme/default-read-perms",
                [_caller(ref=SHA_2, pin_status="current", with_map={"pr-number": {"kind": "literal", "value": 1}, "new-required-token": {"kind": "literal", "value": "x"}}, secrets={"mode": "inherit"}, permissions={"mode": "default"})],
                default_wf_perms="read",
            ),
        ], head_sha=SHA_2)
        report = wc.evaluate_workflow_compatibility(
            inv, compatibility_catalog=contradictory_catalog,
            policy=_policy({"acme/hidden-private-missing": {"required_workflows": ["pr-intake.yml"]}}),
            rev_source=revs, inventory_source="provided_snapshot",
        )
        by_repo = {c["repo"]: c for c in report["callers"]}

        self.assertEqual(by_repo["acme/missing-commit"]["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("pinned_revision_unavailable", {u["code"] for u in by_repo["acme/missing-commit"]["uncertainty"]})
        self.assertEqual(by_repo["acme/diverged-commit"]["revision_freshness"], "diverged")
        self.assertEqual(by_repo["acme/diverged-commit"]["migration_recommendation"], "review_required_before_migration")

        ps = by_repo["acme/partial-snapshot"]
        self.assertEqual(ps["compatibility"], "unknown")
        self.assertFalse(ps["intentionally_supported_revision"])
        self.assertTrue({"caller_interface_unobserved", "contradictory_declarations"}.issubset({u["code"] for u in ps["uncertainty"]}))

        self.assertEqual(by_repo["acme/default-read-perms"]["compatibility"], "incompatible_caller_requirements")
        self.assertIn("insufficient_permissions", {d["kind"] for d in by_repo["acme/default-read-perms"]["interface_differences"]})

        self.assertNotIn("hidden-private-missing", json.dumps(report))
        self.assertNotIn("hidden-private-missing", wc.format_markdown(report))
        self.assertTrue(any(u.get("redacted") is True for u in report["sections"]["unavailable_or_inaccessible"]))

        r_no_head = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/no-head", [_caller(ref=SHA_1, pin_status="unknown")])], head_sha="unknown"),
            compatibility_catalog=contradictory_catalog, rev_source=revs, inventory_source="synthetic_fixture",
        )
        self.assertEqual(r_no_head["callers"][0]["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("missing_target_revision", {u["code"] for u in r_no_head["callers"][0]["uncertainty"]})

    def test_schema_validation_rejects_future_schema_contradictions_and_malformed_catalogs(self):
        base = _compat_catalog({"pr-intake.yml": _wf_spec()})
        bad_ver = copy.deepcopy(base)
        bad_ver["schema_version"] = 2
        with self.assertRaises(wc.CompatibilityCatalogError):
            wc.validate_compatibility_catalog(bad_ver)

        bad_dep = copy.deepcopy(base)
        bad_dep["workflows"]["pr-intake.yml"]["dependencies"] = ["../secret.py"]
        with self.assertRaises(wc.CompatibilityCatalogError):
            wc.validate_compatibility_catalog(bad_dep)

        bad_change = copy.deepcopy(base)
        bad_change["workflows"]["pr-intake.yml"]["changes"] = [
            _change("bad-combo", SHA_1, "Contradiction", "optional_feature", "required", "compatible_missing_optional", ["inputs"], ["acme/.github#1"])
        ]
        with self.assertRaises(wc.CompatibilityCatalogError):
            wc.validate_compatibility_catalog(bad_change)

        bad_sup = copy.deepcopy(base)
        bad_sup["workflows"]["pr-intake.yml"]["supported_revisions"] = [
            {"commit_sha": SHA_1, "status": "supported", "rationale": "ok", "evidence": ["ref1"]},
            {"commit_sha": SHA_1, "status": "unsupported", "rationale": "no", "evidence": ["ref2"]},
        ]
        with self.assertRaises(wc.CompatibilityCatalogError):
            wc.validate_compatibility_catalog(bad_sup)

        with tempfile.TemporaryDirectory() as tmp:
            dup_file = Path(tmp) / "dup.json"
            dup_file.write_text('{"schema_version": 1, "schema_version": 1}', encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = wc.main(["--validate-only", "--compatibility", str(dup_file)])
            self.assertEqual(rc, 1)
            self.assertIn("duplicate", stderr.getvalue().lower())

    def test_real_git_revision_source_end_to_end_and_deterministic_ordering(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo_dir = Path(tmp) / "central"
            repo_dir.mkdir()
            git_env = {
                "PATH": "/usr/bin:/bin:/usr/local/bin",
                "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid",
            }

            def _git(*args: str) -> str:
                return subprocess.run(["git", "-C", str(repo_dir), *args], capture_output=True, text=True, check=True, env=git_env).stdout.strip()

            _git("init", "-b", "main")
            wf_dir = repo_dir / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "pr-intake.yml").write_text(WF_V1, encoding="utf-8")
            (repo_dir / "README.md").write_text("initial\n", encoding="utf-8")
            _git("add", ".")
            _git("commit", "-m", "initial workflow")
            c1 = _git("rev-parse", "HEAD")

            (repo_dir / "README.md").write_text("docs update\n", encoding="utf-8")
            _git("add", "README.md")
            _git("commit", "-m", "docs only")
            c2 = _git("rev-parse", "HEAD")

            git_src = wc.GitRevisionSource(repo_dir)
            self.assertTrue(git_src.has_commit(c1) and git_src.is_ancestor(c1, c2))
            self.assertEqual(git_src.latest_touching_commit(c2, [".github/workflows/pr-intake.yml"]), c1)
            self.assertEqual(git_src.list_touching_commits(c1, c2, [".github/workflows/pr-intake.yml"]), [])

            catalog = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=c1)})
            r_b = _repo_record("acme/repo-b", [_caller(job="z-job", ref=c1), _caller(job="a-job", ref=c2, pin_status="current")])
            r_a = _repo_record("acme/repo-a", [_caller(job="only-job", ref=c1)])
            out1 = wc.evaluate_workflow_compatibility(
                _inventory([r_b, r_a], head_sha=c2), compatibility_catalog=catalog, rev_source=git_src,
                inventory_source="synthetic_fixture", evaluated_at="2027-01-01T00:00:00Z",
            )
            out2 = wc.evaluate_workflow_compatibility(
                _inventory([r_a, _repo_record("acme/repo-b", list(reversed(r_b["workflows"]["reusable_callers"])))], head_sha=c2),
                compatibility_catalog=catalog, rev_source=git_src, inventory_source="synthetic_fixture", evaluated_at="2027-01-01T00:00:00Z",
            )
            self.assertEqual(json.dumps(out1, sort_keys=True), json.dumps(out2, sort_keys=True))
            self.assertEqual(wc.format_markdown(out1), wc.format_markdown(out2))
            self.assertTrue(all(c["migration_recommendation"] == "keep_pin" for c in out1["callers"]))

            compat_file = Path(tmp) / "compat.json"
            compat_file.write_text(json.dumps(catalog), encoding="utf-8")
            snap = {
                "repos": {
                    "acme/.github": {"meta": {"name": ".github", "full_name": "acme/.github", "default_branch": "main", "private": False, "visibility": "public"}, "head_sha": c2, "actions_variables": [], "actions_secret_names": []},
                    "acme/repo-a": {
                        "meta": {"name": "repo-a", "full_name": "acme/repo-a", "default_branch": "main", "private": False, "visibility": "public"},
                        "branch_rules": [], "rulesets": [], "actions_permissions": {"enabled": True, "sha_pinning_required": True},
                        "actions_workflow_permissions": {"default_workflow_permissions": "read"},
                        "actions_workflows": [{"path": ".github/workflows/pr-intake.yml", "state": "active"}], "actions_variables": [],
                        "files": {".github/workflows/pr-intake.yml": f"name: Intake\non: pull_request_target\npermissions: {{contents: read, issues: write}}\njobs:\n  intake:\n    uses: acme/.github/.github/workflows/pr-intake.yml@{c1}\n    with:\n      pr-number: 1\n"},
                    },
                }
            }
            stdout = io.StringIO()
            with mock.patch("sys.stdin", io.StringIO(json.dumps(snap))), contextlib.redirect_stdout(stdout):
                rc = wc.main(["--owner", "acme", "--scope", "public-participating", "--stdin-snapshot", "--compatibility", str(compat_file), "--repo-root", str(repo_dir)])
            self.assertEqual(rc, 0)
            cli_payload = json.loads(stdout.getvalue())
            self.assertEqual(cli_payload["inventory_source"], "synthetic_fixture")
            self.assertEqual(cli_payload["callers"][0]["revision_freshness"], "repo_stale_workflow_current")
            self.assertEqual(cli_payload["callers"][0]["migration_recommendation"], "keep_pin")

    def test_strictly_read_only_no_mutation_or_live_dispatch(self):
        source = SCRIPT_PATH.read_text(encoding="utf-8")
        for forbidden in (
            "--method POST", "--method PUT", "--method PATCH", "--method DELETE",
            "issues.create", "pulls.create", "git push", "git commit",
            "git checkout", "git reset", "workflow_dispatch", "/dispatches",
        ):
            self.assertNotIn(forbidden, source)

        seen_subcmds: set[str] = set()
        git_src = wc.GitRevisionSource(ROOT)
        real_run = subprocess.run

        def _spy_run(cmd, *args, **kwargs):
            self.assertEqual(cmd[:2], ["git", "--no-optional-locks"])
            seen_subcmds.add(cmd[4])
            return real_run(cmd, *args, **kwargs)

        with mock.patch.object(wc.subprocess, "run", side_effect=_spy_run):
            head = git_src.resolve_rev("HEAD")
            assert head is not None
            git_src.has_commit(head)
            git_src.get_tree_sha(head)
            git_src.get_blob_sha(head, ".github/workflows/pr-intake.yml")
            git_src.get_file_text(head, ".github/workflows/pr-intake.yml")
            git_src.latest_touching_commit(head, [".github/workflows/pr-intake.yml"])
        self.assertTrue(seen_subcmds.issubset({"rev-parse", "cat-file", "merge-base", "log", "show"}))

    def test_dynamic_expression_unassessed_commit_ahead_and_explicit_unsupported(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL + "# unassessed\n"}},
        })
        catalog = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                supported_revisions=[{"commit_sha": SHA_1, "status": "supported", "applies_when": {"inputs": {"provenance-only": True}}, "rationale": "Scoped support.", "evidence": ["acme/.github#700"]}],
                changes=[_change("scoped-req", SHA_2, "Required for full intake.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#701"], applies_when={"inputs": {"provenance-only": False}})],
            )
        })
        dyn_caller = _caller(job="dyn", ref=SHA_1, with_map={"pr-number": {"kind": "literal", "value": 1}, "provenance-only": {"kind": "expression", "expression": "${{ vars.PROV_ONLY }}"}})
        unass_caller = _caller(job="unass", ref=SHA_2)
        report = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/edge", [dyn_caller, unass_caller])], head_sha=SHA_3),
            compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture",
        )
        by_job = {c["job"]: c for c in report["callers"]}

        self.assertFalse(by_job["dyn"]["intentionally_supported_revision"])
        self.assertEqual(by_job["dyn"]["migration_recommendation"], "review_required_before_migration")
        self.assertTrue({"dynamic_or_unobserved_input_for_change", "support_condition_unverified", "unassessed_workflow_changes"}.issubset({u["code"] for u in by_job["dyn"]["uncertainty"]}))
        self.assertEqual(by_job["unass"]["compatibility"], "unknown")
        self.assertEqual(by_job["unass"]["migration_recommendation"], "unknown_insufficient_evidence")

        r_ahead = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/ahead", [_caller(ref=SHA_3)])], head_sha=SHA_2),
            compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture",
        )
        self.assertEqual(r_ahead["callers"][0]["revision_freshness"], "ahead")
        self.assertEqual(r_ahead["callers"][0]["migration_recommendation"], "review_required_before_migration")

        unsup_cat = _compat_catalog({
            "pr-intake.yml": _wf_spec(assessed_through=SHA_2, supported_revisions=[{"commit_sha": SHA_1, "status": "unsupported", "rationale": "Retired.", "evidence": ["acme/.github#702"]}])
        })
        r_unsup = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/unsup", [_caller(ref=SHA_1)])], head_sha=SHA_2),
            compatibility_catalog=unsup_cat, rev_source=revs, inventory_source="synthetic_fixture",
        )
        self.assertEqual(r_unsup["callers"][0]["compatibility"], "incompatible_missing_required")
        self.assertEqual(r_unsup["callers"][0]["migration_recommendation"], "migration_required")

    def test_cli_public_scope_rejects_non_public_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv_file = Path(tmp) / "priv_inv.json"
            inv_file.write_text(json.dumps(_inventory([_repo_record("acme/priv", [], visibility="private")], scope="participating")), encoding="utf-8")
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                rc = wc.main(["--inventory", str(inv_file), "--scope", "public-participating", "--compatibility", str(COMMITTED_COMPAT_PATH)])
            self.assertEqual(rc, 1)
            self.assertIn("scope", stderr.getvalue().lower())

    def test_bool_int_typed_equality_shorthand_permissions_and_missing_target_rev(self):
        wf_zero = "name: Zero\non:\n  workflow_call:\n    inputs:\n      mode: {required: false, type: number, default: 0}\npermissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        wf_zero_v2 = wf_zero + "# v2\n"
        wf_false = "name: False\non:\n  workflow_call:\n    inputs:\n      mode: {required: false, type: boolean, default: false}\npermissions: write-all\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_zero}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_false}},
            SHA_3: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_zero_v2}},
        })
        catalog = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change("mode-false-only", SHA_2, "Boolean false only.", "optional_feature", "optional", "compatible_missing_optional", ["defaults"], ["acme/.github#800"], applies_when={"inputs": {"mode": False}})],
            )
        })
        caller = _caller(ref=SHA_1, with_map={}, permissions={"mode": "explicit", "scopes": {"contents": "read"}})
        inv = _inventory([_repo_record("acme/typed", [caller])], head_sha=SHA_2)
        rec = wc.evaluate_workflow_compatibility(inv, compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
        diff_kinds = {d["kind"] for d in rec["interface_differences"]}
        self.assertIn("default_value_changed_for_omitted_input", diff_kinds)
        self.assertIn("insufficient_permissions", diff_kinds)
        # Target SHA_2 defaults mode to boolean False, so mode-false-only matches target side.
        self.assertEqual([c["id"] for c in rec["relevant_behavior_changes"]], ["mode-false-only"])

        # When both pin and target have integer default 0, applies_when(mode=False) must NOT match (0 != False)!
        cat_zero = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_3,
                changes=[_change("mode-false-zero", SHA_3, "Boolean false only.", "optional_feature", "optional", "compatible_missing_optional", ["defaults"], ["acme/.github#801"], applies_when={"inputs": {"mode": False}})],
            )
        })
        rec_zero = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/typed-zero", [caller])], head_sha=SHA_3),
            compatibility_catalog=cat_zero, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(rec_zero["relevant_behavior_changes"], [])

        r_missing = wc.evaluate_workflow_compatibility(inv, compatibility_catalog=catalog, rev_source=revs, target_rev=SHA_MISSING, inventory_source="synthetic_fixture")
        self.assertEqual(r_missing["target_revision"], SHA_MISSING)
        self.assertIn("target_revision_unavailable", {u["code"] for u in r_missing["callers"][0]["uncertainty"]})
        self.assertTrue(any("could not be resolved" in e for e in wc.validate_catalog_against_revisions(catalog, revs, target_rev="nonexistent")))

    def test_missing_central_head_never_uses_local_git_head_and_unavailable_matching_target_stays_unknown(self):
        # Real GitRevisionSource(ROOT) has a valid local HEAD, yet unknown central head_sha must NOT fall back to it!
        git_src = wc.GitRevisionSource(ROOT)
        inv = _inventory([_repo_record("acme/no-head", [_caller(ref=SHA_1, pin_status="unknown")])], head_sha="unknown")
        report = wc.evaluate_workflow_compatibility(inv, rev_source=git_src, inventory_source="synthetic_fixture")
        self.assertEqual(report["target_revision"], "unknown")
        self.assertEqual(report["callers"][0]["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("missing_target_revision", {u["code"] for u in report["callers"][0]["uncertainty"]})

        # Matching target SHA unavailable in revision source must NOT be promoted to compatible_unchanged/keep_pin.
        empty_revs = _rev_source({})
        inv_match = _inventory([_repo_record("acme/unavail", [_caller(ref=SHA_1, pin_status="current")])], head_sha=SHA_1)
        r_match = wc.evaluate_workflow_compatibility(inv_match, rev_source=empty_revs, inventory_source="synthetic_fixture")
        c_match = r_match["callers"][0]
        self.assertEqual(c_match["revision_freshness"], "current")
        self.assertEqual(c_match["compatibility"], "unknown")
        self.assertEqual(c_match["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("target_revision_unavailable", {u["code"] for u in c_match["uncertainty"]})

    def test_missing_dependencies_tree_failures_git_errors_and_missing_catalog_milestones_fail_closed(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V1, "README.md": "doc\n"}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},
        })
        # 1. Declared dependency absent at both revisions must NOT compare None == None as verified unchanged.
        cat_missing_dep = _compat_catalog({"pr-intake.yml": _wf_spec(dependencies=["scripts/nonexistent.py"], assessed_through=SHA_2)})
        self.assertTrue(any("nonexistent.py" in e for e in wc.validate_catalog_against_revisions(cat_missing_dep, revs, target_rev=SHA_2)))
        c_dep = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/dep-missing", [_caller(ref=SHA_1)])], head_sha=SHA_2),
            compatibility_catalog=cat_missing_dep, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_dep["compatibility"], "unknown")
        self.assertEqual(c_dep["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("declared_dependency_missing", {u["code"] for u in c_dep["uncertainty"]})
        self.assertFalse(any(e.startswith("catalog:dependencies_verified") for e in c_dep["evidence_references"]))

        # 2. Failed git log (returning None) on a changed workflow must report history_unavailable, NEVER keep_pin.
        cat_v3 = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_3)})
        with mock.patch.object(revs, "list_touching_commits", return_value=None):
            c_err = wc.evaluate_workflow_compatibility(
                _inventory([_repo_record("acme/git-err", [_caller(ref=SHA_1)])], head_sha=SHA_3),
                compatibility_catalog=cat_v3, rev_source=revs, inventory_source="synthetic_fixture",
            )["callers"][0]
        self.assertEqual(c_err["compatibility"], "unknown")
        self.assertEqual(c_err["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("history_unavailable", {u["code"] for u in c_err["uncertainty"]})

        # 3. Missing tree SHA on undeclared workflow fails closed instead of None == None.
        with mock.patch.object(revs, "get_tree_sha", return_value=None):
            c_tree = wc.evaluate_workflow_compatibility(
                _inventory([_repo_record("acme/tree-err", [_caller(ref=SHA_1)])], head_sha=SHA_2),
                compatibility_catalog=_compat_catalog({}), rev_source=revs, inventory_source="synthetic_fixture",
            )["callers"][0]
        self.assertEqual(c_tree["compatibility"], "unknown")
        self.assertIn("tree_revision_unavailable", {u["code"] for u in c_tree["uncertainty"]})

        # 4. Catalog milestone commit absent from revision source records uncertainty and blocks keep_pin.
        cat_missing_milestone = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_3,
                changes=[_change("ghost", SHA_MISSING, "Missing milestone.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#999"])],
            )
        })
        c_ms = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/ghost", [_caller(ref=SHA_1)])], head_sha=SHA_3),
            compatibility_catalog=cat_missing_milestone, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_ms["compatibility"], "unknown")
        self.assertEqual(c_ms["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("catalog_change_commit_unavailable", {u["code"] for u in c_ms["uncertainty"]})

    def test_unsupported_overrides_unchanged_and_current_pin_shortcuts(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1, "README.md": "v1"}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V1, "README.md": "v2"}},
        })
        # Unchanged workflow where SHA_1 is explicitly declared unsupported -> must NOT return keep_pin!
        cat_unsup_old = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                supported_revisions=[{"commit_sha": SHA_1, "status": "unsupported", "rationale": "Retired pin.", "evidence": ["acme/.github#901"]}],
            )
        })
        r_old = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/old", [_caller(ref=SHA_1)])], head_sha=SHA_2),
            compatibility_catalog=cat_unsup_old, rev_source=revs, inventory_source="synthetic_fixture",
        )
        c_old = r_old["callers"][0]
        self.assertEqual(c_old["compatibility"], "incompatible_missing_required")
        self.assertEqual(c_old["migration_recommendation"], "migration_required")
        self.assertEqual(c_old["relevant_source_revision"], SHA_1)
        self.assertEqual(c_old["recommended_target_revision"], SHA_2)
        self.assertNotEqual(c_old["recommended_target_revision"], c_old["resolved_revision"])
        md_old = wc.format_markdown(r_old)
        self.assertIn(f"recommended target `{SHA_2[:12]}`", md_old)

        # Current pin (pinned == target) where target itself is declared unsupported -> review_required_before_migration!
        cat_unsup_cur = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                supported_revisions=[{"commit_sha": SHA_2, "status": "unsupported", "rationale": "Broken target.", "evidence": ["acme/.github#902"]}],
            )
        })
        c_cur = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/cur", [_caller(ref=SHA_2, pin_status="current")])], head_sha=SHA_2),
            compatibility_catalog=cat_unsup_cur, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_cur["compatibility"], "incompatible_missing_required")
        self.assertEqual(c_cur["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(c_cur["recommended_target_revision"])

    def test_potential_required_fix_unverified_prereqs_and_unassessed_commit_precedence(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V3_DEFAULT_CHANGED}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": WF_V3_DEFAULT_CHANGED + "# extra\n"}},
        })
        # 1. Potential-only required_fix (dynamic applies_when) must report unknown + review_required (not confirmed incompatible).
        cat_pot = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change("pot-req", SHA_2, "Scoped fix.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#910"], applies_when={"inputs": {"provenance-only": False}})],
            )
        })
        c_pot = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/pot", [_caller(ref=SHA_1, with_map={"pr-number": {"kind": "literal", "value": 1}, "provenance-only": {"kind": "expression", "expression": "${{ vars.P }}"}, "soft-size-limit": {"kind": "literal", "value": 4000}})])], head_sha=SHA_2),
            compatibility_catalog=cat_pot, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_pot["compatibility"], "unknown")
        self.assertEqual(c_pot["migration_recommendation"], "review_required_before_migration")

        # 2. Confirmed required_fix with unobserved trigger prerequisite must require review, not bare migration_required.
        cat_trig = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change("trig-req", SHA_2, "Requires closed trigger.", "required_fix", "required", "incompatible_missing_required", ["triggers"], ["acme/.github#911"], required_triggers={"pull_request_target": ["closed"]})],
            )
        })
        caller_no_triggers = _caller(ref=SHA_1, with_map={"pr-number": {"kind": "literal", "value": 1}, "soft-size-limit": {"kind": "literal", "value": 4000}})
        del caller_no_triggers["caller_interface"]["triggers"]
        c_trig = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/trig", [caller_no_triggers])], head_sha=SHA_2),
            compatibility_catalog=cat_trig, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_trig["migration_recommendation"], "review_required_before_migration")
        self.assertIn("caller_triggers_unobserved", {u["code"] for u in c_trig["uncertainty"]})

        # 3. Review-level default diff + unassessed commit (SHA_3 > assessed_through SHA_2) must NOT claim compatible_with_behavior_differences.
        cat_review_unass = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_2)})
        c_ru = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/ru", [_caller(ref=SHA_1)])], head_sha=SHA_3),
            compatibility_catalog=cat_review_unass, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_ru["compatibility"], "unknown")
        self.assertEqual(c_ru["migration_recommendation"], "review_required_before_migration")
        self.assertIn("unassessed_workflow_changes", {u["code"] for u in c_ru["uncertainty"]})

    def test_secrets_inherit_negative_control_and_unobserved_removed_secret(self):
        wf_sec_req = WF_V1.replace("API_KEY: {required: false}", "API_KEY: {required: true}")
        wf_sec_removed = WF_V1.replace("    secrets:\n      API_KEY: {required: false}\n", "    secrets: {}\n")
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_sec_req}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_sec_req + "# opt\n"}},
            SHA_3: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_sec_removed}},
        })
        cat = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_2)})
        # Negative control: API_KEY was ALREADY required at SHA_1, so secrets: inherit at SHA_2 is clean.
        c_ok = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/ok", [_caller(ref=SHA_1, secrets={"mode": "inherit"})])], head_sha=SHA_2),
            compatibility_catalog=cat, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_ok["migration_recommendation"], "keep_pin")
        self.assertEqual(c_ok["interface_differences"], [])

        # Unobserved caller_interface when target removes a secret -> workflow_secret_removed (unverified_breaking).
        cat3 = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_3)})
        c_rem = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/rem", [_caller(ref=SHA_1, include_interface=False)])], head_sha=SHA_3),
            compatibility_catalog=cat3, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_rem["compatibility"], "unknown")
        self.assertEqual(c_rem["migration_recommendation"], "review_required_before_migration")
        self.assertIn("workflow_secret_removed", {d["kind"] for d in c_rem["interface_differences"]})

    def test_malformed_caller_interface_checks_only_policy_contradictory_pin_and_public_retired_redaction(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},
        })
        compat = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_2)})
        malformed_caller = _caller(ref=SHA_1)
        malformed_caller["caller_interface"] = {
            "with": {"pr-number": "not-a-dict", "provenance-only": {"kind": "literal"}},
            "secrets": {"mode": "explicit", "names": [123]},
            "permissions": {"mode": "explicit", "scopes": ["not-a-dict"]},
            "triggers": {"pull_request_target": "not-a-list"},
            "referenced_outputs": [456],
        }
        contradictory_caller = _caller(job="bad-pin", ref_kind="sha", ref=SHA_1, pin_status="local")
        policy_checks_only = {
            "schema_version": 1, "policy_id": "checks-only",
            "repositories": {
                "acme/checks-only": {"checks": {"required_contexts": ["ci"]}},
                "acme/bad-pin-repo": {"pins": {"approved_workflow_revisions": {"pr-intake.yml": [SHA_1]}}},
            },
        }
        inv = _inventory([
            _repo_record("acme/checks-only", [malformed_caller]),
            _repo_record("acme/bad-pin-repo", [contradictory_caller]),
        ], head_sha=SHA_2)
        report = wc.evaluate_workflow_compatibility(
            inv, compatibility_catalog=compat, policy=policy_checks_only, rev_source=revs, inventory_source="synthetic_fixture"
        )
        by_repo = {c["repo"]: c for c in report["callers"]}

        co = by_repo["acme/checks-only"]
        self.assertEqual(co["policy_approval_status"], "not_configured")
        self.assertEqual(co["policy_drift_status"], "not_evaluated")
        self.assertEqual(co["compatibility"], "unknown")
        self.assertEqual(co["migration_recommendation"], "review_required_before_migration")
        self.assertIn("malformed_caller_interface", {u["code"] for u in co["uncertainty"]})

        bp = by_repo["acme/bad-pin-repo"]
        self.assertEqual(bp["policy_approval_status"], "unknown")
        self.assertEqual(bp["policy_drift_status"], "indeterminate")
        self.assertIn("malformed_caller_observation", {u["code"] for u in bp["uncertainty"]})

        # Public-scope redaction of retired_repositories reason & private replaced_by.
        raw_cat = {
            "schema_version": 1, "policy_id": "ret-cat",
            "categories": {
                **{n: {"description": n, "enrollment": "active", "defaults": {"pins": {"required_workflows": ["pr-intake.yml"]}}} for n in ("infrastructure", "applications", "extensions", "research", "profile")},
                "retired": {"description": "retired", "enrollment": "excluded"},
            },
            "repositories": {},
            "retired_repositories": {
                "acme/pub-retired": {
                    "category": "retired",
                    "reason": "migrated to internal confidential platform",
                    "replaced_by": "acme/secret-private-successor",
                }
            },
        }
        r_ret = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/pub-retired", [_caller(ref=SHA_1)])], head_sha=SHA_2, scope="public-participating"),
            compatibility_catalog=compat, policy_catalog=raw_cat, rev_source=revs, inventory_source="provided_snapshot",
        )
        dumped = json.dumps(r_ret) + wc.format_markdown(r_ret)
        self.assertNotIn("secret-private-successor", dumped)
        self.assertNotIn("internal confidential platform", dumped)
        self.assertEqual(
            r_ret["retired_repositories_observed"],
            [{"repo": "acme/pub-retired", "reason": "retired", "replaced_by_redacted": True}],
        )

    def test_deep_snapshot_history_iterative_and_no_pep701_nested_fstring_quotes(self):
        # 1,500-commit chain exceeds Python's default recursion limit (~1000) if recursive.
        commits: dict[str, dict] = {}
        prev: str | None = None
        for i in range(1500):
            sha = f"{i:040x}"
            commits[sha] = {"parents": [prev] if prev else [], "files": {".github/workflows/pr-intake.yml": WF_V1}}
            prev = sha
        deep_revs = _rev_source(commits)
        first, last = f"{0:040x}", f"{1499:040x}"
        self.assertEqual(deep_revs.latest_touching_commit(last, [".github/workflows/pr-intake.yml"]), first)
        self.assertEqual(deep_revs.list_touching_commits(first, last, [".github/workflows/pr-intake.yml"]), [])

        # Guard Python <= 3.11 syntax compatibility: no same-quote nesting inside f-strings.
        import re
        for script_name in ("inventory-rules.py", "report-drift.py", "workflow-compatibility.py"):
            src = (ROOT / "scripts" / script_name).read_text(encoding="utf-8")
            for idx, line in enumerate(src.splitlines(), 1):
                self.assertIsNone(
                    re.search(r"f'([^'\n]*\{[^}\n]*'[^}\n]*\}[^'\n]*)'", line),
                    f"PEP 701 single-quoted nested f-string in {script_name}:{idx}",
                )
                self.assertIsNone(
                    re.search(r'f"([^"\n]*\{[^}\n]*"[^}\n]*\}[^"\n]*)"', line),
                    f"PEP 701 double-quoted nested f-string in {script_name}:{idx}",
                )

    def test_pass2_edge_cases_changed_wf_missing_dep_unknown_sec_perms_potential_triggers_mixed_review_target_unsup_and_raw_pin(self):
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/dep.py": "v1\n"}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},  # dep.py deleted at target!
            SHA_3: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V4_BREAKING, "scripts/dep.py": "v1\n"}},
        })
        # 1. Changed, assessed workflow with target-missing dependency must NEVER get keep_pin or bare migration_required.
        cat_dep_req = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                dependencies=["scripts/dep.py"], assessed_through=SHA_2,
                changes=[_change("req-2", SHA_2, "Required fix.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1001"])],
            )
        })
        c_dep_req = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/dreq", [_caller(ref=SHA_1)])], head_sha=SHA_2),
            compatibility_catalog=cat_dep_req, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_dep_req["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(c_dep_req["recommended_target_revision"])
        self.assertIn("declared_dependency_missing", {u["code"] for u in c_dep_req["uncertainty"]})

        cat_dep_clean = _compat_catalog({"pr-intake.yml": _wf_spec(dependencies=["scripts/dep.py"], assessed_through=SHA_2)})
        c_dep_clean = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/dcln", [_caller(ref=SHA_1)])], head_sha=SHA_2),
            compatibility_catalog=cat_dep_clean, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_dep_clean["compatibility"], "unknown")
        self.assertEqual(c_dep_clean["migration_recommendation"], "unknown_insufficient_evidence")

        # 2. Unknown secrets and unknown permissions mappings must still run unobserved contract diffing.
        cat_v4 = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_3)})
        c_unk_sp = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/usp", [_caller(ref=SHA_1, with_map={"pr-number": {"kind": "literal", "value": 1}, "new-required-token": {"kind": "literal", "value": "t"}, "soft-size-limit": {"kind": "literal", "value": "4000"}}, secrets={"mode": "unknown"}, permissions={"mode": "unknown"})])], head_sha=SHA_3),
            compatibility_catalog=cat_v4, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_unk_sp["compatibility"], "unknown")
        self.assertEqual(c_unk_sp["migration_recommendation"], "review_required_before_migration")
        self.assertTrue({"workflow_secret_newly_required", "workflow_permissions_increased"}.issubset({d["kind"] for d in c_unk_sp["interface_differences"]}))

        # 3. Potential applicability on change propagates to trigger checks and breaking_caller_change -> unknown + review_required (NOT incompatible_caller_requirements).
        cat_pot_trig = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change(
                    "pot-break", SHA_2, "Conditional breaking change.", "breaking_caller_change", "review_required",
                    "compatible", ["triggers"], ["acme/.github#1002"],
                    applies_when={"inputs": {"provenance-only": True}},
                    required_triggers={"pull_request_target": ["closed"]},
                )],
            )
        })
        c_pt = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/pt", [_caller(ref=SHA_1, with_map={"pr-number": {"kind": "literal", "value": 1}, "provenance-only": {"kind": "expression", "expression": "${{ vars.P }}"}}, triggers={"pull_request_target": ["opened"]})])], head_sha=SHA_2),
            compatibility_catalog=cat_pot_trig, rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_pt["compatibility"], "unknown")
        self.assertEqual(c_pt["migration_recommendation"], "review_required_before_migration")
        self.assertEqual([d["severity"] for d in c_pt["interface_differences"] if d["kind"] == "missing_required_trigger_types"], ["unverified_breaking"])

        # 4. Confirmed required_fix combined with a separate behavior_change requiring review -> review_required_before_migration.
        revs_mix = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL + "# req\n"}},
        })
        cat_mix = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_3,
                changes=[
                    _change("beh-2", SHA_2, "Material rubric change.", "behavior_change", "review_required", "review_required", ["routing"], ["acme/.github#1003"]),
                    _change("req-3", SHA_3, "Required gate fix.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1004"]),
                ],
            )
        })
        c_mix = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/mix", [_caller(ref=SHA_1)])], head_sha=SHA_3),
            compatibility_catalog=cat_mix, rev_source=revs_mix, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_mix["compatibility"], "incompatible_missing_required")
        self.assertEqual(c_mix["migration_necessity"], "required")
        self.assertEqual(c_mix["migration_recommendation"], "review_required_before_migration")

        # 5. Older caller targeting an explicitly unsupported target_sha must NOT get bare migration_required or optional_upgrade.
        cat_unsup_target = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_3,
                supported_revisions=[{"commit_sha": SHA_3, "status": "unsupported", "rationale": "Broken target.", "evidence": ["acme/.github#1005"]}],
                changes=[_change("req-3", SHA_3, "Required fix.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1006"])],
            )
        })
        c_ut = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/ut", [_caller(ref=SHA_1)])], head_sha=SHA_3),
            compatibility_catalog=cat_unsup_target, rev_source=revs_mix, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_ut["migration_recommendation"], "review_required_before_migration")
        self.assertTrue(any("declared unsupported" in p for p in c_ut["known_prerequisites"]))

        # 6. Raw missing or non-string pin_status must fail closed as malformed_caller_observation (not normalized to "unknown" -> keep_pin).
        raw_bad_caller = _caller(ref=SHA_1)
        del raw_bad_caller["pin_status"]
        c_raw = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/raw-bad", [raw_bad_caller])], head_sha=SHA_1),
            compatibility_catalog=_compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_1)}),
            rev_source=revs_mix, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_raw["compatibility"], "unknown")
        self.assertEqual(c_raw["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("malformed_caller_observation", {u["code"] for u in c_raw["uncertainty"]})

        # 7. Conditional unsupported entry on pinned revision with dynamic input fails closed (not keep_pin).
        cat_cond_unsup = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_1,
                supported_revisions=[{"commit_sha": SHA_1, "status": "unsupported", "applies_when": {"inputs": {"provenance-only": False}}, "rationale": "Unsupported.", "evidence": ["acme/.github#1007"]}],
            )
        })
        c_cu = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/cu", [_caller(ref=SHA_1, pin_status="current", with_map={"pr-number": {"kind": "literal", "value": 1}, "provenance-only": {"kind": "expression", "expression": "${{ vars.P }}"}})])], head_sha=SHA_1),
            compatibility_catalog=cat_cond_unsup, rev_source=revs_mix, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_cu["compatibility"], "unknown")
        self.assertEqual(c_cu["migration_recommendation"], "review_required_before_migration")

    def test_indexed_and_dynamic_output_references_end_to_end_from_inventory(self):
        wf_no_out = WF_V1.replace("      verdict: {value: '${{ jobs.run.outputs.verdict }}'}\n", "      {}\n").replace("    outputs:\n      {}\n", "    outputs: {}\n")
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_no_out}},
        })
        catalog = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_2)})

        def _snap_for(expr: str) -> dict:
            return {
                "repos": {
                    "acme/.github": {"meta": {"name": ".github", "full_name": "acme/.github", "default_branch": "main", "private": False, "visibility": "public"}, "head_sha": SHA_2, "actions_variables": [], "actions_secret_names": []},
                    "acme/out-app": {
                        "meta": {"name": "out-app", "full_name": "acme/out-app", "default_branch": "main", "private": False, "visibility": "public"},
                        "branch_rules": [], "rulesets": [], "actions_permissions": {"enabled": True, "sha_pinning_required": True},
                        "actions_workflow_permissions": {"default_workflow_permissions": "read"},
                        "actions_workflows": [{"path": ".github/workflows/pr-intake.yml", "state": "active"}], "actions_variables": [],
                        "files": {
                            ".github/workflows/pr-intake.yml": (
                                "name: Intake\non: pull_request_target\npermissions: {contents: read, issues: write}\njobs:\n"
                                "  intake:\n"
                                f"    uses: acme/.github/.github/workflows/pr-intake.yml@{SHA_1}\n"
                                "    with:\n      pr-number: 1\n"
                                "  consumer:\n    needs: intake\n    runs-on: ubuntu-latest\n"
                                f"    steps:\n      - run: echo {expr}\n"
                            )
                        },
                    },
                }
            }

        for static_expr in (
            "${{ needs.intake.outputs['verdict'] }}",
            "${{ needs['intake'].outputs.verdict }}",
            "${{ needs['intake'].outputs['verdict'] }}",
            "${{ format('{\"verdict\":\"{0}\",\"esc\":\"''}}\"}', needs.intake.outputs.verdict) }}",
        ):
            inv = wc.INV.collect_inventory(wc.INV.SnapshotClient(_snap_for(static_expr)), owner="acme", scope="public-participating")
            rec = wc.evaluate_workflow_compatibility(inv, compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
            self.assertEqual(rec["compatibility"], "incompatible_caller_requirements", static_expr)
            self.assertEqual(rec["migration_recommendation"], "review_required_before_migration", static_expr)
            self.assertIn("removed_output_referenced_by_caller", {d["kind"] for d in rec["interface_differences"]}, static_expr)

        for dyn_expr in (
            "${{ needs.intake.outputs[vars.KEY] }}",
            "${{ needs[matrix['job']].outputs.verdict }}",
            "${{ needs.*.outputs.verdict }}",
            "${{ needs.intake.outputs.* }}",
            "${{ toJSON(needs) }}",
            "${{ toJSON(needs.intake.outputs) }}",
            "${{ needs[matrix.job].outputs.verdict }}",
        ):
            inv = wc.INV.collect_inventory(wc.INV.SnapshotClient(_snap_for(dyn_expr)), owner="acme", scope="public-participating")
            rec = wc.evaluate_workflow_compatibility(inv, compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
            self.assertEqual(rec["compatibility"], "unknown", dyn_expr)
            self.assertEqual(rec["migration_recommendation"], "review_required_before_migration", dyn_expr)
            self.assertIn("workflow_output_removed", {d["kind"] for d in rec["interface_differences"]}, dyn_expr)

        # Wrapper workflow re-exporting inner output via on.workflow_call.outputs -> detected as breaking!
        wrapper_snap = _snap_for("noop")
        wrapper_snap["repos"]["acme/out-app"]["files"][".github/workflows/pr-intake.yml"] = (
            "name: Wrapper\non:\n  workflow_call:\n    outputs:\n      pub:\n        value: ${{ jobs.intake.outputs['verdict'] }}\n"
            "permissions: {contents: read, issues: write}\njobs:\n  intake:\n"
            f"    uses: acme/.github/.github/workflows/pr-intake.yml@{SHA_1}\n    with:\n      pr-number: 1\n"
        )
        inv_wrap = wc.INV.collect_inventory(wc.INV.SnapshotClient(wrapper_snap), owner="acme", scope="public-participating")
        rec_wrap = wc.evaluate_workflow_compatibility(inv_wrap, compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
        self.assertEqual(rec_wrap["compatibility"], "incompatible_caller_requirements")
        self.assertIn("removed_output_referenced_by_caller", {d["kind"] for d in rec_wrap["interface_differences"]})

    def test_implicit_and_dynamic_defaults_restricted_read_perms_shorthand_and_reverted_fixes(self):
        # 1. Implicit GitHub workflow_call defaults (boolean->False, number->0, string->"") & dynamic expression defaults.
        wf_explicit_false = "name: W\non:\n  workflow_call:\n    inputs:\n      flag: {required: false, type: boolean, default: false}\n      count: {required: false, type: number}\npermissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        wf_implicit_false_type_flip = "name: W\non:\n  workflow_call:\n    inputs:\n      flag: {required: false, type: boolean}\n      count: {required: false, type: boolean}\npermissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        wf_dyn_default = "name: W\non:\n  workflow_call:\n    inputs:\n      flag: {required: false, type: boolean, default: \"${{ github.ref == 'refs/heads/main' }}\"}\npermissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        revs_def = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_explicit_false}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_implicit_false_type_flip}},
            SHA_3: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_dyn_default}},
        })
        cat_def = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change("flag-false-opt", SHA_2, "Matches implicit false.", "optional_feature", "optional", "compatible_missing_optional", ["defaults"], ["acme/.github#1100"], applies_when={"inputs": {"flag": False}})],
            )
        })
        c_def = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/def", [_caller(ref=SHA_1, with_map={}, permissions={"mode": "default"})])], head_sha=SHA_2),
            compatibility_catalog=cat_def, rev_source=revs_def, inventory_source="synthetic_fixture",
        )["callers"][0]
        # Removing explicit default:false on boolean produces NO diff for 'flag', while count (number 0 -> boolean False) DOES!
        def_diff_inputs = [d["input"] for d in c_def["interface_differences"] if d["kind"] == "default_value_changed_for_omitted_input"]
        self.assertEqual(def_diff_inputs, ["count"])
        self.assertEqual([ch["id"] for ch in c_def["relevant_behavior_changes"]], ["flag-false-opt"])

        # Dynamic expression default must propagate unknown applicability (neither excluding required_fix nor satisfying not-matcher exemption!).
        cat_dyn_def = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_3,
                supported_revisions=[{"commit_sha": SHA_3, "status": "supported", "applies_when": {"inputs": {"flag": {"not": True}}}, "rationale": "Only when not true.", "evidence": ["acme/.github#1101"]}],
                changes=[_change("dyn-req", SHA_3, "Required when flag=true.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1102"], applies_when={"inputs": {"flag": True}})],
            )
        })
        c_dyn_def = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/dd", [_caller(ref=SHA_3, pin_status="current", with_map={}, permissions={"mode": "default"})])], head_sha=SHA_3),
            compatibility_catalog=cat_dyn_def, rev_source=revs_def, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertFalse(c_dyn_def["intentionally_supported_revision"])
        self.assertIn("support_condition_unverified", {u["code"] for u in c_dyn_def["uncertainty"]})

        revs_dyn_up = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_dyn_default}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_dyn_default + "# fix\n"}},
        })
        cat_dyn_up = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change("dyn-req-2", SHA_2, "Required when flag=true.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1103"], applies_when={"inputs": {"flag": True}})],
            )
        })
        c_dyn_up = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/ddu", [_caller(ref=SHA_1, with_map={}, permissions={"mode": "default"})])], head_sha=SHA_2),
            compatibility_catalog=cat_dyn_up, rev_source=revs_dyn_up, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_dyn_up["compatibility"], "unknown")
        self.assertEqual(c_dyn_up["migration_recommendation"], "review_required_before_migration")
        self.assertEqual([ch["applicability"] for ch in c_dyn_up["relevant_behavior_changes"]], ["potential"])

        # 2. Restricted default_workflow_permissions: read allows contents:read but rejects issues:read; unknown default leaves issues:read unverified.
        wf_issues_read = "name: R\non: workflow_call\npermissions: {contents: read, issues: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        wf_contents_only = "name: R\non: [workflow_call]\npermissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        revs_perm = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_issues_read}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_contents_only}},
        })
        # Also exercises shorthand `on: workflow_call` (SHA_1) and `on: [workflow_call]` (SHA_2)!
        cat_perm = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_2)})
        c_issues_read = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/ir", [_caller(ref=SHA_1, pin_status="current", with_map={}, permissions={"mode": "default"})], default_wf_perms="read")], head_sha=SHA_1),
            compatibility_catalog=cat_perm, rev_source=revs_perm, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_issues_read["compatibility"], "incompatible_caller_requirements")
        self.assertIn("insufficient_permissions", {d["kind"] for d in c_issues_read["interface_differences"]})

        c_issues_unk = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/iu", [_caller(ref=SHA_1, pin_status="current", with_map={}, permissions={"mode": "default"})], default_wf_perms="unknown")], head_sha=SHA_1),
            compatibility_catalog=cat_perm, rev_source=revs_perm, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_issues_unk["compatibility"], "unknown")
        self.assertEqual(c_issues_unk["migration_recommendation"], "unknown_insufficient_evidence")
        self.assertIn("caller_permissions_unverified", {u["code"] for u in c_issues_unk["uncertainty"]})

        c_contents_ok = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/co", [_caller(ref=SHA_2, pin_status="current", with_map={}, permissions={"mode": "default"})], default_wf_perms="read")], head_sha=SHA_2),
            compatibility_catalog=cat_perm, rev_source=revs_perm, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_contents_ok["compatibility"], "compatible_unchanged")
        self.assertEqual(c_contents_ok["migration_recommendation"], "keep_pin")

        # 3. Reverted required fix (A -> B required fix -> C reverted back to A bytes) for both workflow and dependency!
        revs_rev_wf = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/dep.py": "v1\n"}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL, "scripts/dep.py": "v1\n"}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/dep.py": "v1\n"}},
        })
        cat_rev_wf = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                dependencies=["scripts/dep.py"], assessed_through=SHA_2,
                changes=[_change("fix-b", SHA_2, "Required fix later reverted.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1110"])],
            )
        })
        c_rw = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/rw", [_caller(ref=SHA_1)])], head_sha=SHA_3),
            compatibility_catalog=cat_rev_wf, rev_source=revs_rev_wf, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_rw["compatibility"], "unknown")
        self.assertEqual(c_rw["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(c_rw["recommended_target_revision"])
        self.assertTrue({"reverted_workflow_changes", "unassessed_workflow_changes"}.issubset({u["code"] for u in c_rw["uncertainty"]}))

        revs_rev_dep = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/dep.py": "v1\n"}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/dep.py": "v2-fix\n"}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": WF_V1, "scripts/dep.py": "v1\n"}},
        })
        c_rd = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/rd", [_caller(ref=SHA_1)])], head_sha=SHA_3),
            compatibility_catalog=cat_rev_wf, rev_source=revs_rev_dep, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_rd["compatibility"], "unknown")
        self.assertEqual(c_rd["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(c_rd["recommended_target_revision"])
        self.assertIn("reverted_workflow_changes", {u["code"] for u in c_rd["uncertainty"]})

    def test_round2_target_eligibility_differing_defaults_current_triggers_dangling_parents_and_default_head_validation(self):
        # 1. Dangling parent reference in SnapshotRevisionSource must fail closed.
        with self.assertRaises(ValueError):
            _rev_source({SHA_2: {"parents": [SHA_MISSING], "files": {".github/workflows/pr-intake.yml": WF_V1}}})

        # 2. validate_catalog_against_revisions fails when default HEAD cannot be resolved.
        empty_revs = _rev_source({})
        errs = wc.validate_catalog_against_revisions(_compat_catalog({"pr-intake.yml": _wf_spec()}), empty_revs)
        self.assertTrue(any("HEAD" in e for e in errs))

        # 3. Differing pinned vs target defaults for conditional target unsupported declaration (both literal & expression target defaults!).
        wf_pin_false = "name: D\non:\n  workflow_call:\n    inputs:\n      mode: {required: false, type: boolean, default: false}\npermissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        wf_tgt_true = wf_pin_false.replace("default: false", "default: true")
        wf_tgt_expr = wf_pin_false.replace("default: false", "default: \"${{ github.ref == 'refs/heads/main' }}\"")
        revs_def = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_pin_false}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_tgt_true}},
            SHA_3: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_tgt_expr}},
        })
        cat_tgt_unsup = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                supported_revisions=[{"commit_sha": SHA_2, "status": "unsupported", "applies_when": {"inputs": {"mode": True}}, "rationale": "Broken when mode=true.", "evidence": ["acme/.github#1200"]}],
                changes=[_change("req-t", SHA_2, "Required fix.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1201"])],
            )
        })
        c_tu = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/tu", [_caller(ref=SHA_1, with_map={}, permissions={"mode": "explicit", "scopes": {"contents": "read"}})])], head_sha=SHA_2),
            compatibility_catalog=cat_tgt_unsup, rev_source=revs_def, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_tu["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(c_tu["recommended_target_revision"])

        cat_tgt_expr = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_3,
                supported_revisions=[{"commit_sha": SHA_3, "status": "unsupported", "applies_when": {"inputs": {"mode": True}}, "rationale": "Broken when mode=true.", "evidence": ["acme/.github#1202"]}],
                changes=[_change("req-e", SHA_3, "Required fix.", "required_fix", "required", "incompatible_missing_required", ["approval"], ["acme/.github#1203"])],
            )
        })
        c_te = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/te", [_caller(ref=SHA_1, with_map={}, permissions={"mode": "explicit", "scopes": {"contents": "read"}})])], head_sha=SHA_3),
            compatibility_catalog=cat_tgt_expr, rev_source=revs_def, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_te["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(c_te["recommended_target_revision"])
        self.assertIn("target_support_condition_unverified", {u["code"] for u in c_te["uncertainty"]})

        # 4. Mutable & disallowed-local callers targeting an unsupported or missing target must require review with recommended_target_revision=None.
        inv_mut_unsup = _inventory([
            _repo_record("acme/mut-unsup", [_caller(ref_kind="tag_or_branch", ref="main", pin_status="unpinned", with_map={}, permissions={"mode": "explicit", "scopes": {"contents": "read"}})]),
            _repo_record("acme/loc-unsup", [_caller(ref_kind="local", ref=None, pin_status="local", with_map={}, permissions={"mode": "explicit", "scopes": {"contents": "read"}})]),
        ], head_sha=SHA_2)
        pol_loc = _policy({"acme/loc-unsup": {"allow_local": False}})
        r_mu = wc.evaluate_workflow_compatibility(inv_mut_unsup, compatibility_catalog=cat_tgt_unsup, policy=pol_loc, rev_source=revs_def, inventory_source="synthetic_fixture")
        for rec in r_mu["callers"]:
            self.assertEqual(rec["migration_recommendation"], "review_required_before_migration")
            self.assertIsNone(rec["recommended_target_revision"])

        # Missing target workflow on mutable caller also sets recommended_target_revision=None.
        r_mut_miss = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/mut-miss", [_caller(ref_kind="tag_or_branch", ref="main", pin_status="unpinned")])], head_sha=SHA_MISSING),
            compatibility_catalog=cat_tgt_unsup, rev_source=revs_def, inventory_source="synthetic_fixture",
        )
        self.assertEqual(r_mut_miss["callers"][0]["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(r_mut_miss["callers"][0]["recommended_target_revision"])

        # 5. Deprecated current pin (pinned == target) must NOT recommend the same SHA as optional_upgrade!
        cat_dep_cur = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_1,
                supported_revisions=[{"commit_sha": SHA_1, "status": "deprecated", "rationale": "Retiring soon.", "evidence": ["acme/.github#1204"]}],
            )
        })
        c_dc = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/dep-cur", [_caller(ref=SHA_1, pin_status="current", with_map={}, permissions={"mode": "explicit", "scopes": {"contents": "read"}})])], head_sha=SHA_1),
            compatibility_catalog=cat_dep_cur, rev_source=revs_def, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_dc["migration_recommendation"], "review_required_before_migration")
        self.assertIsNone(c_dc["recommended_target_revision"])

        # 6. Current pin missing cataloged required_triggers (opened/reopened/synchronize/closed) is caught!
        cat_cur_trig = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_1,
                changes=[_change("trig-23", SHA_1, "Witness revalidation.", "required_fix", "required", "incompatible_missing_required", ["triggers"], ["acme/.github#23"], required_triggers={"pull_request_target": ["closed", "opened", "reopened", "synchronize"]})],
            )
        })
        c_ct = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/cur-trig", [_caller(ref=SHA_1, pin_status="current", with_map={}, permissions={"mode": "explicit", "scopes": {"contents": "read"}}, triggers={"pull_request_target": ["opened"]})])], head_sha=SHA_1),
            compatibility_catalog=cat_cur_trig, rev_source=revs_def, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_ct["compatibility"], "incompatible_caller_requirements")
        self.assertEqual(c_ct["migration_recommendation"], "review_required_before_migration")
        self.assertIn("missing_required_trigger_types", {d["kind"] for d in c_ct["interface_differences"]})

        # 7. redacted_literal input fails closed in applies_when (cannot exclude a required_fix) while valid for string inputs.
        revs_str = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": WF_V1}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": WF_V2_OPTIONAL}},
        })
        cat_red = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change("str-req", SHA_2, "Applies when legacy-flag is special.", "required_fix", "required", "incompatible_missing_required", ["inputs"], ["acme/.github#1205"], applies_when={"inputs": {"legacy-flag": "special"}})],
            )
        })
        c_red = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/red", [_caller(ref=SHA_1, with_map={"pr-number": {"kind": "literal", "value": 1}, "legacy-flag": {"kind": "redacted_literal"}})])], head_sha=SHA_2),
            compatibility_catalog=cat_red, rev_source=revs_str, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(c_red["compatibility"], "unknown")
        self.assertEqual(c_red["migration_recommendation"], "review_required_before_migration")
        self.assertEqual(c_red["interface_differences"], [])

    def test_round3_non_sha_dynamic_outputs_on_output_free_target_unobserved_caller_and_assessment_audit(self):
        wf_no_outputs = (
            "name: NoOutputs\non:\n  workflow_call:\n    inputs:\n      pr-number: {required: true, type: number}\n"
            "permissions: {contents: read}\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        )
        wf_no_outputs_v2 = wf_no_outputs + "# unclassified tweak\n"
        wf_no_outputs_v3 = wf_no_outputs_v2 + "# after assessed_through\n"
        revs = _rev_source({
            SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_no_outputs}},
            SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_no_outputs_v2}},
            SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": wf_no_outputs_v3}},
        })
        catalog = _compat_catalog({
            "pr-intake.yml": _wf_spec(
                assessed_through=SHA_2,
                changes=[_change("init-1", SHA_1, "Initial.", "optional_feature", "optional", "compatible_missing_optional", ["inputs"], ["acme/.github#1300"])],
            )
        })

        # 1. Mutable & disallowed-local callers with dynamic output consumption targeting an output-free workflow must retain caller_outputs_unobserved and require review!
        dyn_snap = {
            "repos": {
                "acme/.github": {"meta": {"name": ".github", "full_name": "acme/.github", "default_branch": "main", "private": False, "visibility": "public"}, "head_sha": SHA_1, "actions_variables": [], "actions_secret_names": []},
                "acme/mut-dyn-out": {
                    "meta": {"name": "mut-dyn-out", "full_name": "acme/mut-dyn-out", "default_branch": "main", "private": False, "visibility": "public"},
                    "branch_rules": [], "rulesets": [], "actions_permissions": {"enabled": True, "sha_pinning_required": True},
                    "actions_workflow_permissions": {"default_workflow_permissions": "read"},
                    "actions_workflows": [{"path": ".github/workflows/pr-intake.yml", "state": "active"}], "actions_variables": [],
                    "files": {
                        ".github/workflows/pr-intake.yml": (
                            "name: Mut\non: pull_request_target\npermissions: {contents: read}\njobs:\n"
                            "  intake:\n    uses: acme/.github/.github/workflows/pr-intake.yml@main\n    with:\n      pr-number: 1\n"
                            "  consumer:\n    needs: intake\n    runs-on: ubuntu-latest\n"
                            "    steps:\n      - run: echo ${{ needs.intake.outputs[vars.KEY] }}\n"
                        )
                    },
                },
            }
        }
        inv_mut = wc.INV.collect_inventory(wc.INV.SnapshotClient(dyn_snap), owner="acme", scope="public-participating")
        rec_mut = wc.evaluate_workflow_compatibility(inv_mut, compatibility_catalog=catalog, rev_source=revs, inventory_source="synthetic_fixture")["callers"][0]
        self.assertEqual(rec_mut["migration_recommendation"], "review_required_before_migration")
        self.assertIn("caller_outputs_unobserved", {u["code"] for u in rec_mut["uncertainty"]})

        # Disallowed-local caller with unobserved outputs (omitted referenced_outputs) against output-free target -> review_required_before_migration!
        loc_caller = _caller(ref_kind="local", ref=None, pin_status="local", with_map={"pr-number": {"kind": "literal", "value": 1}}, permissions={"mode": "explicit", "scopes": {"contents": "read"}})
        del loc_caller["caller_interface"]["referenced_outputs"]
        rec_loc = wc.evaluate_workflow_compatibility(
            _inventory([_repo_record("acme/loc-dyn", [loc_caller])], head_sha=SHA_1),
            compatibility_catalog=catalog, policy=_policy({"acme/loc-dyn": {"allow_local": False}}),
            rev_source=revs, inventory_source="synthetic_fixture",
        )["callers"][0]
        self.assertEqual(rec_loc["migration_recommendation"], "review_required_before_migration")
        self.assertIn("caller_outputs_unobserved", {u["code"] for u in rec_loc["uncertainty"]})

        # Older snapshot mutable and disallowed-local callers missing caller_interface (or partial caller_interface) against a minimal on: workflow_call target (0 inputs/secrets/perms/outputs) -> review_required_before_migration!
        wf_minimal = "name: Minimal\non: workflow_call\njobs:\n  run:\n    runs-on: ubuntu-latest\n    steps: []\n"
        revs_min = _rev_source({SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_minimal}}})
        cat_min = _compat_catalog({"pr-intake.yml": _wf_spec(assessed_through=SHA_1)})
        partial_mut = _caller(ref_kind="tag_or_branch", ref="main", pin_status="unpinned")
        del partial_mut["caller_interface"]["with"]
        r_min = wc.evaluate_workflow_compatibility(
            _inventory([
                _repo_record("acme/mut-min", [_caller(ref_kind="tag_or_branch", ref="main", pin_status="unpinned", include_interface=False)]),
                _repo_record("acme/mut-partial", [partial_mut]),
                _repo_record("acme/loc-min", [_caller(ref_kind="local", ref=None, pin_status="local", include_interface=False)]),
            ], head_sha=SHA_1),
            compatibility_catalog=cat_min, policy=_policy({"acme/loc-min": {"allow_local": False}}),
            rev_source=revs_min, inventory_source="synthetic_fixture",
        )
        for rec in r_min["callers"]:
            self.assertEqual(rec["migration_recommendation"], "review_required_before_migration")
            self.assertEqual(rec["evidence_completeness"], "insufficient")
            self.assertIn("caller_interface_unobserved", {u["code"] for u in rec["uncertainty"]})

        # 2. Assessment interval audit enumerates unclassified commits inside assessed_through and unassessed commits after it, and fails closed on None or shallow history queries!
        audit, audit_errs = wc.summarize_assessment_intervals(catalog, revs, target_rev=SHA_3)
        self.assertEqual(audit_errs, [])
        self.assertTrue(audit["pr-intake.yml"]["complete"])
        self.assertEqual(audit["pr-intake.yml"]["unclassified_commits_in_assessed_window"], [SHA_2])
        self.assertEqual(audit["pr-intake.yml"]["unassessed_commits_after_assessed_through"], [SHA_3])

        # Shallow clone -> complete=False, None (not []), errors non-empty!
        with mock.patch.object(revs, "is_shallow", create=True, return_value=True):
            a_sh, e_sh = wc.summarize_assessment_intervals(catalog, revs, target_rev=SHA_3)
        self.assertFalse(a_sh["pr-intake.yml"]["complete"])
        self.assertIsNone(a_sh["pr-intake.yml"]["unclassified_commits_in_assessed_window"])
        self.assertIsNone(a_sh["pr-intake.yml"]["unassessed_commits_after_assessed_through"])
        self.assertTrue(any("shallow" in e for e in e_sh))

        # Failed list_all_touching_commits (with assessed_through) -> complete=False, None (not []), errors non-empty!
        with mock.patch.object(revs, "list_all_touching_commits", return_value=None):
            a_fail1, e_fail1 = wc.summarize_assessment_intervals(catalog, revs, target_rev=SHA_3)
        self.assertFalse(a_fail1["pr-intake.yml"]["complete"])
        self.assertIsNone(a_fail1["pr-intake.yml"]["unclassified_commits_in_assessed_window"])
        self.assertTrue(e_fail1)

        # Failed list_touching_commits (after assessed_through) -> complete=False, None (not []), errors non-empty!
        with mock.patch.object(revs, "list_touching_commits", return_value=None):
            a_fail2, e_fail2 = wc.summarize_assessment_intervals(catalog, revs, target_rev=SHA_3)
        self.assertFalse(a_fail2["pr-intake.yml"]["complete"])
        self.assertIsNone(a_fail2["pr-intake.yml"]["unassessed_commits_after_assessed_through"])
        self.assertTrue(e_fail2)

        # No-assessment-boundary branch when list_all_touching_commits returns None -> complete=False, CLI --validate-only exits 1!
        cat_no_bound = _compat_catalog({"pr-intake.yml": _wf_spec()})
        with mock.patch.object(revs, "list_all_touching_commits", return_value=None):
            a_fail3, e_fail3 = wc.summarize_assessment_intervals(cat_no_bound, revs, target_rev=SHA_3)
        self.assertFalse(a_fail3["pr-intake.yml"]["complete"])
        self.assertIsNone(a_fail3["pr-intake.yml"]["unassessed_commits_after_assessed_through"])
        self.assertTrue(e_fail3)

        with tempfile.TemporaryDirectory() as tmp:
            cf = Path(tmp) / "cat.json"
            rf = Path(tmp) / "rev.json"
            cf.write_text(json.dumps(cat_no_bound), encoding="utf-8")
            rf.write_text(json.dumps({"schema_version": 1, "refs": {"HEAD": SHA_3}, "commits": {SHA_1: {"parents": [], "files": {".github/workflows/pr-intake.yml": wf_no_outputs}}, SHA_2: {"parents": [SHA_1], "files": {".github/workflows/pr-intake.yml": wf_no_outputs_v2}}, SHA_3: {"parents": [SHA_2], "files": {".github/workflows/pr-intake.yml": wf_no_outputs_v3}}}}), encoding="utf-8")
            stderr = io.StringIO()
            with mock.patch.object(wc.SnapshotRevisionSource, "list_all_touching_commits", return_value=None), contextlib.redirect_stderr(stderr):
                rc = wc.main(["--validate-only", "--compatibility", str(cf), "--revision-snapshot", str(rf)])
            self.assertEqual(rc, 1)
            self.assertIn("failed to enumerate", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
