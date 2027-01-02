"""Exercise the exact embedded pr-provenance:v1 validator from pr-intake.yml under Node.js."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/pr-intake.yml"
WF_DATA = yaml.safe_load(WORKFLOW.read_text())
PREPARE_JOB = WF_DATA["jobs"]["prepare"]
INTAKE_JOB = WF_DATA["jobs"]["intake"]
PROVENANCE_JOB = WF_DATA["jobs"]["provenance"]
SCRIPT, = (
    step["with"]["script"]
    for step in PROVENANCE_JOB["steps"]
    if "PR-PROVENANCE VALIDATOR" in (step.get("with") or {}).get("script", "")
)
VALIDATOR_JS = SCRIPT.split("// --- BEGIN PR-PROVENANCE VALIDATOR ---", 1)[1].split(
    "// --- END PR-PROVENANCE VALIDATOR ---", 1
)[0]

HEAD_SHA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
MERGE_BASE_SHA = "9e8d7c6b5a4f9e8d7c6b5a4f9e8d7c6b5a4f9e8d"
OBS_BASE_SHA = "1122334455661122334455661122334455661122"
PRIOR_SHA = "7766554433227766554433227766554433227766"
PARITY_FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "pr-provenance-parity-v1.json"
PARITY_FIXTURE_SHA256 = "007a77312929c424da465211abe240944e004e1fe7ddc0df99d3518bfb63e82e"
DELIVERY_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "delivery-baseline.py"


def _load_delivery_module():
    spec = importlib.util.spec_from_file_location("pr_provenance_delivery_baseline", DELIVERY_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


DELIVERY = _load_delivery_module()


def make_valid_payload():
    return {
        "schema_version": 1,
        "trust": "author_claimed",
        "authorship_mode": "ai_assisted",
        "telemetry_status": "auto_collected",
        "missing_reason": None,
        "current": {
            "head_sha": HEAD_SHA,
            "base_ref": "main",
            "merge_base_sha": MERGE_BASE_SHA,
            "observed_base_sha": OBS_BASE_SHA,
            "change_kind": "fix_round",
            "recorded_at": "2026-12-21T20:00:00Z",
            "development": [
                {
                    "role": "primary_author",
                    "actor_type": "ai",
                    "configured": {"provider": "openai", "model": "gpt-6.3-astra", "effort": "high"},
                    "attempts": [
                        {
                            "provider": "openai",
                            "model": "gpt-6.3-astra",
                            "effort": "high",
                            "outcome": "succeeded",
                            "failure_category": None,
                        }
                    ],
                    "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra", "effort": "high"}],
                }
            ],
            "internal_review": {
                "mode": "independent_subagent",
                "strategy": "single_pass_security",
                "passes": [
                    {
                        "pass": 1,
                        "role": "security_reviewer",
                        "independence": "independent_subagent",
                        "scope": "full_diff",
                        "head_sha": HEAD_SHA,
                        "configured": {"provider": "github-copilot", "model": "claude-opus-5.5", "effort": "medium"},
                        "attempts": [
                            {
                                "provider": "azure",
                                "model": "gpt-6.2-sol",
                                "effort": "high",
                                "outcome": "failed",
                                "failure_category": "quota",
                            },
                            {
                                "provider": "github-copilot",
                                "model": "claude-opus-5.5",
                                "effort": "medium",
                                "outcome": "succeeded",
                                "failure_category": None,
                            },
                        ],
                        "succeeded": {"provider": "github-copilot", "model": "claude-opus-5.5", "effort": "medium"},
                        "coverage": "LGTM",
                        "blocking_findings": 0,
                    }
                ],
            },
            "coarse_tokens": {
                "granularity": "1k",
                "input": 24000,
                "cache_read": 180000,
                "cache_write": 0,
                "output": 4000,
                "reasoning": 6000,
            },
        },
        "revisions": [
            {
                "head_sha": PRIOR_SHA,
                "merge_base_sha": MERGE_BASE_SHA,
                "change_kind": "initial",
                "recorded_at": "2026-12-21T18:30:00Z",
                "dev_succeeded": [
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "effort": "high"}
                ],
                "internal_review_mode": "self_review",
                "internal_review_succeeded": [],
                "coarse_tokens": None,
            }
        ],
    }


def make_valid_context():
    return {
        "schema_version": 1,
        "trust": "author_claimed",
        "current": {
            "head_sha": HEAD_SHA,
            "recorded_at": "2026-12-21T20:00:00Z",
            "toolkit": {"version": "1.3.0", "commit_sha": "a" * 40},
            "runtimes": [{"name": "opencode", "version": None}],
            "specialists": [{"id": "build", "version": "sha256:" + "b" * 64}],
            "skills": None,
            "policies": None,
        },
        "revisions": [
            {
                "head_sha": PRIOR_SHA,
                "recorded_at": "2026-12-21T18:30:00Z",
                "toolkit": {"version": "1.2.1", "commit_sha": "c" * 40},
                "runtimes": None,
                "specialists": None,
                "skills": None,
                "policies": None,
            }
        ],
    }


def make_body(payload, *, context=None, heading="## Provenance", short_sha=HEAD_SHA[:7], extra_prefix=""):
    body = (
        f"{extra_prefix}\n{heading}\n\n"
        f"- HEAD `{short_sha}` (base `main`)\n\n"
        f"<!-- pr-provenance:v1\n{json.dumps(payload, indent=2)}\n-->\n"
    )
    if context is not None:
        body += f"\n<!-- pr-provenance-context:v1\n{json.dumps(context, indent=2)}\n-->\n"
    return body


def run_validator(body, *, expected_head=HEAD_SHA, expected_base="main", expected_mb=MERGE_BASE_SHA):
    runner = (
        'const crypto = require("node:crypto");\n'
        + VALIDATOR_JS
        + "\nconst input = JSON.parse(process.argv[1]);\n"
        + "process.stdout.write(JSON.stringify(validatePrProvenanceBody(input.body, input.opts)));\n"
    )
    args = {
        "body": body,
        "opts": {
            "expectedHeadSha": expected_head,
            "expectedBaseRef": expected_base,
            "expectedMergeBaseSha": expected_mb,
        },
    }
    res = subprocess.run(["node", "-e", runner, json.dumps(args)], text=True, capture_output=True, check=True)
    return json.loads(res.stdout)


def python_canonical_digest12(payload):
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


class PrProvenanceValidatorTests(unittest.TestCase):
    def test_shared_known_answer_fixture_covers_digest_unknowns_and_revision_history(self):
        raw = PARITY_FIXTURE_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), PARITY_FIXTURE_SHA256)
        fixture = json.loads(raw)
        payload, context = fixture["payload"], fixture["context"]
        body = make_body(payload, context=context)
        result = run_validator(body)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["digest"], fixture["expected"]["core_digest"])
        self.assertEqual(result["contextDigest"], fixture["expected"]["context_digest"])
        self.assertEqual(result["payload"]["revisions"][0]["head_sha"], PRIOR_SHA)
        self.assertEqual(result["context"]["current"]["runtimes"][0]["version"], None)
        self.assertIsNone(result["context"]["current"]["skills"])
        self.assertIsNone(result["context"]["current"]["policies"])

        core_meta = DELIVERY.REV.body_provenance(body)
        authorship, revisions = DELIVERY.extract_authorship(
            body,
            payload["current"]["head_sha"],
            "User",
            {"merged": False, "latest": {"provenance": {"digest": core_meta["digest"]}}},
            [],
        )
        self.assertEqual(authorship["witness_status"], "verified")
        self.assertEqual(authorship["context_status"], "present")
        self.assertEqual(authorship["context_witness_status"], "author_claimed_unwitnessed")
        self.assertEqual(authorship["context_digest"], fixture["expected"]["context_digest"])
        self.assertEqual(authorship["context"]["current"]["toolkit"]["version"], "1.3.0")
        self.assertEqual(authorship["context"]["revisions"][0]["toolkit"]["version"], "1.2.1")
        self.assertEqual({item["head_sha"] for item in revisions}, {payload["current"]["head_sha"], PRIOR_SHA})

        external_session_id = "01234567-89ab-cdef-0123-456789abcdef"
        escaped_session_id = "".join(f"\\u{ord(char):04x}" for char in external_session_id)
        for encoded_value in (external_session_id, escaped_session_id):
            with self.subTest(encoded_value=encoded_value):
                private_context = copy.deepcopy(context)
                private_context["current"]["toolkit"]["version"] = external_session_id
                body = make_body(payload, context=private_context).replace(
                    external_session_id, encoded_value
                )
                consumer_result = run_validator(body)
                self.assertTrue(consumer_result["ok"], consumer_result)
                self.assertEqual(consumer_result["digest"], fixture["expected"]["core_digest"])
                self.assertEqual(consumer_result["contextStatus"], "invalid")
                self.assertIsNone(consumer_result["context"])
                python_result = DELIVERY.REV.body_provenance_context(
                    body,
                    expected_head_sha=payload["current"]["head_sha"],
                )
                self.assertEqual(python_result["status"], "invalid")

        invalid = copy.deepcopy(context)
        invalid["current"]["head_sha"] = PRIOR_SHA
        rejected = run_validator(make_body(payload, context=invalid))
        self.assertTrue(rejected["ok"], rejected)
        self.assertEqual(rejected["contextStatus"], "invalid")
        self.assertEqual(rejected["digest"], fixture["expected"]["core_digest"])
        self.assertTrue(any("does not match" in error for error in rejected["contextErrors"]))

        stale_body = make_body(payload, context=invalid)
        stale_missing = []
        stale_authorship, _stale_revisions = DELIVERY.extract_authorship(
            stale_body,
            payload["current"]["head_sha"],
            "User",
            {"merged": False, "latest": {"provenance": {"digest": core_meta["digest"]}}},
            stale_missing,
        )
        self.assertEqual(stale_authorship["context_status"], "invalid")
        self.assertTrue(any(item["field"] == "pr_provenance_context_v1" for item in stale_missing))

    def test_python_context_consumer_rejects_privacy_unhashable_values_and_deep_json(self):
        context = make_valid_context()
        core = make_valid_payload()
        body = make_body(core, context=context)
        authorship, revisions = DELIVERY.extract_authorship(
            body,
            HEAD_SHA,
            "User",
            {"merged": False, "latest": {"provenance": {"digest": DELIVERY.REV.body_provenance(body)["digest"]}}},
            [],
        )
        self.assertEqual(authorship["context_status"], "present")
        self.assertEqual({item["head_sha"] for item in revisions}, {HEAD_SHA, PRIOR_SHA})

        cases = []
        bad_runtime = copy.deepcopy(context)
        bad_runtime["current"]["runtimes"] = [{"name": [], "version": None}]
        cases.append(bad_runtime)
        bad_id = copy.deepcopy(context)
        bad_id["current"]["specialists"] = [{"id": {}, "version": "1.0"}]
        cases.append(bad_id)
        bad_revision = copy.deepcopy(context)
        prior = copy.deepcopy(context["current"])
        prior["head_sha"] = []
        bad_revision["revisions"] = [prior]
        cases.append(bad_revision)
        bad_privacy = copy.deepcopy(context)
        bad_privacy["current"]["skills"] = [{"id": "safe", "version": "/home/example/private"}]
        cases.append(bad_privacy)

        core_meta = DELIVERY.REV.body_provenance(body)
        for bad_context in cases:
            with self.subTest(context=bad_context):
                bad_body = make_body(core, context=bad_context)
                missing_data = []
                result, _revisions = DELIVERY.extract_authorship(
                    bad_body,
                    HEAD_SHA,
                    "User",
                    {"merged": False, "latest": {"provenance": {"digest": core_meta["digest"]}}},
                    missing_data,
                )
                self.assertEqual(result["context_status"], "invalid")
                self.assertTrue(any(item["field"] == "pr_provenance_context_v1" for item in missing_data))

        nested = "[" * 1100 + "null" + "]" * 1100
        nested_body = (
            "<!-- pr-provenance-context:v1 "
            + json.dumps(context).replace('"skills": null', f'"skills": {nested}')
            + " -->"
        )
        nested_result = DELIVERY.REV.body_provenance_context(nested_body, expected_head_sha=HEAD_SHA)
        self.assertEqual(nested_result["status"], "invalid")

    def test_context_requires_valid_core_head_and_recorded_at_pair_in_both_consumers(self):
        for changed_field, changed_value in (
            ("head_sha", PRIOR_SHA),
            ("recorded_at", None),
            ("revisions", None),
        ):
            with self.subTest(changed_field=changed_field):
                core = make_valid_payload()
                if changed_field == "revisions":
                    core[changed_field] = changed_value
                else:
                    core["current"][changed_field] = changed_value
                body = make_body(core, context=make_valid_context())

                js_result = run_validator(body)
                self.assertFalse(js_result["ok"], js_result)
                expected_fields = (
                    ("revisions",)
                    if changed_field == "revisions"
                    else ("context.current.head_sha", "context.current.recorded_at")
                )
                self.assertTrue(
                    any(
                        field in error
                        for error in [*js_result["errors"], *js_result["contextErrors"]]
                        for field in expected_fields
                    ),
                    js_result,
                )

                missing_data = []
                authorship, _revisions = DELIVERY.extract_authorship(
                    body,
                    HEAD_SHA,
                    "User",
                    {"merged": False, "latest": {"provenance": {"digest": DELIVERY.REV.body_provenance(body)["digest"]}}},
                    missing_data,
                )
                self.assertEqual(authorship["context_status"], "invalid")
                self.assertTrue(
                    any(item["field"] == "pr_provenance_context_v1" for item in missing_data),
                    missing_data,
                )

    def test_platform_workflow_revision_requires_trusted_status_and_live_api_head_binding(self):
        workflow_sha = "f" * 40
        target_url = (
            "https://github.com/mv2sa/example/actions/runs/42"
            f"#mv2sa-workflow-sha={workflow_sha}"
        )
        statuses = [
            {
                "context": "mv2sa/pr-provenance",
                "creator": {"login": "github-actions[bot]"},
                "sha": HEAD_SHA,
                "state": "success",
                "created_at": "2026-12-21T20:05:00Z",
                "description": "#42@main | OK v1 sha256:abcdef012345",
                "target_url": target_url,
            },
            {
                "context": "mv2sa/pr-provenance",
                "creator": {"login": "not-github-actions[bot]"},
                "sha": HEAD_SHA,
                "state": "success",
                "created_at": "2026-12-21T20:06:00Z",
                "target_url": target_url.replace("/runs/42", "/runs/43"),
            },
            {
                "context": "mv2sa/pr-provenance",
                "creator": {"login": "github-actions[bot]"},
                "sha": PRIOR_SHA,
                "state": "success",
                "created_at": "2026-12-21T20:07:00Z",
                "target_url": target_url.replace("/runs/42", "/runs/44"),
            },
            {
                "context": "mv2sa/pr-provenance",
                "creator": {"login": "github-actions[bot]"},
                "sha": HEAD_SHA,
                "state": "success",
                "created_at": "2026-12-21T20:08:00Z",
                "target_url": "https://github.com/other/repo/actions/runs/45#mv2sa-workflow-sha=" + "1" * 40,
            },
            {
                "context": "mv2sa/pr-provenance",
                "creator": {"login": "github-actions[bot]"},
                "sha": HEAD_SHA,
                "state": "success",
                "created_at": "2026-12-21T20:09:00Z",
                "target_url": (
                    "https://example.invalid/mv2sa/example/actions/runs/46#mv2sa-workflow-sha="
                    + "2" * 40
                ),
            },
        ]
        self.assertEqual(
            DELIVERY.REV.hosted_workflow_run_ids(statuses, HEAD_SHA, "mv2sa/example"),
            [42],
        )
        run_metadata = [{
            "id": 42,
            "run_attempt": 1,
            "head_sha": OBS_BASE_SHA,
            "repository": {"full_name": "mv2sa/example"},
            "created_at": "2026-12-21T20:04:00Z",
            "updated_at": "2026-12-21T20:10:00Z",
            "referenced_workflows": [{
                "path": f"mv2sa/.github/.github/workflows/pr-intake.yml@{workflow_sha}",
                "ref": "refs/heads/main",
                "sha": workflow_sha,
            }],
        }]
        found = DELIVERY.REV.hosted_workflow_revisions(
            statuses,
            HEAD_SHA,
            repo="mv2sa/example",
            run_metadata=run_metadata,
            number=42,
            base_ref="main",
            pr_created_at="2026-12-21T20:00:00Z",
        )
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["commit_sha"], workflow_sha)
        self.assertEqual(found[0]["run_id"], 42)
        self.assertEqual(
            DELIVERY.REV.hosted_workflow_revisions(
                statuses,
                HEAD_SHA,
                repo="mv2sa/example",
                run_metadata=[{
                    **run_metadata[0],
                    "referenced_workflows": [{
                        **run_metadata[0]["referenced_workflows"][0],
                        "sha": PRIOR_SHA,
                    }],
                }],
                number=42,
                base_ref="main",
                pr_created_at="2026-12-21T20:00:00Z",
            ),
            [],
        )
        contradictory_path_pin = [{
            **run_metadata[0],
            "referenced_workflows": [{
                **run_metadata[0]["referenced_workflows"][0],
                "path": f"mv2sa/.github/.github/workflows/pr-intake.yml@{PRIOR_SHA}",
            }],
        }]
        self.assertEqual(
            DELIVERY.REV.hosted_workflow_revisions(
                statuses,
                HEAD_SHA,
                repo="mv2sa/example",
                run_metadata=contradictory_path_pin,
                number=42,
                base_ref="main",
                pr_created_at="2026-12-21T20:00:00Z",
            ),
            [],
        )
        for conflicting_run in (
            {**run_metadata[0], "run_attempt": 2},
            {
                **run_metadata[0],
                "referenced_workflows": [{
                    **run_metadata[0]["referenced_workflows"][0],
                    "sha": PRIOR_SHA,
                }],
            },
        ):
            for duplicate_rows in (
                [run_metadata[0], conflicting_run],
                [conflicting_run, run_metadata[0]],
            ):
                with self.subTest(duplicate_rows=duplicate_rows):
                    self.assertEqual(
                        DELIVERY.REV.hosted_workflow_revisions(
                            statuses,
                            HEAD_SHA,
                            repo="mv2sa/example",
                            run_metadata=duplicate_rows,
                            number=42,
                            base_ref="main",
                            pr_created_at="2026-12-21T20:00:00Z",
                        ),
                        [],
                    )
        self.assertEqual(
            DELIVERY.REV.hosted_workflow_revisions(
                statuses,
                HEAD_SHA,
                repo="mv2sa/example",
                run_metadata=run_metadata,
                number=42,
                base_ref="release",
                pr_created_at="2026-12-21T20:00:00Z",
            ),
            [],
        )
        self.assertEqual(
            DELIVERY.REV.hosted_workflow_revisions(
                statuses,
                HEAD_SHA,
                repo="mv2sa/example",
                run_metadata=run_metadata,
                number=42,
                base_ref="main",
                pr_created_at="2026-12-21T20:00:00Z",
                cutoff="2026-12-21T20:04:59Z",
            ),
            [],
        )
        self.assertEqual(
            DELIVERY.REV.hosted_workflow_revisions(
                statuses,
                HEAD_SHA,
                repo="mv2sa/example",
                run_metadata=[],
                number=42,
                base_ref="main",
                pr_created_at="2026-12-21T20:00:00Z",
            ),
            [],
        )

        body = make_body(make_valid_payload())
        digest = DELIVERY.REV.body_provenance(body)["digest"]
        api_status = {
            "id": 7001,
            "context": "mv2sa/pr-provenance",
            "state": "success",
            "created_at": "2026-12-21T20:05:00Z",
            "description": f"#42@main | OK v1 sha256:{digest}",
            "creator": {"login": "github-actions[bot]"},
            "target_url": target_url,
        }
        self.assertNotIn("sha", api_status)
        pr = {
            "number": 42,
            "state": "open",
            "draft": False,
            "created_at": "2026-12-21T20:00:00Z",
            "head": {"sha": HEAD_SHA, "ref": "feature"},
            "base": {"ref": "main", "sha": OBS_BASE_SHA},
            "user": {"login": "contributor", "type": "User"},
            "labels": [],
            "commits": 1,
            "body": body,
        }

        def fake_gh(path, *, paginate=False):
            if path == "repos/mv2sa/example/pulls/42":
                return pr, None
            if path == f"repos/mv2sa/example/commits/{HEAD_SHA}/statuses?per_page=100":
                return [api_status], None
            if path == "repos/mv2sa/example/actions/runs/42":
                return run_metadata[0], None
            if "check-runs" in path:
                return [{"check_runs": []}], None
            if path == "repos/mv2sa/example":
                return {"name": "example", "full_name": "mv2sa/example", "default_branch": "main"}, None
            return [], None

        with mock.patch.object(DELIVERY, "_gh_api_json", side_effect=fake_gh):
            record = DELIVERY.collect_pr_live(
                "mv2sa/example",
                42,
                central_reviewer={"status": "inactive", "login": None, "source": "test"},
                include_prior_checks=False,
            )
        evidence = record["verification"]["hosted_workflow_revision_evidence"]
        self.assertEqual(evidence["status"], "present")
        self.assertEqual(evidence["revisions"][0]["commit_sha"], workflow_sha)
        self.assertEqual(evidence["revisions"][0]["source"], "github_actions_job_context")

        snapshot_record = DELIVERY.build_from_snapshot({
            "repo": "mv2sa/example",
            "number": 42,
            "pr": pr,
            "statuses": [api_status],
            "statuses_head_sha": HEAD_SHA,
            "workflow_run_metadata": run_metadata,
        })
        snapshot_evidence = snapshot_record["verification"]["hosted_workflow_revision_evidence"]
        self.assertEqual(snapshot_evidence, evidence)

        unbound_snapshot = {
            "repo": "mv2sa/example",
            "number": 42,
            "pr": pr,
            "statuses": [api_status],
            "workflow_run_metadata": run_metadata,
        }
        self.assertEqual(
            DELIVERY.build_from_snapshot(unbound_snapshot)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )
        contradictory_snapshot = {
            **unbound_snapshot,
            "statuses_head_sha": HEAD_SHA,
            "statuses": [{**api_status, "sha": PRIOR_SHA}],
        }
        self.assertEqual(
            DELIVERY.build_from_snapshot(contradictory_snapshot)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )
        reverse_contradiction = {
            **unbound_snapshot,
            "statuses_head_sha": PRIOR_SHA,
            "statuses": [{**api_status, "sha": HEAD_SHA}],
        }
        self.assertEqual(
            DELIVERY.build_from_snapshot(reverse_contradiction)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )

    def test_valid_ai_assisted_payload_matches_python_canonical_digest(self):
        payload = make_valid_payload()
        res = run_validator(make_body(payload))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["digest"], python_canonical_digest12(payload))

        # Reversing key insertion order must yield the exact same SHA-256 witness digest.
        reordered = {k: payload[k] for k in reversed(list(payload.keys()))}
        reordered["current"] = {k: payload["current"][k] for k in reversed(list(payload["current"].keys()))}
        res2 = run_validator(make_body(reordered))
        self.assertTrue(res2["ok"], res2)
        self.assertEqual(res2["digest"], res["digest"])

    def test_manual_only_pr_passes_without_ai_models(self):
        payload = make_valid_payload()
        payload["authorship_mode"] = "manual_only"
        payload["telemetry_status"] = "manual_declared"
        payload["missing_reason"] = None
        payload["current"]["development"] = [
            {"role": "human_manual", "actor_type": "human", "configured": None, "attempts": [], "succeeded": []}
        ]
        payload["current"]["internal_review"] = {"mode": "none", "strategy": "none", "passes": []}
        payload["current"]["coarse_tokens"] = None
        payload["revisions"] = []
        res = run_validator(make_body(payload))
        self.assertTrue(res["ok"], res)

    def test_optional_context_is_head_bound_and_does_not_change_v1_digest(self):
        payload = make_valid_payload()
        context = make_valid_context()
        old = run_validator(make_body(payload))
        current = run_validator(make_body(payload, context=context))
        self.assertTrue(old["ok"], old)
        self.assertTrue(current["ok"], current)
        self.assertEqual(old["contextStatus"], "absent")
        self.assertEqual(current["contextStatus"], "present")
        self.assertEqual(current["digest"], old["digest"])
        self.assertEqual(current["context"], context)
        self.assertEqual(current["contextDigest"], python_canonical_digest12(context))
        self.assertEqual(current["context"]["revisions"][0]["toolkit"]["version"], "1.2.1")

        stale = copy.deepcopy(context)
        stale["current"]["head_sha"] = "0" * 40
        rejected = run_validator(make_body(payload, context=stale))
        self.assertTrue(rejected["ok"], rejected)
        self.assertEqual(rejected["contextStatus"], "invalid")
        self.assertEqual(rejected["digest"], old["digest"])
        self.assertTrue(
            any("context.current.head_sha" in error for error in rejected["contextErrors"])
        )

    def test_context_extension_rejects_privacy_duplicate_and_unknown_fields(self):
        payload = make_valid_payload()

        leaked = make_valid_context()
        leaked["current"]["skills"] = [{"id": "private", "version": "/home/example/private"}]
        rejected_leak = run_validator(make_body(payload, context=leaked))
        self.assertTrue(rejected_leak["ok"], rejected_leak)
        self.assertEqual(rejected_leak["contextStatus"], "invalid")
        self.assertIsNone(rejected_leak["context"])
        self.assertTrue(
            any("sensitive local data" in error for error in rejected_leak["contextErrors"])
        )

        for private_value in ("C:/private/project", "ses_ab-cdefgh"):
            with self.subTest(private_value=private_value):
                private_context = make_valid_context()
                private_context["current"]["toolkit"]["version"] = private_value
                body = make_body(payload, context=private_context)
                js_result = run_validator(body)
                self.assertTrue(js_result["ok"], js_result)
                self.assertEqual(js_result["contextStatus"], "invalid")
                self.assertTrue(any("sensitive local data" in error for error in js_result["contextErrors"]))
                python_result = DELIVERY.REV.body_provenance_context(body, expected_head_sha=HEAD_SHA)
                self.assertEqual(python_result["status"], "invalid")
                self.assertTrue(
                    any("secret-like data" in error for error in python_result["errors"]),
                    python_result,
                )

        escaped_path_context = make_valid_context()
        escaped_path_context["current"]["toolkit"]["version"] = "C:/private/project"
        escaped_path_body = make_body(payload, context=escaped_path_context).replace(
            "C:/private/project", r"\u0043:/private/project"
        )
        escaped_js_result = run_validator(escaped_path_body)
        self.assertTrue(escaped_js_result["ok"], escaped_js_result)
        self.assertEqual(escaped_js_result["contextStatus"], "invalid")
        self.assertTrue(
            any("sensitive local data" in error for error in escaped_js_result["contextErrors"]),
            escaped_js_result,
        )
        escaped_python_result = DELIVERY.REV.body_provenance_context(
            escaped_path_body,
            expected_head_sha=HEAD_SHA,
        )
        self.assertEqual(escaped_python_result["status"], "invalid")

        private_key_context = make_valid_context()
        private_key_context["C:/private/UNIQUE_CONTEXT_KEY"] = "ignored"
        private_key_body = make_body(payload, context=private_key_context).replace(
            "C:/private/UNIQUE_CONTEXT_KEY", r"\u0043:/private/UNIQUE_CONTEXT_KEY"
        )
        private_key_js = run_validator(private_key_body)
        self.assertTrue(private_key_js["ok"], private_key_js)
        self.assertEqual(private_key_js["contextStatus"], "invalid")
        self.assertNotIn("UNIQUE_CONTEXT_KEY", json.dumps(private_key_js["contextErrors"]))
        self.assertTrue(
            any("sensitive local data" in error for error in private_key_js["contextErrors"]),
            private_key_js,
        )
        private_key_python = DELIVERY.REV.body_provenance_context(
            private_key_body,
            expected_head_sha=HEAD_SHA,
        )
        self.assertEqual(private_key_python["status"], "invalid")
        self.assertNotIn("UNIQUE_CONTEXT_KEY", json.dumps(private_key_python["errors"]))

        malformed_marker = "UNIQUE_MALFORMED_CONTEXT_VALUE"
        malformed_body = (
            make_body(payload)
            + f"\n<!-- pr-provenance-context:v1 {{ invalid {malformed_marker} -->\n"
        )
        malformed_js = run_validator(malformed_body)
        self.assertTrue(malformed_js["ok"], malformed_js)
        self.assertEqual(malformed_js["contextStatus"], "invalid")
        self.assertNotIn(malformed_marker, json.dumps(malformed_js["contextErrors"]))
        malformed_python = DELIVERY.REV.body_provenance_context(malformed_body)
        self.assertEqual(malformed_python["status"], "invalid")
        self.assertNotIn(malformed_marker, json.dumps(malformed_python["errors"]))

        unterminated_body = make_body(payload) + "\n<!-- pr-provenance-context:v1 { invalid"
        unterminated_js = run_validator(unterminated_body)
        self.assertTrue(unterminated_js["ok"], unterminated_js)
        self.assertEqual(unterminated_js["contextStatus"], "invalid")
        self.assertEqual(unterminated_js["digest"], python_canonical_digest12(payload))

        short_sha_only_in_rejected_context = make_body(payload, short_sha="not-current") + (
            "\n<!-- pr-provenance-context:v1\n" + HEAD_SHA[:7]
        )
        rejected_context_sha = run_validator(short_sha_only_in_rejected_context)
        self.assertFalse(rejected_context_sha["ok"], rejected_context_sha)
        self.assertIn(
            "visible Provenance summary must reference current HEAD",
            " ".join(rejected_context_sha["errors"]),
        )
        self.assertEqual(rejected_context_sha["contextStatus"], "invalid")

        heading_only_in_rejected_context = make_body(payload, heading="## Review") + (
            "\n<!-- pr-provenance-context:v1\n## Provenance"
        )
        rejected_context_heading = run_validator(heading_only_in_rejected_context)
        self.assertFalse(rejected_context_heading["ok"], rejected_context_heading)
        self.assertIn(
            "missing visible '## Provenance' heading",
            rejected_context_heading["errors"],
        )
        self.assertEqual(rejected_context_heading["contextStatus"], "invalid")

        unknown = make_valid_context()
        unknown["current"]["untrusted"] = "ignored?"
        rejected_unknown = run_validator(make_body(payload, context=unknown))
        self.assertTrue(rejected_unknown["ok"], rejected_unknown)
        self.assertEqual(rejected_unknown["contextStatus"], "invalid")
        self.assertTrue(any("unknown keys" in error for error in rejected_unknown["contextErrors"]))

    def test_unknown_context_keys_are_not_published_or_logged(self):
        private_key = "/tmp/opencode/private-context-UNIQUE-91d2"
        payload = make_valid_payload()
        context = make_valid_context()
        context["current"][private_key] = "unrecognized private field"
        body = make_body(payload, context=context)

        js_result = run_validator(body)
        self.assertTrue(js_result["ok"], js_result)
        self.assertEqual(js_result["contextStatus"], "invalid")
        self.assertTrue(any("unknown keys" in error for error in js_result["contextErrors"]))
        self.assertNotIn(private_key, json.dumps(js_result["contextErrors"]))

        python_result = DELIVERY.REV.body_provenance_context(
            body,
            expected_head_sha=HEAD_SHA,
        )
        self.assertEqual(python_result["status"], "invalid")
        self.assertNotIn(private_key, json.dumps(python_result["errors"]))

        pr = {
            "number": 1,
            "draft": False,
            "user": {"login": "mv2sa", "type": "User"},
            "head": {"sha": HEAD_SHA},
            "base": {"ref": "main", "sha": OBS_BASE_SHA},
            "body": body,
        }
        published = self._run_gate_orchestrator(
            prs=[pr],
            perm_map={"mv2sa": {"permission": "admin"}},
            enforcement="strict",
        )
        self.assertEqual(published["result"]["state"], "success")
        self.assertIn(
            f"OK v1 sha256:{python_canonical_digest12(payload)}",
            published["result"]["description"],
        )
        self.assertEqual(published["published"][-1]["state"], "success")
        self.assertNotIn(private_key, json.dumps(published["published"]))
        self.assertNotIn(private_key, json.dumps(published["logs"]))
        self.assertTrue(
            any("optional provenance context is invalid" in line for line in published["logs"])
        )

        duplicate = make_body(payload, context=make_valid_context())
        duplicate += "\n<!-- pr-provenance-context:v1 {} -->\n"
        rejected_duplicate = run_validator(duplicate)
        self.assertTrue(rejected_duplicate["ok"], rejected_duplicate)
        self.assertEqual(rejected_duplicate["contextStatus"], "invalid")
        self.assertTrue(
            any("multiple un-fenced" in error for error in rejected_duplicate["contextErrors"])
        )

    def test_missing_telemetry_allows_unknown_models_with_explicit_reason(self):
        payload = make_valid_payload()
        payload["telemetry_status"] = "missing"
        payload["missing_reason"] = "external_client"
        payload["current"]["development"] = [
            {
                "role": "primary_author",
                "actor_type": "ai",
                "configured": None,
                "attempts": [],
                "succeeded": [{"provider": "unknown", "model": "unknown", "effort": "unknown"}],
            }
        ]
        payload["current"]["internal_review"] = {"mode": "unknown", "strategy": "unknown", "passes": []}
        payload["current"]["coarse_tokens"] = None
        res = run_validator(make_body(payload))
        self.assertTrue(res["ok"], res)

    def test_missing_telemetry_requires_missing_reason(self):
        payload = make_valid_payload()
        payload["telemetry_status"] = "missing"
        payload["missing_reason"] = None
        res = run_validator(make_body(payload))
        self.assertFalse(res["ok"])
        self.assertTrue(any("missing_reason" in e for e in res["errors"]))

    def test_rejects_stale_head_wrong_base_and_wrong_merge_base(self):
        payload = make_valid_payload()
        res_head = run_validator(make_body(payload), expected_head="0" * 40)
        self.assertFalse(res_head["ok"])
        self.assertTrue(any("stale head_sha" in e for e in res_head["errors"]))

        res_base = run_validator(make_body(payload), expected_base="master")
        self.assertFalse(res_base["ok"])
        self.assertTrue(any("base_ref mismatch" in e for e in res_base["errors"]))

        res_mb = run_validator(make_body(payload), expected_mb="f" * 40)
        self.assertFalse(res_mb["ok"])
        self.assertTrue(any("merge_base_sha mismatch" in e for e in res_mb["errors"]))

    def test_rejects_spoofed_succeeded_copied_from_configured_without_attempt(self):
        payload = make_valid_payload()
        payload["current"]["development"][0]["attempts"] = [
            {
                "provider": "openai",
                "model": "gpt-6.3-astra",
                "effort": "high",
                "outcome": "failed",
                "failure_category": "quota",
            }
        ]
        res = run_validator(make_body(payload))
        self.assertFalse(res["ok"])
        self.assertTrue(any("no matching succeeded attempt" in e for e in res["errors"]))

    def test_rejects_exact_non_1k_token_counts_and_unknown_keys(self):
        payload = make_valid_payload()
        payload["current"]["coarse_tokens"]["input"] = 24123
        res = run_validator(make_body(payload))
        self.assertFalse(res["ok"])
        self.assertTrue(any("multiple of 1000" in e for e in res["errors"]))

        payload2 = make_valid_payload()
        payload2["extra_untrusted_field"] = "nope"
        res2 = run_validator(make_body(payload2))
        self.assertFalse(res2["ok"])
        self.assertTrue(any("unknown keys" in e for e in res2["errors"]))

    def test_ignores_fenced_example_blocks_and_rejects_duplicate_unfenced_blocks(self):
        payload = make_valid_payload()
        example = (
            "## Docs example\n\n"
            "Inline code: `<!-- pr-provenance:v1 {\"inline\": true} -->` should be ignored.\n\n"
            "> <!-- pr-provenance:v1 {\"quoted\": true} -->\n\n"
            "````markdown\n"
            "```html\n"
            '<!-- pr-provenance:v1 {"forged": true} -->\n'
            "```\n"
            "````\n"
        )
        res = run_validator(make_body(payload, extra_prefix=example))
        self.assertTrue(res["ok"], res)

        # Impossible calendar timestamps must be rejected even if they match the regex shape.
        bad_date = make_valid_payload()
        bad_date["current"]["recorded_at"] = "2026-02-30T00:00:00Z"
        bad_date["revisions"][0]["recorded_at"] = "2026-99-99T99:99:99Z"
        res_date = run_validator(make_body(bad_date))
        self.assertFalse(res_date["ok"])
        self.assertTrue(any("current.recorded_at" in e for e in res_date["errors"]), res_date)
        self.assertTrue(any("revisions[0].recorded_at" in e for e in res_date["errors"]), res_date)

        dup = make_body(payload) + "\n<!-- pr-provenance:v1 {} -->\n"
        res_dup = run_validator(dup)
        self.assertFalse(res_dup["ok"])
        self.assertTrue(any("multiple un-fenced" in e for e in res_dup["errors"]))

    def test_rejects_secrets_local_paths_and_session_ids(self):
        for bad_val, expect in [
            ("sk-" + "synthetic1234567890abcdef", "secret-like"),
            ("github_pat_11SYNTHETIC000000000000_ABCDEF1234567890", "secret-like"),
            ("/home/alice/repo", "local filesystem path"),
            ("ses_01ABCDEF123456", "session/message ID"),
        ]:
            with self.subTest(bad_val=bad_val):
                payload = make_valid_payload()
                payload["current"]["base_ref"] = bad_val
                res = run_validator(make_body(payload), expected_base=bad_val)
                self.assertFalse(res["ok"])
                self.assertTrue(any(expect in e for e in res["errors"]), res)

        # JSON-escaped secrets, paths, and session IDs must also fail on decoded keys/values!
        for escaped_val, expect in [
            (r"\u0073k-synthetic1234567890abcdef", "secret-like"),
            (r"\/home\/alice\/repo", "local filesystem path"),
            (r"\u0073es_01ABCDEF123456", "session/message ID"),
        ]:
            with self.subTest(escaped_val=escaped_val):
                raw = json.dumps(make_valid_payload()).replace('"main"', f'"{escaped_val}"', 1)
                body = f"## Provenance\n- HEAD `{HEAD_SHA[:7]}`\n\n<!-- pr-provenance:v1\n{raw}\n-->\n"
                res = run_validator(body, expected_base=None)
                self.assertFalse(res["ok"])
                self.assertTrue(any(expect in e for e in res["errors"]), res)

        # Unterminated <!-- pr-provenance:v1 must be reported as present=True, ok=False (not absent).
        trunc = run_validator('## Provenance\n<!-- pr-provenance:v1 {"schema_version": 1')
        self.assertTrue(trunc["present"])
        self.assertFalse(trunc["ok"])
        self.assertTrue(any("unterminated" in e for e in trunc["errors"]), trunc)

    def test_rejects_missing_visible_provenance_heading_or_stale_visible_sha(self):
        payload = make_valid_payload()
        res_no_heading = run_validator(make_body(payload, heading="## Summary"))
        self.assertFalse(res_no_heading["ok"])
        self.assertTrue(any("visible '## Provenance'" in e for e in res_no_heading["errors"]))

        res_bad_sha = run_validator(make_body(payload, short_sha="deadbee"))
        self.assertFalse(res_bad_sha["ok"])
        self.assertTrue(any("reference current HEAD" in e for e in res_bad_sha["errors"]))

    def test_rejects_self_review_labeled_as_independent_and_duplicate_revisions(self):
        payload = make_valid_payload()
        payload["current"]["internal_review"]["passes"][0]["independence"] = "self_same_session"
        res = run_validator(make_body(payload))
        self.assertFalse(res["ok"])
        self.assertTrue(any("independence must be independent_subagent" in e for e in res["errors"]))

        payload2 = make_valid_payload()
        payload2["revisions"].append(copy.deepcopy(payload2["revisions"][0]))
        res2 = run_validator(make_body(payload2))
        self.assertFalse(res2["ok"])
        self.assertTrue(any("duplicates" in e for e in res2["errors"]))

    def test_rejects_oversized_payload(self):
        payload = make_valid_payload()
        body = (
            f"## Provenance\n- HEAD `{HEAD_SHA[:7]}`\n\n"
            f"<!-- pr-provenance:v1\n{json.dumps(payload)}" + (" " * 33000) + "\n-->\n"
        )
        res = run_validator(body)
        self.assertFalse(res["ok"])
        self.assertTrue(any("exceeds" in e for e in res["errors"]))

    def test_workflow_serializes_provenance_by_head_sha_and_runs_independently_of_intake(self):
        conc = PROVENANCE_JOB["concurrency"]
        self.assertEqual(conc["group"], "pr-provenance-sha-${{ matrix.target-sha }}")
        self.assertFalse(conc["cancel-in-progress"])
        self.assertEqual(
            PROVENANCE_JOB["steps"][0]["env"]["HOSTED_WORKFLOW_SHA"],
            "${{ job.workflow_sha }}",
        )
        self.assertIn("mv2sa-workflow-sha=${workflowSha}", VALIDATOR_JS)
        # Provenance depends on read-only `prepare` (NOT `intake`), so intake failures cannot skip provenance
        # and intake never writes mv2sa/pr-provenance outside the SHA concurrency group.
        self.assertEqual(PROVENANCE_JOB["needs"], "prepare")
        self.assertEqual(INTAKE_JOB["needs"], "prepare")
        intake_script = INTAKE_JOB["steps"][0]["with"]["script"]
        self.assertNotIn("mv2sa/pr-provenance", intake_script)
        prepare_script = PREPARE_JOB["steps"][0]["with"]["script"]
        self.assertIn('action === "closed"', prepare_script)
        self.assertIn('action === "synchronize"', prepare_script)
        self.assertIn("context.payload.before", prepare_script)

    def test_platform_workflow_sha_is_carried_only_in_status_target_url(self):
        workflow_sha = "f" * 40
        out = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 1,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": make_body(make_valid_payload()),
                }
            ],
            perm_map={"mv2sa": {"permission": "admin"}},
            workflow_sha=workflow_sha,
        )
        self.assertEqual(out["published"][-1]["state"], "success")
        self.assertEqual(
            out["published"][-1]["target_url"],
            f"https://example.invalid/run/1#mv2sa-workflow-sha={workflow_sha}",
        )

    def test_status_description_preserves_full_digest_for_128_char_base_ref(self):
        long_base = "release/" + ("a" * 120)
        self.assertEqual(len(long_base), 128)
        digest = "0123456789ab"
        runner = (
            'const crypto = require("node:crypto");\n'
            + VALIDATOR_JS
            + "\nconst input = JSON.parse(process.argv[1]);\n"
            + "process.stdout.write(formatProvenanceStatusDescription(input));\n"
        )
        res = subprocess.run(
            [
                "node",
                "-e",
                runner,
                json.dumps(
                    {
                        "prNumber": 1234567,
                        "baseRef": long_base,
                        "digest": digest,
                        "summary": "ai_assisted/auto_collected | dev:2 rev:independent_subagent",
                    }
                ),
            ],
            text=True,
            capture_output=True,
            check=True,
        )
        desc = res.stdout
        self.assertLessEqual(len(desc), 140)
        self.assertIn(f"OK v1 sha256:{digest}", desc)
        self.assertIsNotNone(DELIVERY.REV._strip_gate_prefix(desc, 1234567, long_base))
        self.assertIsNone(
            DELIVERY.REV._strip_gate_prefix(desc, 1234567, "release/" + ("b" * 120))
        )

    def _run_gate_orchestrator(
        self,
        *,
        prs,
        perm_map,
        scope="maintainers",
        enforcement="strict",
        pr_number=1,
        prs_sequence=None,
        workflow_sha=None,
    ):
        harness = (
            'const crypto = require("node:crypto");\n'
            + VALIDATOR_JS
            + """
            (async () => {
              const cfg = JSON.parse(process.argv[1]);
              const published = [];
              const warnings = [];
              const logs = [];
              let listCalls = 0;
              const github = {
                paginate: async () => {
                  const seq = cfg.prsSequence;
                  if (Array.isArray(seq) && seq.length > 0) {
                    const idx = Math.min(listCalls, seq.length - 1);
                    listCalls += 1;
                    return seq[idx];
                  }
                  return cfg.prs;
                },
                rest: {
                  pulls: {
                    get: async () => ({data: {state: "open", head: {sha: cfg.targetSha}}}),
                    list: () => {},
                  },
                  repos: {
                    compareCommitsWithBasehead: async () => ({
                      data: { merge_base_commit: { sha: cfg.mergeBase } },
                    }),
                    getCollaboratorPermissionLevel: async ({ username }) => {
                      const entry = cfg.permMap[username];
                      if (entry && entry.throwStatus) {
                        const err = new Error("api error");
                        err.status = entry.throwStatus;
                        throw err;
                      }
                      return { data: entry || { permission: "none" } };
                    },
                    createCommitStatus: async (params) => {
                      published.push(params);
                    },
                  },
                },
              };
              const core = {
                info: (m) => logs.push(m),
                warning: (m) => { warnings.push(m); logs.push(m); },
              };
              const result = await evaluateProvenanceForSha({
                github,
                owner: "mv2sa",
                repo: "example",
                prNumber: cfg.prNumber,
                targetSha: cfg.targetSha,
                provenanceScope: cfg.scope,
                provenanceEnforcement: cfg.enforcement,
                runUrl: "https://example.invalid/run/1",
                workflowSha: cfg.workflowSha,
                core,
              });
              process.stdout.write(JSON.stringify({ result, published, warnings, logs }));
            })().catch((e) => { console.error(e); process.exit(1); });
            """
        )
        res = subprocess.run(
            [
                "node",
                "-e",
                harness,
                json.dumps(
                    {
                        "prs": prs,
                        "prsSequence": prs_sequence,
                        "permMap": perm_map,
                        "mergeBase": MERGE_BASE_SHA,
                        "targetSha": HEAD_SHA,
                        "scope": scope,
                        "enforcement": enforcement,
                        "prNumber": pr_number,
                        "workflowSha": workflow_sha,
                    }
                ),
            ],
            text=True,
            capture_output=True,
            check=True,
        )
        return json.loads(res.stdout)

    def test_summary_drift_only_warns_and_preserves_witness(self):
        payload = make_valid_payload()
        payload["current"]["coarse_tokens"] = None
        review = payload["current"]["internal_review"]
        review["strategy"] = "dual_code_and_security"
        code = copy.deepcopy(review["passes"][0])
        model = {"provider": "openai", "model": "example", "effort": "high"}
        code.update({"pass": 2, "role": "code_reviewer", "configured": model, "succeeded": model,
                     "attempts": [{**model, "outcome": "succeeded", "failure_category": None}],
                     "coverage": "INCOMPLETE"})
        review["passes"].append(code)
        summary = (
            "- **Authorship / telemetry:** `ai_assisted` (`auto_collected`) — HEAD `a1b2c3d`\n"
            "- **Development:** `primary_author`: `openai/gpt-6.3-astra#high`\n"
            "- **Internal review:** `independent_subagent` (`dual_code_and_security`) — "
            "P1 `security_reviewer` `github-copilot/claude-opus-5.5#medium` (`full_diff`, `LGTM`, @`a1b2c3d`); "
            "P2 `code_reviewer` `openai/example#high` (`full_diff`, `INCOMPLETE`, @`a1b2c3d`)\n"
        )
        body = make_body(payload).replace("- HEAD `a1b2c3d` (base `main`)", summary)
        pr = {"number": 1, "draft": False, "user": {"login": "alice", "type": "User"},
              "head": {"sha": HEAD_SHA}, "base": {"ref": "main", "sha": OBS_BASE_SHA}}
        swapped = summary.replace("openai/example#high", "TEMP").replace(
            "github-copilot/claude-opus-5.5#medium", "openai/example#high"
        ).replace("TEMP", "github-copilot/claude-opus-5.5#medium")
        for visible in (summary, summary.replace("#high", "#low"), swapped,
                        summary.replace("INCOMPLETE", "LGTM"), summary.replace("P2 ", "P3 "),
                        summary.replace("`openai/gpt-6.3-astra#high`",
                                        "`azure/failed` (fallback after `openai/gpt-6.3-astra#high`)"),
                        "   ## Notes\n" + summary,
                        summary.replace("independent_subagent", "none"), summary.replace("#medium", "#high"),
                        summary + "- **Coarse tokens:** N/A\n",
                        "See notes for a1b2c3d\n## Notes\n" + summary):
            pr["body"] = body.replace(summary, visible)
            out = self._run_gate_orchestrator(prs=[pr], perm_map={}, scope="all")
            self.assertEqual(len(out["warnings"]), int(visible != summary), out)
            if out["warnings"]:
                self.assertIn("--prior-body", out["warnings"][0])
                self.assertIn("--base", out["warnings"][0])
            self.assertEqual(out["published"][-1]["state"], "success")
            self.assertIn(python_canonical_digest12(payload), out["published"][-1]["description"])
        pr["body"] = "    ## Provenance\n\n## Notes\n" + body
        self.assertFalse(self._run_gate_orchestrator(prs=[pr], perm_map={}, scope="all")["warnings"])

    def test_permission_lookup_failure_fails_closed_for_current_and_peer_prs(self):
        valid_body = make_body(make_valid_payload())
        # 1. Current PR author permission lookup throws HTTP 500 -> MUST fail closed (never exempt!).
        out1 = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 1,
                    "draft": False,
                    "user": {"login": "alice", "type": "User"},
                    "author_association": "NONE",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "no provenance",
                }
            ],
            perm_map={"alice": {"throwStatus": 500}},
        )
        self.assertEqual(out1["published"][0]["state"], "pending")
        self.assertEqual(out1["published"][-1]["state"], "failure")
        self.assertIn("unable to verify author permission", out1["published"][-1]["description"])

        # 2. Shared-HEAD peer PR author permission lookup throws HTTP 500 -> MUST block current valid PR!
        out2 = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 1,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": valid_body,
                },
                {
                    "number": 2,
                    "draft": False,
                    "user": {"login": "bob", "type": "User"},
                    "author_association": "NONE",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "missing",
                },
            ],
            perm_map={"bob": {"throwStatus": 503}},
        )
        self.assertEqual(out2["published"][-1]["state"], "failure")
        self.assertIn("shared HEAD blocked by PR #2", out2["published"][-1]["description"])

        # 3. Custom repository role with underlying permission="write" MUST be enforced on current & peer PRs.
        out_custom = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 4,
                    "draft": False,
                    "user": {"login": "custom_maint", "type": "User"},
                    "author_association": "COLLABORATOR",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "missing provenance",
                }
            ],
            perm_map={"custom_maint": {"role_name": "release-manager", "permission": "write"}},
            pr_number=4,
        )
        self.assertEqual(out_custom["published"][-1]["state"], "failure")

        out_custom_peer = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 1,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": valid_body,
                },
                {
                    "number": 5,
                    "draft": False,
                    "user": {"login": "custom_peer", "type": "User"},
                    "author_association": "COLLABORATOR",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "missing provenance",
                },
            ],
            perm_map={"custom_peer": {"role_name": "triage-plus-write", "permission": "admin"}},
            pr_number=1,
        )
        self.assertEqual(out_custom_peer["published"][-1]["state"], "failure")
        self.assertIn("shared HEAD blocked by PR #5", out_custom_peer["published"][-1]["description"])

        # 4. Malformed empty permission response MUST fail closed.
        out_empty_perm = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 6,
                    "draft": False,
                    "user": {"login": "weird", "type": "User"},
                    "author_association": "NONE",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "missing provenance",
                }
            ],
            perm_map={"weird": {}},
            pr_number=6,
        )
        self.assertEqual(out_empty_perm["published"][-1]["state"], "failure")
        self.assertIn("unable to verify author permission", out_empty_perm["published"][-1]["description"])

        # 5. Confirmed 404 / external non-collaborator -> exempt success (provenance optional).
        out3 = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 3,
                    "draft": False,
                    "user": {"login": "extuser", "type": "User"},
                    "author_association": "NONE",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "community contribution",
                }
            ],
            perm_map={"extuser": {"throwStatus": 404}},
            pr_number=3,
        )
        self.assertEqual(out3["published"][-1]["state"], "success")
        self.assertIn("Exempt", out3["published"][-1]["description"])

    def test_shared_head_peer_reconciliation_reflects_live_peer_state(self):
        payload1 = make_valid_payload()
        valid_body1 = make_body(payload1)
        payload2 = make_valid_payload()
        payload2["current"]["change_kind"] = "feature_update"
        valid_body2 = make_body(payload2)
        digest1 = python_canonical_digest12(payload1)
        digest2 = python_canonical_digest12(payload2)
        self.assertNotEqual(digest1, digest2)

        # Peer #2 invalid blocks PR #1 on shared SHA.
        blocked = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 1,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": valid_body1,
                },
                {
                    "number": 2,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "missing provenance",
                },
            ],
            perm_map={},
            pr_number=1,
        )
        self.assertEqual(blocked["published"][-1]["state"], "failure")
        self.assertIn("shared HEAD blocked by PR #2", blocked["published"][-1]["description"])

        # Once Peer #2 has its own valid distinct payload, serialized run publishes Peer #2 witness as
        # pending (fail-closed if a later write fails) and reserves success strictly for the final primary write.
        cleared = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 1,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": valid_body1,
                },
                {
                    "number": 2,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": valid_body2,
                },
            ],
            perm_map={},
            pr_number=1,
        )
        self.assertEqual(len(cleared["published"]), 3)
        self.assertEqual(cleared["published"][0]["state"], "pending")
        self.assertEqual(cleared["published"][1]["state"], "pending")
        self.assertIn(f"#2@main | OK v1 sha256:{digest2}", cleared["published"][1]["description"])
        self.assertEqual(cleared["published"][2]["state"], "success")
        self.assertIn(f"#1@main | OK v1 sha256:{digest1}", cleared["published"][2]["description"])

        # Exempt external primary sharing SHA with valid enforced peer #2 records peer #2's pending
        # digest witness first and publishes final success last!
        ext_primary = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 10,
                    "draft": False,
                    "user": {"login": "extuser", "type": "User"},
                    "author_association": "NONE",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": "external PR",
                },
                {
                    "number": 2,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": valid_body2,
                },
            ],
            perm_map={"extuser": {"permission": "none"}},
            pr_number=10,
        )
        self.assertEqual(len(ext_primary["published"]), 3)
        self.assertEqual(ext_primary["published"][1]["state"], "pending")
        self.assertIn(f"#2@main | OK v1 sha256:{digest2}", ext_primary["published"][1]["description"])
        self.assertEqual(ext_primary["published"][2]["state"], "success")
        self.assertIn("Exempt", ext_primary["published"][2]["description"])

        # Adversarial {"toString": 0} payload on an exempt external peer must NOT throw or abort shared-SHA evaluation.
        poison_payload = make_valid_payload()
        poison_payload["current"]["base_ref"] = {"toString": 0}
        poison_payload["current"]["head_sha"] = {"toString": 0}
        poison_payload["current"]["merge_base_sha"] = {"toString": 0}
        poison_payload["current"]["internal_review"]["mode"] = {"toString": 0}
        poison_body = make_body(poison_payload)
        poison_res = run_validator(poison_body)
        self.assertFalse(poison_res["ok"])

        poison_shared = self._run_gate_orchestrator(
            prs=[
                {
                    "number": 11,
                    "draft": False,
                    "user": {"login": "extuser", "type": "User"},
                    "author_association": "NONE",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": poison_body,
                },
                {
                    "number": 2,
                    "draft": False,
                    "user": {"login": "mv2sa", "type": "User"},
                    "author_association": "OWNER",
                    "head": {"sha": HEAD_SHA},
                    "base": {"ref": "main", "sha": OBS_BASE_SHA},
                    "body": valid_body2,
                },
            ],
            perm_map={"extuser": {"permission": "none"}},
            pr_number=11,
        )
        self.assertEqual(poison_shared["published"][-1]["state"], "success")
        self.assertIn(f"#2@main | OK v1 sha256:{digest2}", poison_shared["published"][1]["description"])

        # Mid-evaluation peer body edit (valid -> invalid) MUST be rejected before publishing success!
        valid_pair = [
            {
                "number": 1,
                "draft": False,
                "user": {"login": "mv2sa", "type": "User"},
                "author_association": "OWNER",
                "head": {"sha": HEAD_SHA},
                "base": {"ref": "main", "sha": OBS_BASE_SHA},
                "body": valid_body1,
            },
            {
                "number": 2,
                "draft": False,
                "user": {"login": "mv2sa", "type": "User"},
                "author_association": "OWNER",
                "head": {"sha": HEAD_SHA},
                "base": {"ref": "main", "sha": OBS_BASE_SHA},
                "body": valid_body2,
            },
        ]
        mutated_pair = [
            valid_pair[0],
            {**valid_pair[1], "body": "edited to invalid"},
        ]
        stale_reject = self._run_gate_orchestrator(
            prs=[],
            prs_sequence=[valid_pair, mutated_pair, mutated_pair],
            perm_map={},
            pr_number=1,
        )
        non_pending_stale = [p for p in stale_reject["published"] if p["state"] != "pending"]
        self.assertEqual(len(non_pending_stale), 1)
        self.assertEqual(non_pending_stale[0]["state"], "failure")
        self.assertIn("shared HEAD blocked by PR #2", non_pending_stale[0]["description"])

    def test_synchronize_preserves_departed_witness_and_rechecks_reused_sha(self):
        # Exercise both embedded steps. Any status write on a sole departed SHA
        # would replace its completed witness as the effective status.
        old = {"number": 1, "draft": False, "user": {"login": "mv2sa", "type": "User"},
               "head": {"sha": HEAD_SHA}, "base": {"ref": "main", "sha": OBS_BASE_SHA},
               "body": make_body(make_valid_payload())}
        new_sha = "c" * 40
        payload = make_valid_payload()
        payload["current"]["head_sha"] = new_sha
        payload["current"]["internal_review"]["passes"][0]["head_sha"] = new_sha
        new = {**old, "state": "open", "head": {"sha": new_sha},
               "body": make_body(payload, short_sha=new_sha[:7])}
        harness = (
            "const prepare = async (github, context, core) => {\n"
            + PREPARE_JOB["steps"][0]["with"]["script"]
            + "\n};\nconst evaluate = async (github, context, core) => {\n"
            + SCRIPT
            + """
            };
            (async () => {
              const {old, current, peers, failList, eventHead, moved, failGet} = JSON.parse(process.argv[1]);
              let live = current;
              let prepared = false;
              const outputs = {}, writes = [], events = [];
              const core = {setOutput: (k,v) => outputs[k] = v, info: () => {}, warning: () => {}};
              const context = {repo: {owner:"mv2sa",repo:"example"}, eventName:"pull_request_target",
                payload: {action:"synchronize", before:old.head.sha, pull_request:{head:{sha:eventHead}}}};
              const github = {
                paginate: async () => {
                  events.push("list");
                  if (failList && process.env.TARGET_HEAD_SHA === old.head.sha) throw Error("503");
                  return [live, ...peers];
                },
                rest: {
                  pulls: {
                    get: async () => {
                      if (prepared && failGet) throw Error("lookup 503");
                      return {data:live};
                    },
                    list: () => {},
                  },
                  repos: {
                    createCommitStatus: async p => {writes.push(p);events.push(p.state);},
                    compareCommitsWithBasehead: async () => ({data:{merge_base_commit:{sha:process.argv[2]}}}),
                  },
                },
              };
              Object.assign(process.env, {PR_NUMBER:"1", ENABLE_PROVENANCE_GATE:"true",
                PROVENANCE_SCOPE:"maintainers", PROVENANCE_ENFORCEMENT:"strict"});
              await prepare(github, context, core);
              prepared = true;
              if (moved) live = {...current, head:{sha:moved}};
              const runs = {};
              for (const sha of JSON.parse(outputs.provenance_shas)) {
                process.env.TARGET_HEAD_SHA = sha;
                events.length = 0;
                let error = null;
                try { await evaluate(github, context, core); } catch (err) { error = err.message; }
                runs[sha] = {events:[...events],error,writes:writes.filter(w => w.sha === sha)};
              }
              process.stdout.write(JSON.stringify(runs));
            })();
            """
        )
        for peers, fail_list, event_head, states in [
            ([], False, new_sha, []),
            ([], False, PRIOR_SHA, []),  # Delayed event: neither webhook SHA is live.
            ([{**old, "number": 2}], False, new_sha, ["pending", "success"]),
            ([{**old, "number": 2, "body": "missing"}], False, new_sha, ["pending", "failure"]),
            ([{**old, "number": 2, "draft": True}], False, new_sha, ["pending", "pending"]),
            ([], True, new_sha, ["pending"]),
        ]:
            with self.subTest(states=states, event_head=event_head):
                cfg = {"old": old, "current": new, "peers": peers, "failList": fail_list, "eventHead": event_head}
                result = subprocess.run(["node", "-e", harness, json.dumps(cfg), MERGE_BASE_SHA],
                                        text=True, capture_output=True, check=True)
                runs = json.loads(result.stdout)
                active = runs[new_sha]
                self.assertEqual(active["events"][:2], ["pending", "list"])
                self.assertEqual(active["writes"][-1]["state"], "success", active)
                self.assertIn("OK v1 sha256:", active["writes"][-1]["description"])
                if event_head != new_sha:
                    self.assertEqual(runs[event_head]["writes"], [])
                departed = runs[HEAD_SHA]
                self.assertEqual(departed["error"], "503" if fail_list else None)
                self.assertEqual([w["state"] for w in departed["writes"]], states)
                if peers:
                    self.assertIn("#2@main", departed["writes"][-1]["description"])

        # The PR can move again while the matrix jobs wait on their SHA locks.
        for mode in ("moved", "lookup_error"):
            with self.subTest(mode=mode):
                cfg = {"old": old, "current": new, "peers": [], "eventHead": new_sha,
                       "moved": PRIOR_SHA if mode == "moved" else None, "failGet": mode == "lookup_error"}
                result = subprocess.run(["node", "-e", harness, json.dumps(cfg), MERGE_BASE_SHA],
                                        text=True, capture_output=True, check=True)
                runs = json.loads(result.stdout)
                for sha in (new_sha, HEAD_SHA):
                    if mode == "moved":
                        self.assertIsNone(runs[sha]["error"])
                        self.assertEqual(runs[sha]["writes"], [])
                    else:
                        self.assertEqual(runs[sha]["error"], "lookup 503")
                        self.assertEqual(runs[sha]["events"], ["pending"])

    def test_invalid_provenance_rechecks_departure_before_publishing(self):
        invalid = {"number": 1, "draft": False, "user": {"login": "mv2sa", "type": "User"},
                   "base": {"ref": "main", "sha": OBS_BASE_SHA}, "head": {"sha": HEAD_SHA},
                   "body": "missing provenance"}
        moved = {**invalid, "head": {"sha": PRIOR_SHA}}
        for mode, stable_state in (("advisory", "success"), ("strict", "failure")):
            with self.subTest(mode=mode):
                stable = self._run_gate_orchestrator(prs=[invalid], perm_map={}, enforcement=mode)
                self.assertEqual([w["state"] for w in stable["published"]], ["pending", stable_state])
                self.assertEqual(bool(stable["warnings"]), mode == "advisory")
                departed = self._run_gate_orchestrator(
                    prs=[], prs_sequence=[[invalid], [moved]], perm_map={}, enforcement=mode
                )
                self.assertEqual([w["state"] for w in departed["published"]], ["pending", "error"])
                self.assertIn("No open PR remains", departed["published"][-1]["description"])
                self.assertEqual(departed["warnings"], [])

    def test_invalid_record_is_rechecked_after_edit_or_peer_departure(self):
        payload = make_valid_payload()
        valid = {"number": 2, "draft": False, "user": {"login": "mv2sa", "type": "User"},
                 "base": {"ref": "main", "sha": OBS_BASE_SHA}, "head": {"sha": HEAD_SHA},
                 "body": make_body(payload)}
        invalid = {**valid, "number": 1, "body": ""}
        for before, after in [([invalid, valid], valid), ([invalid], {**valid, "number": 1})]:
            with self.subTest(remaining=after["number"]):
                out = self._run_gate_orchestrator(
                    prs=[], prs_sequence=[before, [after]], perm_map={}, enforcement="advisory"
                )
                self.assertEqual([w["state"] for w in out["published"]], ["pending", "success"])
                witness = f"#{after['number']}@main | OK v1 sha256:{python_canonical_digest12(payload)}"
                self.assertIn(witness, out["published"][-1]["description"])
                self.assertFalse(any("advisory failure" in warning for warning in out["warnings"]))

    def test_last_pr_leaves_after_invalidation_then_sha_is_reused(self):
        pr = {"number": 1, "draft": False, "user": {"login": "mv2sa", "type": "User"},
              "base": {"ref": "main", "sha": OBS_BASE_SHA}, "head": {"sha": HEAD_SHA},
              "body": make_body(make_valid_payload())}
        moved = self._run_gate_orchestrator(prs=[], prs_sequence=[[pr], [], []], perm_map={})
        self.assertEqual([w["state"] for w in moved["published"]], ["pending", "error"])
        edited = {**pr, "body": pr["body"] + "\nEdited"}
        last = self._run_gate_orchestrator(prs=[], perm_map={},
                                           prs_sequence=[[pr], [edited], [edited], [pr], [pr], []])
        self.assertEqual([w["state"] for w in last["published"]], ["pending", "error"])
        reused = self._run_gate_orchestrator(prs=[{**pr, "number": 2, "body": ""}], perm_map={}, pr_number=2)
        self.assertEqual([w["state"] for w in reused["published"]], ["pending", "failure"])

    def test_pending_status_published_before_pr_list_request_fails_closed(self):
        harness = (
            'const crypto = require("node:crypto");\n'
            + VALIDATOR_JS
            + """
            (async () => {
              const published = [];
              const github = {
                paginate: async () => { throw new Error("transient list 503"); },
                rest: {
                  pulls: {
                    get: async () => ({data: {state: "open", head: {sha: process.argv[1]}}}),
                    list: () => {},
                  },
                  repos: {
                    createCommitStatus: async (params) => { published.push(params); },
                  },
                },
              };
              let threw = false;
              try {
                await evaluateProvenanceForSha({
                  github,
                  owner: "mv2sa",
                  repo: "example",
                  prNumber: 7,
                  targetSha: process.argv[1],
                  provenanceScope: "maintainers",
                  provenanceEnforcement: "strict",
                  runUrl: "https://example.invalid/run/7",
                  core: { info: () => {}, warning: () => {} },
                });
              } catch (_) {
                threw = true;
              }
              process.stdout.write(JSON.stringify({ threw, published }));
            })();
            """
        )
        res = subprocess.run(["node", "-e", harness, HEAD_SHA], text=True, capture_output=True, check=True)
        out = json.loads(res.stdout)
        self.assertTrue(out["threw"])
        self.assertEqual(len(out["published"]), 1)
        self.assertEqual(out["published"][0]["state"], "pending")

    def test_invalid_config_publishes_failure_before_throwing_and_prepare_preserves_event_shas(self):
        # 1. Invalid provenance-scope / provenance-enforcement must publish failure before throwing.
        for bad_scope, bad_enf in [("maintianers", "strict"), ("maintainers", "bogus")]:
            with self.subTest(bad_scope=bad_scope, bad_enf=bad_enf):
                harness = (
                    'const crypto = require("node:crypto");\n'
                    + VALIDATOR_JS
                    + """
                    (async () => {
                      const [sha, scope, enf] = process.argv.slice(1);
                      const published = [];
                      const github = {
                        rest: { repos: { createCommitStatus: async (p) => published.push(p) } },
                      };
                      let threw = false;
                      try {
                        await evaluateProvenanceForSha({
                          github, owner: "mv2sa", repo: "example", prNumber: 9,
                          targetSha: sha, provenanceScope: scope, provenanceEnforcement: enf,
                          runUrl: "https://example.invalid/run/9",
                          core: { info: () => {}, warning: () => {} },
                        });
                      } catch (_) { threw = true; }
                      process.stdout.write(JSON.stringify({ threw, published }));
                    })();
                    """
                )
                res = subprocess.run(["node", "-e", harness, HEAD_SHA, bad_scope, bad_enf], text=True, capture_output=True, check=True)
                out = json.loads(res.stdout)
                self.assertTrue(out["threw"])
                self.assertEqual(len(out["published"]), 1)
                self.assertEqual(out["published"][0]["state"], "failure")

        # 2. prepare job preserves webhook head/before SHAs on live pulls.get failure while setting pr_open=false.
        prepare_script = PREPARE_JOB["steps"][0]["with"]["script"]
        prep_harness = (
            "const run = async (github, context, core) => {\n"
            + prepare_script
            + "\n};\n"
            + """
            (async () => {
              const outputs = {};
              const warnings = [];
              process.env.PR_NUMBER = "11";
              process.env.ENABLE_PROVENANCE_GATE = "true";
              const github = { rest: { pulls: { get: async () => { throw new Error("503"); } } } };
              const context = {
                repo: { owner: "mv2sa", repo: "example" },
                eventName: "pull_request_target",
                payload: {
                  action: "synchronize",
                  before: process.argv[1],
                  pull_request: { head: { sha: process.argv[2] } },
                },
              };
              const core = {
                setOutput: (k, v) => { outputs[k] = v; },
                warning: (m) => warnings.push(m),
              };
              await run(github, context, core);
              process.stdout.write(JSON.stringify({ outputs, warnings }));
            })();
            """
        )
        prep_res = subprocess.run(
            ["node", "-e", prep_harness, PRIOR_SHA, HEAD_SHA],
            text=True,
            capture_output=True,
            check=True,
        )
        prep_out = json.loads(prep_res.stdout)
        self.assertEqual(prep_out["outputs"]["pr_open"], "false")
        self.assertEqual(prep_out["outputs"]["lookup_failed"], "true")
        self.assertEqual(prep_out["outputs"]["has_provenance_shas"], "true")
        self.assertEqual(json.loads(prep_out["outputs"]["provenance_shas"]), [PRIOR_SHA, HEAD_SHA])
        # Intake MUST still run on lookup-failed (even when prepare exits non-zero) so mv2sa/review-gate cannot keep stale success.
        self.assertIn("!cancelled()", INTAKE_JOB["if"])
        self.assertIn("needs.prepare.outputs.lookup-failed == 'true'", INTAKE_JOB["if"])
        self.assertIn("PR lookup failed", INTAKE_JOB["steps"][0]["with"]["script"])

        # 3. Closing/merging the sole PR on a SHA must NOT enqueue provenance (preserves final witness);
        #    closing a PR that shares a SHA with an open peer MUST enqueue that SHA to unblock the peer.
        for open_peers, expected_shas in [([], []), ([{"number": 99, "head": {"sha": HEAD_SHA}}], [HEAD_SHA]),
                                          (None, [HEAD_SHA])]:
            with self.subTest(open_peers=open_peers):
                close_harness = (
                    "const run = async (github, context, core) => {\n"
                    + prepare_script
                    + "\n};\n"
                    + """
                    (async () => {
                      const [sha, peersJson] = process.argv.slice(1);
                      const outputs = {};
                      process.env.PR_NUMBER = "11";
                      process.env.ENABLE_PROVENANCE_GATE = "true";
                      const github = {
                        paginate: async () => {
                          if (peersJson === "null") throw Error("503");
                          return JSON.parse(peersJson);
                        },
                        rest: {
                          pulls: {
                            get: async () => ({ data: { state: "closed", head: { sha } } }),
                            list: () => {},
                          },
                        },
                      };
                      const context = {
                        repo: { owner: "mv2sa", repo: "example" },
                        eventName: "pull_request_target",
                        payload: { action: "closed", pull_request: { head: { sha } } },
                      };
                      await run(github, context, { setOutput: (k, v) => { outputs[k] = v; }, warning: () => {} });
                      process.stdout.write(JSON.stringify(outputs));
                    })();
                    """
                )
                cres = subprocess.run(
                    ["node", "-e", close_harness, HEAD_SHA, json.dumps(open_peers)],
                    text=True,
                    capture_output=True,
                    check=True,
                )
                cout = json.loads(cres.stdout)
                self.assertEqual(json.loads(cout["provenance_shas"]), expected_shas)


if __name__ == "__main__":
    unittest.main()
