"""Exercise the exact embedded pr-provenance:v1 validator from pr-intake.yml under Node.js."""

import copy
import hashlib
import json
from pathlib import Path
import subprocess
import unittest

import yaml


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/pr-intake.yml"
WF_DATA = yaml.safe_load(WORKFLOW.read_text())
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


def make_body(payload, *, heading="## Provenance", short_sha=HEAD_SHA[:7], extra_prefix=""):
    return (
        f"{extra_prefix}\n{heading}\n\n"
        f"- HEAD `{short_sha}` (base `main`)\n\n"
        f"<!-- pr-provenance:v1\n{json.dumps(payload, indent=2)}\n-->\n"
    )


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
            "````markdown\n"
            "```html\n"
            '<!-- pr-provenance:v1 {"forged": true} -->\n'
            "```\n"
            "````\n"
        )
        res = run_validator(make_body(payload, extra_prefix=example))
        self.assertTrue(res["ok"], res)

        dup = make_body(payload) + "\n<!-- pr-provenance:v1 {} -->\n"
        res_dup = run_validator(dup)
        self.assertFalse(res_dup["ok"])
        self.assertTrue(any("multiple un-fenced" in e for e in res_dup["errors"]))

    def test_rejects_secrets_local_paths_and_session_ids(self):
        for bad_val, expect in [
            ("sk-synthetic1234567890abcdef", "secret-like"),
            ("/home/alice/repo", "local filesystem path"),
            ("ses_01ABCDEF123456", "session/message ID"),
        ]:
            with self.subTest(bad_val=bad_val):
                payload = make_valid_payload()
                payload["current"]["base_ref"] = bad_val
                res = run_validator(make_body(payload), expected_base=bad_val)
                self.assertFalse(res["ok"])
                self.assertTrue(any(expect in e for e in res["errors"]), res)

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

    def test_workflow_serializes_provenance_by_head_sha_and_runs_on_all_surviving_events(self):
        conc = PROVENANCE_JOB["concurrency"]
        self.assertEqual(conc["group"], "pr-provenance-sha-${{ needs.intake.outputs.head-sha }}")
        self.assertFalse(conc["cancel-in-progress"])
        self.assertEqual(PROVENANCE_JOB["needs"], "intake")
        # Job 1 must emit head_sha/pr_open before any label/dispatch fast-path returns so a
        # queued edited run replaced by a labeled event still reconciles live provenance.
        intake_script = INTAKE_JOB["steps"][0]["with"]["script"]
        self.assertIn('core.setOutput("head_sha", pr.head.sha);', intake_script)
        self.assertLess(
            intake_script.index('core.setOutput("head_sha", pr.head.sha);'),
            intake_script.index('if (action === "labeled" || action === "unlabeled")'),
        )
        self.assertLess(
            intake_script.index('core.setOutput("head_sha", pr.head.sha);'),
            intake_script.index("if (isDispatch)"),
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

    def _run_gate_orchestrator(self, *, prs, perm_map, scope="maintainers", enforcement="strict", pr_number=1):
        harness = (
            'const crypto = require("node:crypto");\n'
            + VALIDATOR_JS
            + """
            (async () => {
              const cfg = JSON.parse(process.argv[1]);
              const published = [];
              const warnings = [];
              const github = {
                paginate: async () => cfg.prs,
                rest: {
                  pulls: { list: () => {} },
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
                info: () => {},
                warning: (m) => warnings.push(m),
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
                core,
              });
              process.stdout.write(JSON.stringify({ result, published, warnings }));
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
                        "permMap": perm_map,
                        "mergeBase": MERGE_BASE_SHA,
                        "targetSha": HEAD_SHA,
                        "scope": scope,
                        "enforcement": enforcement,
                        "prNumber": pr_number,
                    }
                ),
            ],
            text=True,
            capture_output=True,
            check=True,
        )
        return json.loads(res.stdout)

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
        self.assertEqual(out1["published"][0]["state"], "failure")
        self.assertIn("unable to verify author permission", out1["published"][0]["description"])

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
        self.assertEqual(out2["published"][0]["state"], "failure")
        self.assertIn("shared HEAD blocked by PR #2", out2["published"][0]["description"])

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
        self.assertEqual(out_custom["published"][0]["state"], "failure")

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
        self.assertEqual(out_custom_peer["published"][0]["state"], "failure")
        self.assertIn("shared HEAD blocked by PR #5", out_custom_peer["published"][0]["description"])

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
        self.assertEqual(out_empty_perm["published"][0]["state"], "failure")
        self.assertIn("unable to verify author permission", out_empty_perm["published"][0]["description"])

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
        self.assertEqual(out3["published"][0]["state"], "success")
        self.assertIn("Exempt", out3["published"][0]["description"])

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
        self.assertEqual(blocked["published"][0]["state"], "failure")
        self.assertIn("shared HEAD blocked by PR #2", blocked["published"][0]["description"])

        # Once Peer #2 has its own valid distinct payload, serialized run publishes BOTH digest witnesses.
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
        self.assertEqual(len(cleared["published"]), 2)
        self.assertTrue(all(p["state"] == "success" for p in cleared["published"]))
        self.assertIn(f"#2@main | OK v1 sha256:{digest2}", cleared["published"][0]["description"])
        self.assertIn(f"#1@main | OK v1 sha256:{digest1}", cleared["published"][1]["description"])

        # Exempt external primary sharing SHA with valid enforced peer #2 STILL records peer #2's digest witness!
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
        self.assertEqual(len(ext_primary["published"]), 2)
        self.assertTrue(all(p["state"] == "success" for p in ext_primary["published"]))
        self.assertIn(f"#2@main | OK v1 sha256:{digest2}", ext_primary["published"][0]["description"])
        self.assertIn("Exempt", ext_primary["published"][1]["description"])


if __name__ == "__main__":
    unittest.main()
