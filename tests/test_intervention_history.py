"""Focused regression tests for derived intervention history (item 3.8)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "intervention-history.py"
FIXTURE_PATH = REPO_ROOT / "examples" / "intervention-history-fixture.json"
PROTOCOL_PATH = REPO_ROOT / "policy" / "observation-protocol.json"


def _load_module():
    spec = importlib.util.spec_from_file_location("_mv2sa_intervention_history_test", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


IH = _load_module()


class InterventionHistoryTests(unittest.TestCase):
    def test_sanitized_fixture_derives_all_change_categories_and_segments_mid_window(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        history = IH.build_intervention_history(
            policy_snapshots=fixture["policy_snapshots"],
            workflow_revisions=fixture["workflow_revisions"],
            toolkit_versions=fixture["toolkit_versions"],
            platform_evidence=fixture["platform_evidence"],
            window_start_utc=fixture["window_start_utc"],
            window_end_utc=fixture["window_end_utc"],
        )
        self.assertFalse(history["manual_diary_required"])
        self.assertTrue(history["operational_failures_separated_from_quality"])
        self.assertTrue(history["window"]["window_segmented"])
        # 3 corroborating config interventions split the window (Jan 12 policy/pin, Jan 15T12 workflow, Jan 20 toolkit);
        # the Jan 16 platform_evidence route transition is recorded descriptively (splits_window=False)
        self.assertEqual(history["window"]["mid_window_intervention_count"], 3)
        self.assertEqual(history["summary"]["total_interventions"], 4)
        plat_its = [it for it in history["interventions"] if it["source"] == "platform_evidence"]
        self.assertEqual(len(plat_its), 1)
        self.assertFalse(plat_its[0]["splits_window"])

        cats = set(history["summary"]["interventions_by_category"])
        self.assertTrue(
            {
                "review_policy",
                "workflow_pin",
                "routing",
                "model",
                "effort",
                "prompt",
                "severity",
                "toolkit_version",
            }.issubset(cats)
        )

        inc = history["summary"]["incidents_by_kind"]
        self.assertEqual(inc["quota"], 1)
        self.assertEqual(inc["fallback"], 1)
        self.assertEqual(inc["outage"], 1)
        self.assertGreaterEqual(inc["uncertain"], 2)
        self.assertEqual(
            sum(1 for i in history["operational_incidents"] if i["kind"] == "uncertain"),
            inc["uncertain"],
        )

        # 4 segments: [Jan 1..Jan 12), [Jan 12..Jan 15T12), [Jan 15T12..Jan 20), [Jan 20..Jan 31)
        self.assertEqual(len(history["segments"]), 4)
        seg0 = history["segments"][0]
        self.assertEqual(seg0["total_observations"], 3)
        self.assertEqual(seg0["reviewer_quality"]["clean_executions"], 1)
        self.assertEqual(seg0["reviewer_quality"]["evaluated_denominator"], 1)
        self.assertEqual(seg0["reviewer_quality"]["median_exchanges"], 2.0)
        self.assertEqual(seg0["reviewer_quality"]["operational_failures_excluded_from_quality"], 2)
        self.assertEqual(seg0["operational_incidents"]["total"], 2)
        self.assertEqual(seg0["operational_incidents"]["by_kind"]["quota"], 1)
        self.assertEqual(seg0["operational_incidents"]["by_kind"]["fallback"], 1)

        seg2 = history["segments"][2]
        self.assertEqual(seg2["reviewer_quality"]["evaluated_denominator"], 1)
        self.assertEqual(seg2["reviewer_quality"]["first_pass_clean_count"], 1)
        self.assertEqual(seg2["reviewer_quality"]["first_pass_clean_rate"], 1.0)
        self.assertEqual(seg2["reviewer_quality"]["median_exchanges"], 0.0)
        self.assertEqual(seg2["operational_incidents"]["by_kind"]["outage"], 1)

        IH.verify_history_manifest(history)

    def test_sensitive_failure_details_rejected_in_both_formats(self) -> None:
        # Lightweight record with sensitive session ID in failure_category + HTTP 503
        bad_light = {
            "timestamp_utc": "2027-01-05T10:00:00Z",
            "repo": "mv2sa/agent-toolkit",
            "pr_number": 1,
            "reviewer": "spell-decomposer[bot]",
            "failure_category": "ses_secret12345678",
            "http_status": 503,
            "outcome": "failed",
        }
        with self.assertRaises(IH.HistoryError):
            IH.build_intervention_history(platform_evidence=[bad_light])

        # Delivery-baseline failure record with sensitive path in failure_category
        bad_db = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
            "pr": {"number": 2, "created_at": "2027-01-05T10:00:00Z"},
            "review_evidence": {
                "entries": [],
                "failures": [
                    {
                        "actor": "spell-decomposer[bot]",
                        "submitted": "2027-01-05T10:05:00Z",
                        "failure_category": "/home/alice/private/trace.log",
                        "http_status": 503,
                    }
                ],
            },
        }
        with self.assertRaises(IH.HistoryError):
            IH.build_intervention_history(platform_evidence=[bad_db])

        # Unrecognized non-sensitive failure category with HTTP 503 maps to generic http_503
        generic_503 = {
            "timestamp_utc": "2027-01-05T10:00:00Z",
            "repo": "mv2sa/agent-toolkit",
            "pr_number": 3,
            "reviewer": "spell-decomposer[bot]",
            "failure_category": "custom_upstream_glitch",
            "http_status": 503,
            "outcome": "failed",
        }
        hist = IH.build_intervention_history(platform_evidence=[generic_503])
        self.assertEqual(hist["operational_incidents"][0]["kind"], "outage")
        self.assertEqual(hist["operational_incidents"][0]["reason"], "http_503")

    def test_real_inventory_rules_empty_target_repo_expected_unknowns_and_disappearance(self) -> None:
        # Healthy snapshot with defaulted target-repo: "" AND expected copilot.account_allowance unknown -> NOT uncertain!
        healthy_snap = {
            "generated_at": "2027-01-01T00:00:00Z",
            "discovery_unknowns": [],
            "repositories": [
                {
                    "repo": "mv2sa/agent-toolkit",
                    "branch_rules": {"status": "known", "protected": True, "required_approving_review_count": 0},
                    "copilot": {
                        "status": "known",
                        "enabled": True,
                        "account_allowance": {"status": "unknown", "reason": "not_exposed_by_api"},
                    },
                    "provenance": {"status": "known", "effective_mode": "advisory"},
                    "workflows": {
                        "complete": True,
                        "reusable_callers": [{"workflow": "pr-review.yml", "with": {"target-repo": ""}}],
                    },
                    "unknowns": [{"field": "copilot.account_allowance", "reason": "not_exposed_by_api"}],
                }
            ],
        }
        snap2 = copy.deepcopy(healthy_snap)
        snap2["generated_at"] = "2027-01-05T00:00:00Z"
        # Snapshot 3: mv2sa/agent-toolkit disappears (only mv2sa/.github present) -> missing_repository_observation
        snap3 = {
            "generated_at": "2027-01-08T00:00:00Z",
            "discovery_unknowns": [],
            "repositories": [
                {
                    "repo": "mv2sa/.github",
                    "branch_rules": {"status": "known", "protected": True},
                    "unknowns": [],
                }
            ],
        }
        # Snapshot 4: mv2sa/agent-toolkit reappears with CHANGED branch_rules AND a genuine plan_restricted unknown
        snap4 = copy.deepcopy(healthy_snap)
        snap4["generated_at"] = "2027-01-12T00:00:00Z"
        snap4["repositories"][0]["branch_rules"]["required_approving_review_count"] = 1
        snap4["repositories"][0]["unknowns"].append({"field": "branch_rules", "reason": "plan_restricted"})

        # First verify healthy_snap + snap2 alone produce ZERO missing_policy_telemetry
        clean_hist = IH.build_intervention_history(
            policy_snapshots=[healthy_snap, snap2],
            platform_evidence=[{"submitted": "2027-01-03T00:00:00Z", "repo": "mv2sa/agent-toolkit", "pr_number": 1, "actor": "copilot"}],
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-06T00:00:00Z",
            max_gap_hours=168,
        )
        self.assertEqual(clean_hist["summary"]["uncertain_interval_count"], 0)
        self.assertFalse(clean_hist["segments"][0]["has_uncertain_interval"])

        # Now run all 4 snapshots: disappearance flagged, retained state detects policy change on return, genuine unknown flagged
        hist = IH.build_intervention_history(
            policy_snapshots=[healthy_snap, snap2, snap3, snap4],
            platform_evidence=[{"submitted": "2027-01-03T00:00:00Z", "repo": "mv2sa/agent-toolkit", "pr_number": 1, "actor": "copilot"}],
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-15T00:00:00Z",
            max_gap_hours=168,
        )
        self.assertEqual(hist["summary"]["total_interventions"], 1)
        self.assertIn("review_policy", hist["interventions"][0]["change_categories"])
        u_reasons = {u["reason"] for u in hist["uncertain_intervals"]}
        self.assertIn("missing_repository_observation", u_reasons)
        self.assertIn("missing_policy_telemetry", u_reasons)

    def test_real_delivery_baseline_v1_quality_attribution_and_route_conflicts(self) -> None:
        # Multi-entry PR 50: 2 clean entries from different reviewers + 1 nested fallback + 1 conflict + 1 quota failure
        db_records = [
            {
                "schema_version": 1,
                "record_kind": "delivery_baseline",
                "repository": {"repo": "mv2sa/.github", "default_branch": "main"},
                "pr": {"number": 50, "created_at": "2027-01-03T10:00:00Z"},
                "review_evidence": {
                    "entries": [
                        {
                            "actor": "spell-decomposer[bot]",
                            "submitted": "2027-01-03T10:15:00Z",
                            "provenance_status": "present",
                            "succeeded_model": "openai/gpt-6.2-sol#medium",
                            "fallback": False,
                            "failed_attempts": 0,
                        },
                        {
                            "actor": "copilot-pull-request-reviewer[bot]",
                            "submitted": "2027-01-03T10:20:00Z",
                            "provenance_status": "present",
                            "succeeded_model": "github/copilot#default",
                            "fallback": False,
                            "failed_attempts": 0,
                        },
                        {
                            "actor": "spell-decomposer[bot]",
                            "submitted": "2027-01-03T10:30:00Z",
                            "route": {"status": "present", "fallback": True},
                        },
                        {
                            "actor": "spell-decomposer[bot]",
                            "submitted": "2027-01-03T10:35:00Z",
                            "route": {"status": "conflict"},
                        },
                    ],
                    "failures": [
                        {
                            "actor": "copilot-pull-request-reviewer[bot]",
                            "submitted": "2027-01-03T10:05:00Z",
                            "kind": "unable_to_review",
                        }
                    ],
                },
                "observation": {"policy_cohort": "infrastructure", "substantive_exchanges": 0, "first_clean_achieved": True},
            },
            # Unenriched PR 51 (no observation key) -> clean execution, missing outcome (NOT 0.0 clean rate!)
            {
                "schema_version": 1,
                "record_kind": "delivery_baseline",
                "repository": {"repo": "mv2sa/.github", "default_branch": "main"},
                "pr": {"number": 51, "created_at": "2027-01-04T10:00:00Z"},
                "review_evidence": {
                    "entries": [
                        {
                            "actor": "spell-decomposer[bot]",
                            "submitted": "2027-01-04T10:15:00Z",
                            "provenance_status": "present",
                            "succeeded_model": "openai/gpt-6.2-sol#medium",
                        }
                    ],
                    "failures": [],
                },
            },
        ]
        hist = IH.build_intervention_history(
            policy_snapshots=[{"generated_at": "2027-01-01T00:00:00Z", "repositories": {"mv2sa/.github": {"category": "infrastructure"}}}],
            platform_evidence=db_records,
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-06T00:00:00Z",
        )
        seg = hist["segments"][0]
        rq = seg["reviewer_quality"]
        # 3 clean executions across 2 PRs: PR 50 evaluated (1/1 = 1.0), PR 51 missing outcome (1) -> rate is 1.0, NOT 0.5 or 0.33!
        self.assertEqual(rq["clean_executions"], 3)
        self.assertEqual(rq["evaluated_denominator"], 1)
        self.assertEqual(rq["missing_outcome_count"], 1)
        self.assertEqual(rq["first_pass_clean_count"], 1)
        self.assertEqual(rq["first_pass_clean_rate"], 1.0)
        # Nested route.fallback + route.status=conflict + unable_to_review all caught as operational incidents
        self.assertEqual(seg["operational_incidents"]["by_kind"]["fallback"], 1)
        self.assertEqual(seg["operational_incidents"]["by_kind"]["uncertain"], 1)
        self.assertEqual(seg["operational_incidents"]["by_kind"]["quota"], 1)
        # Neither reviewer cohort falsely received PR 50's shared PR-level observation
        for cohort_data in seg["by_cohort"].values():
            self.assertEqual(cohort_data["reviewer_quality"]["evaluated_denominator"], 0)
            self.assertIsNone(cohort_data["reviewer_quality"]["first_pass_clean_rate"])

    def test_interleaved_independent_repositories_do_not_manufacture_interventions(self) -> None:
        # Repo A on 2.4 -> Repo B on 2.5 -> Repo A still on 2.4 => 0 interventions!
        # Then Repo A upgrades 2.4 -> 2.5 => 1 intervention affecting ONLY Repo A!
        versions = [
            {"timestamp_utc": "2027-01-01T00:00:00Z", "repo": "mv2sa/repo-a", "version": "2.4.0"},
            {"timestamp_utc": "2027-01-02T00:00:00Z", "repo": "mv2sa/repo-b", "version": "2.5.0"},
            {"timestamp_utc": "2027-01-03T00:00:00Z", "repo": "mv2sa/repo-a", "version": "2.4.0"},
            {"timestamp_utc": "2027-01-04T00:00:00Z", "repo": "mv2sa/repo-a", "version": "2.5.0"},
        ]
        wf_revs = [
            {"timestamp_utc": "2027-01-01T00:00:00Z", "repo": "mv2sa/repo-a", "workflow": "pr-review.yml", "model": "gpt-6.2-sol"},
            {"timestamp_utc": "2027-01-02T00:00:00Z", "repo": "mv2sa/repo-b", "workflow": "pr-review.yml", "model": "gpt-6.3-astra"},
            {"timestamp_utc": "2027-01-03T00:00:00Z", "repo": "mv2sa/repo-a", "workflow": "pr-review.yml", "model": "gpt-6.2-sol"},
        ]
        hist = IH.build_intervention_history(toolkit_versions=versions, workflow_revisions=wf_revs)
        self.assertEqual(hist["summary"]["total_interventions"], 1)
        self.assertEqual(hist["interventions"][0]["affected_repositories"], ["mv2sa/repo-a"])
        self.assertEqual(hist["interventions"][0]["source"], "toolkit_version")

    def test_out_of_window_evidence_and_stale_final_snapshot_flagged(self) -> None:
        # Entirely pre-window evidence must STILL flag missing_policy_snapshots and missing_platform_evidence for [Jan 1, Jan 31)
        out_hist = IH.build_intervention_history(
            policy_snapshots=[{"generated_at": "2026-12-15T00:00:00Z", "repositories": {"mv2sa/.github": {"category": "infrastructure"}}}],
            platform_evidence=[{"submitted": "2026-12-20T00:00:00Z", "repo": "mv2sa/.github", "pr_number": 1, "actor": "copilot"}],
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-31T00:00:00Z",
        )
        u_reasons = {u["reason"] for u in out_hist["uncertain_intervals"]}
        self.assertIn("missing_policy_snapshots", u_reasons)
        self.assertIn("missing_platform_evidence", u_reasons)

        # Single snapshot at day zero -> trailing 30-day gap exceeds 7d max_gap_hours!
        stale_hist = IH.build_intervention_history(
            policy_snapshots=[{"generated_at": "2027-01-01T00:00:00Z", "repositories": {"mv2sa/.github": {"category": "infrastructure"}}}],
            platform_evidence=[{"submitted": "2027-01-05T00:00:00Z", "repo": "mv2sa/.github", "pr_number": 2, "actor": "copilot"}],
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-31T00:00:00Z",
            max_gap_hours=168,
        )
        self.assertIn("telemetry_gap", {u["reason"] for u in stale_hist["uncertain_intervals"]})

    def test_validate_rejects_semantically_inconsistent_digested_manifests(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        base_hist = IH.build_intervention_history(
            policy_snapshots=fixture["policy_snapshots"],
            workflow_revisions=fixture["workflow_revisions"],
            toolkit_versions=fixture["toolkit_versions"],
            platform_evidence=fixture["platform_evidence"],
            window_start_utc=fixture["window_start_utc"],
            window_end_utc=fixture["window_end_utc"],
        )

        def _re_digest(doc: dict) -> dict:
            d = copy.deepcopy(doc)
            d.pop("history_digest", None)
            d["history_digest"] = IH._canonical_digest(d)
            return d

        # 1) Nonzero total_interventions with empty interventions list
        bad1 = copy.deepcopy(base_hist)
        bad1["interventions"] = []
        with self.assertRaises(IH.HistoryError):
            IH.verify_history_manifest(_re_digest(bad1))

        # 2) Empty segments for bounded window
        bad2 = copy.deepcopy(base_hist)
        bad2["segments"] = []
        bad2["summary"]["segment_count"] = 0
        with self.assertRaises(IH.HistoryError):
            IH.verify_history_manifest(_re_digest(bad2))

        # 3) Overlapping segment boundaries
        bad3 = copy.deepcopy(base_hist)
        bad3["segments"][1]["start_utc"] = bad3["segments"][0]["start_utc"]
        with self.assertRaises(IH.HistoryError):
            IH.verify_history_manifest(_re_digest(bad3))

        # 4) Unknown triggering intervention_id
        bad4 = copy.deepcopy(base_hist)
        bad4["segments"][0]["triggering_interventions"] = ["deadbeefcafe"]
        with self.assertRaises(IH.HistoryError):
            IH.verify_history_manifest(_re_digest(bad4))

    def test_cli_baseline_binding_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            protocol = IH.OP.validate_protocol(json.loads(PROTOCOL_PATH.read_text(encoding="utf-8")))
            baseline = IH.OP.build_baseline(protocol, day_zero_utc="2027-01-01T00:00:00Z")
            baseline_path = Path(tmp) / "baseline.json"
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")

            jsonl_path = Path(tmp) / "platform.jsonl"
            jsonl_path.write_text(
                json.dumps(
                    {
                        "submitted": "2027-01-05T10:00:00Z",
                        "repo": "mv2sa/.github",
                        "pr_number": 9,
                        "actor": "spell-decomposer[bot]",
                        "substantive_exchanges": 0,
                        "first_clean_achieved": True,
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = IH.main(["derive", "--baseline", str(baseline_path), "--platform-evidence", str(jsonl_path)])
            self.assertEqual(rc, 0, buf_err.getvalue())
            out_doc = json.loads(buf_out.getvalue())
            self.assertEqual(out_doc["window"]["start_utc"], "2027-01-01T00:00:00Z")

            missing_ses = Path(tmp) / "ses_secret12345678.json"
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = IH.main(["validate", "--history", str(missing_ses)])
            self.assertEqual(rc, 1)
            self.assertNotIn("ses_secret12345678", buf_err.getvalue())
            self.assertNotIn("Traceback", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
