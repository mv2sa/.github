"""Focused regression tests for derived intervention history (item 3.8)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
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
        self.assertEqual(history["window"]["mid_window_intervention_count"], 4)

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
        # operational_incidents list matches summary counts
        self.assertEqual(
            sum(1 for i in history["operational_incidents"] if i["kind"] == "uncertain"),
            inc["uncertain"],
        )

        self.assertEqual(len(history["segments"]), 5)
        seg0 = history["segments"][0]
        self.assertEqual(seg0["total_observations"], 3)
        self.assertEqual(seg0["reviewer_quality"]["denominator"], 1)
        self.assertEqual(seg0["reviewer_quality"]["median_exchanges"], 2.0)
        self.assertEqual(seg0["reviewer_quality"]["operational_failures_excluded_from_quality"], 2)
        self.assertEqual(seg0["operational_incidents"]["total"], 2)
        self.assertEqual(seg0["operational_incidents"]["by_kind"]["quota"], 1)
        self.assertEqual(seg0["operational_incidents"]["by_kind"]["fallback"], 1)

        seg3 = history["segments"][3]
        self.assertEqual(seg3["reviewer_quality"]["denominator"], 1)
        self.assertEqual(seg3["reviewer_quality"]["first_pass_clean_count"], 1)
        self.assertEqual(seg3["reviewer_quality"]["median_exchanges"], 0.0)
        self.assertEqual(seg3["operational_incidents"]["by_kind"]["outage"], 1)

        IH.verify_history_manifest(history)

    def test_real_inventory_rules_schema_and_uncertain_interval_non_bleed(self) -> None:
        # Matches real scripts/inventory-rules.py output shape (list of repos with branch_rules, copilot, workflows, unknowns)
        snaps = [
            {
                "generated_at": "2027-01-01T00:00:00Z",
                "discovery_unknowns": [],
                "repositories": [
                    {
                        "repo": "mv2sa/agent-toolkit",
                        "branch_rules": {"status": "known", "protected": True, "required_approving_review_count": 0},
                        "copilot": {"status": "known", "enabled": True},
                        "provenance": {"status": "known", "effective_mode": "advisory"},
                        "workflows": {"complete": True, "pin_summary": {"pr-intake.yml": "1" * 40}},
                        "unknowns": [],
                    }
                ],
            },
            # Gap of 10 days (Jan 1..Jan 11) > 7d max_gap_hours -> uncertain interval [Jan 1, Jan 11)
            # Must NOT bleed into segment [Jan 11, Jan 15) or [Jan 15, Jan 31)
            {
                "generated_at": "2027-01-11T00:00:00Z",
                "discovery_unknowns": [],
                "repositories": [
                    {
                        "repo": "MV2SA/agent-toolkit",
                        "branch_rules": {"status": "known", "protected": True, "required_approving_review_count": 1},
                        "copilot": {"status": "known", "enabled": False},
                        "provenance": {"status": "known", "effective_mode": "required"},
                        "workflows": {"complete": True, "pin_summary": {"pr-intake.yml": "1" * 40}},
                        "unknowns": [],
                    }
                ],
            },
            {
                "generated_at": "2027-01-15T00:00:00Z",
                "discovery_unknowns": [],
                "repositories": [
                    {
                        "repo": "mv2sa/agent-toolkit",
                        "branch_rules": {"status": "known", "protected": True, "required_approving_review_count": 1},
                        "copilot": {"status": "known", "enabled": False},
                        "provenance": {"status": "known", "effective_mode": "required"},
                        "workflows": {"complete": True, "pin_summary": {"pr-intake.yml": "1" * 40}},
                        "unknowns": [],
                    }
                ],
            },
        ]
        hist = IH.build_intervention_history(
            policy_snapshots=snaps,
            platform_evidence=[
                {
                    "submitted": "2027-01-12T10:00:00Z",
                    "repo": "mv2sa/agent-toolkit",
                    "pr_number": 10,
                    "actor": "copilot-pull-request-reviewer[bot]",
                    "substantive_exchanges": 0,
                    "first_clean_achieved": True,
                }
            ],
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-31T00:00:00Z",
            max_gap_hours=168,
        )
        # Branch/copilot/provenance diff derived across differing repo casing
        self.assertEqual(hist["summary"]["total_interventions"], 1)
        self.assertIn("review_policy", hist["interventions"][0]["change_categories"])
        # Segment 0 [Jan 1, Jan 11) overlaps telemetry_gap [Jan 1, Jan 11); Segment 1 [Jan 11, Jan 31) does NOT!
        self.assertEqual(len(hist["segments"]), 2)
        self.assertTrue(hist["segments"][0]["has_uncertain_interval"])
        self.assertFalse(hist["segments"][1]["has_uncertain_interval"])

    def test_real_delivery_baseline_v1_flattened_review_evidence_and_no_double_counting(self) -> None:
        # Matches real scripts/delivery-baseline.py v1 flattened review_evidence.entries and failures[].kind
        db_records = [
            # Multi-entry PR: 1 clean entry + 1 fallback entry + 1 copilot unable_to_review failure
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
                            "provenance_status": "present",
                            "succeeded_model": "azure/gpt-6.3-astra#medium",
                            "fallback": True,
                            "failed_attempts": 1,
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
            # Second PR shifting spell-decomposer cleanly from openai/gpt-6.2-sol#medium -> azure/gpt-6.3-astra#high
            {
                "schema_version": 1,
                "record_kind": "delivery_baseline",
                "repository": {"repo": "mv2sa/.github", "default_branch": "main"},
                "pr": {"number": 51, "created_at": "2027-01-05T10:00:00Z"},
                "review_evidence": {
                    "entries": [
                        {
                            "actor": "spell-decomposer[bot]",
                            "submitted": "2027-01-05T10:15:00Z",
                            "provenance_status": "present",
                            "succeeded_model": "azure/gpt-6.3-astra#high",
                            "fallback": False,
                            "failed_attempts": 0,
                        }
                    ],
                    "failures": [],
                },
                "observation": {"policy_cohort": "infrastructure", "substantive_exchanges": 1, "first_clean_achieved": True},
            },
            # Third PR with provenance_status: absent -> flagged uncertain
            {
                "schema_version": 1,
                "record_kind": "delivery_baseline",
                "repository": {"repo": "mv2sa/.github", "default_branch": "main"},
                "pr": {"number": 52, "created_at": "2027-01-06T10:00:00Z"},
                "review_evidence": {
                    "entries": [
                        {
                            "actor": "spell-decomposer[bot]",
                            "submitted": "2027-01-06T10:15:00Z",
                            "provenance_status": "absent",
                            "succeeded_model": None,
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
            window_end_utc="2027-01-31T00:00:00Z",
        )
        # Flattened succeeded_model shift derived cleanly (routing, model, effort)
        self.assertEqual(hist["summary"]["total_interventions"], 1)
        self.assertEqual(hist["interventions"][0]["change_categories"], ["effort", "model", "routing"])
        # PR 50 observation metrics attributed ONCE (not double-counted across its 2 clean entries)
        seg0 = hist["segments"][0]
        self.assertEqual(seg0["reviewer_quality"]["first_pass_clean_count"], 1)
        self.assertEqual(seg0["reviewer_quality"]["evaluated_clean_denominator"], 1)
        self.assertEqual(seg0["operational_incidents"]["by_kind"]["fallback"], 1)
        self.assertEqual(seg0["operational_incidents"]["by_kind"]["quota"], 1)
        # PR 52 provenance_status=absent flagged uncertain
        seg1 = hist["segments"][1]
        self.assertEqual(seg1["operational_incidents"]["by_kind"]["uncertain"], 1)

    def test_all_failed_route_attempts_without_outcome_classified_as_operational_failure(self) -> None:
        ev = {
            "timestamp_utc": "2027-01-05T10:00:00Z",
            "repo": "mv2sa/agent-toolkit",
            "pr_number": 1,
            "reviewer": "spell-decomposer[bot]",
            "route": {
                "status": "present",
                "succeeded": None,
                "attempts": [
                    {"provider": "openai", "model": "gpt-6.3-astra", "effort": "medium", "outcome": "failed", "failure_category": "quota"},
                    {"provider": "azure", "model": "gpt-6.3-astra", "effort": "medium", "outcome": "failed", "failure_category": "http-5xx"},
                ],
            },
        }
        hist = IH.build_intervention_history(
            platform_evidence=[ev],
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-31T00:00:00Z",
        )
        seg = hist["segments"][0]
        self.assertEqual(seg["reviewer_quality"]["denominator"], 0)
        self.assertEqual(seg["operational_incidents"]["by_kind"]["quota"], 1)

    def test_missing_telemetry_and_snapshot_gaps_flagged_as_uncertain(self) -> None:
        empty_hist = IH.build_intervention_history(
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-31T00:00:00Z",
        )
        reasons = {u["reason"] for u in empty_hist["uncertain_intervals"]}
        self.assertIn("missing_policy_snapshots", reasons)
        self.assertIn("missing_platform_evidence", reasons)
        self.assertEqual(len(empty_hist["operational_incidents"]), 2)
        self.assertEqual(empty_hist["summary"]["incidents_by_kind"]["uncertain"], 2)
        self.assertTrue(empty_hist["segments"][0]["has_uncertain_interval"])

        gap_hist = IH.build_intervention_history(
            policy_snapshots=[
                {
                    "generated_at": "2027-01-01T00:00:00Z",
                    "repositories": {"mv2sa/.github": {"review_policy": "unknown"}},
                },
                {
                    "generated_at": "2027-01-05T00:00:00Z",
                    "repositories": {"mv2sa/.github": {"review_policy": "required"}},
                },
            ],
            window_start_utc="2027-01-01T00:00:00Z",
            window_end_utc="2027-01-31T00:00:00Z",
            max_gap_hours=24,
        )
        gap_reasons = {u["reason"] for u in gap_hist["uncertain_intervals"]}
        self.assertIn("missing_policy_telemetry", gap_reasons)
        self.assertIn("telemetry_gap", gap_reasons)

    def test_cli_baseline_binding_jsonl_malformed_inputs_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Generate a real frozen 3.7 baseline manifest
            protocol = IH.OP.validate_protocol(json.loads(PROTOCOL_PATH.read_text(encoding="utf-8")))
            baseline = IH.OP.build_baseline(protocol, day_zero_utc="2027-01-01T00:00:00Z")
            baseline_path = Path(tmp) / "baseline.json"
            baseline_path.write_text(json.dumps(baseline), encoding="utf-8")

            # Write individual JSONL platform evidence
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

            # Valid --baseline + --platform-evidence JSONL
            hist_path = Path(tmp) / "history.json"
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = IH.main(["derive", "--baseline", str(baseline_path), "--platform-evidence", str(jsonl_path)])
            self.assertEqual(rc, 0, buf_err.getvalue())
            out_doc = json.loads(buf_out.getvalue())
            self.assertEqual(out_doc["window"]["start_utc"], "2027-01-01T00:00:00Z")
            self.assertEqual(out_doc["window"]["end_utc"], "2027-01-31T00:00:00Z")
            hist_path.write_text(buf_out.getvalue(), encoding="utf-8")

            # Validate derived artifact
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = IH.main(["validate", "--history", str(hist_path)])
            self.assertEqual(rc, 0, buf_err.getvalue())
            self.assertTrue(json.loads(buf_out.getvalue())["valid"])

            # Conflicting --window-start with --baseline fails closed
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = IH.main(
                    [
                        "derive",
                        "--baseline",
                        str(baseline_path),
                        "--window-start",
                        "2027-01-02T00:00:00Z",
                        "--window-end",
                        "2027-01-31T00:00:00Z",
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("conflicts", buf_err.getvalue())

            # Tampered baseline digest fails closed
            tampered_base = dict(baseline)
            tampered_base["window"] = {**baseline["window"], "start_utc": "2027-01-02T00:00:00Z"}
            tampered_base_path = Path(tmp) / "tampered_base.json"
            tampered_base_path.write_text(json.dumps(tampered_base), encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = IH.main(["derive", "--baseline", str(tampered_base_path)])
            self.assertEqual(rc, 1)
            self.assertIn("integrity", buf_err.getvalue())

            # Malformed bundle (non-dict policy snapshot item, empty affected_repositories, minimal validate doc) -> exit 1, no traceback
            for name, payload, cmd in (
                ("non_dict_snap.json", {"policy_snapshots": ["bad"]}, ["derive", "--bundle"]),
                (
                    "empty_repos.json",
                    {"workflow_revisions": [{"timestamp_utc": "2027-01-05T00:00:00Z", "workflow": "pr-review.yml", "affected_repositories": []}]},
                    ["derive", "--bundle"],
                ),
                (
                    "minimal_hist.json",
                    {
                        "schema_version": 1,
                        "record_kind": "intervention_history",
                        "manual_diary_required": False,
                        "operational_failures_separated_from_quality": True,
                        "history_digest": "000000000000",
                    },
                    ["validate", "--history"],
                ),
            ):
                p = Path(tmp) / name
                p.write_text(json.dumps(payload), encoding="utf-8")
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    rc = IH.main(cmd + [str(p)])
                self.assertEqual(rc, 1, f"{name} should fail closed")
                self.assertNotIn("Traceback", buf_err.getvalue())

            # Session ID in missing path is redacted from stderr
            missing_ses = Path(tmp) / "ses_secret12345678.json"
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = IH.main(["validate", "--history", str(missing_ses)])
            self.assertEqual(rc, 1)
            self.assertNotIn("ses_secret12345678", buf_err.getvalue())
            self.assertNotIn("Traceback", buf_err.getvalue())


if __name__ == "__main__":
    unittest.main()
