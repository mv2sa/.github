"""Focused regression tests for the 30-day observation protocol (item 3.7)."""

from __future__ import annotations

import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout


REPO_ROOT = Path(__file__).resolve().parent.parent
PROTOCOL_PATH = REPO_ROOT / "policy" / "observation-protocol.json"
CATALOG_PATH = REPO_ROOT / "policy" / "catalog.json"
FIXTURE_PATH = REPO_ROOT / "examples" / "observation-protocol-30d-fixture.json"
SCRIPT_PATH = REPO_ROOT / "scripts" / "observation-protocol.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("_mv2sa_observation_protocol_test", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


OP = _load_module()


def _make_eligible_pr(
    pr_number: int,
    *,
    repo: str = "mv2sa/agent-toolkit",
    start: str = "2027-01-05T10:00:00Z",
    merged_at: str | None = "2027-01-06T10:00:00Z",
    closed_at: str | None = None,
    state: str = "merged",
    exchanges: int | None = 1,
    first_clean: bool | None = True,
    complete: bool = True,
    attributed: bool = True,
    scope_bucket: str = "medium",
    risk_tier: str = "standard",
    model_cohort: str = "copilot+sol#medium",
    paired_eligible: bool = True,
    same_revision_pair: bool = True,
    follow_up_escapes: dict | None = None,
) -> dict:
    return {
        "repo": repo,
        "pr_number": pr_number,
        "created_at": start,
        "eligible_start_at": start,
        "state": state,
        "merged_at": merged_at,
        "closed_at": closed_at,
        "head_sha": f"{pr_number:040x}",
        "author_type": "ai_assisted",
        "is_default_base": True,
        "changed_files": 4,
        "total_lines": 200,
        "scope_bucket": scope_bucket,
        "risk_tier": risk_tier,
        "model_cohort": model_cohort,
        "paired_eligible": paired_eligible,
        "same_revision_pair": same_revision_pair,
        "complete": complete,
        "reviewer_attributed": attributed,
        "substantive_exchanges": exchanges,
        "first_clean_achieved": first_clean,
        "follow_up_escapes": follow_up_escapes or {"7d": 0, "30d": None, "90d": None},
    }


class ObservationProtocolValidationTests(unittest.TestCase):
    def test_committed_protocol_validates_against_catalog(self) -> None:
        protocol = json.loads(PROTOCOL_PATH.read_text(encoding="utf-8"))
        catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        validated = OP.validate_protocol(protocol, catalog=catalog)
        self.assertEqual(validated["protocol_id"], "mv2sa-30d-observation-protocol")
        self.assertEqual(validated["window"]["duration_days"], 30)
        self.assertEqual(validated["hypothesis"]["target_relative_reduction"], 0.25)
        self.assertEqual(validated["hypothesis"]["status"], "hypothesis_untested")
        self.assertEqual(validated["hypothesis"]["historical_data_role"], "feasibility_only")
        self.assertEqual(OP._canonical_digest(validated), OP._canonical_digest(protocol))
        self.assertEqual(len(OP._canonical_digest(validated)), 12)

    def test_rejects_retired_repo_enrollment_and_invalid_catalog(self) -> None:
        protocol = json.loads(PROTOCOL_PATH.read_text(encoding="utf-8"))
        catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        bad = copy.deepcopy(protocol)
        bad["enrolled_repositories"]["repositories"]["mv2sa/bolhufasLaw"] = {
            "category": "applications",
            "primary_exchange_cohort": True,
        }
        with self.assertRaises(OP.ProtocolError):
            OP.validate_protocol(bad, catalog=catalog)

        bad_catalog = copy.deepcopy(catalog)
        bad_catalog["schema_version"] = 99
        with self.assertRaises(OP.ProtocolError):
            OP.validate_protocol(protocol, catalog=bad_catalog)

    def test_rejects_implicit_enrollment_and_unknown_keys(self) -> None:
        protocol = json.loads(PROTOCOL_PATH.read_text(encoding="utf-8"))
        bad_implicit = copy.deepcopy(protocol)
        bad_implicit["enrolled_repositories"]["implicit_enrollment"] = True
        with self.assertRaises(OP.ProtocolError):
            OP.validate_protocol(bad_implicit)

        bad_key = copy.deepcopy(protocol)
        bad_key["secret_unexpected_field"] = 123
        with self.assertRaises(OP.ProtocolError) as ctx:
            OP.validate_protocol(bad_key)
        # Untrusted key name is not echoed in diagnostics
        self.assertNotIn("secret_unexpected_field", str(ctx.exception))

    def test_rejects_duplicate_json_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "dup.json"
            bad_path.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            with self.assertRaises(OP.ProtocolError):
                OP._read_json(str(bad_path), "dup")


class ObservationBaselineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.protocol = OP.validate_protocol(json.loads(PROTOCOL_PATH.read_text(encoding="utf-8")))

    def test_baseline_exact_utc_boundaries_and_prerequisites(self) -> None:
        baseline = OP.build_baseline(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            prerequisites_status={
                "1.7": {"verified": True, "evidence_ref": "mv2sa/.github#63"},
                "2.7": {"verified": True, "evidence_ref": "mv2sa/.github#62"},
                "2.8": {"verified": False},
            },
        )
        self.assertEqual(baseline["window"]["start_utc"], "2027-01-01T00:00:00Z")
        self.assertEqual(baseline["window"]["end_utc"], "2027-01-31T00:00:00Z")
        self.assertEqual(baseline["window"]["duration_days"], 30)
        self.assertEqual(baseline["window"]["duration_seconds"], 30 * 86400)
        self.assertFalse(baseline["pre_day_zero_readiness"]["ready_to_start_clock"])
        self.assertEqual(len(baseline["pre_day_zero_readiness"]["verified"]), 2)
        self.assertEqual(len(baseline["pre_day_zero_readiness"]["unverified"]), 1)
        self.assertEqual(baseline["hypothesis"]["status"], "hypothesis_untested")

    def test_baseline_rejects_prospective_record_in_historical_and_sensitive_refs(self) -> None:
        with self.assertRaises(OP.ProtocolError):
            OP.build_baseline(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                historical_records=[_make_eligible_pr(1, start="2027-01-01T00:00:00Z")],
            )
        with self.assertRaises(OP.ProtocolError):
            OP.build_baseline(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                prerequisites_status={
                    "1.7": {"verified": True, "evidence_ref": "/home/alice/secret/run.log"},
                },
            )

    def test_cli_require_prerequisites_exits_2_when_unverified(self) -> None:
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc = OP.main(
                [
                    "baseline",
                    "--protocol",
                    str(PROTOCOL_PATH),
                    "--day-zero",
                    "2027-01-01T00:00:00Z",
                    "--require-prerequisites",
                ]
            )
        self.assertEqual(rc, 2, buf_err.getvalue())
        self.assertFalse(json.loads(buf_out.getvalue())["pre_day_zero_readiness"]["ready_to_start_clock"])


class ObservationReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.protocol = OP.validate_protocol(json.loads(PROTOCOL_PATH.read_text(encoding="utf-8")))

    def test_ready_30_day_report_with_immature_follow_ups_and_separate_historical(self) -> None:
        records = []
        for i in range(1, 11):
            records.append(
                _make_eligible_pr(
                    i,
                    start="2027-01-02T00:00:00Z",
                    merged_at="2027-01-03T00:00:00Z",
                    exchanges=0,
                    first_clean=True,
                )
            )
        for i in range(11, 29):
            records.append(
                _make_eligible_pr(
                    i,
                    start="2027-01-19T00:00:00Z",
                    merged_at="2027-01-20T00:00:00Z",
                    exchanges=2,
                    first_clean=True,
                )
            )
        for i in range(29, 31):
            records.append(
                _make_eligible_pr(
                    i,
                    start="2027-01-27T00:00:00Z",
                    merged_at="2027-01-28T00:00:00Z",
                    exchanges=1,
                    first_clean=True,
                )
            )
        # Mix in a historical record (pre-day-zero) into records AND pass it in historical_records
        hist_pr = _make_eligible_pr(
            900,
            start="2026-12-20T00:00:00Z",
            merged_at="2026-12-21T00:00:00Z",
            exchanges=5,
        )
        records.append(hist_pr)

        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
            historical_records=[hist_pr],
            prerequisites_verified=True,
        )
        self.assertEqual(report["verdict"], "ready_for_pilot_comparison")
        self.assertTrue(report["window"]["window_complete"])
        self.assertEqual(report["window"]["complete_days_elapsed"], 30)
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 30)
        self.assertTrue(report["sample_and_completeness"]["paired_cohort_meets_min_rate"])
        # Historical PR was quarantined, deduplicated across sources, and never counted in eligible starts
        self.assertEqual(report["historical_feasibility"]["total_records"], 1)
        self.assertEqual(report["historical_feasibility"]["separated_from_prospective_input"], 1)
        self.assertEqual(report["historical_feasibility"]["duplicates_skipped"], 1)
        self.assertTrue(report["historical_feasibility"]["excluded_from_prospective_metrics"])
        # Primary exchange metric
        pm = report["primary_exchange_metric"]
        self.assertEqual(pm["first_pass_clean_count"], 10)
        self.assertEqual(pm["eventual_clean_count"], 30)
        self.assertEqual(pm["median_exchanges"], 2.0)
        self.assertEqual(pm["p90_exchanges"], 2.0)
        # Follow-up 7/30/90-day windows stay open when immature
        fw = report["follow_up_windows"]
        self.assertEqual(fw["7d"]["status"], "open_immature")
        self.assertEqual(fw["7d"]["mature_count"], 28)
        self.assertEqual(fw["7d"]["immature_open_count"], 2)
        self.assertFalse(fw["7d"]["immature_coerced_to_zero"])
        self.assertEqual(fw["30d"]["status"], "open_immature")
        self.assertEqual(fw["30d"]["immature_open_count"], 30)
        self.assertIsNone(fw["30d"]["evaluated_escapes"])
        self.assertEqual(fw["90d"]["status"], "open_immature")
        self.assertEqual(fw["90d"]["immature_open_count"], 30)
        self.assertIsNone(fw["90d"]["evaluated_escapes"])
        self.assertEqual(report["hypothesis"]["status"], "hypothesis_untested")
        self.assertEqual(report["hypothesis"]["target_relative_reduction"], 0.25)

    def test_exact_half_open_utc_boundaries_and_draft_ready(self) -> None:
        records = [
            # day_zero - 1s -> historical_feasibility
            _make_eligible_pr(1, start="2026-12-31T23:59:59Z", merged_at="2027-01-01T01:00:00Z"),
            # exact day_zero -> eligible
            _make_eligible_pr(2, start="2027-01-01T00:00:00Z", merged_at="2027-01-01T02:00:00Z"),
            # end_utc - 1s -> eligible
            _make_eligible_pr(3, start="2027-01-30T23:59:59Z", merged_at="2027-01-31T00:00:00Z"),
            # exact end_utc -> post_window excluded
            _make_eligible_pr(4, start="2027-01-31T00:00:00Z", merged_at="2027-01-31T02:00:00Z"),
            # draft created before day_zero, marked ready inside window -> eligible
            {
                "repo": "mv2sa/agent-toolkit",
                "pr_number": 5,
                "created_at": "2026-12-30T10:00:00Z",
                "ready_for_review_at": "2027-01-02T10:00:00Z",
                "draft": False,
                "state": "merged",
                "merged_at": "2027-01-03T10:00:00Z",
                "complete": True,
                "reviewer_attributed": True,
                "substantive_exchanges": 0,
                "first_clean_achieved": True,
            },
            # draft never ready -> excluded as draft_never_ready
            {
                "repo": "mv2sa/agent-toolkit",
                "pr_number": 6,
                "created_at": "2027-01-10T10:00:00Z",
                "draft": True,
                "state": "open",
            },
        ]
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
        )
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 3)
        self.assertEqual(report["historical_feasibility"]["total_records"], 1)
        self.assertEqual(
            report["exclusions"]["by_reason"],
            {"draft_never_ready": 1, "post_window": 1},
        )

    def test_censoring_when_evaluated_after_window_close_and_mature_follow_ups(self) -> None:
        # PR 1 merged inside window (day 2), PR 2 merged AFTER end_utc (day 32) -> right-censored at window close
        records = [
            _make_eligible_pr(
                1,
                start="2027-01-02T00:00:00Z",
                merged_at="2027-01-03T00:00:00Z",
                follow_up_escapes={"7d": 0, "30d": 1, "90d": None},
            ),
            _make_eligible_pr(
                2,
                start="2027-01-29T00:00:00Z",
                merged_at="2027-02-02T00:00:00Z",
            ),
        ]
        # Evaluate 100 days after day_zero: 7d and 30d are complete_mature, 90d is mature_pending_evaluation
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-04-11T00:00:00Z",
            records=records,
        )
        self.assertEqual(report["censoring"]["open_at_window_close"], 1)
        self.assertEqual(report["censoring"]["merged_in_window"], 1)
        fw = report["follow_up_windows"]
        self.assertEqual(fw["7d"]["status"], "complete_mature")
        self.assertEqual(fw["7d"]["evaluated_escapes"], 0)
        self.assertEqual(fw["30d"]["status"], "complete_mature")
        self.assertEqual(fw["30d"]["evaluated_escapes"], 1)
        self.assertEqual(fw["90d"]["status"], "mature_pending_evaluation")
        self.assertEqual(fw["90d"]["mature_count"], 1)
        self.assertEqual(fw["90d"]["mature_unknown_count"], 1)
        self.assertIsNone(fw["90d"]["evaluated_escapes"])

    def test_deduplication_case_insensitive_and_conflict_rejection(self) -> None:
        pr_a = _make_eligible_pr(10, repo="mv2sa/agent-toolkit")
        pr_dup = _make_eligible_pr(10, repo="MV2SA/agent-toolkit")
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[pr_a, pr_dup],
        )
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 1)
        self.assertEqual(report["sample_and_completeness"]["input_duplicates_skipped"], 1)

        pr_conflict = _make_eligible_pr(10, repo="mv2sa/agent-toolkit", exchanges=3)
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[pr_a, pr_conflict],
            )

    def test_incomplete_window_is_inconclusive(self) -> None:
        records = [_make_eligible_pr(i) for i in range(1, 32)]
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-30T23:59:59Z",
            records=records,
        )
        self.assertFalse(report["window"]["window_complete"])
        self.assertEqual(report["window"]["complete_days_elapsed"], 29)
        self.assertEqual(report["verdict"], "inconclusive")
        codes = {r["code"] for r in report["inconclusive_reasons"]}
        self.assertIn("window_incomplete", codes)

    def test_low_completeness_censoring_and_mode_discrepancies_are_inconclusive(self) -> None:
        records = [_make_eligible_pr(i) for i in range(1, 21)]
        for i in range(21, 31):
            records.append(
                _make_eligible_pr(
                    i,
                    state="open",
                    merged_at=None,
                    exchanges=None,
                    first_clean=False,
                    complete=False,
                    attributed=False,
                )
            )
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
            unexplained_mode_discrepancies=2,
            prerequisites_verified=False,
        )
        self.assertEqual(report["verdict"], "inconclusive")
        codes = {r["code"] for r in report["inconclusive_reasons"]}
        self.assertTrue(
            {
                "completeness_below_threshold",
                "attribution_below_threshold",
                "excessive_attrition_or_censoring",
                "unexplained_mode_discrepancies",
                "unverified_prerequisites",
            }.issubset(codes)
        )
        self.assertEqual(report["censoring"]["open_at_window_close"], 10)
        self.assertEqual(report["primary_exchange_metric"]["eligible_denominator"], 30)
        self.assertEqual(report["primary_exchange_metric"]["evaluated_uncensored_denominator"], 20)

    def test_safeguard_breach_blocks_verdict(self) -> None:
        records = [_make_eligible_pr(i) for i in range(1, 31)]
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
            coverage_declined=True,
        )
        self.assertEqual(report["verdict"], "blocked_safeguard")
        self.assertEqual(report["safeguard_breaches"][0]["safeguard"], "no_coverage_decline")

    def test_real_delivery_baseline_v1_schema_compatibility(self) -> None:
        # Matches exact field names emitted by scripts/delivery-baseline.py
        merged_rec = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {
                "repo": "mv2sa/.github",
                "default_branch": "main",
            },
            "pr": {
                "number": 77,
                "state": "merged",
                "draft": False,
                "created_at": "2027-01-04T10:00:00Z",
                "head_sha": "a" * 40,
                "base_ref": "main",
                "author_type": "User",
                "labels": ["size:S", "human:tradeoff-review"],
                "additions": 30,
                "deletions": 15,
                "changed_files": 2,
            },
            "merge": {
                "merged_at": "2027-01-04T15:00:00Z",
            },
            "review_evidence": {
                "entries": [{"reviewer": "copilot-pull-request-reviewer[bot]"}],
            },
            "timing": {"window": {"censored": False}},
            "missing_data": [],
            "incomplete": False,
            "observation": {
                "substantive_exchanges": 0,
                "first_clean_achieved": True,
                "model_cohort": "copilot+sol#medium",
            },
        }
        open_censored_rec = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {
                "repo": "mv2sa/agent-toolkit",
                "default_branch": "main",
            },
            "pr": {
                "number": 78,
                "state": "open",
                "draft": False,
                "created_at": "2027-01-29T10:00:00Z",
                "head_sha": "b" * 40,
                "base_ref": "main",
                "author_type": "User",
                "labels": ["size:M"],
                "additions": 100,
                "deletions": 20,
                "changed_files": 3,
            },
            "review_evidence": {
                "entries": [{"reviewer": "copilot-pull-request-reviewer[bot]"}],
            },
            "timing": {"window": {"censored": True}},
            "missing_data": [],
            "incomplete": True,
        }
        non_default_base_rec = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {
                "repo": "mv2sa/agent-toolkit",
                "default_branch": "main",
            },
            "pr": {
                "number": 79,
                "state": "merged",
                "draft": False,
                "created_at": "2027-01-10T10:00:00Z",
                "base_ref": "release-v1",
                "author_type": "User",
                "changed_files": 1,
                "additions": 10,
                "deletions": 2,
            },
            "merge": {"merged_at": "2027-01-10T12:00:00Z"},
            "review_evidence": {"entries": []},
            "missing_data": [],
            "incomplete": False,
        }
        unknown_draft_rec = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {
                "repo": "mv2sa/agent-toolkit",
                "default_branch": "unknown",
            },
            "pr": {
                "number": 80,
                "state": "merged",
                "draft": "unknown",
                "created_at": "2027-01-11T10:00:00Z",
                "base_ref": "unknown",
                "author_type": "User",
                "changed_files": 1,
                "additions": 10,
                "deletions": 2,
            },
            "merge": {"merged_at": "2027-01-11T12:00:00Z"},
            "review_evidence": {"entries": [{"reviewer": "copilot"}]},
            "missing_data": [],
            "incomplete": False,
        }
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[merged_rec, open_censored_rec, non_default_base_rec, unknown_draft_rec],
        )
        # 77, 78, 80 eligible; 79 excluded as non_default_base
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 3)
        self.assertEqual(report["exclusions"]["by_reason"], {"non_default_base": 1})
        # 77 and 78 (open-only censored) are complete; 80 has unknown draft/base -> stays incomplete
        self.assertEqual(report["sample_and_completeness"]["complete_records"], 2)
        self.assertEqual(report["sample_and_completeness"]["incomplete_records"], 1)
        self.assertEqual(report["sample_and_completeness"]["reviewer_attributed_records"], 3)
        self.assertEqual(report["censoring"]["open_at_window_close"], 1)
        self.assertEqual(report["matching_strata"]["by_scope_bucket"], {"medium": 1, "small": 2})
        self.assertEqual(report["matching_strata"]["by_risk_tier"]["high"], 1)

    def test_rejects_malformed_booleans_negative_ints_and_missing_terminal_ts(self) -> None:
        bad_bool = _make_eligible_pr(1)
        bad_bool["complete"] = "false"
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[bad_bool],
            )

        bad_state = _make_eligible_pr(2, state="merged", merged_at=None)
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[bad_state],
            )

        bad_cohort = _make_eligible_pr(3, model_cohort="/home/alice/secret")
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[bad_cohort],
            )

    def test_jsonl_input_baseline_tamper_conflict_and_oserror_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            jsonl_path = Path(tmp) / "records.jsonl"
            lines = [json.dumps(_make_eligible_pr(i)) for i in range(1, 4)]
            jsonl_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            baseline_file = Path(tmp) / "baseline.json"
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "baseline",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--day-zero",
                        "2027-01-01T00:00:00Z",
                    ]
                )
            self.assertEqual(rc, 0, buf_err.getvalue())
            baseline_file.write_text(buf_out.getvalue(), encoding="utf-8")

            # Valid JSONL report via --baseline
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--baseline",
                        str(baseline_file),
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(jsonl_path),
                    ]
                )
            self.assertEqual(rc, 0, buf_err.getvalue())
            self.assertEqual(json.loads(buf_out.getvalue())["sample_and_completeness"]["eligible_starts"], 3)

            # Conflicting --baseline and --day-zero fails closed
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--baseline",
                        str(baseline_file),
                        "--day-zero",
                        "2027-01-02T00:00:00Z",
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(jsonl_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("conflicts", buf_err.getvalue())

            # Tampered baseline manifest fails digest verification
            tampered = json.loads(baseline_file.read_text(encoding="utf-8"))
            tampered["window"]["start_utc"] = "2027-01-02T00:00:00Z"
            baseline_file.write_text(json.dumps(tampered), encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--baseline",
                        str(baseline_file),
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(jsonl_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("integrity", buf_err.getvalue())

            # Missing file (OSError) returns exit 1 with sanitized stderr (no traceback)
            missing_file = Path(tmp) / "does-not-exist.json"
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(["validate", "--protocol", str(missing_file)])
            self.assertEqual(rc, 1)
            self.assertNotIn("Traceback", buf_err.getvalue())

    def test_sanitized_fixture_and_cli_commands(self) -> None:
        fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        report = OP.build_report(
            self.protocol,
            day_zero_utc=fixture["day_zero_utc"],
            evaluated_at_utc=fixture["evaluated_at_utc"],
            records=fixture["records"],
            historical_records=fixture["historical_records"],
        )
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 4)
        self.assertEqual(report["exclusions"]["total"], 4)
        self.assertEqual(
            report["exclusions"]["by_reason"],
            {
                "bot_authored": 1,
                "non_primary_exchange_cohort": 1,
                "post_window": 1,
                "unenrolled_repository": 1,
            },
        )
        self.assertEqual(report["censoring"]["open_at_window_close"], 1)
        self.assertEqual(report["censoring"]["closed_without_merge_before_clean"], 1)
        self.assertEqual(report["censoring"]["convergence_cap_reached"], 1)
        self.assertEqual(report["primary_exchange_metric"]["final_coverage_invalidated_count"], 1)
        self.assertEqual(report["primary_exchange_metric"]["separated_non_substantive_events"]["duplicate_event"], 1)
        self.assertEqual(report["primary_exchange_metric"]["separated_non_substantive_events"]["repeat_without_fix"], 1)
        self.assertEqual(report["historical_feasibility"]["total_records"], 2)
        self.assertEqual(report["verdict"], "inconclusive")

        with tempfile.TemporaryDirectory() as tmp:
            baseline_file = Path(tmp) / "baseline.json"
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(["validate", "--protocol", str(PROTOCOL_PATH), "--catalog", str(CATALOG_PATH)])
            self.assertEqual(rc, 0, buf_err.getvalue())
            self.assertTrue(json.loads(buf_out.getvalue())["valid"])

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "baseline",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--catalog",
                        str(CATALOG_PATH),
                        "--day-zero",
                        "2027-01-01T00:00:00Z",
                    ]
                )
            self.assertEqual(rc, 0, buf_err.getvalue())
            baseline_file.write_text(buf_out.getvalue(), encoding="utf-8")

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--baseline",
                        str(baseline_file),
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(FIXTURE_PATH),
                        "--format",
                        "markdown",
                        "--fail-on-inconclusive",
                    ]
                )
            self.assertEqual(rc, 2, buf_err.getvalue())
            self.assertIn("30-Day Observation Report", buf_out.getvalue())
            self.assertIn("open_immature", buf_out.getvalue())


if __name__ == "__main__":
    unittest.main()
