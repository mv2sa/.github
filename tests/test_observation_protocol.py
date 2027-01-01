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
    first_clean_at: str | None = None,
    complete: bool = True,
    attributed: bool = True,
    scope_bucket: str = "medium",
    risk_tier: str = "standard",
    model_cohort: str = "copilot+sol#medium",
    paired_eligible: bool = True,
    same_revision_pair: bool = True,
    head_sha: str | None = None,
    reviewer_observations: list | None = None,
    follow_up_escapes: dict | None = None,
) -> dict:
    rec = {
        "repo": repo,
        "pr_number": pr_number,
        "created_at": start,
        "eligible_start_at": start,
        "state": state,
        "merged_at": merged_at,
        "closed_at": closed_at,
        "head_sha": f"{pr_number:040x}" if head_sha is None else head_sha,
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
    if first_clean_at is not None:
        rec["first_clean_at"] = first_clean_at
    if reviewer_observations is not None:
        rec["reviewer_observations"] = reviewer_observations
    elif paired_eligible and same_revision_pair and rec["head_sha"] is not None:
        rec["reviewer_observations"] = [
            {
                "reviewer": "copilot-pull-request-reviewer[bot]",
                "model_cohort": "copilot",
                "head_sha": rec["head_sha"],
                "scope_verified": True,
                "substantive_exchanges": exchanges,
                "first_clean_achieved": first_clean,
            },
            {
                "reviewer": "spell-decomposer[bot]",
                "model_cohort": "sol#medium",
                "head_sha": rec["head_sha"],
                "scope_verified": True,
                "substantive_exchanges": exchanges,
                "first_clean_achieved": first_clean,
            },
        ]
    return rec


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
        self.assertNotIn("secret_unexpected_field", str(ctx.exception))

    def test_rejects_sensitive_values_in_protocol_across_json_and_markdown(self) -> None:
        protocol = json.loads(PROTOCOL_PATH.read_text(encoding="utf-8"))
        canaries = [
            ("hypothesis.statement", lambda p: p["hypothesis"].__setitem__("statement", "See /home/alice/private/notes.md")),
            ("protocol_id", lambda p: p.__setitem__("protocol_id", "ghp_1234567890abcdefghij1234567890")),
            ("prerequisite.id", lambda p: p["pre_day_zero_prerequisites"][0].__setitem__("id", "ses_abc123456789")),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for label, mutator in canaries:
                bad = copy.deepcopy(protocol)
                mutator(bad)
                bad_path = Path(tmp) / f"{label.replace('.', '_')}.json"
                bad_path.write_text(json.dumps(bad), encoding="utf-8")
                for fmt in ("json", "markdown"):
                    buf_out, buf_err = io.StringIO(), io.StringIO()
                    with redirect_stdout(buf_out), redirect_stderr(buf_err):
                        rc = OP.main(["validate", "--protocol", str(bad_path), "--format", fmt])
                    self.assertEqual(rc, 1, f"{label} ({fmt}) should fail closed")
                    self.assertEqual(buf_out.getvalue(), "")
                    self.assertNotIn("/home/alice", buf_err.getvalue())
                    self.assertNotIn("ghp_1234567890", buf_err.getvalue())
                    self.assertNotIn("ses_abc123456789", buf_err.getvalue())

    def test_malformed_json_field_types_fail_closed_without_traceback(self) -> None:
        protocol = json.loads(PROTOCOL_PATH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            # 1) Array in window.boundary_semantics
            bad_proto = copy.deepcopy(protocol)
            bad_proto["window"]["boundary_semantics"] = ["half_open_utc"]
            p_path = Path(tmp) / "bad_proto.json"
            p_path.write_text(json.dumps(bad_proto), encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(["validate", "--protocol", str(p_path)])
            self.assertEqual(rc, 1)
            self.assertNotIn("Traceback", buf_err.getvalue())

            # 2) Object in scope_bucket and numeric entry in changed_paths
            for bad_rec in (
                {**_make_eligible_pr(1), "scope_bucket": {"bad": 1}},
                {**_make_eligible_pr(2), "changed_paths": [123]},
            ):
                r_path = Path(tmp) / f"bad_rec_{bad_rec['pr_number']}.json"
                r_path.write_text(json.dumps([bad_rec]), encoding="utf-8")
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    rc = OP.main(
                        [
                            "report",
                            "--protocol",
                            str(PROTOCOL_PATH),
                            "--day-zero",
                            "2027-01-01T00:00:00Z",
                            "--evaluated-at",
                            "2027-01-31T00:00:00Z",
                            "--records",
                            str(r_path),
                        ]
                    )
                self.assertEqual(rc, 1)
                self.assertNotIn("Traceback", buf_err.getvalue())

            # 3) Array-valued draft interval reason in delivery_baseline timing
            bad_draft_reason = {
                "schema_version": 1,
                "record_kind": "delivery_baseline",
                "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
                "pr": {
                    "number": 55,
                    "state": "merged",
                    "draft": False,
                    "created_at": "2027-01-05T10:00:00Z",
                    "base_ref": "main",
                    "author_type": "User",
                },
                "merge": {"merged_at": "2027-01-06T10:00:00Z"},
                "timing": {
                    "unknown_accounting": {
                        "unknown_intervals": [{"reason": ["draft_idle"], "start": "2027-01-05T10:00:00Z", "end": "2027-01-05T11:00:00Z"}]
                    }
                },
            }
            dr_path = Path(tmp) / "bad_draft_reason.json"
            dr_path.write_text(json.dumps([bad_draft_reason]), encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--day-zero",
                        "2027-01-01T00:00:00Z",
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(dr_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertNotIn("Traceback", buf_err.getvalue())

            # 4) Digest-consistent baseline with ready_to_start_clock: true and verified: 1
            base_doc = OP.build_baseline(
                OP.validate_protocol(protocol),
                day_zero_utc="2027-01-01T00:00:00Z",
            )
            base_doc.pop("baseline_digest")
            base_doc["pre_day_zero_readiness"] = {
                "ready_to_start_clock": True,
                "verified": 1,
                "unverified": [],
            }
            base_doc["baseline_digest"] = OP._canonical_digest(base_doc)
            bad_base_path = Path(tmp) / "bad_base.json"
            bad_base_path.write_text(json.dumps(base_doc), encoding="utf-8")
            ok_rec_path = Path(tmp) / "ok_rec.json"
            ok_rec_path.write_text(json.dumps([_make_eligible_pr(1)]), encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--baseline",
                        str(bad_base_path),
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(ok_rec_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertNotIn("Traceback", buf_err.getvalue())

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

    def test_standalone_report_defaults_to_unverified_prerequisites(self) -> None:
        records = [_make_eligible_pr(i) for i in range(1, 31)]
        # Direct API default: unverified -> inconclusive
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
        )
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertIn("unverified_prerequisites", {r["code"] for r in report["inconclusive_reasons"]})

        # CLI --day-zero without --prerequisites or verified --baseline -> inconclusive
        with tempfile.TemporaryDirectory() as tmp:
            rec_path = Path(tmp) / "recs.json"
            rec_path.write_text(json.dumps(records), encoding="utf-8")
            prereq_partial = Path(tmp) / "prereq_partial.json"
            prereq_partial.write_text(json.dumps({"1.7": True, "2.7": True, "2.8": False}), encoding="utf-8")
            prereq_all = Path(tmp) / "prereq_all.json"
            prereq_all.write_text(json.dumps({"1.7": True, "2.7": True, "2.8": True}), encoding="utf-8")

            # Missing prerequisites -> exit 2 with --fail-on-inconclusive
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--day-zero",
                        "2027-01-01T00:00:00Z",
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(rec_path),
                        "--fail-on-inconclusive",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf_out.getvalue())["verdict"], "inconclusive")

            # Partial prerequisites -> inconclusive
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--day-zero",
                        "2027-01-01T00:00:00Z",
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(rec_path),
                        "--prerequisites",
                        str(prereq_partial),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf_out.getvalue())["verdict"], "inconclusive")

            # Fully verified prerequisites -> ready_for_pilot_comparison
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--day-zero",
                        "2027-01-01T00:00:00Z",
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(rec_path),
                        "--prerequisites",
                        str(prereq_all),
                        "--fail-on-inconclusive",
                    ]
                )
            self.assertEqual(rc, 0, buf_err.getvalue())
            self.assertEqual(json.loads(buf_out.getvalue())["verdict"], "ready_for_pilot_comparison")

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
        self.assertEqual(report["historical_feasibility"]["total_records"], 1)
        self.assertEqual(report["historical_feasibility"]["separated_from_prospective_input"], 1)
        self.assertEqual(report["historical_feasibility"]["duplicates_skipped"], 1)
        self.assertTrue(report["historical_feasibility"]["excluded_from_prospective_metrics"])
        pm = report["primary_exchange_metric"]
        self.assertEqual(pm["first_pass_clean_count"], 10)
        self.assertEqual(pm["eventual_clean_count"], 30)
        self.assertEqual(pm["median_exchanges"], 2.0)
        self.assertEqual(pm["p90_exchanges"], 2.0)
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

    def test_exact_half_open_utc_boundaries_interim_cutoff_and_post_window_clean(self) -> None:
        records = [
            # day_zero - 1s -> historical_feasibility
            _make_eligible_pr(1, start="2026-12-31T23:59:59Z", merged_at="2027-01-01T01:00:00Z"),
            # exact day_zero -> eligible, merged before end_utc
            _make_eligible_pr(2, start="2027-01-01T00:00:00Z", merged_at="2027-01-01T02:00:00Z", exchanges=0, first_clean=True),
            # end_utc - 1s -> eligible, merged at exact end_utc (outside half-open window -> censored, clean NOT counted)
            _make_eligible_pr(3, start="2027-01-30T23:59:59Z", merged_at="2027-01-31T00:00:00Z", exchanges=0, first_clean=True),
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
            prerequisites_verified=True,
        )
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 3)
        self.assertEqual(report["historical_feasibility"]["total_records"], 1)
        self.assertEqual(report["exclusions"]["by_reason"], {"draft_never_ready": 1, "post_window": 1})
        # PR 3 merged at exact exclusive end_utc -> right-censored, and its un-timestamped clean does NOT inflate clean rate
        self.assertEqual(report["censoring"]["open_at_window_close"], 1)
        self.assertEqual(report["censoring"]["merged_in_window"], 2)
        self.assertEqual(report["primary_exchange_metric"]["eventual_clean_count"], 2)

        # Interim report at day 10 must exclude PR 3 (started day 30) as post_window
        interim = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-11T00:00:00Z",
            records=records,
            prerequisites_verified=True,
        )
        self.assertEqual(interim["sample_and_completeness"]["eligible_starts"], 2)
        self.assertEqual(interim["exclusions"]["by_reason"]["post_window"], 2)

    def test_censoring_when_evaluated_after_window_close_and_mature_follow_ups(self) -> None:
        # PR 1 merged inside window (day 2), PR 2 merged AFTER end_utc (day 32) -> right-censored at window close
        # PR 2's post-window clean verdict must NOT count toward the frozen 30-day clean rate
        records = [
            _make_eligible_pr(
                1,
                start="2027-01-02T00:00:00Z",
                merged_at="2027-01-03T00:00:00Z",
                exchanges=1,
                first_clean=True,
                follow_up_escapes={"7d": 0, "30d": 1, "90d": None},
            ),
            _make_eligible_pr(
                2,
                start="2027-01-29T00:00:00Z",
                merged_at="2027-02-02T00:00:00Z",
                exchanges=0,
                first_clean=True,
                first_clean_at="2027-02-01T12:00:00Z",
            ),
        ]
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-04-11T00:00:00Z",
            records=records,
            prerequisites_verified=True,
        )
        self.assertEqual(report["censoring"]["open_at_window_close"], 1)
        self.assertEqual(report["censoring"]["merged_in_window"], 1)
        self.assertEqual(report["primary_exchange_metric"]["eventual_clean_count"], 1)
        self.assertEqual(report["primary_exchange_metric"]["first_pass_clean_count"], 0)
        fw = report["follow_up_windows"]
        self.assertEqual(fw["7d"]["status"], "complete_mature")
        self.assertEqual(fw["7d"]["evaluated_escapes"], 0)
        self.assertEqual(fw["30d"]["status"], "complete_mature")
        self.assertEqual(fw["30d"]["evaluated_escapes"], 1)
        self.assertEqual(fw["90d"]["status"], "mature_pending_evaluation")
        self.assertEqual(fw["90d"]["mature_count"], 1)
        self.assertEqual(fw["90d"]["mature_unknown_count"], 1)
        self.assertIsNone(fw["90d"]["evaluated_escapes"])

    def test_exact_revision_pairing_and_per_reviewer_aggregation(self) -> None:
        sha_same = "a" * 40
        sha_other = "b" * 40
        records = [
            # Two reviewers on exact same head_sha with different exchange outcomes -> valid same-revision pair
            _make_eligible_pr(
                1,
                head_sha=sha_same,
                exchanges=1,
                first_clean=True,
                paired_eligible=True,
                same_revision_pair=False,  # derived from reviewer_observations
                reviewer_observations=[
                    {
                        "reviewer": "copilot-pull-request-reviewer[bot]",
                        "model_cohort": "copilot",
                        "head_sha": sha_same,
                        "scope_verified": True,
                        "substantive_exchanges": 0,
                        "first_clean_achieved": True,
                    },
                    {
                        "reviewer": "spell-decomposer[bot]",
                        "model_cohort": "sol#medium",
                        "head_sha": sha_same,
                        "scope_verified": True,
                        "substantive_exchanges": 2,
                        "first_clean_achieved": True,
                    },
                ],
            ),
            # Mismatched SHAs between two reviewers -> NOT a same-revision pair
            _make_eligible_pr(
                2,
                head_sha=sha_same,
                exchanges=1,
                first_clean=True,
                paired_eligible=True,
                same_revision_pair=True,
                reviewer_observations=[
                    {
                        "reviewer": "copilot-pull-request-reviewer[bot]",
                        "model_cohort": "copilot",
                        "head_sha": sha_same,
                        "scope_verified": True,
                        "substantive_exchanges": 1,
                        "first_clean_achieved": True,
                    },
                    {
                        "reviewer": "spell-decomposer[bot]",
                        "model_cohort": "sol#medium",
                        "head_sha": sha_other,
                        "scope_verified": True,
                        "substantive_exchanges": 1,
                        "first_clean_achieved": True,
                    },
                ],
            ),
            # Missing head_sha cannot count as an exact-revision pair even if boolean claimed true
            _make_eligible_pr(
                3,
                head_sha=None,
                exchanges=0,
                first_clean=True,
                paired_eligible=True,
                same_revision_pair=True,
                reviewer_observations=[],
            ),
            # Lone PR head_sha + boolean without reviewer_observations cannot count as a pair
            _make_eligible_pr(
                4,
                head_sha=sha_same,
                exchanges=0,
                first_clean=True,
                paired_eligible=True,
                same_revision_pair=True,
                reviewer_observations=[],
            ),
            # Omitted scope_verified defaults to False -> cannot count as a pair
            _make_eligible_pr(
                5,
                head_sha=sha_same,
                exchanges=0,
                first_clean=True,
                paired_eligible=True,
                same_revision_pair=True,
                reviewer_observations=[
                    {"reviewer": "copilot-pull-request-reviewer[bot]", "head_sha": sha_same},
                    {"reviewer": "spell-decomposer[bot]", "head_sha": sha_same},
                ],
            ),
            # Two matching reviewer SHAs that disagree with the nominated PR head_sha -> cannot count
            _make_eligible_pr(
                6,
                head_sha=sha_same,
                exchanges=0,
                first_clean=True,
                paired_eligible=True,
                same_revision_pair=True,
                reviewer_observations=[
                    {"reviewer": "copilot-pull-request-reviewer[bot]", "head_sha": sha_other, "scope_verified": True},
                    {"reviewer": "spell-decomposer[bot]", "head_sha": sha_other, "scope_verified": True},
                ],
            ),
            # Compromised pair excluded from paired_eligible_records
            {
                **_make_eligible_pr(7, head_sha=sha_same, paired_eligible=True, same_revision_pair=True, reviewer_observations=[]),
                "compromised_pair": True,
            },
        ]
        records[2]["head_sha"] = None

        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
            prerequisites_verified=True,
        )
        sc = report["sample_and_completeness"]
        self.assertEqual(sc["compromised_pairs_excluded"], 1)
        self.assertEqual(sc["paired_eligible_records"], 6)
        self.assertEqual(sc["same_revision_pairs"], 1)
        self.assertFalse(sc["paired_cohort_meets_min_rate"])
        by_rev = report["primary_exchange_metric"]["by_reviewer"]
        self.assertEqual(by_rev["copilot-pull-request-reviewer[bot]"]["first_pass_clean_count"], 1)
        self.assertEqual(by_rev["copilot-pull-request-reviewer[bot]"]["median_exchanges"], 0.5)
        self.assertEqual(by_rev["spell-decomposer[bot]"]["first_pass_clean_count"], 0)
        self.assertEqual(by_rev["spell-decomposer[bot]"]["median_exchanges"], 1.5)

    def test_reviewer_only_evidence_cannot_make_empty_pr_measurement_ready(self) -> None:
        records = []
        for i in range(1, 31):
            sha = f"{i:040x}"
            records.append(
                _make_eligible_pr(
                    i,
                    head_sha=sha,
                    exchanges=None,
                    first_clean=None,
                    complete=True,
                    attributed=True,
                    reviewer_observations=[
                        {
                            "reviewer": "copilot-pull-request-reviewer[bot]",
                            "head_sha": sha,
                            "scope_verified": True,
                            "substantive_exchanges": 0,
                            "first_clean_achieved": True,
                        }
                    ],
                )
            )
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
            prerequisites_verified=True,
        )
        self.assertEqual(report["sample_and_completeness"]["complete_records"], 0)
        self.assertEqual(report["primary_exchange_metric"]["evaluated_clean_denominator"], 0)
        self.assertIsNone(report["primary_exchange_metric"]["median_exchanges"])
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertIn("completeness_below_threshold", {r["code"] for r in report["inconclusive_reasons"]})

    def test_open_pr_with_pre_cutoff_clean_verdict_not_double_counted_as_excluded(self) -> None:
        open_clean = _make_eligible_pr(
            1,
            state="open",
            merged_at=None,
            exchanges=1,
            first_clean=True,
            first_clean_at="2027-01-20T10:00:00Z",
            complete=True,
            attributed=True,
        )
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[open_clean],
            prerequisites_verified=True,
        )
        self.assertEqual(report["censoring"]["open_at_window_close"], 1)
        pm = report["primary_exchange_metric"]
        self.assertEqual(pm["evaluated_clean_denominator"], 1)
        self.assertEqual(pm["censored_excluded_from_percentiles"], 0)
        self.assertEqual(pm["median_exchanges"], 1.0)

    def test_unenriched_delivery_baseline_records_stay_incomplete_and_draft_crossing_day_zero(self) -> None:
        # 30 raw producer-shaped delivery_baseline v1 records (no observation enrichment)
        raw_records = []
        for i in range(1, 31):
            raw_records.append(
                {
                    "schema_version": 1,
                    "record_kind": "delivery_baseline",
                    "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
                    "pr": {
                        "number": i,
                        "state": "merged",
                        "draft": False,
                        "created_at": "2027-01-05T10:00:00Z",
                        "head_sha": f"{i:040x}",
                        "base_ref": "main",
                        "author_type": "User",
                        "labels": ["size:S"],
                        "additions": 20,
                        "deletions": 10,
                        "changed_files": 2,
                    },
                    "merge": {"merged_at": "2027-01-06T10:00:00Z"},
                    "review_evidence": {"entries": [{"reviewer": "copilot-pull-request-reviewer[bot]"}]},
                    "timing": {"window": {"censored": False}},
                    "missing_data": [],
                    "incomplete": False,
                }
            )
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=raw_records,
            prerequisites_verified=True,
        )
        # Missing primary exchange evidence prevents readiness
        self.assertEqual(report["sample_and_completeness"]["complete_records"], 0)
        self.assertEqual(report["primary_exchange_metric"]["evaluated_clean_denominator"], 0)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertIn("completeness_below_threshold", {r["code"] for r in report["inconclusive_reasons"]})

        # 1) Producer-shaped draft with authoritative pr.ready_for_review_at crossing day_zero -> eligible
        draft_crossing_explicit = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
            "pr": {
                "number": 99,
                "state": "merged",
                "draft": False,
                "created_at": "2026-12-29T10:00:00Z",
                "ready_for_review_at": "2027-01-02T12:00:00Z",
                "head_sha": "c" * 40,
                "base_ref": "main",
                "author_type": "User",
                "labels": ["size:S"],
                "additions": 20,
                "deletions": 5,
                "changed_files": 1,
            },
            "merge": {"merged_at": "2027-01-04T10:00:00Z"},
            "review_evidence": {"entries": [{"reviewer": "copilot"}]},
            "timing": {"window": {"censored": False}},
            "missing_data": [],
            "incomplete": False,
            "observation": {"substantive_exchanges": 0, "first_clean_achieved": True},
        }
        # 2) Draft created BEFORE day_zero with intervening activity in unknown_intervals (no explicit ready_for_review_at)
        #    -> must NOT be classified as historical or draft_never_ready; stays in incomplete accounting
        draft_pre_day_zero_ambiguous = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
            "pr": {
                "number": 100,
                "state": "merged",
                "draft": False,
                "created_at": "2026-12-29T10:00:00Z",
                "head_sha": "d" * 40,
                "base_ref": "main",
                "author_type": "User",
                "changed_files": 1,
                "additions": 10,
                "deletions": 2,
            },
            "merge": {"merged_at": "2027-01-04T10:00:00Z"},
            "review_evidence": {"entries": [{"reviewer": "copilot"}]},
            "timing": {
                "window": {"censored": False},
                "unknown_accounting": {
                    "unknown_intervals": [
                        {"reason": "draft_without_agent_telemetry", "start": "2026-12-29T10:00:00Z", "end": "2026-12-29T11:00:00Z"}
                    ]
                },
            },
            "missing_data": [],
            "incomplete": False,
            "observation": {"substantive_exchanges": 0, "first_clean_achieved": True},
        }
        # 3) PR created IN-WINDOW that returned to draft with a later ready_for_review trigger (no explicit ready_for_review_at)
        #    -> must NOT be excluded as draft_never_ready; stays in incomplete accounting
        re_ready_trigger_only = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
            "pr": {
                "number": 101,
                "state": "merged",
                "draft": False,
                "created_at": "2027-01-02T10:00:00Z",
                "head_sha": "e" * 40,
                "base_ref": "main",
                "author_type": "User",
                "changed_files": 1,
                "additions": 10,
                "deletions": 2,
            },
            "merge": {"merged_at": "2027-01-04T10:00:00Z"},
            "review_evidence": {"entries": [{"reviewer": "copilot"}]},
            "timing": {
                "window": {"censored": False},
                "per_review_overhead": {
                    "reviews": [
                        {"trigger_source": "ready_for_review", "trigger_at": "2027-01-03T12:00:00Z"}
                    ]
                },
            },
            "missing_data": [],
            "incomplete": False,
            "observation": {"substantive_exchanges": 0, "first_clean_achieved": True},
        }
        # 4) Open PR created in-window, reviewed after becoming ready, then converted BACK to draft (draft: True)
        #    -> must NOT be excluded as draft_never_ready; preserved as ambiguous start in incomplete accounting
        reverted_to_draft = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
            "pr": {
                "number": 102,
                "state": "open",
                "draft": True,
                "created_at": "2027-01-05T10:00:00Z",
                "head_sha": "f" * 40,
                "base_ref": "main",
                "author_type": "User",
                "changed_files": 2,
                "additions": 20,
                "deletions": 5,
            },
            "review_evidence": {"entries": [{"reviewer": "copilot"}]},
            "timing": {
                "window": {"censored": True},
                "per_review_overhead": {
                    "reviews": [
                        {"trigger_source": "ready_for_review", "trigger_at": "2027-01-06T12:00:00Z"}
                    ]
                },
            },
            "missing_data": [],
            "incomplete": True,
        }
        # 5) PR created AND merged strictly before day_zero with draft evidence but no explicit ready_for_review_at
        #    -> demonstrably historical; must NOT enter prospective starts, merges, or clean outcomes
        demonstrably_historical = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
            "pr": {
                "number": 103,
                "state": "merged",
                "draft": False,
                "created_at": "2026-12-20T10:00:00Z",
                "head_sha": "1" * 40,
                "base_ref": "main",
                "author_type": "User",
                "changed_files": 1,
                "additions": 10,
                "deletions": 2,
            },
            "merge": {"merged_at": "2026-12-22T10:00:00Z"},
            "review_evidence": {"entries": [{"reviewer": "copilot"}]},
            "timing": {
                "window": {"censored": False},
                "unknown_accounting": {
                    "unknown_intervals": [
                        {"reason": "draft_without_agent_telemetry", "start": "2026-12-20T10:00:00Z", "end": "2026-12-20T11:00:00Z"}
                    ]
                },
            },
            "missing_data": [],
            "incomplete": False,
            "observation": {"substantive_exchanges": 0, "first_clean_achieved": True},
        }
        # 6) Still-open PR returned to draft after a pre-day-zero ready_for_review trigger
        #    -> ready_upper_bound_at < day_zero_utc proves it is demonstrably historical
        pre_day_zero_open_reverted_draft = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
            "pr": {
                "number": 104,
                "state": "open",
                "draft": True,
                "created_at": "2026-12-28T10:00:00Z",
                "head_sha": "2" * 40,
                "base_ref": "main",
                "author_type": "User",
                "changed_files": 2,
                "additions": 20,
                "deletions": 5,
            },
            "review_evidence": {"entries": [{"reviewer": "copilot"}]},
            "timing": {
                "window": {"censored": True},
                "per_review_overhead": {
                    "reviews": [
                        {"trigger_source": "ready_for_review", "trigger_at": "2026-12-30T12:00:00Z"}
                    ]
                },
            },
            "missing_data": [],
            "incomplete": True,
        }
        cross_report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[
                draft_crossing_explicit,
                draft_pre_day_zero_ambiguous,
                re_ready_trigger_only,
                reverted_to_draft,
                demonstrably_historical,
                pre_day_zero_open_reverted_draft,
            ],
            prerequisites_verified=True,
        )
        # PR 99 (complete), PR 100/101/102 (incomplete ambiguous starts) -> 4 eligible; PR 103 & 104 -> historical_feasibility
        self.assertEqual(cross_report["sample_and_completeness"]["eligible_starts"], 4)
        self.assertEqual(cross_report["sample_and_completeness"]["complete_records"], 1)
        self.assertEqual(cross_report["sample_and_completeness"]["incomplete_records"], 3)
        self.assertEqual(cross_report["sample_and_completeness"]["ambiguous_draft_starts"], 3)
        self.assertEqual(cross_report["exclusions"]["total"], 0)
        self.assertEqual(cross_report["historical_feasibility"]["total_records"], 2)

        # Standalone check: demonstrably historical PRs (pre-day-zero merge OR pre-day-zero ready trigger on open reverted draft)
        hist_only_report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[demonstrably_historical, pre_day_zero_open_reverted_draft],
            prerequisites_verified=True,
        )
        self.assertEqual(hist_only_report["sample_and_completeness"]["eligible_starts"], 0)
        self.assertEqual(hist_only_report["sample_and_completeness"]["incomplete_records"], 0)
        self.assertEqual(hist_only_report["censoring"]["merged_in_window"], 0)
        self.assertEqual(hist_only_report["primary_exchange_metric"]["eventual_clean_count"], 0)
        self.assertEqual(hist_only_report["historical_feasibility"]["total_records"], 2)

        # Historical input validation rejects ambiguous crossing starts, but accepts demonstrably historical ones
        with self.assertRaises(OP.ProtocolError):
            OP.build_baseline(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                historical_records=[draft_pre_day_zero_ambiguous],
            )
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[],
                historical_records=[draft_pre_day_zero_ambiguous],
            )
        ok_baseline = OP.build_baseline(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            historical_records=[demonstrably_historical, pre_day_zero_open_reverted_draft],
        )
        self.assertEqual(ok_baseline["historical_feasibility"]["total_records"], 2)
        ok_hist_report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[],
            historical_records=[pre_day_zero_open_reverted_draft],
            prerequisites_verified=True,
        )
        self.assertEqual(ok_hist_report["historical_feasibility"]["total_records"], 1)

    def test_deduplication_case_insensitive_and_conflict_rejection(self) -> None:
        pr_a = _make_eligible_pr(10, repo="mv2sa/agent-toolkit")
        pr_dup = _make_eligible_pr(10, repo="MV2SA/agent-toolkit")
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[pr_a, pr_dup],
            prerequisites_verified=True,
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
                prerequisites_verified=True,
            )

    def test_incomplete_window_is_inconclusive(self) -> None:
        records = [_make_eligible_pr(i) for i in range(1, 32)]
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-30T23:59:59Z",
            records=records,
            prerequisites_verified=True,
        )
        self.assertFalse(report["window"]["window_complete"])
        self.assertEqual(report["window"]["complete_days_elapsed"], 29)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertIn("window_incomplete", {r["code"] for r in report["inconclusive_reasons"]})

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
        self.assertEqual(report["primary_exchange_metric"]["evaluated_clean_denominator"], 20)

    def test_safeguard_breach_blocks_verdict(self) -> None:
        records = [_make_eligible_pr(i) for i in range(1, 31)]
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=records,
            prerequisites_verified=True,
            coverage_declined=True,
        )
        self.assertEqual(report["verdict"], "blocked_safeguard")
        self.assertEqual(report["safeguard_breaches"][0]["safeguard"], "no_coverage_decline")

    def test_real_delivery_baseline_v1_schema_compatibility(self) -> None:
        merged_rec = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/.github", "default_branch": "main"},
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
            "merge": {"merged_at": "2027-01-04T15:00:00Z"},
            "review_evidence": {"entries": [{"reviewer": "copilot-pull-request-reviewer[bot]"}]},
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
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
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
            "review_evidence": {"entries": [{"reviewer": "copilot-pull-request-reviewer[bot]"}]},
            "timing": {"window": {"censored": True}},
            "missing_data": [],
            "incomplete": True,
        }
        non_default_base_rec = {
            "schema_version": 1,
            "record_kind": "delivery_baseline",
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "main"},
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
            "repository": {"repo": "mv2sa/agent-toolkit", "default_branch": "unknown"},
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
            "observation": {"substantive_exchanges": 1, "first_clean_achieved": True},
        }
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[merged_rec, open_censored_rec, non_default_base_rec, unknown_draft_rec],
            prerequisites_verified=True,
        )
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 3)
        self.assertEqual(report["exclusions"]["by_reason"], {"non_default_base": 1})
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

            # Unready baseline cannot be overridden by an all-true --prerequisites file
            all_true_prereqs = Path(tmp) / "all_true.json"
            all_true_prereqs.write_text(json.dumps({"1.7": True, "2.7": True, "2.8": True}), encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main(
                    [
                        "report",
                        "--protocol",
                        str(PROTOCOL_PATH),
                        "--baseline",
                        str(baseline_file),
                        "--prerequisites",
                        str(all_true_prereqs),
                        "--evaluated-at",
                        "2027-01-31T00:00:00Z",
                        "--records",
                        str(jsonl_path),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertIn("override", buf_err.getvalue())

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
            prerequisites_verified=True,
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
        # Percentiles strictly over verified clean outcomes (PR 101: 0, PR 201: 2; PR 401 closed-before-clean excluded)
        pm = report["primary_exchange_metric"]
        self.assertEqual(pm["evaluated_clean_denominator"], 2)
        self.assertEqual(pm["closed_before_clean_excluded_from_percentiles"], 1)
        self.assertEqual(pm["median_exchanges"], 1.0)
        self.assertEqual(pm["p90_exchanges"], 1.8)
        self.assertEqual(pm["final_coverage_invalidated_count"], 1)
        self.assertEqual(pm["separated_non_substantive_events"]["duplicate_event"], 1)
        self.assertEqual(pm["separated_non_substantive_events"]["repeat_without_fix"], 1)
        self.assertEqual(report["historical_feasibility"]["total_records"], 2)
        self.assertEqual(report["verdict"], "inconclusive")

        # Documented CLI command with combined fixture envelope preserves both historical records
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc = OP.main(
                [
                    "report",
                    "--protocol",
                    str(PROTOCOL_PATH),
                    "--day-zero",
                    "2027-01-01T00:00:00Z",
                    "--evaluated-at",
                    "2027-01-31T00:00:00Z",
                    "--records",
                    str(FIXTURE_PATH),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0, buf_err.getvalue())
        cli_report = json.loads(buf_out.getvalue())
        self.assertEqual(cli_report["historical_feasibility"]["total_records"], 2)
        self.assertTrue(cli_report["historical_feasibility"]["excluded_from_prospective_metrics"])
        self.assertEqual(cli_report["sample_and_completeness"]["eligible_starts"], 4)

    def test_regression_linkage_bridge_populates_mature_escapes_and_rejects_mismatches(self) -> None:
        # PR 1 merged 2027-01-05 (7d mature at 2027-01-31, 30d/90d immature)
        # PR 2 merged 2027-01-28 (7d/30d/90d all immature at 2027-01-31)
        # PR 3 open (unmerged)
        empty_esc = {"7d": None, "30d": None, "90d": None}
        pr1 = _make_eligible_pr(1, repo="mv2sa/agent-toolkit", start="2027-01-02T10:00:00Z", merged_at="2027-01-05T10:00:00Z", follow_up_escapes=empty_esc)
        pr2 = _make_eligible_pr(2, repo="mv2sa/agent-toolkit", start="2027-01-26T10:00:00Z", merged_at="2027-01-28T10:00:00Z", follow_up_escapes=empty_esc)
        pr3 = _make_eligible_pr(3, repo="mv2sa/agent-toolkit", state="open", start="2027-01-29T10:00:00Z", merged_at=None, exchanges=None, first_clean=False, complete=False, follow_up_escapes=empty_esc)

        # 1. observation-escapes envelope populates mature 7d escapes while keeping immature open and probable/uncertain separate!
        envelope = {
            "schema_version": 1,
            "record_kind": "observation_follow_up_escapes",
            "evaluated_at": "2027-01-31T00:00:00Z",
            "by_pr": {
                "mv2sa/agent-toolkit#1": {
                    "repo": "mv2sa/agent-toolkit",
                    "pr_number": 1,
                    "evaluated_at": "2027-01-31T00:00:00Z",
                    "follow_up_escapes": {"7d": 2, "30d": None, "90d": None},
                    "probable_total": 2,
                    "uncertain_total": 3,
                    "probable_counts": {"7d": 1, "30d": 1, "90d": 0},
                    "uncertain_counts": {"7d": 0, "30d": 2, "90d": 2},
                    "incomplete_windows": [],
                    "immature_windows": ["d30", "d90"],
                },
                "mv2sa/agent-toolkit#2": {
                    "repo": "mv2sa/agent-toolkit",
                    "pr_number": 2,
                    "evaluated_at": "2027-01-31T00:00:00Z",
                    "follow_up_escapes": {"7d": None, "30d": None, "90d": None},
                    "probable_counts": {"7d": 0, "30d": 0, "90d": 0},
                    "uncertain_counts": {"7d": 0, "30d": 0, "90d": 0},
                    "incomplete_windows": [],
                    "immature_windows": ["d7", "d30", "d90"],
                },
            },
        }
        report = OP.build_report(
            self.protocol,
            day_zero_utc="2027-01-01T00:00:00Z",
            evaluated_at_utc="2027-01-31T00:00:00Z",
            records=[pr1, pr2, pr3],
            regression_records=envelope,
            prerequisites_verified=True,
        )
        self.assertEqual(report["follow_up_windows"]["7d"]["evaluated_escapes"], 2)
        self.assertEqual(report["follow_up_windows"]["7d"]["mature_evaluated_count"], 1)
        self.assertEqual(report["follow_up_windows"]["7d"]["immature_open_count"], 1)
        self.assertEqual(report["follow_up_windows"]["30d"]["status"], "open_immature")
        self.assertEqual(report["regression_linkage_summary"], {
            "records_supplied": 2,
            "records_matched_eligible": 2,
            "probable_links_total": 2,
            "uncertain_links_total": 3,
            "incomplete_window_prs": 0,
        })
        md = OP._render_report_markdown(report)
        self.assertIn("Regression linkage joined:", md)

        # 2. Raw regression_linkage v1 JSON records also join via CLI --regressions!
        raw_reg = {
            "schema_version": 1,
            "record_kind": "regression_linkage",
            "evaluated_at": "2027-01-31T00:00:00Z",
            "repository": {"repo": "mv2sa/agent-toolkit"},
            "pr": {"number": 1, "merged": True, "merged_at": "2027-01-05T10:00:00Z"},
            "links": {"confirmed": [{"id": 1}], "probable": [{"id": 2}], "uncertain": []},
            "windows": {
                "d7": {"status": "mature_complete", "confirmed_count": 1},
                "d30": {"status": "immature_open", "confirmed_count": 1},
                "d90": {"status": "immature_open", "confirmed_count": 1},
            },
            "incomplete_windows": [],
            "immature_windows": ["d30", "d90"],
            "follow_up_escapes": {"7d": 1, "30d": None, "90d": None},
        }
        with tempfile.TemporaryDirectory() as tmp:
            rec_file = Path(tmp) / "recs.json"
            reg_file = Path(tmp) / "regs.jsonl"
            rec_file.write_text(json.dumps([pr1]), encoding="utf-8")
            reg_file.write_text(json.dumps(raw_reg) + "\n", encoding="utf-8")
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = OP.main([
                    "report",
                    "--protocol", str(PROTOCOL_PATH),
                    "--day-zero", "2027-01-01T00:00:00Z",
                    "--evaluated-at", "2027-01-31T00:00:00Z",
                    "--records", str(rec_file),
                    "--regressions", str(reg_file),
                    "--format", "json",
                ])
            self.assertEqual(rc, 0, buf_err.getvalue())
            cli_rep = json.loads(buf_out.getvalue())
            self.assertEqual(cli_rep["follow_up_windows"]["7d"]["evaluated_escapes"], 1)

        # 3. Fail-closed rejections: mismatched evaluated_at, tampered immature/incomplete count, unmerged PR escape!
        bad_eval = json.loads(json.dumps(envelope))
        bad_eval["by_pr"]["mv2sa/agent-toolkit#1"]["evaluated_at"] = "2027-01-30T00:00:00Z"
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[pr1],
                regression_records=bad_eval,
            )

        bad_imm = json.loads(json.dumps(envelope))
        bad_imm["by_pr"]["mv2sa/agent-toolkit#2"]["follow_up_escapes"]["7d"] = 0
        bad_imm["by_pr"]["mv2sa/agent-toolkit#2"]["immature_windows"] = ["d30", "d90"]
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[pr2],
                regression_records=bad_imm,
            )

        bad_unmerged = json.loads(json.dumps(envelope))
        bad_unmerged["by_pr"]["mv2sa/agent-toolkit#3"] = {
            "repo": "mv2sa/agent-toolkit",
            "pr_number": 3,
            "evaluated_at": "2027-01-31T00:00:00Z",
            "follow_up_escapes": {"7d": 0, "30d": None, "90d": None},
            "incomplete_windows": [],
            "immature_windows": [],
        }
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[pr3],
                regression_records=bad_unmerged,
            )

        # 4. Raw v1 record rejects missing window metadata, confirmed_count mismatch, explicit incomplete_windows, and unmerged PR with non-null escapes!
        for bad_raw in (
            {**raw_reg, "windows": {"d30": {"status": "immature_open", "confirmed_count": 0}, "d90": {"status": "immature_open", "confirmed_count": 0}}},
            {**raw_reg, "windows": {**raw_reg["windows"], "d7": {"status": "mature_complete", "confirmed_count": 0}}},
            {**raw_reg, "incomplete_windows": ["d7"]},
            {**raw_reg, "pr": {"number": 1, "merged": False, "merged_at": None}},
        ):
            with self.assertRaises(OP.ProtocolError):
                OP.build_report(
                    self.protocol,
                    day_zero_utc="2027-01-01T00:00:00Z",
                    evaluated_at_utc="2027-01-31T00:00:00Z",
                    records=[pr1],
                    regression_records=[bad_raw],
                )

        # 5. Envelope rejects non-list incomplete_windows / immature_windows (e.g. "d7" string)!
        bad_str_inc = json.loads(json.dumps(envelope))
        bad_str_inc["by_pr"]["mv2sa/agent-toolkit#1"]["incomplete_windows"] = "d7"
        with self.assertRaises(OP.ProtocolError):
            OP.build_report(
                self.protocol,
                day_zero_utc="2027-01-01T00:00:00Z",
                evaluated_at_utc="2027-01-31T00:00:00Z",
                records=[pr1],
                regression_records=bad_str_inc,
            )


if __name__ == "__main__":
    unittest.main()
