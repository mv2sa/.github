import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MOD = runpy.run_path(str(ROOT / "scripts" / "review-findings.py"))
analyze, load_records = MOD["analyze"], MOD["_load_records"]
safe_timestamp, earlier = MOD["_safe_timestamp"], MOD["_earlier"]
safe_ref = MOD["_safe_ref"]
finding_digest = runpy.run_path(str(ROOT / "scripts" / "review-evidence.py"))["_finding_digest"]

FIXTURE = ROOT / "tests" / "fixtures" / "review-findings" / "multi-round.json"
EXPECTED = ROOT / "tests" / "fixtures" / "review-findings" / "multi-round.expected.json"


class ReviewFindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze(load_records(FIXTURE))
        cls.expected = json.loads(EXPECTED.read_text(encoding="utf-8"))
        cls.by_id = {finding["finding_id"]: finding for finding in cls.report["findings"]}

    def test_known_multiround_relations_match_expected_answers(self):
        expected = self.expected
        self.assertEqual(self.report["summary"]["finding_observations"], expected["finding_observations"])
        self.assertEqual(
            self.report["summary"]["exact_duplicate_observations"],
            expected["exact_duplicate_observations"],
        )
        self.assertEqual(self.report["summary"]["duplicate_clusters"], expected["duplicate_clusters"])
        self.assertEqual(self.report["summary"]["unknown_relationships"], expected["unknown_relationships"])
        self.assertEqual(self.report["summary"]["infrastructure_failures"], expected["infrastructure_failures"])
        self.assertEqual(self.report["coverage"]["status"], expected["coverage"])
        self.assertEqual(
            {key: row["relationship"] for key, row in self.by_id.items()},
            expected["relationships"],
        )
        for finding_id, status in expected["relationship_statuses"].items():
            self.assertEqual(self.by_id[finding_id]["relationship_status"], status, finding_id)

    def test_normalized_findings_keep_revision_location_category_and_digest(self):
        finding = self.by_id["comment:101:0"]
        self.assertEqual(finding["head"], "2" * 40)
        self.assertEqual(finding["reviewer"], "custom")
        self.assertEqual(finding["path"], "src/a.py")
        self.assertEqual(finding["line"], 10)
        self.assertEqual(finding["severity"], "P1")
        self.assertEqual(finding["category"], "correctness")
        self.assertEqual(finding["evidence_digest"], "a" * 64)
        self.assertNotIn("title", finding)
        self.assertNotIn("evidence", finding)

    def test_unknown_reference_is_not_guessed_from_matching_text(self):
        finding = self.by_id["comment:107:0"]
        self.assertEqual(finding["relationship"], "unknown")
        self.assertEqual(finding["relationship_status"], "unknown")
        self.assertIn("absent", finding["relationship_reason"])

    def test_same_pattern_at_a_different_location_is_not_auto_classified(self):
        fixture = load_records(FIXTURE)[0]
        extra = dict(fixture["findings"][0])
        extra.update(
            finding_id="comment:108:0",
            source_id=108,
            head="8" * 40,
            path="src/other.py",
            submitted="2026-03-09T10:00:00Z",
            round=8,
            base_ref="release",
            base_sha="c" * 40,
            relationship=None,
            related_finding=None,
        )
        fixture["evidence"].append({
            "source": "comment",
            "id": 108,
            "actor": "custom",
            "head": "8" * 40,
            "submitted": "2026-03-09T10:00:00Z",
            "state": "needs-changes",
            "round": 8,
            "mode": "full",
            "base": "release",
            "baseSha": "c" * 40,
            "benchmark": False,
            "advisory": False,
        })
        fixture["findings"].append(extra)
        report = analyze([fixture])
        finding = next(row for row in report["findings"] if row["finding_id"] == "comment:108:0")
        self.assertEqual(finding["relationship"], "unknown")
        self.assertIsNone(finding["related_finding"])

    def test_regression_requires_a_present_clean_full_round(self):
        fixture = load_records(FIXTURE)[0]
        fixture["findingCoverage"] = [
            dict(row, status="missing") if row["finding_id"] == "comment:102" else row
            for row in fixture["findingCoverage"]
        ]
        report = analyze([fixture])
        finding = next(row for row in report["findings"] if row["finding_id"] == "comment:103:0")
        self.assertEqual(finding["relationship"], "unknown")
        self.assertIn("present structured marker", finding["relationship_reason"])

    def test_explicit_incomplete_source_coverage_blocks_clean_regression_and_keeps_findings(self):
        fixture = load_records(FIXTURE)[0]
        event_ids = {100, 102, 103}
        finding_ids = {"comment:100:0", "comment:103:0", "comment:103:1"}
        coverage_ids = {f"comment:{event_id}" for event_id in event_ids}
        scoped = dict(
            fixture,
            evidence=[row for row in fixture["evidence"] if row.get("id") in event_ids],
            findings=[row for row in fixture["findings"] if row["finding_id"] in finding_ids],
            findingCoverage=[
                row for row in fixture["findingCoverage"] if row["finding_id"] in coverage_ids
            ],
            failures=[],
            dismissedReviews=[],
            unresolvedWrappers=[],
            invalid=[],
        )
        clean_review = next(row for row in scoped["evidence"] if row["id"] == 102)
        clean_review["coverage"] = "INCOMPLETE"

        report = analyze([scoped])
        regression = next(row for row in report["findings"] if row["finding_id"] == "comment:103:0")
        clean_coverage = next(
            row for row in report["finding_coverage"] if row["finding_id"] == "comment:102"
        )
        self.assertEqual(regression["relationship"], "unknown")
        self.assertEqual(clean_coverage["review_coverage"], "INCOMPLETE")
        self.assertEqual(report["coverage"]["status"], "incomplete")

        blocker_fixture = load_records(FIXTURE)[0]
        blocker = next(row for row in blocker_fixture["findings"] if row["finding_id"] == "comment:100:0")
        blocker_event = next(row for row in blocker_fixture["evidence"] if row.get("id") == 100)
        blocker_event["coverage"] = "INCOMPLETE"
        blocker_record = dict(
            blocker_fixture,
            evidence=[blocker_event],
            findings=[blocker],
            findingCoverage=[
                row for row in blocker_fixture["findingCoverage"]
                if row["finding_id"] == "comment:100"
            ],
            failures=[],
            dismissedReviews=[],
            unresolvedWrappers=[],
            invalid=[],
        )
        blocker_report = analyze([blocker_record])
        retained_blocker = next(
            row for row in blocker_report["findings"] if row["finding_id"] == "comment:100:0"
        )
        blocker_coverage = next(
            row for row in blocker_report["finding_coverage"] if row["finding_id"] == "comment:100"
        )
        self.assertEqual(retained_blocker["severity"], "P1")
        self.assertEqual(blocker_coverage["review_coverage"], "INCOMPLETE")
        self.assertEqual(blocker_report["coverage"]["status"], "incomplete")

    def test_coverage_reconciles_counts_and_event_identity_before_regression(self):
        fixture = load_records(FIXTURE)[0]
        fixture["findings"] = [
            finding for finding in fixture["findings"]
            if finding["finding_id"] != "comment:100:0"
        ]
        report = analyze([fixture])
        coverage = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:100")
        self.assertEqual(coverage["status"], "invalid")
        self.assertTrue(report["incomplete"])

        fixture = load_records(FIXTURE)[0]
        row = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:102")
        row["reviewer"] = "other-reviewer"
        report = analyze([fixture])
        finding = next(row for row in report["findings"] if row["finding_id"] == "comment:103:0")
        coverage = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:102")
        self.assertEqual(coverage["status"], "invalid")
        self.assertEqual(finding["relationship"], "unknown")

    def test_present_marker_findings_must_agree_with_review_verdict(self):
        fixture = load_records(FIXTURE)[0]
        event = next(row for row in fixture["evidence"] if row["source"] == "comment" and row["id"] == 100)
        coverage = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:100")
        event["state"] = coverage["verdict"] = "approved"
        report = analyze([fixture])
        row = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:100")
        self.assertEqual(row["status"], "invalid")

        fixture = load_records(FIXTURE)[0]
        event = next(row for row in fixture["evidence"] if row["source"] == "comment" and row["id"] == 102)
        coverage = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:102")
        event["state"] = coverage["verdict"] = "needs-changes"
        report = analyze([fixture])
        row = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:102")
        self.assertEqual(row["status"], "invalid")

        fixture = load_records(FIXTURE)[0]
        extra = dict(fixture["findings"][0])
        extra.update(
            finding_id="comment:102:0",
            source_id=102,
            head="3" * 40,
            submitted="2026-03-03T10:00:00Z",
            round=3,
            line=11,
            evidence_digest="f" * 64,
            relationship=None,
            related_finding=None,
        )
        fixture["findings"].append(extra)
        coverage = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:102")
        coverage["finding_count"] = 1
        report = analyze([fixture])
        row = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:102")
        regression = next(row for row in report["findings"] if row["finding_id"] == "comment:103:0")
        self.assertEqual(row["status"], "invalid")
        self.assertEqual(regression["relationship"], "unknown")

    def test_relationships_and_duplicate_clusters_require_eligible_source_coverage(self):
        for invalid_event, expected_finding in ((100, "comment:101:0"), (101, "comment:101:0")):
            with self.subTest(invalid_event=invalid_event):
                fixture = load_records(FIXTURE)[0]
                row = next(
                    row for row in fixture["findingCoverage"]
                    if row["finding_id"] == f"comment:{invalid_event}"
                )
                row["status"] = "invalid"
                row["invalid_count"] = 1
                report = analyze([fixture])
                finding = next(
                    row for row in report["findings"]
                    if row["finding_id"] == expected_finding
                )
                self.assertEqual(finding["relationship"], "unknown")
                self.assertEqual(finding["relationship_status"], "unknown")
                self.assertTrue(report["incomplete"])
                if invalid_event == 101:
                    self.assertFalse(
                        any(
                            member["finding_id"].startswith("comment:101:")
                            for cluster in report["duplicate_clusters"]
                            for member in cluster["members"]
                        )
                    )

    def test_sparse_marker_indexes_invalidate_coverage(self):
        fixture = load_records(FIXTURE)[0]
        original = next(row for row in fixture["findings"] if row["finding_id"] == "comment:100:0")
        sparse = dict(original, finding_id="comment:100:1", index=1)
        fixture["findings"] = [
            row for row in fixture["findings"] if row["finding_id"] != "comment:100:0"
        ]
        fixture["findings"].append(sparse)

        report = analyze([fixture])
        coverage = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:100")
        relationship = next(row for row in report["findings"] if row["finding_id"] == "comment:101:0")
        self.assertEqual(coverage["status"], "invalid")
        self.assertTrue(report["incomplete"])
        self.assertEqual(relationship["relationship"], "unknown")

    def test_dismissed_reviews_are_excluded_and_unresolved_wrappers_are_unknown(self):
        fixture = load_records(FIXTURE)[0]
        event = next(row for row in fixture["evidence"] if row.get("source") == "comment" and row["id"] == 100)
        finding = next(row for row in fixture["findings"] if row["finding_id"] == "comment:100:0")
        coverage = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:100")
        minimal = {
            **fixture,
            "evidence": [event],
            "findings": [finding],
            "findingCoverage": [coverage],
            "failures": [],
            "invalid": [],
            "dismissedReviews": [{
                "actor": "reviewer[bot]",
                "head": "9" * 40,
                "id": 901,
                "submitted": "2026-03-09T10:00:00Z",
                "state": "DISMISSED",
            }],
            "unresolvedWrappers": [],
        }
        dismissed_report = analyze([minimal])
        dismissed = next(
            row for row in dismissed_report["finding_coverage"]
            if row["finding_id"] == "review:901"
        )
        self.assertEqual((dismissed["status"], dismissed["exclusion"]), ("excluded", "dismissed"))
        self.assertEqual(dismissed_report["coverage"]["status"], "complete")

        unresolved = dict(
            minimal,
            dismissedReviews=[],
            unresolvedWrappers=[{
                "actor": "unknown-reviewer[bot]",
                "head": "8" * 40,
                "id": 902,
                "submitted": "2026-03-10T10:00:00Z",
            }],
        )
        unresolved_report = analyze([unresolved])
        wrapper = next(
            row for row in unresolved_report["finding_coverage"]
            if row["finding_id"] == "review:902"
        )
        self.assertEqual(wrapper["status"], "unknown")
        self.assertEqual(unresolved_report["coverage"]["status"], "incomplete")

    def test_scope_dependent_relationships_require_known_base_scope(self):
        fixture = load_records(FIXTURE)[0]
        for event in fixture["evidence"]:
            if event.get("source") == "comment" and event.get("id") in (100, 101):
                event.pop("base", None)
                event.pop("baseSha", None)
        for finding in fixture["findings"]:
            if finding["source"] == "comment" and finding["source_id"] in (100, 101):
                finding["base_ref"] = None
                finding["base_sha"] = None

        report = analyze([fixture])
        by_id = {row["finding_id"]: row for row in report["findings"]}
        for finding_id in ("comment:101:0", "comment:101:1"):
            self.assertEqual(by_id[finding_id]["relationship"], "unknown")
            self.assertIn("scopes must be known", by_id[finding_id]["relationship_reason"])

        baseline = analyze([load_records(FIXTURE)[0]])
        contradiction = next(
            row for row in baseline["findings"]
            if row["finding_id"] == "comment:103:1"
        )
        self.assertEqual(contradiction["relationship"], "unknown")
        self.assertIn("scopes must be known", contradiction["relationship_reason"])

    def test_unknown_revision_cannot_form_a_finding_or_duplicate_cluster(self):
        fixture = load_records(FIXTURE)[0]
        for event_id in (100, 101):
            event = next(
                row for row in fixture["evidence"]
                if row["source"] == "comment" and row["id"] == event_id
            )
            event["head"] = None
            coverage = next(
                row for row in fixture["findingCoverage"]
                if row["finding_id"] == f"comment:{event_id}"
            )
            coverage["head"] = None
            for finding in fixture["findings"]:
                if finding["source_id"] == event_id:
                    finding["head"] = None
        report = analyze([fixture])
        self.assertTrue(report["incomplete"])
        self.assertFalse(
            any(
                member["finding_id"].startswith(("comment:100:", "comment:101:"))
                for cluster in report["duplicate_clusters"]
                for member in cluster["members"]
            )
        )
        self.assertTrue(
            all(
                finding["head"] is not None
                for finding in report["findings"]
            )
        )

    def test_sibling_reference_to_a_later_marker_item_remains_unknown(self):
        fixture = load_records(FIXTURE)[0]
        finding = next(row for row in fixture["findings"] if row["finding_id"] == "comment:101:1")
        finding["related_finding"] = "comment:101:2"
        report = analyze([fixture])
        finding = next(row for row in report["findings"] if row["finding_id"] == "comment:101:1")
        self.assertEqual(finding["relationship"], "unknown")
        self.assertIn("cannot be verified as earlier", finding["relationship_reason"])

    def test_timezone_offsets_are_compared_as_utc_instants(self):
        later = safe_timestamp("2026-03-01T09:00:00-05:00")
        earlier_utc = safe_timestamp("2026-03-01T10:00:00Z")
        self.assertEqual(later, "2026-03-01T14:00:00.000000Z")
        self.assertEqual(earlier_utc, "2026-03-01T10:00:00.000000Z")
        self.assertFalse(earlier(
            {"source": "comment", "source_id": 100, "index": 0, "round": 1, "submitted": later},
            {"source": "comment", "source_id": 101, "index": 0, "round": 2, "submitted": earlier_utc},
        ))
        self.assertTrue(earlier(
            {"source": "comment", "source_id": 100, "index": 0, "round": 1,
             "submitted": safe_timestamp("2026-03-01T09:00:00+02:00")},
            {"source": "comment", "source_id": 101, "index": 0, "round": 2, "submitted": earlier_utc},
        ))
        self.assertIsNone(safe_timestamp("2026-03-01T09:00:00"))

    def test_round_counters_are_not_compared_across_base_refs(self):
        target = {
            "source": "comment",
            "source_id": 100,
            "index": 0,
            "round": 4,
            "submitted": "2026-03-01T10:00:00Z",
            "scope": {"base_ref": "main", "base_sha": "b" * 40},
        }
        finding = {
            "source": "comment",
            "source_id": 105,
            "index": 0,
            "round": 1,
            "submitted": "2026-03-05T10:00:00Z",
            "scope": {"base_ref": "release", "base_sha": "c" * 40},
        }
        self.assertTrue(earlier(target, finding))

        fixture = load_records(FIXTURE)[0]
        source_finding = next(row for row in fixture["findings"] if row["finding_id"] == "comment:105:0")
        source_event = next(
            row for row in fixture["evidence"]
            if row["source"] == "comment" and row["id"] == 105
        )
        source_coverage = next(
            row for row in fixture["findingCoverage"]
            if row["finding_id"] == "comment:105"
        )
        source_finding["round"] = source_event["round"] = source_coverage["round"] = 1
        report = analyze([fixture])
        finding = next(row for row in report["findings"] if row["finding_id"] == "comment:105:0")
        self.assertEqual(finding["relationship"], "scope_change")

    def test_git_compatible_base_refs_are_accepted(self):
        self.assertEqual(safe_ref("release=v2"), "release=v2")
        self.assertIsNone(safe_ref("release..v2"))

        fixture = load_records(FIXTURE)[0]
        for finding in fixture["findings"]:
            if finding["source"] == "comment":
                finding["base_ref"] = "release=v2"
        for event in fixture["evidence"]:
            if event.get("source") == "comment" and event.get("base"):
                event["base"] = "release=v2"
        report = analyze([fixture])
        self.assertEqual(len(report["findings"]), len(fixture["findings"]))

    def test_equivalent_single_line_ranges_share_a_duplicate_cluster(self):
        fixture = load_records(FIXTURE)[0]
        source = next(row for row in fixture["findings"] if row["finding_id"] == "comment:101:0")
        equivalent = dict(source)
        equivalent.update(
            finding_id="comment:101:3",
            index=3,
            start_line=source["line"],
            relationship=None,
            related_finding=None,
        )
        fixture["findings"].append(equivalent)
        coverage = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:101")
        coverage["finding_count"] = 4

        report = analyze([fixture])
        cluster = next(
            cluster for cluster in report["duplicate_clusters"]
            if any(member["finding_id"] == "comment:101:3" for member in cluster["members"])
        )
        self.assertEqual(
            [member["finding_id"] for member in cluster["members"]],
            ["comment:101:0", "comment:101:2", "comment:101:3"],
        )

    def test_distinct_backtick_evidence_digests_do_not_cluster(self):
        left = dict(
            title="Check `subjectA`.",
            evidence="The failing call is `verifyA()`.",
            suggestion=None,
            category="correctness",
            severity="P1",
        )
        right = {**left, "title": "Check `subjectB`.", "evidence": "The failing call is `verifyB()`."}
        left_digest = finding_digest(left)
        right_digest = finding_digest(right)
        self.assertNotEqual(left_digest, right_digest)

        fixture = load_records(FIXTURE)[0]
        first = next(row for row in fixture["findings"] if row["finding_id"] == "comment:101:0")
        second = next(row for row in fixture["findings"] if row["finding_id"] == "comment:101:2")
        first["evidence_digest"] = left_digest
        second["evidence_digest"] = right_digest
        report = analyze([fixture])
        self.assertFalse(
            any(
                {"comment:101:0", "comment:101:2"}.issubset(
                    {member["finding_id"] for member in cluster["members"]}
                )
                for cluster in report["duplicate_clusters"]
            )
        )

    def test_duplicate_representative_uses_timestamps_across_base_refs(self):
        fixture = load_records(FIXTURE)[0]
        source = next(row for row in fixture["findings"] if row["finding_id"] == "comment:105:0")
        event = next(
            row for row in fixture["evidence"]
            if row["source"] == "comment" and row["id"] == 105
        )
        coverage = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:105")
        later_time = "2026-03-06T10:00:00Z"
        fixture["evidence"].append({
            **event,
            "id": 108,
            "submitted": later_time,
            "round": 1,
            "base": "main",
            "baseSha": "b" * 40,
        })
        fixture["findingCoverage"].append({
            **coverage,
            "finding_id": "comment:108",
            "submitted": later_time,
            "round": 1,
            "status": "present",
            "finding_count": 1,
            "invalid_count": 0,
            "verdict": event["state"],
        })
        later = dict(source)
        later.update(
            finding_id="comment:108:0",
            source_id=108,
            submitted=later_time,
            round=1,
            base_ref="main",
            base_sha="b" * 40,
            relationship=None,
            related_finding=None,
        )
        fixture["findings"].append(later)

        report = analyze([fixture])
        cluster = next(
            cluster for cluster in report["duplicate_clusters"]
            if any(member["finding_id"] == "comment:108:0" for member in cluster["members"])
        )
        self.assertEqual(
            [member["finding_id"] for member in cluster["members"]],
            ["comment:105:0", "comment:108:0"],
        )
        later_finding = next(row for row in report["findings"] if row["finding_id"] == "comment:108:0")
        self.assertEqual(later_finding["duplicate_of"], "comment:105:0")

    def test_duplicate_items_use_numeric_marker_index_for_equal_timestamps(self):
        fixture = load_records(FIXTURE)[0]
        source = next(row for row in fixture["findings"] if row["finding_id"] == "comment:101:0")
        for index in range(3, 10):
            filler = dict(source)
            filler.update(
                finding_id=f"comment:101:{index}",
                index=index,
                path=f"src/filler-{index}.py",
                relationship=None,
                related_finding=None,
            )
            fixture["findings"].append(filler)
        later_item = dict(source)
        later_item.update(
            finding_id="comment:101:10",
            index=10,
            relationship=None,
            related_finding=None,
        )
        fixture["findings"].append(later_item)
        coverage = next(row for row in fixture["findingCoverage"] if row["finding_id"] == "comment:101")
        coverage["finding_count"] = 11

        report = analyze([fixture])
        cluster = next(
            cluster for cluster in report["duplicate_clusters"]
            if any(member["finding_id"] == "comment:101:10" for member in cluster["members"])
        )
        self.assertEqual(
            [member["finding_id"] for member in cluster["members"]],
            ["comment:101:0", "comment:101:2", "comment:101:10"],
        )

    def test_regression_rejects_unknown_or_changed_intervening_scope(self):
        for change in ("head", "scope"):
            with self.subTest(change=change):
                fixture = load_records(FIXTURE)[0]
                event = next(
                    row for row in fixture["evidence"]
                    if row["source"] == "comment" and row["id"] == 102
                )
                coverage = next(
                    row for row in fixture["findingCoverage"]
                    if row["finding_id"] == "comment:102"
                )
                if change == "head":
                    event["head"] = None
                    coverage["head"] = None
                else:
                    event["base"] = "release"
                    event["baseSha"] = "c" * 40
                report = analyze([fixture])
                finding = next(row for row in report["findings"] if row["finding_id"] == "comment:103:0")
                self.assertEqual(finding["relationship"], "unknown")

    def test_diagnostics_project_malformed_input_to_safe_scalars(self):
        fixture = load_records(FIXTURE)[0]
        secret = "private review text must not be emitted"
        fixture["findings"][0]["source_id"] = {"body": secret}
        fixture["findingCoverage"][0]["reviewer"] = {"body": secret}
        fixture["findingCoverage"][0]["exclusion"] = [secret]
        fixture["failures"][0].update(
            actor={"body": secret},
            id={"body": secret},
            submitted={"body": secret},
            kind={"body": secret},
        )
        fixture["evidence"][1]["route"]["attempts"][0]["failure_category"] = {"body": secret}
        fixture["invalid"] = [{"id": {"body": secret}, "reason": secret}]
        encoded = json.dumps(analyze([fixture]), sort_keys=True)
        self.assertNotIn(secret, encoded)
        self.assertIn('"reviewer": null', encoded)
        self.assertIn('"kind": "unknown"', encoded)

    def test_unparsed_review_metadata_marks_finding_coverage_invalid(self):
        record = load_records(FIXTURE)[0]
        record["invalid"] = [{"id": 900, "reason": "malformed_review_meta"}]
        report = analyze([record])
        self.assertEqual(report["coverage"]["by_status"]["invalid"], 1)
        invalid = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:900")
        self.assertEqual(invalid["status"], "invalid")
        self.assertTrue(report["incomplete"])

    def test_unknown_benchmark_status_is_not_treated_as_missing_or_in_scope(self):
        record = load_records(FIXTURE)[0]
        record["evidence"].append({
            "source": "comment",
            "id": 901,
            "actor": "custom",
            "head": "9" * 40,
            "submitted": "2026-03-10T10:00:00Z",
            "state": "approved",
            "round": 8,
            "mode": "full",
            "base": "release",
            "baseSha": "c" * 40,
            "benchmark": None,
            "advisory": False,
        })
        report = analyze([record])
        coverage = next(row for row in report["finding_coverage"] if row["finding_id"] == "comment:901")
        self.assertEqual(coverage["status"], "unknown")
        self.assertEqual(report["coverage"]["by_status"]["unknown"], 1)
        self.assertTrue(report["incomplete"])

    def test_finding_identity_and_revision_must_match_source_review(self):
        fixture = load_records(FIXTURE)[0]
        fixture["findings"][0]["finding_id"] = "comment:101:0"
        report = analyze([fixture])
        self.assertTrue(report["incomplete"])
        self.assertIn(
            {"repo": "mv2sa/example", "number": 81, "source_id": 100},
            report["invalid_findings"],
        )

        fixture = load_records(FIXTURE)[0]
        fixture["findings"][0]["head"] = "9" * 40
        report = analyze([fixture])
        self.assertTrue(report["incomplete"])
        self.assertIn(
            {"repo": "mv2sa/example", "number": 81, "source_id": 100},
            report["invalid_findings"],
        )

    def test_invalid_paths_and_conflicting_finding_ids_make_report_incomplete(self):
        fixture = load_records(FIXTURE)[0]
        bad = dict(fixture["findings"][0])
        bad.update(finding_id="comment:100:1", source_id=100, path="../outside")
        fixture["findings"].append(bad)
        conflict = dict(fixture["findings"][0])
        conflict.update(path="src/changed.py")
        fixture["findings"].append(conflict)
        report = analyze([fixture])
        self.assertTrue(report["incomplete"])
        self.assertIn(
            {"repo": "mv2sa/example", "number": 81, "source_id": 100},
            report["invalid_findings"],
        )
        self.assertIn(
            {
                "repo": "mv2sa/example",
                "number": 81,
                "finding_id": "comment:100:0",
                "reason": "conflicting_finding_id",
            },
            report["invalid_findings"],
        )
        self.assertNotIn("comment:100:0", {row["finding_id"] for row in report["findings"]})

    def test_conflicting_pr_snapshots_are_rejected(self):
        record = load_records(FIXTURE)[0]
        changed = dict(record, head="9" * 40)
        with self.assertRaisesRegex(ValueError, "Multiple snapshots"):
            analyze([record, changed])

    def test_pr_without_any_coverage_row_makes_pooled_report_incomplete(self):
        empty = {
            "repo": "mv2sa/empty",
            "number": 82,
            "evidence": [],
            "findings": [],
            "findingCoverage": [],
        }
        report = analyze([load_records(FIXTURE)[0], empty])
        self.assertEqual(report["coverage"]["status"], "incomplete")
        self.assertEqual(report["coverage"]["prs_without_coverage"], ["mv2sa/empty#82"])
        self.assertTrue(report["incomplete"])

    def test_input_must_resolve_inside_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "outside.json"
            outside.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "inside the current working directory"):
                load_records(outside)

    def test_cli_json_and_markdown_keep_review_text_out(self):
        secret = "synthetic review prose must not leak"
        fixture = load_records(FIXTURE)[0]
        fixture["findings"][0].update(
            title=secret,
            evidence=secret,
            suggestion=secret,
        )
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "synthetic-review.json"
            path.write_text(json.dumps(fixture), encoding="utf-8")
            command = [
                sys.executable,
                str(ROOT / "scripts" / "review-findings.py"),
                str(path.relative_to(ROOT)),
            ]
            json_result = subprocess.run(
                command,
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertNotIn(secret, json_result.stdout)
            self.assertEqual(json.loads(json_result.stdout)["record_kind"], "review_finding_report")

            markdown_result = subprocess.run(
                command + ["--format", "markdown"],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertNotIn(secret, markdown_result.stdout)
            self.assertIn("Evidence digest", markdown_result.stdout)

    def test_markdown_location_escapes_link_syntax_in_finding_paths(self):
        fixture = load_records(FIXTURE)[0]
        fixture["findings"][0]["path"] = "[click](https://example.com)"
        markdown = MOD["_markdown"](analyze([fixture]))
        self.assertIn(r"\[click\]\(https://example.com\)", markdown)
        self.assertNotIn("[click](https://example.com)", markdown)


if __name__ == "__main__":
    unittest.main()
