"""Offline replays for reviewer eligibility, dispatch, execution and coverage integrity."""
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
MOD = runpy.run_path(str(ROOT / "scripts" / "reviewer-integrity.py"))


def analyze(snapshot):
    """Synthetic collector snapshots carry the GraphQL edit state production fetches."""
    snapshot = copy.deepcopy(snapshot)
    for comment in snapshot.get("comments") or []:
        if not isinstance(comment, dict) or "_commentEditStatusKnown" in comment:
            continue
        comment["_commentEditStatusKnown"] = True
        comment["_commentLastEditedAt"] = (
            comment.get("updated_at")
            if comment.get("updated_at") != comment.get("created_at")
            else None
        )
    return MOD["analyze"](snapshot)


def with_graphql_edit_status(comments):
    normalized = []
    for comment in comments or []:
        if not isinstance(comment, dict):
            normalized.append(comment)
            continue
        created = comment.get("created_at")
        updated = comment.get("updated_at")
        normalized.append(dict(
            comment,
            _commentEditStatusKnown=isinstance(created, str) and isinstance(updated, str),
            _commentLastEditedAt=(
                comment.get("lastEditedAt")
                if "lastEditedAt" in comment
                else updated if created != updated else None
            ),
        ))
    return normalized


summarize = MOD["summarize"]
FIXTURE = json.loads(
    (ROOT / "tests" / "fixtures" / "reviewer-integrity-cases.json").read_text()
)["cases"]
H1, H2, H3, BASE, NEW_BASE = (
    "a" * 40,
    "b" * 40,
    "c" * 40,
    "d" * 40,
    "e" * 40,
)
REVIEW_BOT = "reviewerbot[bot]"


class SanitizedCaseReplays(unittest.TestCase):
    def setUp(self):
        self.rows = {row["caseId"].rsplit("#", 1)[1]: analyze(copy.deepcopy(row)) for row in FIXTURE}

    def test_case45_deduplicates_platform_rows_and_flags_third_reviewers(self):
        row = self.rows["45"]
        self.assertEqual(row["deduplication"]["duplicateEvents"], 1)
        self.assertEqual(row["deduplication"]["duplicateReports"], 1)
        self.assertEqual(row["deduplication"]["duplicateInlineAnnotations"], 1)
        self.assertEqual(row["deduplication"]["crossSourceAnnotationDuplicates"], 1)
        self.assertEqual(row["deduplication"]["duplicateChecks"], 1)
        self.assertEqual(row["deduplication"]["uniqueChecks"], 1)
        self.assertEqual(row["routes"]["thirdReviewers"], [])
        self.assertEqual(len(row["routes"]["thirdReviewerCandidates"]), 3)
        self.assertEqual(row["routes"]["unexplained"], row["routes"]["thirdReviewerCandidates"])

    def test_case47_keeps_quota_and_repeated_requests_distinct(self):
        row = self.rows["47"]
        self.assertEqual(len(row["requests"]), 2)
        self.assertEqual(row["failures"]["byCategory"], {"quota": 1})
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["completionCount"], 3)
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(row["headOnlyEvidence"]["nativeReviews"][-1]["id"], 15)
        self.assertIn("native_revision_binding_unavailable", row["unknowns"])

    def test_case71_first_round_only_copilot_is_not_a_later_failure(self):
        row = self.rows["71"]
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["status"], "not_expected_after_first_round")
        self.assertFalse(copilot["final"]["completed"])
        self.assertEqual(copilot["requestCount"], 1)
        self.assertEqual(copilot["finalRequestCount"], 0)
        self.assertEqual(copilot["failureCategories"], ["quota"])
        self.assertEqual(copilot["finalFailureCategories"], [])
        self.assertEqual(row["routes"]["fallbackReports"], 0)
        self.assertNotIn("copilot", row["routes"]["missing"])
        self.assertEqual(row["coverage"]["final"]["denominator"], 0)
        self.assertEqual(row["coverage"]["final"]["unknownStarts"], 0)
        self.assertEqual(row["coverage"]["final"]["notExpected"], 1)

    def test_case74_excludes_trust_boundary_and_preserves_ambiguous_third_reviewer(self):
        row = self.rows["74"]
        self.assertEqual(row["deduplication"]["excludedTrustBoundaryReports"], 1)
        self.assertEqual(row["routes"]["thirdReviewerStatus"], "ambiguous_pair")
        self.assertEqual(row["routes"]["thirdReviewerCandidates"], ["custom", "heydeer"])
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])
        self.assertEqual(row["corrections"]["status"], "not_provided")
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual((custom["providerAttempts"], custom["providerRetries"], custom["providerFallbackCount"]), (2, 1, 1))
        self.assertEqual(row["failures"]["providerAttemptsByCategory"], {"rate-limit": 1})

    def test_four_case_summary_keeps_unknown_eligibility_out_of_denominator(self):
        result = summarize(list(self.rows.values()))
        self.assertEqual(result["prs"], 4)
        self.assertEqual(result["eligibleStarts"], 0)
        self.assertEqual(result["unknownEligibilityStarts"], 1)
        self.assertEqual(result["unknownPairStarts"], 3)
        self.assertEqual(result["firstRound"]["denominator"], 0)
        self.assertEqual(result["final"]["denominator"], 0)
        self.assertEqual(result["thirdReviewerCases"], 3)

    def test_public_output_does_not_retain_annotation_text(self):
        output = json.dumps(self.rows["45"])
        self.assertNotIn("synthetic finding", output)

    def test_trusted_cli_and_tests_ignore_working_directory_import_shadows(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            shadow_dir = Path(temp_dir) / "scripts"
            shadow_dir.mkdir()
            for name in ("review-evidence.py", "reviewer-integrity.py"):
                (shadow_dir / name).write_text(
                    "raise RuntimeError('untrusted working-directory import executed')\n"
                )

            cli = subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts" / "reviewer-integrity.py"), "--help"],
                cwd=temp_dir,
                text=True,
                capture_output=True,
            )
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertIn("Read-only reconciliation", cli.stdout)

            test_import = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    "import runpy, sys; runpy.run_path(sys.argv[1])",
                    str(Path(__file__).resolve()),
                ],
                cwd=temp_dir,
                text=True,
                capture_output=True,
            )
            self.assertEqual(test_import.returncode, 0, test_import.stderr)


class CoverageAndCorrectionJoins(unittest.TestCase):
    def snapshot(self):
        return dict(
            repo="mv2sa/example",
            repoId=123,
            number=7,
            firstRoundHead="h1",
            firstRoundBaseSha="base",
            firstRoundBaseRef="main",
            head="h2",
            baseSha="base",
            baseRef="main",
            changedPaths=["src/a.py"],
            scopePathsByHead={
                "h1": ["src/a.py"],
                "h1@base": ["src/a.py"],
                "h1@base@main": ["src/a.py"],
                "h2": ["src/a.py"],
                "h2@base": ["src/a.py"],
                "h2@base@main": ["src/a.py"],
            },
            labels=["reviewer:copilot", "reviewer:custom"],
            policy=dict(
                expectedReviewers=["copilot", "custom"],
                copilotReviewOnPush=True,
                eligibility=dict(
                    status="known",
                    source="synthetic frozen policy",
                    reviewers={"copilot": "eligible", "custom": "eligible"},
                ),
            ),
            evidence=dict(
                head="h2",
                baseSha="base",
                evidence=[
                    dict(source="comment", id=1, actor="custom", head="h1", submitted="t1",
                          state="needs-changes", round=1, mode="full", base="main",
                          baseSha="base", current=False, reviewedPaths=["src/a.py"],
                          reviewedPathsSource="reviewer_inspection_attestation_v1"),
                    dict(source="review", id=2, actor="copilot-pull-request-reviewer[bot]", head="h1", submitted="t1",
                         state="COMMENTED", current=False),
                    dict(source="comment", id=3, actor="custom", head="h2", submitted="t2",
                          state="approved", round=2, mode="full", base="main",
                          baseSha="base", current=True, reviewedPaths=["src/a.py"],
                          reviewedPathsSource="reviewer_inspection_attestation_v1"),
                    dict(source="review", id=4, actor="copilot-pull-request-reviewer[bot]", head="h2", submitted="t2",
                         state="COMMENTED", current=True),
                ],
            ),
        )

    def test_pair_denominators_require_known_eligibility_and_same_head(self):
        snap = self.snapshot()
        for report in snap["evidence"]["evidence"]:
            if report.get("source") == "review":
                report.update(
                    source="comment",
                    state="approved",
                    round=1 if report["head"] == "h1" else 2,
                    mode="full",
                        base="main",
                        baseSha="base",
                        reviewedPaths=["src/a.py"],
                        reviewedPathsSource="reviewer_inspection_attestation_v1",
                )
        row = analyze(snap)
        self.assertEqual(row["coverage"]["firstRound"], {
            "completePairs": 1, "denominator": 1, "unknownStarts": 0, "head": "h1",
            "baseSha": "base", "baseRef": "main",
            "headSource": "provided_revision_anchor",
        })
        self.assertEqual(row["coverage"]["final"]["completePairs"], 1)
        self.assertEqual(row["coverage"]["final"]["denominator"], 1)
        self.assertTrue(row["coverage"]["sameRevisionPairCompleted"])
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "complete")

    def test_pair_coverage_requires_complete_scope_attestation(self):
        for missing_scope in ("delta_reports", "missing_inventory"):
            with self.subTest(missing_scope=missing_scope):
                snap = self.snapshot()
                for report in snap["evidence"]["evidence"]:
                    report.update(
                        source="comment",
                        state="approved",
                        round=1 if report["head"] == "h1" else 2,
                        mode="delta" if missing_scope == "delta_reports" else "full",
                        base="main",
                        baseSha="base",
                    )
                if missing_scope == "missing_inventory":
                    snap["scopePathsByHead"] = {}
                    snap.pop("changedPaths", None)
                    snap.pop("changedPathsComplete", None)
                row = analyze(snap)
                self.assertEqual(row["coverage"]["firstRound"]["completePairs"], 0)
                self.assertEqual(row["coverage"]["final"]["completePairs"], 0)
                self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])
                for reviewer in row["reviewers"]:
                    self.assertTrue(reviewer["firstRound"]["completed"])
                    self.assertTrue(reviewer["final"]["completed"])
                    self.assertNotEqual(reviewer["firstRound"]["scope"]["status"], "complete")
                    self.assertNotEqual(reviewer["final"]["scope"]["status"], "complete")

    def test_later_full_attestation_restores_scope_after_size_limited_report(self):
        rows = [
            {
                "reviewer": "custom",
                "head": "h2",
                "source": "comment",
                "executionOnly": False,
                "mode": "full",
                "state": "approved",
                "base": "main",
                "baseSha": "base",
                "reviewedPaths": None,
                "reviewedPathsStatus": "unknown_size_limit",
                "current": True,
                "submitted": "2026-12-31T12:00:00Z",
            },
            {
                "reviewer": "custom",
                "head": "h2",
                "source": "comment",
                "executionOnly": False,
                "mode": "full",
                "state": "approved",
                "base": "main",
                "baseSha": "base",
                "reviewedPaths": ["src/a.py"],
                "reviewedPathsSource": "reviewer_inspection_attestation_v1",
                "current": True,
                "submitted": "2026-12-31T12:10:00Z",
            },
        ]
        inventory = {"h2@base@main": ["src/a.py"]}
        scope = MOD["_scope_for"](
            "custom", "h2", "base", "main", rows, [], inventory, "h2", "base", "main"
        )
        self.assertEqual(scope["status"], "complete")
        self.assertEqual(scope["coveredPaths"], ["src/a.py"])

    def test_missing_expected_reviews_mark_incomplete_when_final_denominator_is_zero(self):
        base = self.snapshot()
        base["policy"]["copilotReviewOnPush"] = False
        for row in base["evidence"]["evidence"]:
            if row.get("source") == "review":
                row.update(
                    source="comment",
                    state="approved",
                    round=1 if row["head"] == "h1" else 2,
                    mode="full",
                    base="main",
                    baseSha="base",
                    reviewedPaths=["src/a.py"],
                    reviewedPathsSource="reviewer_inspection_attestation_v1",
                )
        complete = analyze(copy.deepcopy(base))
        self.assertEqual(complete["coverage"]["final"]["denominator"], 0)
        self.assertFalse(complete["incomplete"])

        missing_first = copy.deepcopy(base)
        missing_first["evidence"]["evidence"] = [
            row for row in missing_first["evidence"]["evidence"]
            if row.get("id") != 1
        ]
        first_result = analyze(missing_first)
        self.assertEqual(first_result["coverage"]["final"]["denominator"], 0)
        self.assertTrue(first_result["incomplete"])

        missing_final_secondary = copy.deepcopy(base)
        missing_final_secondary["evidence"]["evidence"] = [
            row for row in missing_final_secondary["evidence"]["evidence"]
            if row.get("id") != 3
        ]
        final_result = analyze(missing_final_secondary)
        self.assertEqual(final_result["coverage"]["final"]["denominator"], 0)
        self.assertTrue(final_result["incomplete"])

    def test_null_changed_paths_without_exact_inventory_cannot_complete_scope(self):
        snap = self.snapshot()
        snap["changedPaths"] = None
        snap.pop("changedPathsComplete", None)
        snap["scopePathsByHead"] = {}
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_null_exact_inventory_cannot_vacuously_complete_scope(self):
        snap = self.snapshot()
        snap.pop("changedPaths", None)
        snap.pop("changedPathsComplete", None)
        snap["scopePathsByHead"]["h2@base@main"] = None
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_explicitly_incomplete_current_inventory_overrides_saved_paths(self):
        snap = self.snapshot()
        snap["changedPathsComplete"] = False
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_verified_empty_exact_inventory_remains_complete(self):
        rows = [{
            "reviewer": "custom",
            "head": "h2",
            "source": "comment",
            "executionOnly": False,
            "mode": "full",
            "state": "approved",
            "base": "main",
            "baseSha": "base",
            "reviewedPaths": [],
            "reviewedPathsSource": "reviewer_inspection_attestation_v1",
            "current": True,
        }]
        scope = MOD["_scope_for"](
            "custom", "h2", "base", "main", rows, [],
            {"h2@base@main": []}, "h2", "base", "main",
        )
        self.assertEqual(scope["status"], "complete")
        self.assertEqual(scope["expectedFiles"], 0)

    def test_base_sync_verdict_is_retained_but_never_counts_as_full_scope(self):
        snap = self.snapshot()
        current = snap["evidence"]["evidence"][2]
        current.update(
            mode="base-sync",
            state="needs-changes",
            reviewedPaths=["src/a.py"],
            reviewedPathsSource="reviewer_inspection_attestation_v1",
        )
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertTrue(custom["final"]["completed"])
        self.assertNotEqual(custom["final"]["scope"]["status"], "complete")
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])
        self.assertTrue(any(
            decision.get("state") == "needs-changes" and decision.get("mode") == "base-sync"
            for decision in custom["final"]["decisions"]
        ))

    def test_unreadable_path_omission_prevents_full_scope_credit(self):
        snap = self.snapshot()
        current = snap["evidence"]["evidence"][2]
        current["reviewedPaths"] = []
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "partial")
        self.assertEqual(custom["final"]["scope"]["coveredFiles"], 0)
        self.assertEqual(custom["final"]["scope"]["uncoveredPaths"], ["src/a.py"])
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_legacy_path_inventory_without_reviewer_attestation_source_is_not_scope_proof(self):
        snap = self.snapshot()
        for report in snap["evidence"]["evidence"]:
            report.pop("reviewedPathsSource", None)
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertEqual(custom["final"]["scope"]["source"], "no_exact_scope_attestation")
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_native_reviews_are_visible_but_never_head_only_completion_credit(self):
        snap = self.snapshot()
        snap["reviewBot"] = REVIEW_BOT
        snap["evidence"]["evidence"] = [
            dict(
                source="review", id=81,
                actor="copilot-pull-request-reviewer[bot]",
                head="h2", submitted="t3", state="COMMENTED", current=True,
            ),
            dict(
                source="review", id=82,
                actor=REVIEW_BOT,
                head="h2", submitted="t4", state="COMMENTED", current=True,
            ),
        ]
        row = analyze(snap)
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])
        self.assertEqual(row["coverage"]["final"]["completePairs"], 0)
        self.assertEqual(
            [item["id"] for item in row["headOnlyEvidence"]["nativeReviews"]],
            [81, 82],
        )
        self.assertIn("native_revision_binding_unavailable", row["unknowns"])

    def test_native_review_does_not_complete_pair_after_base_advances_without_retarget(self):
        snap = self.snapshot()
        snap.update(baseSha=NEW_BASE, baseRef="main", reviewBot=REVIEW_BOT)
        snap["events"] = []
        snap["timelineComplete"] = True
        snap["changedPaths"] = ["src/a.py"]
        snap["scopePathsByHead"] = {
            f"h2@{NEW_BASE}@main": ["src/a.py"],
        }
        snap["evidence"] = {
            "head": "h2",
            "baseSha": NEW_BASE,
            "baseRef": "main",
            "evidence": [
                dict(
                    source="review", id=83,
                    actor="copilot-pull-request-reviewer[bot]",
                    head="h2", submitted="t3", state="COMMENTED", current=True,
                ),
                dict(
                    source="comment", id=84, actor="custom",
                    head="h2", submitted="t4", state="approved",
                    round=2, mode="full", base="main", baseSha=NEW_BASE,
                    current=True, reviewedPaths=["src/a.py"],
                    reviewedPathsSource="reviewer_inspection_attestation_v1",
                ),
            ],
        }
        row = analyze(snap)
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])
        self.assertEqual(row["coverage"]["final"]["completePairs"], 0)
        self.assertNotIn("copilot", row["routes"]["successfulFinal"])
        self.assertIn("copilot", row["routes"]["missing"])
        self.assertEqual(row["headOnlyEvidence"]["nativeReviews"][0]["id"], 83)

    def test_unknown_policy_cannot_credit_eligible_reviewer_entries(self):
        snap = self.snapshot()
        snap["policy"]["eligibility"]["status"] = "unknown"
        row = analyze(snap)
        self.assertEqual(row["coverage"]["firstRound"]["denominator"], 0)
        self.assertEqual(row["eligibility"]["unknownEligibilityStarts"], 1)
        self.assertEqual(row["eligibility"]["ineligiblePairStarts"], 0)

    def test_known_ineligible_pair_is_not_counted_as_unknown(self):
        snap = self.snapshot()
        snap["policy"]["eligibility"]["reviewers"]["custom"] = "ineligible"
        row = analyze(snap)
        self.assertEqual(row["coverage"]["firstRound"]["denominator"], 0)
        self.assertEqual(row["eligibility"]["unknownEligibilityStarts"], 0)
        self.assertEqual(row["eligibility"]["ineligiblePairStarts"], 1)
        self.assertEqual(row["coverage"]["firstRound"]["unknownStarts"], 0)

    def test_unverified_custom_base_does_not_count_as_final_coverage(self):
        snap = self.snapshot()
        snap["evidence"]["evidence"][-2]["current"] = None
        row = analyze(snap)
        self.assertEqual(row["coverage"]["final"]["completePairs"], 0)
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])
        self.assertIn("custom_revision_binding", row["unknowns"])

    def test_same_head_inventory_from_another_base_cannot_prove_full_scope(self):
        snap = self.snapshot()
        custom_first = snap["evidence"]["evidence"][0]
        custom_first["baseSha"] = "base-one"
        snap["scopePathsByHead"] = {
            "h1": ["src/from-other-base.py"],
            "h1@base-two": ["src/from-other-base.py"],
            "h2": ["src/a.py"],
            "h2@base": ["src/a.py"],
        }
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["firstRound"]["scope"]["status"], "unknown")

    def test_same_head_rounds_use_their_exact_base_and_keep_noncurrent_first_report(self):
        snap = self.snapshot()
        base_one, base_two = "first-base", "second-base"
        snap.update(
            head="h1",
            baseSha=base_two,
            baseRef="main",
            firstRoundBaseSha=base_one,
            changedPaths=["src/second.py"],
            scopePathsByHead={
                "h1@first-base@main": ["src/first.py"],
                "h1@second-base@main": ["src/second.py"],
            },
        )
        snap["evidence"]["evidence"] = [
            dict(
                source="comment", id=11, actor="custom", head="h1", submitted="t1",
                state="approved", round=1, mode="full", base="main",
                baseSha=base_one, current=False, reviewedPaths=["src/first.py"],
                reviewedPathsSource="reviewer_inspection_attestation_v1",
            ),
            dict(
                source="review", id=12, actor="copilot-pull-request-reviewer[bot]",
                head="h1", submitted="t1", state="COMMENTED", current=True,
            ),
            dict(
                source="comment", id=13, actor="custom", head="h1", submitted="t2",
                state="approved", round=2, mode="full", base="main",
                baseSha=base_two, current=True, reviewedPaths=["src/second.py"],
                reviewedPathsSource="reviewer_inspection_attestation_v1",
            ),
        ]
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["firstRound"]["reviewIds"], [11])
        self.assertEqual(custom["firstRound"]["scope"]["coveredPaths"], ["src/first.py"])
        self.assertEqual(row["coverage"]["firstRound"]["completePairs"], 0)

        snap["evidence"]["evidence"] = [
            report for report in snap["evidence"]["evidence"] if report["id"] != 11
        ]
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertFalse(custom["firstRound"]["completed"])
        self.assertEqual(custom["firstRound"]["scope"]["status"], "unknown")

    def test_partial_first_round_anchor_does_not_inherit_conflicting_final_base(self):
        snap = self.snapshot()
        snap.pop("firstRoundHead")
        snap.pop("firstRoundBaseSha")
        snap.pop("firstRoundBaseRef")
        snap["firstRoundRevision"] = {"head": "h2", "baseSha": "first-base"}
        row = analyze(snap)
        self.assertEqual(row["coverage"]["firstRound"]["head"], "h2")
        self.assertEqual(row["coverage"]["firstRound"]["baseSha"], "first-base")
        self.assertIsNone(row["coverage"]["firstRound"]["baseRef"])
        self.assertEqual(row["coverage"]["firstRound"]["completePairs"], 0)
        self.assertIn("first_round_revision", row["unknowns"])
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertFalse(copilot["final"]["completed"])
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_ambiguous_native_annotations_stay_head_only_after_base_change(self):
        snap = self.snapshot()
        snap.update(
            head="h1",
            baseSha="second-base",
            baseRef="main",
            firstRoundBaseSha="first-base",
            firstRoundBaseRef="main",
            changedPaths=["src/first.py"],
            scopePathsByHead={
                "h1@first-base@main": ["src/first.py"],
                "h1@second-base@main": ["src/second.py"],
            },
            evidence={"evidence": [
                dict(
                    source="comment", id=720, actor="custom", head="h1",
                    state="approved", round=2, mode="full", base="main",
                    baseSha="second-base", current=True,
                ),
                dict(
                    source="review", id=721,
                    actor="copilot-pull-request-reviewer[bot]", head="h1",
                    state="COMMENTED", current=True,
                ),
            ]},
            annotations=[{
                "id": 722, "reviewId": 721, "reviewer": "copilot",
                "head": "h1", "path": "src/first.py",
            }],
        )
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertFalse(copilot["firstRound"]["completed"])
        self.assertEqual(copilot["firstRound"]["scope"]["status"], "unknown")
        self.assertEqual(copilot["firstRound"]["scope"]["coveredPaths"], [])

    def test_same_head_base_retarget_blocks_native_first_and_final_completion(self):
        snap = self.snapshot()
        snap.update(
            head="h1",
            baseSha="second-base",
            baseRef="main",
            firstRoundHead="h1",
            firstRoundBaseSha="first-base",
            firstRoundBaseRef="main",
            changedPaths=["src/second.py"],
            scopePathsByHead={
                "h1@first-base@main": ["src/first.py"],
                "h1@second-base@main": ["src/second.py"],
            },
            evidence={"evidence": [
                dict(
                    source="comment", id=720, actor="custom", head="h1",
                    state="approved", round=2, mode="full", base="main",
                    baseSha="second-base", current=True,
                ),
                dict(
                    source="review", id=721,
                    actor="copilot-pull-request-reviewer[bot]", head="h1",
                    state="COMMENTED", current=True,
                ),
            ]},
            annotations=[{
                "id": 722, "reviewId": 721, "reviewer": "copilot",
                "head": "h1", "path": "src/second.py",
            }],
        )
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertFalse(copilot["firstRound"]["completed"])
        self.assertFalse(copilot["final"]["completed"])
        self.assertEqual(copilot["final"]["scope"]["coveredPaths"], [])
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_base_ref_retarget_event_blocks_unbound_native_completion(self):
        snap = self.snapshot()
        snap["events"] = [{
            "id": 719,
            "event": "base_ref_changed",
            "created_at": "2026-12-31T12:30:00Z",
        }]
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertFalse(copilot["final"]["completed"])
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_mixed_bound_and_unbound_retarget_ambiguates_every_native_head(self):
        snap = self.snapshot()
        snap.update(head=H2)
        snap["evidence"]["head"] = H2
        for report in snap["evidence"]["evidence"]:
            if report.get("head") == "h2":
                report["head"] = H2
        snap["events"] = [
            {
                "id": 722,
                "event": "base_ref_changed",
                "head_sha": H1,
                "created_at": "2026-12-31T12:30:00Z",
            },
            {
                "id": 723,
                "event": "base_ref_changed",
                "created_at": "2026-12-31T12:31:00Z",
            },
        ]
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertFalse(copilot["final"]["completed"])
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_base_ref_retarget_blocks_failure_only_and_start_only_heads(self):
        snap = self.snapshot()
        snap["evidence"]["evidence"] = []
        snap["failures"] = [{
            "id": 719,
            "actor": "copilot-pull-request-reviewer[bot]",
            "head": "h2",
            "category": "quota",
            "at": "2026-12-31T12:00:00Z",
        }]
        snap["events"] = [
            {
                "id": 720,
                "event": "base_ref_changed",
                "created_at": "2026-12-31T12:01:00Z",
            },
            {
                "id": 721,
                "event": "copilot_work_started",
                "created_at": "2026-12-31T12:02:00Z",
                "head_sha": "h2",
            },
        ]
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["finalFailureCategories"], [])
        self.assertEqual(copilot["finalStartCount"], 0)
        self.assertNotIn(copilot["final"]["status"], ("quota", "failed", "started"))

    def test_explicit_partial_base_anchor_filters_first_round_inference(self):
        snap = self.snapshot()
        snap.pop("firstRoundHead")
        snap.pop("firstRoundBaseSha")
        snap.pop("firstRoundBaseRef")
        snap["firstRoundRevision"] = {"baseSha": "different-base"}
        row = analyze(snap)
        self.assertIsNone(row["coverage"]["firstRound"]["head"])
        self.assertEqual(row["coverage"]["firstRound"]["completePairs"], 0)
        self.assertIn("first_round_revision", row["unknowns"])

    def test_final_read_without_head_keeps_historical_requests_nonfinal(self):
        snap = self.snapshot()
        snap["head"] = None
        snap["events"] = [{
            "id": 715,
            "event": "review_requested",
            "requested_reviewer": {"login": "Copilot"},
        }]
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["requestCount"], 1)
        self.assertEqual(copilot["finalRequestCount"], 0)

    def test_first_round_only_policy_requires_a_known_later_final_revision(self):
        snap = self.snapshot()
        snap.update(head=None, baseSha=None, baseRef=None)
        snap["policy"]["copilotReviewOnPush"] = False
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(row["coverage"]["final"]["expectedReviewers"], ["copilot", "custom"])
        self.assertEqual(row["coverage"]["final"]["notExpected"], 0)
        self.assertEqual(row["coverage"]["final"]["denominator"], 1)

    def test_unbound_final_request_does_not_override_first_round_only_policy(self):
        snap = self.snapshot()
        snap["policy"]["copilotReviewOnPush"] = False
        snap["evidence"]["evidence"] = [
            report for report in snap["evidence"]["evidence"]
            if not (report["source"] == "review" and report["head"] == "h2")
        ]
        snap["events"] = [{
            "id": 716,
            "event": "review_requested",
            "requested_reviewer": {"login": "Copilot"},
            "head_sha": "h2",
        }]
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["requestCount"], 1)
        self.assertEqual(copilot["finalRequestCount"], 0)
        self.assertEqual(copilot["final"]["status"], "not_expected_after_first_round")
        self.assertEqual(row["coverage"]["final"]["expectedReviewers"], ["custom"])
        self.assertEqual(row["coverage"]["final"]["notExpected"], 1)
        self.assertEqual(row["coverage"]["final"]["denominator"], 0)

    def test_exact_final_request_overrides_first_round_only_copilot_exemption(self):
        snap = self.snapshot()
        snap["policy"]["copilotReviewOnPush"] = False
        snap["evidence"]["evidence"] = [
            report for report in snap["evidence"]["evidence"]
            if not (report["source"] == "review" and report["head"] == "h2")
        ]
        snap["events"] = [{
            "id": 717,
            "event": "review_requested",
            "created_at": "2026-12-31T12:05:00Z",
            "requested_reviewer": {"login": "Copilot"},
            "head_sha": "h2",
            "base_sha": "base",
            "base_ref": "main",
        }]
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["requestCount"], 1)
        self.assertEqual(copilot["finalRequestCount"], 1)
        self.assertEqual(copilot["final"]["status"], "expected_but_absent")
        self.assertIn("copilot", row["coverage"]["final"]["expectedReviewers"])
        self.assertEqual(row["coverage"]["final"]["denominator"], 1)

    def test_execution_only_round_one_report_cannot_infer_first_round_anchor(self):
        for kind in ("advisory", "benchmark"):
            with self.subTest(kind=kind):
                snap = self.snapshot()
                snap.pop("firstRoundHead")
                snap.pop("firstRoundBaseSha")
                snap.pop("firstRoundBaseRef")
                snap["policy"]["copilotReviewOnPush"] = False
                snap["evidence"]["evidence"] = [
                    dict(
                        source="comment",
                        id=730,
                        actor="custom",
                        head="h1",
                        submitted="t1",
                        state="approved",
                        round=1,
                        mode="full",
                        base="main",
                        baseSha="base",
                        current=False,
                        advisory=kind == "advisory",
                        benchmark=kind == "benchmark",
                    )
                ]
                row = analyze(snap)
                copilot = next(
                    item for item in row["reviewers"] if item["reviewer"] == "copilot"
                )
                self.assertIsNone(row["coverage"]["firstRound"]["head"])
                self.assertEqual(
                    row["coverage"]["final"]["expectedReviewers"],
                    ["copilot", "custom"],
                )
                self.assertEqual(copilot["final"]["status"], "unknown")
                self.assertEqual(copilot["finalRequestCount"], 0)

    def test_request_only_and_timeline_start_reviewers_get_rows(self):
        snap = self.snapshot()
        snap["evidence"]["evidence"] = [
            report for report in snap["evidence"]["evidence"]
            if not (report["source"] == "review" and report["head"] == "h2")
        ]
        snap["events"] = [
            {
                "id": 718,
                "event": "review_requested",
                "created_at": "2026-12-31T12:00:00Z",
                "requested_reviewer": {"login": "heydeer[bot]"},
            },
            {
                "id": 719,
                "event": "copilot_work_started",
                "created_at": "2026-12-31T12:01:00Z",
                "head_sha": "h2",
            },
        ]
        row = analyze(snap)
        heydeer = next(item for item in row["reviewers"] if item["reviewer"] == "heydeer")
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(heydeer["requestCount"], 1)
        self.assertEqual(heydeer["final"]["status"], "unknown")
        self.assertEqual(copilot["finalStartCount"], 0)
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(row["headOnlyEvidence"]["starts"][0]["id"], 719)

    def test_advisory_execution_is_visible_but_not_eligible_coverage(self):
        snap = self.snapshot()
        advisory = snap["evidence"]["evidence"][2]
        advisory["advisory"] = True
        advisory["route"] = {
            "status": "absent",
            "attempts": [{"outcome": "succeeded", "provider": "openai", "model": "test"}],
        }
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "advisory_completed")
        self.assertFalse(custom["final"]["completed"])
        self.assertTrue(custom["final"]["executionCompleted"])
        self.assertEqual(custom["final"]["advisoryReviewIds"], [3])
        self.assertEqual(custom["final"]["scope"]["status"], "not_eligible_advisory")
        self.assertEqual(custom["providerAttempts"], 1)
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_benchmark_with_normal_report_marker_is_execution_only(self):
        snap = self.snapshot()
        benchmark = snap["evidence"]["evidence"][2]
        benchmark["benchmark"] = True
        benchmark["route"] = {
            "status": "absent",
            "attempts": [{"outcome": "succeeded", "provider": "openai", "model": "test"}],
        }
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "benchmark_completed")
        self.assertFalse(custom["final"]["completed"])
        self.assertTrue(custom["final"]["executionOnlyCompleted"])
        self.assertEqual(custom["final"]["benchmarkReviewIds"], [3])
        self.assertEqual(custom["final"]["scope"]["status"], "not_eligible_benchmark")
        self.assertEqual(custom["providerAttempts"], 1)
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_shared_github_actions_native_review_is_not_a_custom_report(self):
        self.assertEqual(
            MOD["_reviewer"]("github-actions[bot]", "github-actions[bot]"),
            "bot:github-actions[bot]",
        )
        snap = self.snapshot()
        snap["evidence"]["evidence"] = [
            report for report in snap["evidence"]["evidence"]
            if report.get("reviewer") != "custom" and report.get("actor") != "custom"
        ]
        snap["evidence"]["evidence"].append({
            "source": "review",
            "id": 731,
            "actor": "github-actions[bot]",
            "head": "h2",
            "submitted": "t2",
            "state": "COMMENTED",
            "current": True,
        })
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        shared = next(
            item for item in row["reviewers"]
            if item["reviewer"] == "bot:github-actions[bot]"
        )
        self.assertFalse(custom["final"]["completed"])
        self.assertFalse(shared["final"]["completed"])
        self.assertEqual(shared["final"]["status"], "unknown")
        self.assertIn(
            731,
            [item["id"] for item in row["headOnlyEvidence"]["nativeReviews"]],
        )
        self.assertFalse(row["coverage"]["sameRevisionPairCompleted"])

    def test_newer_failure_category_wins_over_older_quota(self):
        snap = self.snapshot()
        first_time = "2026-12-31T12:00:00Z"
        second_time = "2026-12-31T12:01:00Z"
        final_report = snap["evidence"]["evidence"][2]
        final_report["submitted"] = "2026-12-31T11:59:00Z"
        snap["reviewBot"] = "reviewerbot[bot]"
        snap["failures"] = [
            {
                "id": 721,
                "source": "workflow_attempt",
                "reviewer": "custom",
                "actor": "reviewerbot[bot]",
                "head": "h2",
                "baseSha": "base",
                "baseRef": "main",
                "category": "quota",
                "at": first_time,
            },
            {
                "id": 722,
                "source": "workflow_attempt",
                "reviewer": "custom",
                "actor": "reviewerbot[bot]",
                "head": "h2",
                "baseSha": "base",
                "baseRef": "main",
                "category": "timeout",
                "at": second_time,
            },
        ]
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "failed")
        self.assertEqual(custom["finalFailureCategories"], ["quota", "timeout"])

    def test_native_annotation_id_collision_does_not_reassign_parent(self):
        snap = self.snapshot()
        snap["evidence"]["evidence"] = [
            dict(
                source="review", id=3,
                actor="copilot-pull-request-reviewer[bot]", head="h2",
                submitted="t2", state="COMMENTED", current=True,
            ),
            dict(
                source="comment", id=3, actor="custom", head="h2",
                submitted="t2", state="approved", round=2, mode="delta",
                base="main", baseSha="base", current=True,
            ),
        ]
        snap["annotations"] = [{
            "id": 730, "reviewId": 3, "path": "src/a.py", "line": 2,
        }]
        row = analyze(snap)
        copilot = next(item for item in row["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["scope"]["status"], "unknown")
        self.assertEqual(copilot["final"]["scope"]["coveredPaths"], [])
        self.assertEqual(row["headOnlyEvidence"]["nativeReviews"][0]["id"], 3)

    def test_exact_dispatch_receipt_conflicts_with_different_label_pair_without_assignment(self):
        snap = self.snapshot()
        snap["repoId"] = 123
        snap["baseRef"] = "main"
        snap["labels"] = ["reviewer:copilot", "reviewer:heydeer"]
        snap["reviewBot"] = REVIEW_BOT
        digest = hashlib.sha256(
            json.dumps(["h2", "base", "main"], separators=(",", ":")).encode()
        ).hexdigest()
        snap["comments"] = [{
            "id": 716,
            "user": {"login": "github-actions[bot]"},
            "body": f"<!-- mv2sa-dispatch:123:7:v1:custom:{digest} -->",
        }]
        row = analyze(snap)
        self.assertFalse(row["assignment"]["receiptConflict"])
        self.assertEqual(row["assignment"]["dispatches"], [])
        self.assertEqual(row["assignment"]["pairReviewers"], ["copilot", "heydeer"])

    def test_report_route_binding_must_match_and_remain_stable_across_reads(self):
        report = dict(
            source="comment",
            id=717,
            actor="custom",
            head="h2",
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
        )
        route_provenance = {
            "head_sha": "h2",
            "base_sha": "base",
            "base_ref": "main",
        }
        meta = {
            "head": "h2",
            "verdict": "approved",
            "mode": "full",
            "base": "main",
            "baseSha": "base",
            "round": 2,
        }
        comments = [{
            "id": 717,
            "created_at": "2026-12-31T12:00:00Z",
            "updated_at": "2026-12-31T12:00:00Z",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n<!-- pr-review-provenance:v1 "
                + json.dumps(route_provenance)
                + " -->\n<!-- pr-review-meta "
                + json.dumps(meta)
                + " -->"
            ),
        }]
        report["route"] = MOD["REV"]["route"](route_provenance, meta)
        comments = with_graphql_edit_status(comments)
        verified, _, _ = MOD["_verified_comment_report_ids"](
            [report], comments, True, [copy.deepcopy(report)], review_bot=REVIEW_BOT
        )
        self.assertEqual(verified, {"717"})

        changed = copy.deepcopy(report)
        changed["route"]["revisionBinding"]["baseSha"] = "other-base"
        verified, unverified, _ = MOD["_verified_comment_report_ids"](
            [report], comments, True, [changed], review_bot=REVIEW_BOT
        )
        self.assertEqual(verified, set())
        self.assertEqual(unverified, {"717"})

        for malformed_route in (
            "broken provenance",
            {"status": "malformed", "revisionBinding": None},
            {"status": "present", "revisionBinding": "not-an-object"},
        ):
            with self.subTest(route=malformed_route):
                malformed = copy.deepcopy(report)
                malformed["route"] = malformed_route
                verified, unverified, _ = MOD["_verified_comment_report_ids"](
                    [malformed], comments, True, [copy.deepcopy(malformed)],
                    review_bot=REVIEW_BOT,
                )
                self.assertEqual(verified, set())
                self.assertEqual(unverified, {"717"})

        report["route"]["revisionBinding"]["baseSha"] = "other-base"
        verified, unverified, _ = MOD["_verified_comment_report_ids"](
            [report], comments, True, [copy.deepcopy(report)], review_bot=REVIEW_BOT
        )
        self.assertEqual(verified, set())
        self.assertEqual(unverified, {"717"})

    def test_intermediate_invalid_or_edited_approval_withholds_older_credit(self):
        submitted = "2026-12-31T12:00:00Z"
        later = "2026-12-31T12:10:00Z"
        route_provenance = {
            "head_sha": "h2",
            "base_sha": "base",
            "base_ref": "main",
        }
        valid_meta = {
            "head": "h2",
            "verdict": "approved",
            "mode": "full",
            "base": "main",
            "baseSha": "base",
            "round": 2,
        }
        report = dict(
            source="comment",
            id=720,
            actor="custom",
            head="h2",
            submitted=submitted,
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
            provenance="present",
            route=MOD["REV"]["route"](route_provenance, valid_meta),
        )
        valid_comment = {
            "id": 720,
            "created_at": submitted,
            "updated_at": submitted,
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n<!-- pr-review-provenance:v1 "
                + json.dumps(route_provenance)
                + " -->\n<!-- pr-review-meta "
                + json.dumps(valid_meta)
                + " -->"
            ),
        }
        def intermediate_comment(
            comment_id,
            metadata=valid_meta,
            provenance=route_provenance,
            *,
            footer_mode="valid",
            edited=False,
        ):
            if footer_mode == "malformed":
                footers = "<!-- pr-review-provenance:v1 {not-json} -->\n"
            else:
                footer = (
                    "<!-- pr-review-provenance:v1 "
                    + json.dumps(provenance)
                    + " -->\n"
                )
                footers = footer * (2 if footer_mode == "duplicate" else 1)
            created = submitted if edited else later
            return {
                "id": comment_id,
                "created_at": created,
                "updated_at": later if edited else created,
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\n"
                    + footers
                    + "<!-- pr-review-meta "
                    + json.dumps(metadata)
                    + " -->"
                ),
            }

        coverage_meta = dict(valid_meta, coverage="COMPLETE")
        coverage_provenance = dict(route_provenance, coverage="INCOMPLETE")
        intermediate_rows = (
            intermediate_comment(
                721,
                metadata=dict(valid_meta, verdict="not-a-verdict"),
            ),
            intermediate_comment(
                722,
                metadata=dict(valid_meta, benchmark="false"),
            ),
            intermediate_comment(723, footer_mode="malformed"),
            intermediate_comment(724, footer_mode="duplicate"),
            intermediate_comment(
                725,
                metadata=coverage_meta,
                provenance=coverage_provenance,
            ),
            intermediate_comment(726, edited=True),
            {
                "id": 727,
                "created_at": later,
                "updated_at": later,
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": '<!-- pr-review-meta {"head":',
            },
        )
        for intermediate in intermediate_rows:
            with self.subTest(comment_id=intermediate["id"]):
                verified, unverified, _ = MOD["_verified_comment_report_ids"](
                    [report],
                    with_graphql_edit_status([valid_comment, intermediate]),
                    True,
                    [copy.deepcopy(report)],
                    review_bot=REVIEW_BOT,
                    current_head="h2",
                )
                self.assertNotIn("720", verified)
                self.assertIn("720", unverified)

    def test_invalid_blocker_with_conflicting_binding_withholds_current_base_approval(self):
        submitted = "2026-12-31T12:00:00Z"
        blocked_at = "2026-12-31T12:10:00Z"
        approved_meta = {
            "head": "h2",
            "verdict": "approved",
            "mode": "full",
            "base": "main",
            "baseSha": "base",
            "round": 2,
        }
        approved = dict(
            source="comment",
            id=728,
            actor="custom",
            head="h2",
            submitted=submitted,
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
            provenance="present",
        )
        blocker_meta = dict(
            approved_meta,
            verdict="needs-changes",
            baseSha="old-base",
            round=3,
        )
        blocker_provenance = {
            "head_sha": "h2",
            "base_sha": "base",
            "base_ref": "main",
        }
        approved["route"] = MOD["REV"]["route"](blocker_provenance, approved_meta)
        blocker = dict(
            source="comment",
            id=729,
            actor="custom",
            head="h2",
            submitted=blocked_at,
            state="needs-changes",
            mode="full",
            base="main",
            baseSha="old-base",
            round=3,
            provenance="conflict",
            route=MOD["REV"]["route"](blocker_provenance, blocker_meta),
        )
        approved_comment = {
            "id": 728,
            "created_at": submitted,
            "updated_at": submitted,
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n<!-- pr-review-provenance:v1 "
                + json.dumps(blocker_provenance)
                + " -->\n<!-- pr-review-meta "
                + json.dumps(approved_meta)
                + " -->"
            ),
        }
        blocker_comment = {
            "id": 729,
            "created_at": blocked_at,
            "updated_at": blocked_at,
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n<!-- pr-review-provenance:v1 "
                + json.dumps(blocker_provenance)
                + " -->\n<!-- pr-review-meta "
                + json.dumps(blocker_meta)
                + " -->"
            ),
        }
        verified_alone, unverified_alone, _ = MOD["_verified_comment_report_ids"](
            [approved],
            with_graphql_edit_status([approved_comment]),
            True,
            [copy.deepcopy(approved)],
            review_bot=REVIEW_BOT,
            current_head="h2",
        )
        self.assertEqual(verified_alone, {"728"})
        self.assertEqual(unverified_alone, set())

        for disputed_route in (
            blocker["route"],
            {"status": "malformed", "revisionBinding": None},
        ):
            with self.subTest(route=disputed_route):
                disputed_blocker = dict(blocker, route=disputed_route)
                verified, unverified, _ = MOD["_verified_comment_report_ids"](
                    [approved, disputed_blocker],
                    with_graphql_edit_status([approved_comment, blocker_comment]),
                    True,
                    [copy.deepcopy(approved), copy.deepcopy(disputed_blocker)],
                    review_bot=REVIEW_BOT,
                    invalid_rows=[{
                        "id": 729,
                        "actor": "custom",
                        "submitted": blocked_at,
                        "reason": "invalid_review_provenance_conflict",
                    }],
                    current_head="h2",
                )
                self.assertEqual(verified, set())
                self.assertEqual(unverified, {"728", "729"})

    def test_verified_same_head_blocker_with_incomplete_revision_withholds_approval(self):
        submitted = "2026-12-31T12:00:00Z"
        blocked_at = "2026-12-31T12:10:00Z"
        provenance = {
            "head_sha": "h2",
            "base_sha": "base",
            "base_ref": "main",
        }
        approved_meta = {
            "head": "h2",
            "verdict": "approved",
            "mode": "full",
            "base": "main",
            "baseSha": "base",
            "round": 2,
        }
        blocker_meta = dict(approved_meta, verdict="needs-changes", round=3)
        blocker_meta.pop("base")
        blocker_meta.pop("baseSha")

        def report(report_id, meta, created_at, route_provenance):
            route = MOD["REV"]["route"](route_provenance, meta)
            row = dict(
                source="comment",
                id=report_id,
                actor="custom",
                head=meta["head"],
                submitted=created_at,
                state=meta["verdict"],
                mode=meta["mode"],
                base=meta.get("base"),
                baseSha=meta.get("baseSha"),
                round=meta["round"],
                provenance=route["status"],
                route=route,
            )
            lines = ["<h3>Code Review Summary</h3>"]
            if route_provenance is not None:
                lines.append(
                    "<!-- pr-review-provenance:v1 "
                    + json.dumps(route_provenance)
                    + " -->"
                )
            lines.append("<!-- pr-review-meta " + json.dumps(meta) + " -->")
            comment = {
                "id": report_id,
                "created_at": created_at,
                "updated_at": created_at,
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": "\n".join(lines),
            }
            return row, comment

        approval, approval_comment = report(730, approved_meta, submitted, provenance)
        blocker, blocker_comment = report(731, blocker_meta, blocked_at, None)
        verified, unverified, _ = MOD["_verified_comment_report_ids"](
            [approval, blocker],
            with_graphql_edit_status([approval_comment, blocker_comment]),
            True,
            [copy.deepcopy(approval), copy.deepcopy(blocker)],
            review_bot=REVIEW_BOT,
            current_head="h2",
        )
        self.assertEqual(verified, {"731"})
        self.assertEqual(unverified, {"730"})

    def test_provenance_marker_quoted_in_findings_keeps_report_binding(self):
        provenance = {"head_sha": "h2", "base_sha": "base", "base_ref": "main"}
        footer = "\n<!-- pr-review-provenance:v1 " + json.dumps(provenance) + " -->"
        findings = (
            "\n<!-- pr-review-findings:v1 "
            + json.dumps({"findings": [{"evidence": "<!-- pr-review-provenance:v1 {}"}]})
            + " -->"
        )
        meta = '\n<!-- pr-review-meta {"head":"h2"} -->'
        parse = MOD["_platform_comment_provenance"]
        heading = "<h3>Code Review Summary</h3>"
        self.assertEqual(parse({"body": heading + findings + footer + meta}), provenance)
        self.assertEqual(parse({"body": heading + footer + findings + footer + meta}), "")
        self.assertIsNone(parse({"body": heading + meta}))
        self.assertEqual(parse({"body": None}), "")

    def test_shared_actions_comment_cannot_supply_report_or_workflow_marker_evidence(self):
        report = dict(
            source="comment",
            id=718,
            actor="custom",
            head="h2",
            submitted="t2",
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
        )
        comment = {
            "id": 718,
            "created_at": "2026-12-31T12:00:00Z",
            "updated_at": "2026-12-31T12:00:00Z",
            "user": {"login": "github-actions[bot]", "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n"
                '<!-- pr-review-meta {"head":"h2","verdict":"approved","mode":"full",'
                '"base":"main","baseSha":"base","round":2} -->\n'
                '<!-- pr-review-progress {"head":"h2","base":"main",'
                '"baseSha":"base","startedAt":"2026-12-31T12:00:00Z"} -->'
            ),
        }
        comment = with_graphql_edit_status([comment])[0]
        verified, unverified, _ = MOD["_verified_comment_report_ids"](
            [report], [comment], True, [copy.deepcopy(report)],
            review_bot=REVIEW_BOT,
        )
        self.assertEqual(verified, set())
        self.assertEqual(unverified, {"718"})
        self.assertEqual(
            MOD["_comment_report_revision_observations"]([comment], REVIEW_BOT),
            [],
        )
        self.assertEqual(
            MOD["_workflow_marker_evidence"]([comment], REVIEW_BOT),
            ([], []),
        )

    def test_edited_dedicated_app_comment_cannot_supply_any_decision_evidence(self):
        report = dict(
            source="comment",
            id=719,
            actor="custom",
            head="h2",
            submitted="2026-12-31T12:00:00Z",
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
        )
        comment = {
            "id": 719,
            "created_at": "2026-12-31T12:00:00Z",
            "updated_at": "2026-12-31T12:01:00Z",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n"
                '<!-- pr-review-meta {"head":"h2","verdict":"approved","mode":"full",'
                '"base":"main","baseSha":"base","round":2} -->\n'
                '<!-- pr-review-progress {"head":"h2","base":"main",'
                '"baseSha":"base","startedAt":"2026-12-31T12:00:00Z"} -->'
            ),
        }
        comment = with_graphql_edit_status([comment])[0]
        receipt = {
            "id": 720,
            "created_at": "2026-12-31T12:00:00Z",
            "updated_at": "2026-12-31T12:01:00Z",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": "<!-- mv2sa-assignment:123:7:v1:custom -->",
        }
        verified, unverified, _ = MOD["_verified_comment_report_ids"](
            [report], [comment], True, [copy.deepcopy(report)],
            review_bot=REVIEW_BOT,
        )
        self.assertEqual(verified, set())
        self.assertEqual(unverified, {"719"})
        self.assertEqual(
            MOD["_comment_report_revision_observations"]([comment], REVIEW_BOT),
            [],
        )
        self.assertEqual(
            MOD["_workflow_marker_evidence"]([comment], REVIEW_BOT),
            ([], []),
        )
        assignment = MOD["_assignment"](
            {"repoId": 123, "number": 7}, [], [receipt], review_bot=REVIEW_BOT
        )
        self.assertEqual(assignment["records"], [])
        self.assertEqual(assignment["reviewers"], [])

    def test_duplicate_report_comment_ids_reject_conflicting_rows_in_either_order(self):
        valid = dict(
            source="comment",
            id=731,
            actor="custom",
            head="h2",
            submitted="2026-12-31T12:00:00Z",
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
        )
        conflicting = dict(valid, head="h3")
        comments = [{
            "id": 731,
            "created_at": "2026-12-31T12:00:00Z",
            "updated_at": "2026-12-31T12:00:00Z",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                '<!-- pr-review-meta {"head":"h2","verdict":"approved","mode":"full",'
                '"base":"main","baseSha":"base","round":2} -->'
            ),
        }]
        comments = with_graphql_edit_status(comments)
        verified, unverified, _ = MOD["_verified_comment_report_ids"](
            [valid], comments, True, [valid], review_bot=REVIEW_BOT,
        )
        self.assertEqual(verified, {"731"})
        self.assertEqual(unverified, set())
        for rows in ([valid, conflicting], [conflicting, valid]):
            with self.subTest(order=[row["head"] for row in rows]):
                verified, unverified, _ = MOD["_verified_comment_report_ids"](
                    rows, comments, True, [valid], review_bot=REVIEW_BOT,
                )
                self.assertEqual(verified, set())
                self.assertEqual(unverified, {"731"})

    def test_conflicting_platform_comment_id_rejects_report_in_either_order(self):
        report = dict(
            source="comment",
            id=732,
            actor="custom",
            head="h2",
            submitted="t2",
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
        )
        valid = {
            "id": 732,
            "created_at": "t2",
            "updated_at": "t2",
            "user": {"id": 10, "login": REVIEW_BOT, "type": "Bot"},
            "body": (
                '<!-- pr-review-meta {"head":"h2","verdict":"approved","mode":"full",'
                '"base":"main","baseSha":"base","round":2} -->'
            ),
        }
        valid = with_graphql_edit_status([valid])[0]
        conflict = copy.deepcopy(valid)
        conflict["body"] = (
            '<!-- pr-review-meta {"head":"h3","verdict":"approved","mode":"full",'
            '"base":"main","baseSha":"base","round":2} -->'
        )
        for comments in ([valid, conflict], [conflict, valid]):
            with self.subTest(first_body=comments[0]["body"]):
                verified, unverified, _ = MOD["_verified_comment_report_ids"](
                    [report], comments, True, [copy.deepcopy(report)],
                    review_bot=REVIEW_BOT,
                )
                self.assertEqual(verified, set())
                self.assertEqual(unverified, {"732"})

    def test_malformed_report_verdict_and_revision_metadata_never_reconcile(self):
        report = dict(
            source="comment",
            id=733,
            actor="custom",
            head="h2",
            submitted="t2",
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
        )
        valid_meta = {
            "head": "h2",
            "verdict": "approved",
            "mode": "full",
            "base": "main",
            "baseSha": "base",
            "round": 2,
        }
        malformed_cases = (
            ("verdict", None, "state"),
            ("verdict", "done", "state"),
            ("verdict", ["approved"], "state"),
            ("head", ["h2"], "head"),
            ("mode", ["full"], "mode"),
            ("base", {"ref": "main"}, "base"),
            ("baseSha", ["base"], "baseSha"),
            ("round", True, "round"),
        )
        for meta_key, invalid_value, row_key in malformed_cases:
            with self.subTest(field=meta_key, value=invalid_value):
                metadata = dict(valid_meta, **{meta_key: invalid_value})
                evidence_row = dict(report, **{row_key: invalid_value})
                comment = {
                    "id": 733,
                    "created_at": "2026-12-31T12:00:00Z",
                    "updated_at": "2026-12-31T12:00:00Z",
                    "user": {"login": REVIEW_BOT, "type": "Bot"},
                    "body": "<!-- pr-review-meta " + json.dumps(metadata) + " -->",
                }
                comment = with_graphql_edit_status([comment])[0]
                verified, unverified, _ = MOD["_verified_comment_report_ids"](
                    [evidence_row], [comment], True, [copy.deepcopy(evidence_row)],
                    review_bot=REVIEW_BOT,
                )
                self.assertEqual(verified, set())
                self.assertEqual(unverified, {"733"})

    def test_trust_boundary_kind_is_excluded_across_both_evidence_reads(self):
        report = dict(
            source="comment",
            id=734,
            actor="custom",
            head="h2",
            submitted="t2",
            state="approved",
            mode="full",
            base="main",
            baseSha="base",
            round=2,
        )
        comments = [{
            "id": 734,
            "created_at": "2026-12-31T12:00:00Z",
            "updated_at": "2026-12-31T12:00:00Z",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                '<!-- pr-review-meta {"head":"h2","verdict":"approved","mode":"full",'
                '"base":"main","baseSha":"base","round":2} -->'
            ),
        }]
        comments = with_graphql_edit_status(comments)
        for initial, reparsed in (
            (report, dict(report, kind="trust-boundary")),
            (dict(report, kind="trust-boundary"), report),
        ):
            with self.subTest(initial_kind=initial.get("kind")):
                verified, unverified, trust_boundary = MOD["_verified_comment_report_ids"](
                    [initial], comments, True, [reparsed], review_bot=REVIEW_BOT,
                )
                self.assertEqual(verified, set())
                self.assertEqual(unverified, set())
                self.assertEqual(trust_boundary, {"734"})

    def test_current_request_state_does_not_become_assignment_evidence(self):
        snap = self.snapshot()
        snap["labels"] = []
        snap["requestedReviewers"] = ["Copilot"]
        snap["policy"].pop("expectedReviewers")
        row = analyze(snap)
        self.assertEqual(row["assignment"]["status"], "unknown")
        self.assertEqual(row["assignment"]["reviewers"], [])
        self.assertEqual([request["reviewer"] for request in row["requests"]], ["copilot"])

    def test_trusted_assignment_receipt_resolves_secondary_and_binds_dispatch_digest(self):
        snap = self.snapshot()
        snap["repoId"] = 123
        snap["baseRef"] = "main"
        snap["labels"] = ["reviewer:copilot", "reviewer:custom", "reviewer:heydeer"]
        snap["reviewBot"] = REVIEW_BOT
        digest = hashlib.sha256(
            json.dumps(["h2", "base", "main"], separators=(",", ":")).encode()
        ).hexdigest()
        snap["comments"] = [
            {
                "id": 701,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": "<!-- mv2sa-assignment:123:7:v1:custom -->\nAssigned Copilot + custom.",
            },
            {
                "id": 702,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": f"<!-- mv2sa-dispatch:123:7:v1:custom:{digest} -->\nDispatch recorded.",
            },
        ]
        row = analyze(snap)
        self.assertEqual(row["assignment"]["pairReviewers"], ["copilot", "custom"])
        self.assertEqual(row["routes"]["thirdReviewers"], ["heydeer"])
        self.assertTrue(row["assignment"]["dispatches"][0]["currentRevisionMatch"])
        self.assertEqual(row["assignment"]["dispatches"][0]["receiptStatus"], "recorded")
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["finalRequestCount"], 1)
        self.assertEqual(
            [request["source"] for request in row["requests"]],
            ["dispatch_receipt"],
        )

        pending_snapshot = copy.deepcopy(snap)
        pending_snapshot["comments"][1]["body"] = (
            f"<!-- mv2sa-dispatch:123:7:v1:custom:{digest} -->\n"
            "Dispatch recorded. Check custom results separately for h2.\n"
            "Base: main at base\nRun: 19"
        )
        pending_snapshot["comments"].append({
            "id": 703,
            "node_id": "IC_kw_703",
            "created_at": "2026-12-31T12:00:00Z",
            "updated_at": "2026-12-31T12:00:00Z",
            "user": {"login": REVIEW_BOT},
            "body": (
                f"<!-- mv2sa-dispatch:123:7:v1:custom:{digest} -->\n"
                "Dispatch pending for custom on h2.\n"
                "Base: main at base\nRun: 19"
            ),
        })
        pending_row = analyze(pending_snapshot)
        dispatch = pending_row["assignment"]["dispatches"][0]
        self.assertEqual(dispatch["receiptStatus"], "recorded")
        self.assertEqual(set(dispatch["receiptIds"]), {702, 703})
        mismatched_run = copy.deepcopy(pending_snapshot)
        mismatched_run["comments"][1]["body"] = mismatched_run["comments"][1]["body"].replace(
            "Run: 19", "Run: 20"
        )
        self.assertTrue(analyze(mismatched_run)["assignment"]["receiptConflict"])

        for comment in snap["comments"]:
            comment["user"]["login"] = "user"
        row = analyze(snap)
        self.assertEqual(row["assignment"]["pairReviewers"], [])
        self.assertEqual(row["assignment"]["dispatches"], [])

    def test_edited_dispatch_receipt_is_not_assignment_evidence(self):
        snap = self.snapshot()
        snap["repoId"] = 123
        snap["baseRef"] = "main"
        snap["labels"] = ["reviewer:copilot", "reviewer:custom"]
        snap["reviewBot"] = REVIEW_BOT
        digest = hashlib.sha256(
            json.dumps(["h2", "base", "main"], separators=(",", ":")).encode()
        ).hexdigest()
        snap["comments"] = [
            {
                "id": 720,
                "node_id": "IC_kw_720",
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": "<!-- mv2sa-assignment:123:7:v1:custom -->\nAssigned Copilot + custom.",
            },
            {
                "id": 721,
                "node_id": "IC_kw_721",
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:01:00Z",
                "user": {"login": REVIEW_BOT},
                "body": f"<!-- mv2sa-dispatch:123:7:v1:custom:{digest} -->\nDispatch recorded.",
            },
        ]
        row = analyze(snap)
        self.assertEqual(row["assignment"]["pairReviewers"], ["copilot", "custom"])
        self.assertEqual(row["assignment"]["dispatches"], [])

    def test_quoted_and_wrong_pr_receipts_cannot_select_assignment(self):
        snap = self.snapshot()
        snap["labels"] = []
        snap["reviewBot"] = REVIEW_BOT
        snap["policy"].pop("expectedReviewers")
        snap["comments"] = [
            {
                "id": 710,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": "Quoted receipt: <!-- mv2sa-assignment:123:7:v1:heydeer -->",
            },
            {
                "id": 711,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": "<!-- mv2sa-assignment:123:8:v1:heydeer -->\nWrong PR.",
            },
            {
                "id": 712,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": "<!-- mv2sa-dispatch:123:8:v1:heydeer:" + ("a" * 64) + " -->",
            },
        ]
        row = analyze(snap)
        self.assertEqual(row["assignment"]["reviewers"], [])
        self.assertEqual(row["assignment"]["pairReviewers"], [])
        self.assertEqual(row["assignment"]["dispatches"], [])

    def test_conflicting_exact_assignment_receipts_remain_ambiguous(self):
        snap = self.snapshot()
        snap["labels"] = ["reviewer:copilot", "reviewer:custom", "reviewer:sourcery"]
        snap["reviewBot"] = REVIEW_BOT
        snap["comments"] = [
            {
                "id": 713,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": "<!-- mv2sa-assignment:123:7:v1:custom -->",
            },
            {
                "id": 714,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT},
                "body": "<!-- mv2sa-assignment:123:7:v1:sourcery -->",
            },
        ]
        row = analyze(snap)
        self.assertEqual(row["assignment"]["pairStatus"], "unknown")
        self.assertEqual(row["assignment"]["pairReviewers"], [])
        self.assertTrue(row["assignment"]["receiptConflict"])

    def test_trusted_workflow_markers_record_central_start_and_failed_attempt(self):
        snap = self.snapshot()
        snap.update(
            head=H2,
            baseSha=BASE,
            baseRef="main",
            reviewBot="reviewerbot[bot]",
            evidence={"head": H2, "baseSha": BASE, "baseRef": "main", "evidence": []},
            labels=[],
            comments=[
                {
                    "id": 721,
                    "created_at": "2026-12-31T12:00:00Z",
                    "updated_at": "2026-12-31T12:00:00Z",
                    "user": {"login": "reviewerbot[bot]"},
                    "body": (
                        "Starting review.\n<!-- pr-review-progress "
                        + json.dumps({
                            "head": H2, "base": "main", "baseSha": BASE,
                            "startedAt": "2026-12-31T12:00:00Z",
                        }, separators=(",", ":"))
                        + " -->"
                    ),
                },
                {
                    "id": 722,
                    "created_at": "2026-12-31T12:01:00Z",
                    "updated_at": "2026-12-31T12:01:00Z",
                    "user": {"login": "reviewerbot[bot]"},
                    "body": (
                        "Review failed.\n<!-- pr-review-attempt "
                        + json.dumps({
                            "head": H2, "base": "main", "baseSha": BASE,
                            "outcome": "failed",
                        }, separators=(",", ":"))
                        + " -->"
                    ),
                },
                {
                    "id": 723,
                    "user": {"login": "untrusted[bot]"},
                    "body": (
                        "Forged start.\n<!-- pr-review-progress "
                        + json.dumps({
                            "head": H2, "base": "main", "baseSha": BASE,
                        }, separators=(",", ":"))
                        + " -->"
                    ),
                },
            ],
        )
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["startCount"], 1)
        self.assertEqual(custom["finalStartCount"], 1)
        self.assertEqual(custom["final"]["status"], "failed")
        self.assertEqual(custom["finalFailureCategories"], ["failure"])

    def test_new_active_attempt_supersedes_an_older_failure(self):
        snap = self.snapshot()
        now = datetime.now(timezone.utc)
        started = now.isoformat().replace("+00:00", "Z")
        failed = (now.replace(microsecond=0)).isoformat().replace("+00:00", "Z")
        snap.update(
            head=H2,
            baseSha=BASE,
            baseRef="main",
            reviewBot="reviewerbot[bot]",
            evidence={"head": H2, "baseSha": BASE, "baseRef": "main", "evidence": []},
            labels=[],
            comments=[
                {
                    "id": 718,
                    "created_at": failed,
                    "updated_at": failed,
                    "user": {"login": "reviewerbot[bot]"},
                    "body": (
                        '<!-- pr-review-attempt {"head":"' + H2
                        + '","base":"main","baseSha":"' + BASE
                        + '","outcome":"failed","failureCategory":"quota"} -->'
                    ),
                },
                {
                    "id": 719,
                    "created_at": started,
                    "updated_at": started,
                    "user": {"login": "reviewerbot[bot]"},
                    "body": (
                        '<!-- pr-review-progress {"head":"' + H2
                        + '","base":"main","baseSha":"' + BASE
                        + '","startedAt":"' + started + '"} -->'
                    ),
                },
            ],
        )
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "started")
        self.assertEqual(custom["failureCategories"], ["quota"])
        self.assertEqual(custom["finalFailureCategories"], ["quota"])

    def test_newer_failure_supersedes_an_older_final_completion(self):
        snap = self.snapshot()
        now = datetime.now(timezone.utc)
        earlier = (now - timedelta(minutes=1)).isoformat().replace("+00:00", "Z")
        later = now.isoformat().replace("+00:00", "Z")
        custom_report = snap["evidence"]["evidence"][-2]
        custom_report["submitted"] = earlier
        snap["reviewBot"] = "reviewerbot[bot]"
        snap["failures"] = [{
            "id": 723,
            "source": "workflow_attempt",
            "reviewer": "custom",
            "actor": "reviewerbot[bot]",
            "head": "h2",
            "baseSha": "base",
            "baseRef": "main",
            "category": "quota",
            "at": later,
        }]
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertTrue(custom["final"]["completed"])
        self.assertEqual(custom["final"]["status"], "quota")

    def test_workflow_attempt_on_another_base_is_not_a_final_failure(self):
        snap = self.snapshot()
        snap.update(
            head=H2,
            baseSha=BASE,
            baseRef="main",
            reviewBot="reviewerbot[bot]",
            evidence={"head": H2, "baseSha": BASE, "baseRef": "main", "evidence": []},
            labels=[],
            comments=[{
                "id": 724,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": "reviewerbot[bot]"},
                "body": (
                    "<!-- pr-review-attempt "
                    + json.dumps({
                        "head": H2, "base": "main", "baseSha": NEW_BASE,
                        "outcome": "failed",
                    }, separators=(",", ":"))
                    + " -->"
                ),
            }],
        )
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["failureCategories"], ["failure"])
        self.assertEqual(custom["finalFailureCategories"], [])
        self.assertEqual(custom["final"]["status"], "unknown")

    def test_recent_workflow_progress_marks_review_started_without_target_check(self):
        snap = self.snapshot()
        started_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        snap.update(
            head=H2,
            baseSha=BASE,
            baseRef="main",
            reviewBot="reviewerbot[bot]",
            evidence={"head": H2, "baseSha": BASE, "baseRef": "main", "evidence": []},
            labels=[],
            comments=[{
                "id": 725,
                "created_at": started_at,
                "updated_at": started_at,
                "user": {"login": "reviewerbot[bot]"},
                "body": (
                    "<!-- pr-review-progress "
                    + json.dumps({
                        "head": H2, "base": "main", "baseSha": BASE,
                        "startedAt": started_at,
                    }, separators=(",", ":"))
                    + " -->"
                ),
            }],
        )
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["finalStartCount"], 1)
        self.assertEqual(custom["final"]["status"], "started")

    def test_policy_assignment_mismatch_is_reported(self):
        snap = self.snapshot()
        snap["labels"] = ["reviewer:copilot", "reviewer:heydeer"]
        row = analyze(snap)
        self.assertEqual(row["routes"]["assignmentMismatch"], ["custom", "heydeer"])
        self.assertTrue(row["incomplete"])

    def test_unknown_first_revision_preserves_eligible_denominator(self):
        snap = self.snapshot()
        snap.pop("firstRoundHead")
        for report in snap["evidence"]["evidence"]:
            report.pop("round", None)
        row = analyze(snap)
        self.assertEqual(row["coverage"]["firstRound"]["denominator"], 1)
        self.assertEqual(row["coverage"]["firstRound"]["completePairs"], 0)
        self.assertEqual(row["coverage"]["firstRound"]["unknownStarts"], 1)

    def test_accepted_correction_links_require_exact_reviewer_revision_and_review(self):
        snap = self.snapshot()
        snap["acceptedCorrections"] = [
            dict(reviewer="custom", head="h2", reviewId=3, findingId="finding-1",
                 fixRevision="h2", accepted=True),
            dict(reviewer="custom", head="h1", reviewId=3, findingId="stale", accepted=True),
            dict(reviewer="copilot", head="h2", reviewId=4, findingId="unknown", accepted=None),
            dict(reviewer="custom", head="h2", reviewId=3, findingId="raw finding text",
                 fixRevision="h2", accepted=True),
        ]
        row = analyze(snap)
        self.assertEqual(row["corrections"]["status"], "linked")
        self.assertEqual(len(row["corrections"]["linked"]), 1)
        self.assertEqual(row["corrections"]["linked"][0]["findingId"], "finding-1")
        self.assertEqual(len(row["corrections"]["unresolved"]), 3)
        self.assertTrue(all(
            item["reason"] == "unmatched_or_acceptance_unknown"
            for item in row["corrections"]["unresolved"]
        ))

    def test_suppressed_and_failed_checks_remain_distinct(self):
        snap = self.snapshot()
        snap["evidence"]["evidence"] = [
            report for report in snap["evidence"]["evidence"]
            if report["head"] != "h2"
        ]
        snap["checks"] = [
            dict(id=500, reviewer="custom", head="h1", status="in_progress", conclusion=None),
        ]
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "unknown")

        snap["checks"] = [
            dict(id=501, reviewer="custom", head="h2", status="completed", conclusion="skipped"),
        ]
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "unknown")
        self.assertEqual(row["headOnlyEvidence"]["checkRuns"][0]["id"], 501)
        self.assertEqual(row["failures"]["failedReports"], 0)

        snap["checks"][0]["conclusion"] = "failure"
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "unknown")
        self.assertEqual(row["failures"]["byCategory"], {"check_failure": 1})

    def test_distinct_failed_checks_are_not_suppressed_by_review_failure(self):
        snap = self.snapshot()
        snap["failures"] = [
            dict(
                id=901,
                actor="copilot-pull-request-reviewer[bot]",
                head="h2",
                category="quota",
            ),
        ]
        snap["checks"] = [
            dict(
                id=902,
                reviewer="copilot",
                head="h2",
                status="completed",
                conclusion="failure",
                failureCategory="check_failure",
            ),
            dict(
                id=903,
                reviewer="copilot",
                head="h2",
                status="completed",
                conclusion="failure",
                failureCategory="quota",
            ),
        ]
        row = analyze(snap)
        self.assertEqual(row["failures"]["byCategory"], {"check_failure": 1, "quota": 2})
        self.assertEqual(row["failures"]["failedReports"], 3)

    def test_unbound_historical_request_does_not_mark_final_review_absent(self):
        snap = self.snapshot()
        snap["evidence"]["evidence"] = [
            report for report in snap["evidence"]["evidence"]
            if report["head"] != "h2"
        ]
        snap["events"] = [
            dict(id=601, event="review_requested", requested_reviewer={"login": "reviewerbot[bot]"}),
        ]
        snap["reviewBot"] = "reviewerbot[bot]"
        row = analyze(snap)
        custom = next(item for item in row["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["requestCount"], 1)
        self.assertEqual(custom["finalRequestCount"], 0)
        self.assertEqual(custom["final"]["status"], "unknown")

    def test_unrecognized_provider_failure_labels_are_redacted(self):
        snap = self.snapshot()
        custom_report = snap["evidence"]["evidence"][-2]
        custom_report["route"] = {
            "attempts": [{"outcome": "failed", "failure_category": "private response body"}],
        }
        row = analyze(snap)
        encoded = json.dumps(row)
        self.assertNotIn("private response body", encoded)
        self.assertEqual(row["failures"]["providerAttemptsByCategory"], {"unknown": 1})

    def test_structured_failure_categories_survive_review_check_and_provider_paths(self):
        snap = self.snapshot()
        snap["failures"] = [
            dict(id=801 + index, actor="copilot-pull-request-reviewer[bot]",
                 head="h2", category=category)
            for index, category in enumerate(
                ("rate-limit", "quota", "runner-timeout", "launch", "killed")
            )
        ]
        snap["checks"] = [
            dict(
                id=901, reviewer="custom", head="h2", status="completed",
                conclusion="failure", failureCategory="rate-limit",
            ),
        ]
        snap["evidence"]["evidence"][2]["route"] = {
            "attempts": [
                {"outcome": "failed", "failure_category": category}
                for category in ("rate-limit", "runner-timeout", "launch", "killed")
            ],
        }
        row = analyze(snap)
        self.assertEqual(row["failures"]["byCategory"], {
            "killed": 1,
            "launch": 1,
            "quota": 1,
            "rate-limit": 2,
            "runner-timeout": 1,
        })
        self.assertEqual(row["failures"]["providerAttemptsByCategory"], {
            "killed": 1,
            "launch": 1,
            "rate-limit": 1,
            "runner-timeout": 1,
        })

    def test_quota_text_precedes_generic_http_429_and_explicit_category(self):
        self.assertEqual(MOD["_failure_text_category"]("quota exhausted; HTTP 429"), "quota")


class ReadOnlyCollector(unittest.TestCase):
    def test_pages_reject_malformed_or_nonarray_pagination_shapes(self):
        for raw, key in (
            ("[]", None),
            ('{"files":[]}', None),
            ('[{"files":[]}]', None),
            ('[{}]', "check_runs"),
        ):
            with self.subTest(raw=raw, key=key):
                with patch.object(subprocess, "check_output", return_value=raw):
                    with self.assertRaises(ValueError):
                        MOD["_pages"]("repos/mv2sa/example/pulls/7/files", key=key)
        with patch.object(subprocess, "check_output", return_value="[[]]"):
            self.assertEqual(MOD["_pages"]("repos/mv2sa/example/pulls/7/files"), [])

    def test_expanded_rename_paths_allow_old_name_to_be_added_again(self):
        files = [
            {
                "filename": "src/b.py",
                "previous_filename": "src/a.py",
                "status": "renamed",
            },
            {"filename": "src/a.py", "status": "added"},
        ]
        self.assertEqual(
            MOD["_complete_paths"](files),
            ["src/a.py", "src/b.py"],
        )
        duplicate_destination = files + [{"filename": "src/a.py", "status": "modified"}]
        self.assertIsNone(MOD["_complete_paths"](duplicate_destination))
        duplicate_previous = [
            {"filename": "src/b.py", "previous_filename": "src/a.py", "status": "renamed"},
            {"filename": "src/c.py", "previous_filename": "src/a.py", "status": "renamed"},
        ]
        self.assertIsNone(MOD["_complete_paths"](duplicate_previous))

    def collect(
        self, changed_files, comment_mode="matching", final_pr=None,
        report_head=H2, compare_files=None, malformed_compare=False,
        malformed_current_files=False, fail_final_pr=False, native_pair=False,
        native_reviews=None, native_review_unavailable=False, native_failures=None,
        check_runs=None, file_inventory=None, files_unavailable=False, events=None,
        native_id_collision=False, inline_annotations=None, annotation_rows=None,
        reparse_revision=None, reparsed_extra_rows=None, raw_comment_rows=None,
        reparsed_extra_failures=None, events_unavailable=False,
        reparsed_extra_invalid=None, native_review_submitted="t2",
        report_coverage=None, report_scope_status=None, report_submitted="t1",
    ):
        module_globals = MOD["collect"].__globals__
        rev = module_globals["REV"]
        calls = []
        pr_reads = 0
        evidence_reads = 0
        current_pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "changed_files": changed_files,
            "labels": [],
            "requested_reviewers": [],
        }
        if compare_files is not None:
            scope_files = compare_files
        elif report_head == H2:
            scope_files = [
                {"filename": "src/a.py"},
                {"filename": "src/b.py"},
            ][:changed_files]
        else:
            scope_files = []
        reviewed_paths = sorted({
            path
            for item in scope_files
            if isinstance(item, dict)
            for path in (
                item.get("filename"),
                item.get("previous_filename")
                if item.get("status") == "renamed" else None,
            )
            if isinstance(path, str) and path
        })
        attested_paths = None if report_scope_status is not None else reviewed_paths

        def fake_json(path):
            nonlocal pr_reads
            calls.append(("json", path))
            if "/compare/" in path:
                if malformed_compare:
                    return {}
                base_head = path.split("/compare/", 1)[1].split("?", 1)[0]
                compare_base, compare_head = base_head.split("...", 1)
                if files_unavailable and compare_head == H2:
                    raise subprocess.CalledProcessError(1, ["gh", "api", path])
                if compare_head == H2:
                    if malformed_current_files:
                        compared_files = [{"filename": "src/a.py"}, {"path": "src/b.py"}]
                    elif compare_files is not None and report_head == H2:
                        compared_files = compare_files
                    else:
                        default_files = [
                            {"filename": "src/a.py"},
                            {"filename": "src/b.py"},
                        ]
                        compared_files = default_files[:changed_files]
                else:
                    compared_files = compare_files or []
                return {
                    "base_commit": {"sha": compare_base},
                    "merge_base_commit": {"sha": compare_base},
                    "status": "ahead" if compare_base != compare_head else "identical",
                    "ahead_by": 1 if compare_base != compare_head else 0,
                    "behind_by": 0,
                    "total_commits": 1 if compare_base != compare_head else 0,
                    "commits": [{"sha": compare_head}] if compare_base != compare_head else [],
                    "files": compared_files,
                }
            if "/commits/" in path:
                return {"sha": path.rsplit("/", 1)[1]}
            pr_reads += 1
            if pr_reads > 1 and fail_final_pr:
                raise subprocess.CalledProcessError(1, ["gh", "api", path])
            if pr_reads > 1 and final_pr is not None:
                return final_pr
            return current_pr

        def fake_pages(path, key=None):
            calls.append(("pages", path))
            if "/issues/7/events?" in path:
                if events_unavailable:
                    raise subprocess.CalledProcessError(1, ["gh", "api", path])
                return events or []
            if "/issues/7/comments?" in path:
                if raw_comment_rows is not None:
                    return [
                        dict(
                            row,
                            node_id=row.get("node_id") or f"IC_kw_{row.get('id')}",
                        )
                        if isinstance(row, dict) else row
                        for row in raw_comment_rows
                    ]
                if comment_mode == "missing":
                    return []
                if comment_mode == "unavailable":
                    raise subprocess.CalledProcessError(1, ["gh", "api", path])
                comment_head = H3 if comment_mode == "mismatch" else report_head
                comment_marker = "advisory" if comment_mode == "type-mismatch" else "meta"
                comment_base = "different-base" if comment_mode == "base-mismatch" else "main"
                comment_round = (
                    9 if comment_mode == "round-mismatch"
                    else 1 if report_head == H1 else None
                )
                comment_meta = {
                    "head": comment_head,
                    "verdict": "approved",
                    "mode": "full",
                    "base": comment_base,
                    "baseSha": BASE,
                    "round": comment_round,
                }
                if attested_paths is not None:
                    comment_meta["reviewedPaths"] = attested_paths
                    comment_meta["reviewedPathsSource"] = "reviewer_inspection_attestation_v1"
                if report_coverage is not None:
                    comment_meta["coverage"] = report_coverage
                if report_scope_status is not None:
                    comment_meta["reviewedPathsStatus"] = report_scope_status
                heading = "" if comment_mode == "heading-removed" else "<h3>Code Review Summary</h3>\n"
                return [{
                    "id": 1,
                    "node_id": "IC_kw_1",
                    "created_at": "2026-12-31T12:00:00Z",
                    "updated_at": "2026-12-31T12:00:00Z",
                    "user": {"login": REVIEW_BOT, "type": "Bot"},
                    "body": (
                        heading +
                        f"<!-- pr-review-{comment_marker} "
                        f"{json.dumps(comment_meta, separators=(',', ':'))} -->"
                    ),
                }]
            if "/pulls/7/comments?" in path:
                return inline_annotations or []
            if "/pulls/7/reviews?" in path:
                if native_review_unavailable:
                    raise subprocess.CalledProcessError(1, ["gh", "api", path])
                if native_reviews is not None:
                    return native_reviews
                if native_pair:
                    copilot_id = 1 if native_id_collision else 2
                    return [
                        {
                            "id": copilot_id,
                            "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                            "commit_id": H2,
                            "state": "COMMENTED",
                            "body": "Review completed.",
                        },
                        {
                            "id": 3,
                            "user": {"type": "Bot", "login": "sourcery-ai[bot]"},
                            "commit_id": H2,
                            "state": "COMMENTED",
                            "body": "Review completed.",
                        },
                    ]
                return []
            if "/check-runs?" in path:
                if isinstance(check_runs, dict):
                    sha = path.split("/commits/", 1)[1].split("/", 1)[0]
                    return check_runs.get(sha, [])
                return check_runs or []
            if "/check-runs/" in path and "/annotations?" in path:
                return annotation_rows or []
            return []

        evidence = {
            "head": H2,
            "baseSha": BASE,
            "baseRef": "main",
            "evidence": [
                dict(source="comment", id=1, actor="custom", head=report_head, submitted=report_submitted,
                     state="approved", mode="full", base="main", baseSha=BASE,
                      round=1 if report_head == H1 else None, current=report_head == H2,
                     coverage=report_coverage, reviewedPaths=attested_paths,
                     reviewedPathsSource=(
                         "reviewer_inspection_attestation_v1"
                         if attested_paths is not None else None
                     ),
                     reviewedPathsStatus=report_scope_status),
            ],
            "commentEditStatuses": {"IC_kw_1": None},
            "failures": native_failures or [],
        }
        if native_pair:
            copilot_id = 1 if native_id_collision else 2
            evidence["evidence"].extend([
                dict(
                    source="review",
                    id=copilot_id,
                    actor="copilot-pull-request-reviewer[bot]",
                    head=H2,
                    submitted=native_review_submitted,
                    state="COMMENTED",
                    current=True,
                ),
                dict(
                    source="review",
                    id=3,
                    actor="sourcery-ai[bot]",
                    head=H2,
                    submitted=native_review_submitted,
                    state="COMMENTED",
                    current=True,
                ),
            ])
        def fake_collect(repo, number, review_bot):
            nonlocal evidence_reads
            evidence_reads += 1
            result = copy.deepcopy(evidence)
            platform_comments = raw_comment_rows or [{
                "id": 1,
                "node_id": "IC_kw_1",
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
            }]
            result["commentEditStatuses"] = {
                item.get("node_id") or f"IC_kw_{item['id']}": (
                    item.get("updated_at")
                    if item.get("updated_at") != item.get("created_at")
                    else None
                )
                for item in platform_comments
                if isinstance(item, dict) and item.get("id") is not None
            }
            if evidence_reads > 1 and reparse_revision is not None:
                result["head"], result["baseSha"], result["baseRef"] = reparse_revision
            if evidence_reads > 1 and reparsed_extra_rows:
                result["evidence"].extend(copy.deepcopy(reparsed_extra_rows))
            if evidence_reads > 1 and reparsed_extra_failures:
                result["failures"].extend(copy.deepcopy(reparsed_extra_failures))
            if evidence_reads > 1 and reparsed_extra_invalid:
                result.setdefault("invalid", []).extend(copy.deepcopy(reparsed_extra_invalid))
            if evidence_reads > 1 and comment_mode == "heading-removed":
                result["evidence"] = [
                    row for row in result["evidence"] if row.get("source") != "comment"
                ]
            if evidence_reads > 1 and comment_mode == "provenance-changed":
                for row in result["evidence"]:
                    if row.get("source") == "comment":
                        row["route"] = {"attempts": [{"outcome": "succeeded"}]}
            return result

        with patch.dict(module_globals, {"_json": fake_json, "_pages": fake_pages}):
            with patch.dict(rev, {
                "resolve_review_bot": lambda repo, review_bot: {
                    "status": "configured", "login": "reviewerbot[bot]",
                },
                "collect": fake_collect,
            }):
                result = MOD["collect"]("mv2sa/example", 7)
        return result, calls

    def test_current_full_report_scope_uses_complete_file_inventory(self):
        result, calls = self.collect(2)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "complete")
        self.assertEqual(custom["final"]["scope"]["expectedFiles"], 2)
        self.assertTrue(all(kind in ("json", "pages") for kind, _ in calls))

    def test_incomplete_report_coverage_never_receives_first_or_final_full_scope_credit(self):
        inventory = [{"filename": "src/a.py"}, {"filename": "src/b.py"}]
        for report_head, phase in ((H1, "firstRound"), (H2, "final")):
            with self.subTest(report_head=report_head, phase=phase):
                result, _ = self.collect(
                    2,
                    report_head=report_head,
                    compare_files=inventory,
                    report_coverage="INCOMPLETE",
                )
                custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
                self.assertNotEqual(custom[phase]["scope"]["status"], "complete")
                self.assertIn("exact_scope", result["unknowns"])

    def test_incomplete_reports_do_not_anchor_or_complete_but_blockers_remain_visible(self):
        incomplete_verdict = CoverageAndCorrectionJoins().snapshot()
        final_report = incomplete_verdict["evidence"]["evidence"][2]
        final_report.update(state="incomplete", coverage="INCOMPLETE")
        result = analyze(incomplete_verdict)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertFalse(custom["final"]["completed"])
        self.assertEqual(custom["final"]["status"], "incomplete")
        self.assertEqual(custom["final"]["incompleteReviewIds"], [3])
        self.assertNotIn("custom", result["routes"]["successfulFinal"])
        self.assertIn("custom", result["routes"]["missing"])

        incomplete_counters = CoverageAndCorrectionJoins().snapshot()
        incomplete_counters["evidence"]["evidence"][2].update(
            state="incomplete", coverage="INCOMPLETE"
        )
        incomplete_counters["evidence"]["evidence"].extend([
            dict(
                source="comment", id=5, actor="custom", head="h2", submitted="t3",
                state="incomplete", current=True, executionOnly=True, advisory=True,
                coverage="INCOMPLETE",
            ),
            dict(
                source="comment", id=6, actor="custom", head="h2", submitted="t4",
                state="incomplete", current=True, executionOnly=True, benchmark=True,
                coverage="INCOMPLETE",
            ),
            dict(
                source="comment", id=7, actor="custom", head="h2", submitted="t5",
                state="approved", current=True, executionOnly=True, advisory=True,
                coverage="COMPLETE",
            ),
            dict(
                source="comment", id=8, actor="custom", head="h2", submitted="t6",
                state="approved", current=True, executionOnly=True, benchmark=True,
                coverage="COMPLETE",
            ),
        ])
        result = analyze(incomplete_counters)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["completionCount"], 3)
        self.assertEqual(custom["eligibleCompletionCount"], 1)
        self.assertEqual(custom["advisoryCompletionCount"], 1)
        self.assertEqual(custom["benchmarkCompletionCount"], 1)

        incomplete_first_round = CoverageAndCorrectionJoins().snapshot()
        incomplete_first_round.pop("firstRoundHead")
        incomplete_first_round.pop("firstRoundBaseSha")
        incomplete_first_round.pop("firstRoundBaseRef")
        first_report = incomplete_first_round["evidence"]["evidence"][0]
        first_report.update(state="incomplete", coverage="INCOMPLETE")
        result = analyze(incomplete_first_round)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertFalse(custom["firstRound"]["revisionKnown"])
        self.assertFalse(custom["firstRound"]["completed"])
        self.assertEqual(custom["firstRound"]["incompleteReviewIds"], [1])

        partial_blocker = CoverageAndCorrectionJoins().snapshot()
        final_report = partial_blocker["evidence"]["evidence"][2]
        final_report.update(state="needs-changes", coverage="INCOMPLETE")
        result = analyze(partial_blocker)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertFalse(custom["final"]["completed"])
        self.assertEqual(custom["final"]["incompleteBlockerReviewIds"], [3])
        self.assertIn(
            {"id": 3, "state": "needs-changes", "mode": "full"},
            custom["final"]["decisions"],
        )

        retry = dict(
            final_report,
            id=5,
            state="approved",
            coverage="COMPLETE",
            submitted="t3",
        )
        partial_blocker["evidence"]["evidence"].append(retry)
        result = analyze(partial_blocker)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertTrue(custom["final"]["completed"])
        self.assertEqual(custom["final"]["reviewIds"], [5])
        self.assertEqual(custom["final"]["incompleteBlockerReviewIds"], [3])

    def test_final_incomplete_status_is_ordered_against_later_execution_events(self):
        report_at = "2026-12-31T12:00:00Z"
        later = "2026-12-31T12:01:00Z"

        failed_after = CoverageAndCorrectionJoins().snapshot()
        failed_after["reviewBot"] = "reviewerbot[bot]"
        failed_after["evidence"]["evidence"][2].update(
            state="incomplete", coverage="INCOMPLETE", submitted=report_at
        )
        failed_after["failures"] = [{
            "id": 721,
            "source": "workflow_attempt",
            "reviewer": "custom",
            "actor": "reviewerbot[bot]",
            "head": "h2",
            "baseSha": "base",
            "baseRef": "main",
            "category": "quota",
            "at": later,
        }]
        failed_result = analyze(failed_after)
        custom = next(item for item in failed_result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "quota")

        now = datetime.now(timezone.utc)
        start_after = now.isoformat().replace("+00:00", "Z")
        report_before_start = (now - timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
        retry_after = CoverageAndCorrectionJoins().snapshot()
        retry_after["reviewBot"] = "reviewerbot[bot]"
        retry_after.update(head=H2, baseSha=BASE)
        retry_after["evidence"].update(head=H2, baseSha=BASE)
        retry_after["evidence"]["evidence"][2].update(
            head=H2, baseSha=BASE,
            state="incomplete", coverage="INCOMPLETE", submitted=report_before_start
        )
        retry_after["comments"] = [{
            "id": 722,
            "created_at": start_after,
            "updated_at": start_after,
            "user": {"login": "reviewerbot[bot]"},
            "body": (
                "Starting review.\n<!-- pr-review-progress "
                + json.dumps({
                    "head": H2,
                    "base": "main",
                    "baseSha": BASE,
                    "startedAt": start_after,
                }, separators=(",", ":"))
                + " -->"
            ),
        }]
        retry_result = analyze(retry_after)
        custom = next(item for item in retry_result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "started")

        incomplete_after = CoverageAndCorrectionJoins().snapshot()
        incomplete_after["reviewBot"] = "reviewerbot[bot]"
        incomplete_after.update(head=H2, baseSha=BASE)
        incomplete_after["evidence"].update(head=H2, baseSha=BASE)
        start_before_report = (datetime.now(timezone.utc) - timedelta(seconds=30))
        start_before_report = start_before_report.isoformat().replace("+00:00", "Z")
        report_after_start = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        incomplete_after["evidence"]["evidence"][2].update(
            head=H2, baseSha=BASE,
            state="incomplete", coverage="INCOMPLETE", submitted=report_after_start
        )
        incomplete_after["comments"] = [{
            "id": 723,
            "created_at": start_before_report,
            "updated_at": start_before_report,
            "user": {"login": "reviewerbot[bot]"},
            "body": (
                "Starting review.\n<!-- pr-review-progress "
                + json.dumps({
                    "head": H2,
                    "base": "main",
                    "baseSha": BASE,
                    "startedAt": start_before_report,
                }, separators=(",", ":"))
                + " -->"
            ),
        }]
        incomplete_result = analyze(incomplete_after)
        custom = next(item for item in incomplete_result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "incomplete")

        incomplete_after_completion = CoverageAndCorrectionJoins().snapshot()
        completed_report = incomplete_after_completion["evidence"]["evidence"][2]
        completed_report["submitted"] = report_at
        incomplete_after_completion["evidence"]["evidence"].append(
            dict(
                completed_report,
                id=724,
                state="incomplete",
                coverage="INCOMPLETE",
                submitted=later,
            )
        )
        completed_result = analyze(incomplete_after_completion)
        custom = next(item for item in completed_result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["status"], "incomplete")

    def test_size_limited_scope_attestation_is_explicitly_unknown(self):
        result, _ = self.collect(2, report_scope_status="unknown_size_limit")
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertEqual(
            custom["final"]["scope"]["source"],
            "publisher_scope_attestation_omitted_size_limit",
        )

    def test_missing_or_invalid_inspection_attestation_is_explicitly_unknown(self):
        result, _ = self.collect(2, report_scope_status="unknown_inspection_attestation")
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertEqual(
            custom["final"]["scope"]["source"],
            "publisher_scope_attestation_missing_or_invalid",
        )

    def test_mutable_pull_file_listing_cannot_override_pinned_compare_paths(self):
        result, calls = self.collect(
            2,
            file_inventory=[
                {"filename": "attacker/other-head.py"},
                {"filename": "attacker/other-test.py"},
            ],
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "complete")
        self.assertEqual(
            custom["final"]["scope"]["coveredPaths"],
            ["src/a.py", "src/b.py"],
        )
        self.assertFalse(any("/pulls/7/files?" in path for _, path in calls))

    def test_compare_scope_paths_rejects_response_bound_to_another_commit_pair(self):
        module_globals = MOD["collect"].__globals__
        with patch.dict(module_globals, {
            "_json": lambda _path: {
                "base_commit": {"sha": "other-base"},
                "merge_base_commit": {"sha": "other-base"},
                "status": "ahead",
                "ahead_by": 1,
                "behind_by": 0,
                "total_commits": 1,
                "commits": [{"sha": H2}],
                "files": [{"filename": "src/a.py"}],
            },
        }):
            self.assertIsNone(MOD["_compare_scope_paths"]("mv2sa/example", BASE, H2))

    def test_compare_scope_paths_uses_real_api_shape_and_ignores_commit_page_truncation(self):
        paths = []

        def fake_json(path):
            paths.append(path)
            if "/compare/" in path:
                return {
                    "base_commit": {"sha": BASE},
                    "merge_base_commit": {"sha": BASE},
                    "status": "ahead",
                    "ahead_by": 120,
                    "behind_by": 0,
                    "total_commits": 120,
                    # Compare commits are paginated; this page need not include the tip.
                    "commits": [{"sha": "1" * 40}] * 100,
                    "files": [{"filename": "src/a.py"}],
                }
            if path.endswith(f"/commits/{H2}"):
                return {"sha": H2}
            self.fail(f"unexpected API path: {path}")

        module_globals = MOD["collect"].__globals__
        with patch.dict(module_globals, {"_json": fake_json}):
            result = MOD["_compare_scope_paths"]("mv2sa/example", BASE, H2)
        self.assertEqual(result["paths"], ["src/a.py"])
        self.assertTrue(any(
            f"/compare/{BASE}...{H2}?per_page=100&page=1" in path
            for path in paths
        ))
        self.assertIn(f"repos/mv2sa/example/commits/{H2}", paths)

    def test_compare_scope_paths_accepts_identical_commits(self):
        paths = []

        def fake_json(path):
            paths.append(path)
            if "/compare/" in path:
                return {
                    "base_commit": {"sha": H2},
                    "merge_base_commit": {"sha": H2},
                    "status": "identical",
                    "ahead_by": 0,
                    "behind_by": 0,
                    "total_commits": 0,
                    "commits": [],
                    "files": [],
                }
            return {"sha": H2}

        module_globals = MOD["collect"].__globals__
        with patch.dict(module_globals, {"_json": fake_json}):
            result = MOD["_compare_scope_paths"]("mv2sa/example", H2, H2)
        self.assertEqual(result["paths"], [])
        self.assertEqual(result["files"], [])

    def test_compare_scope_paths_rejects_mismatched_requested_head_commit(self):
        def fake_json(path):
            if "/compare/" in path:
                return {
                    "base_commit": {"sha": BASE},
                    "merge_base_commit": {"sha": BASE},
                    "status": "ahead",
                    "ahead_by": 1,
                    "behind_by": 0,
                    "total_commits": 1,
                    "commits": [{"sha": H2}],
                    "files": [{"filename": "src/a.py"}],
                }
            return {"sha": H1}

        module_globals = MOD["collect"].__globals__
        with patch.dict(module_globals, {"_json": fake_json}):
            self.assertIsNone(MOD["_compare_scope_paths"]("mv2sa/example", BASE, H2))

    def test_valid_empty_scope_is_distinct_from_unavailable_empty_scope(self):
        result, _ = self.collect(0, file_inventory=[])
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "complete")
        self.assertEqual(custom["final"]["scope"]["expectedFiles"], 0)

        result, _ = self.collect(0, files_unavailable=True)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertIn("current_scope_paths_incomplete", result["unknowns"])

    def test_scope_inventory_checks_both_pr_counts_and_includes_rename_source(self):
        drifted = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "changed_files": 3,
            "labels": [],
            "requested_reviewers": [],
        }
        result, _ = self.collect(2, final_pr=drifted)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertIn("current_scope_paths_incomplete", result["unknowns"])

        result, _ = self.collect(
            1,
            compare_files=[{
                "filename": "src/new.py",
                "previous_filename": "src/old.py",
                "status": "renamed",
            }],
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["coveredPaths"], [
            "src/new.py", "src/old.py",
        ])
        self.assertEqual(custom["final"]["scope"]["expectedFiles"], 2)

    def test_historical_scope_inventory_includes_rename_source(self):
        result, _ = self.collect(
            2,
            report_head=H1,
            compare_files=[{
                "filename": "src/new.py",
                "previous_filename": "src/old.py",
                "status": "renamed",
            }],
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["firstRound"]["scope"]["coveredPaths"], [
            "src/new.py", "src/old.py",
        ])

    def test_truncated_file_inventory_stays_unknown(self):
        result, _ = self.collect(3)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertIn("current_scope_paths_incomplete", result["unknowns"])

    def test_missing_or_unavailable_report_comment_cannot_complete_custom_review(self):
        for mode in (
            "missing",
            "unavailable",
            "mismatch",
            "type-mismatch",
            "base-mismatch",
            "round-mismatch",
            "heading-removed",
            "provenance-changed",
        ):
            with self.subTest(mode=mode):
                result, _ = self.collect(2, comment_mode=mode)
                self.assertEqual(result["reviewers"], [])
                self.assertEqual(result["deduplication"]["excludedUnverifiedCommentReports"], 1)
                self.assertIn("comment_report_reconciliation", result["unknowns"])

    def test_new_same_revision_blocker_in_second_read_withholds_older_approval(self):
        first_meta = {
            "head": H2,
            "verdict": "approved",
            "mode": "full",
            "base": "main",
            "baseSha": BASE,
            "reviewedPaths": ["src/a.py", "src/b.py"],
            "reviewedPathsSource": "reviewer_inspection_attestation_v1",
        }
        blocker_meta = dict(first_meta, verdict="needs-changes", coverage="INCOMPLETE")
        comments = [
            {
                "id": 1,
                "node_id": "IC_kw_1",
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\n"
                    "<!-- pr-review-meta " + json.dumps(first_meta) + " -->"
                ),
            },
            {
                "id": 2,
                "node_id": "IC_kw_2",
                "created_at": "2026-12-31T12:10:00Z",
                "updated_at": "2026-12-31T12:10:00Z",
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\n"
                    "<!-- pr-review-meta " + json.dumps(blocker_meta) + " -->"
                ),
            },
        ]
        second_read_blocker = dict(
            source="comment",
            id=2,
            actor="custom",
            head=H2,
            submitted="2026-12-31T12:10:00Z",
            state="needs-changes",
            mode="full",
            base="main",
            baseSha=BASE,
            coverage="INCOMPLETE",
            reviewedPaths=["src/a.py", "src/b.py"],
            reviewedPathsSource="reviewer_inspection_attestation_v1",
            current=True,
        )
        result, _ = self.collect(
            2,
            raw_comment_rows=comments[:1],
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertTrue(custom["final"]["completed"])
        self.assertEqual(custom["final"]["scope"]["status"], "complete")
        self.assertIn("custom", result["routes"]["successfulFinal"])

        result, _ = self.collect(
            2,
            raw_comment_rows=comments[:1],
            reparsed_extra_rows=[second_read_blocker],
        )
        self.assertEqual(result["reviewers"], [])
        self.assertIn("comment_report_reconciliation", result["unknowns"])
        self.assertEqual(result["deduplication"]["excludedUnverifiedCommentReports"], 1)

    def test_new_invalid_same_revision_report_in_second_read_withholds_older_approval(self):
        result, _ = self.collect(
            2,
            report_submitted="2026-12-31T12:00:00Z",
            reparsed_extra_invalid=[{
                "id": 2,
                "submitted": "2026-12-31T12:10:00Z",
                "reason": "edited_publisher_comment",
            }],
        )
        self.assertEqual(result["reviewers"], [])
        self.assertIn("invalid_publisher_comment_evidence", result["unknowns"])
        self.assertIn("comment_report_reconciliation", result["unknowns"])
        self.assertEqual(result["deduplication"]["excludedUnverifiedCommentReports"], 1)

    def test_intermediate_raw_blocker_and_markerless_edit_withhold_older_approval(self):
        submitted = "2026-12-31T12:00:00Z"
        blocker_time = "2026-12-31T12:10:00Z"

        def raw_report(report_id, state, at, *, edited=False):
            metadata = {
                "head": H2,
                "verdict": state,
                "mode": "full",
                "base": "main",
                "baseSha": BASE,
                "round": None,
                "reviewedPaths": ["src/a.py", "src/b.py"],
                "reviewedPathsSource": "reviewer_inspection_attestation_v1",
            }
            body = (
                "<h3>Code Review Summary</h3>\n"
                "<!-- pr-review-meta "
                + json.dumps(metadata, separators=(",", ":"))
                + " -->"
            )
            updated = blocker_time if edited else at
            return {
                "id": report_id,
                "node_id": f"IC_kw_{report_id}",
                "created_at": at,
                "updated_at": updated,
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": body,
            }

        approval = raw_report(1, "approved", submitted)
        intermediate_blocker = raw_report(2, "needs-changes", blocker_time)

        def assert_approval_receives_credit():
            result, _ = self.collect(
                2,
                report_submitted=submitted,
                raw_comment_rows=[approval],
            )
            custom = next(
                item for item in result["reviewers"] if item["reviewer"] == "custom"
            )
            self.assertTrue(custom["final"]["completed"])
            self.assertEqual(custom["final"]["scope"]["status"], "complete")
            self.assertIn("custom", result["routes"]["successfulFinal"])

        assert_approval_receives_credit()
        result, _ = self.collect(
            2,
            report_submitted=submitted,
            raw_comment_rows=[approval, intermediate_blocker],
        )
        self.assertNotIn("custom", result["routes"]["successfulFinal"])
        self.assertIn("comment_report_reconciliation", result["unknowns"])

        markerless_edit = raw_report(3, "approved", submitted, edited=True)
        markerless_edit["body"] = "Review content removed"
        assert_approval_receives_credit()
        result, _ = self.collect(
            2,
            report_submitted=submitted,
            raw_comment_rows=[approval, markerless_edit],
        )
        self.assertNotIn("custom", result["routes"]["successfulFinal"])
        self.assertIn("invalid_publisher_comment_evidence", result["unknowns"])

        headingless_approval = raw_report(3, "approved", blocker_time)
        headingless_approval["body"] = headingless_approval["body"].replace(
            "<h3>Code Review Summary</h3>\n", ""
        )
        assert_approval_receives_credit()
        result, _ = self.collect(
            2,
            report_submitted=submitted,
            raw_comment_rows=[approval, headingless_approval],
        )
        self.assertNotIn(
            "custom",
            [item["reviewer"] for item in result["reviewers"]],
        )
        self.assertNotIn("custom", result["routes"]["successfulFinal"])
        self.assertIn("comment_report_reconciliation", result["unknowns"])

    def test_intermediate_edited_dispatch_receipt_is_not_a_review_blocker(self):
        submitted = "2026-12-31T12:00:00Z"
        approval = {
            "id": 1,
            "node_id": "IC_kw_1",
            "created_at": submitted,
            "updated_at": submitted,
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n"
                "<!-- pr-review-meta "
                + json.dumps({
                    "head": H2,
                    "verdict": "approved",
                    "mode": "full",
                    "base": "main",
                    "baseSha": BASE,
                    "round": None,
                    "reviewedPaths": ["src/a.py", "src/b.py"],
                    "reviewedPathsSource": "reviewer_inspection_attestation_v1",
                }, separators=(",", ":"))
                + " -->"
            ),
        }
        receipt = {
            "id": 2,
            "node_id": "IC_kw_2",
            "created_at": submitted,
            "updated_at": "2026-12-31T12:10:00Z",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<!-- mv2sa-dispatch:123:7:v1:custom:"
                + ("a" * 64)
                + " -->\nDispatch recorded."
            ),
        }
        result, _ = self.collect(
            2,
            report_submitted=submitted,
            raw_comment_rows=[approval, receipt],
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertTrue(custom["final"]["completed"])
        self.assertNotIn("invalid_publisher_comment_evidence", result["unknowns"])

    def test_unreconciled_first_read_blocker_revokes_older_approval_by_event_time(self):
        def make_report(report_id, state, submitted):
            return dict(
                source="comment",
                id=report_id,
                actor="custom",
                head=H2,
                submitted=submitted,
                state=state,
                mode="full",
                base="main",
                baseSha=BASE,
                round=2,
            )

        def make_comment(report_id, state, submitted):
            metadata = {
                "head": H2,
                "verdict": state,
                "mode": "full",
                "base": "main",
                "baseSha": BASE,
                "round": 2,
            }
            return {
                "id": report_id,
                "created_at": submitted,
                "updated_at": submitted,
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\n"
                    "<!-- pr-review-meta " + json.dumps(metadata) + " -->"
                ),
            }

        for blocker_created, approval_created, edited_at, should_revoke in (
            ("2026-12-31T12:10:00Z", "2026-12-31T12:00:00Z", None, True),
            ("2026-12-31T12:10:00Z", "2026-12-31T12:15:00Z", None, False),
            ("2026-12-31T12:10:00Z", "2026-12-31T12:15:00Z", "2026-12-31T12:20:00Z", True),
        ):
            with self.subTest(
                blocker_created=blocker_created,
                approval_created=approval_created,
                edited_at=edited_at,
            ):
                approval = make_report(1, "approved", approval_created)
                blocker = make_report(2, "needs-changes", blocker_created)
                comments = with_graphql_edit_status([
                    make_comment(1, "approved", approval_created),
                    make_comment(2, "needs-changes", blocker_created),
                ])
                invalid_rows = [] if edited_at is None else [{
                    "id": 2,
                    "submitted": blocker_created,
                    "editedAt": edited_at,
                    "reason": "edited_publisher_comment",
                }]
                verified, unverified, _ = MOD["_verified_comment_report_ids"](
                    [approval, blocker],
                    comments,
                    True,
                    [approval],
                    review_bot=REVIEW_BOT,
                    invalid_rows=invalid_rows,
                    current_head=H2,
                )
                if should_revoke:
                    self.assertNotIn("1", verified)
                    self.assertIn("1", unverified)
                else:
                    self.assertIn("1", verified)

    def test_native_review_seen_only_on_second_read_is_retained_as_head_only(self):
        later_review = {
            "source": "review",
            "id": 91,
            "actor": "heydeer[bot]",
            "head": H2,
            "submitted": "2026-12-31T12:10:00Z",
            "state": "COMMENTED",
            "current": True,
        }
        result, _ = self.collect(
            2,
            native_reviews=[{
                "id": 91,
                "user": {"type": "Bot", "login": "heydeer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "submitted_at": "2026-12-31T12:10:00Z",
                "body": "Review completed.",
            }],
            reparsed_extra_rows=[later_review],
        )
        self.assertIn("native_review_reconciliation_incomplete", result["unknowns"])
        self.assertIn(
            {
                "reviewer": "heydeer",
                "id": 91,
                "head": H2,
                "submitted": "2026-12-31T12:10:00Z",
            },
            result["headOnlyEvidence"]["nativeReviews"],
        )
        heydeer = next(item for item in result["reviewers"] if item["reviewer"] == "heydeer")
        self.assertFalse(heydeer["final"]["completed"])

    def test_second_read_native_review_requires_matching_final_platform_state(self):
        later_review = {
            "source": "review",
            "id": 92,
            "actor": "heydeer[bot]",
            "head": H2,
            "submitted": "2026-12-31T12:10:00Z",
            "state": "COMMENTED",
            "current": True,
        }
        matching = {
            "id": 92,
            "user": {"type": "Bot", "login": "heydeer[bot]"},
            "commit_id": H2,
            "state": "COMMENTED",
            "submitted_at": "2026-12-31T12:10:00Z",
            "body": "Review completed.",
        }
        conflicting = dict(matching, body="A different review body.")
        cases = (
            ("missing", []),
            ("dismissed", [dict(matching, state="DISMISSED")]),
            ("conflicting", [matching, conflicting]),
        )
        for name, raw_reviews in cases:
            with self.subTest(state=name):
                result, _ = self.collect(
                    2,
                    native_reviews=raw_reviews,
                    reparsed_extra_rows=[later_review],
                )
                self.assertIn("native_review_reconciliation_incomplete", result["unknowns"])
                self.assertNotIn(
                    92,
                    [item["id"] for item in result["headOnlyEvidence"]["nativeReviews"]],
                )
                self.assertNotIn("heydeer", result["routes"]["successfulFinal"])

    def test_native_review_seen_only_in_final_raw_read_is_head_only_gap(self):
        result, _ = self.collect(
            2,
            native_reviews=[{
                "id": 93,
                "user": {"type": "Bot", "login": "heydeer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "submitted_at": "2026-12-31T12:10:00Z",
                "body": "Review completed.",
            }],
        )
        self.assertIn("native_review_reconciliation_incomplete", result["unknowns"])
        self.assertIn(
            {
                "reviewer": "heydeer",
                "id": 93,
                "head": H2,
                "submitted": "2026-12-31T12:10:00Z",
            },
            result["headOnlyEvidence"]["nativeReviews"],
        )
        heydeer = next(item for item in result["reviewers"] if item["reviewer"] == "heydeer")
        self.assertFalse(heydeer["final"]["completed"])

    def test_pr_revision_drift_invalidates_mutable_current_file_inventory(self):
        changed_revisions = (
            {
                "head": {"sha": H3},
                "base": {"sha": BASE, "ref": "main"},
                "changed_files": 2,
                "labels": [],
                "requested_reviewers": [],
            },
            {
                "head": {"sha": H2},
                "base": {"sha": NEW_BASE, "ref": "main"},
                "changed_files": 2,
                "labels": [],
                "requested_reviewers": [],
            },
        )
        for final_pr in changed_revisions:
            with self.subTest(head=final_pr["head"]["sha"], base=final_pr["base"]["sha"]):
                result, _ = self.collect(2, final_pr=final_pr)
                custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
                self.assertFalse(custom["final"]["completed"])
                self.assertEqual(custom["final"]["scope"]["status"], "unknown")
                self.assertIn("revision_snapshot_drift", result["unknowns"])

    def test_revision_reparse_a_to_b_to_a_drift_invalidates_current_evidence(self):
        result, _ = self.collect(
            2,
            reparse_revision=(H2, NEW_BASE, "main"),
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertFalse(custom["final"]["completed"])
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertIn("revision_snapshot_drift", result["unknowns"])

    def test_intermediate_trusted_report_base_conflict_blocks_native_completion(self):
        native_reviews = [
            {
                "id": 2,
                "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
            {
                "id": 3,
                "user": {"type": "Bot", "login": "sourcery-ai[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
        ]
        intermediate_meta = {
            "head": H2,
            "verdict": "approved",
            "mode": "full",
            "base": "main",
            "baseSha": NEW_BASE,
            "round": None,
        }
        result, _ = self.collect(
            2,
            native_pair=True,
            native_reviews=native_reviews,
            raw_comment_rows=[{
                "id": 1,
                "created_at": "t1",
                "updated_at": "t1",
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": (
                    "<h3>Code Review Summary</h3>\n<!-- pr-review-meta "
                    + json.dumps(intermediate_meta)
                    + " -->"
                ),
            }],
        )
        self.assertNotIn("copilot", result["routes"]["successfulFinal"])
        self.assertFalse(result["coverage"]["sameRevisionPairCompleted"])

        metadata_a = dict(intermediate_meta, baseSha=BASE)
        comment_a = {
            "id": 1,
            "created_at": "t1",
            "updated_at": "t1",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n<!-- pr-review-meta "
                + json.dumps(metadata_a)
                + " -->"
            ),
        }
        comment_b = {
            "id": 1,
            "created_at": "t1",
            "updated_at": "t1",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n<!-- pr-review-meta "
                + json.dumps(intermediate_meta)
                + " -->"
            ),
        }
        for duplicate_rows in ([comment_a, comment_b], [comment_b, comment_a]):
            with self.subTest(first_body=duplicate_rows[0]["body"]):
                result, _ = self.collect(
                    2,
                    native_pair=True,
                    native_reviews=native_reviews,
                    raw_comment_rows=duplicate_rows,
                )
                self.assertNotIn("copilot", result["routes"]["successfulFinal"])
                self.assertFalse(result["coverage"]["sameRevisionPairCompleted"])

        for invalid_metadata in (
            dict(intermediate_meta, verdict="unsupported"),
            dict(intermediate_meta, round=[]),
        ):
            with self.subTest(invalid_metadata=invalid_metadata):
                comment = {
                    "id": 1,
                    "created_at": "t1",
                    "updated_at": "t1",
                    "user": {"login": REVIEW_BOT, "type": "Bot"},
                    "body": (
                        "<h3>Code Review Summary</h3>\n<!-- pr-review-meta "
                        + json.dumps(invalid_metadata)
                        + " -->"
                    ),
                }
                result, _ = self.collect(
                    2,
                    native_pair=True,
                    native_reviews=native_reviews,
                    raw_comment_rows=[comment],
                )
                self.assertNotIn("copilot", result["routes"]["successfulFinal"])
                self.assertFalse(result["coverage"]["sameRevisionPairCompleted"])

        route_conflict = {
            "head_sha": H2,
            "base_sha": NEW_BASE,
            "base_ref": "main",
        }
        mismatched_provenance_comment = {
            "id": 1,
            "created_at": "t1",
            "updated_at": "t1",
            "user": {"login": REVIEW_BOT, "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n<!-- pr-review-provenance:v1 "
                + json.dumps(route_conflict)
                + " -->\n<!-- pr-review-meta "
                + json.dumps(metadata_a)
                + " -->"
            ),
        }
        result, _ = self.collect(
            2,
            native_pair=True,
            native_reviews=native_reviews,
            raw_comment_rows=[mismatched_provenance_comment],
        )
        self.assertNotIn("copilot", result["routes"]["successfulFinal"])
        self.assertFalse(result["coverage"]["sameRevisionPairCompleted"])

    def test_new_reparse_report_on_another_base_ambiguates_native_review(self):
        raw_reviews = [
            {
                "id": 2,
                "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
            {
                "id": 3,
                "user": {"type": "Bot", "login": "sourcery-ai[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
        ]
        result, _ = self.collect(
            2,
            native_pair=True,
            native_reviews=raw_reviews,
            reparsed_extra_rows=[{
                "source": "comment",
                "id": 99,
                "actor": "custom",
                "head": H2,
                "submitted": "t3",
                "state": "approved",
                "mode": "full",
                "base": "main",
                "baseSha": NEW_BASE,
            }],
        )
        copilot = next(item for item in result["reviewers"] if item["reviewer"] == "copilot")
        self.assertFalse(copilot["final"]["completed"])
        self.assertFalse(result["coverage"]["sameRevisionPairCompleted"])

    def test_unavailable_final_pr_snapshot_does_not_reuse_initial_snapshot_as_final(self):
        result, _ = self.collect(2, fail_final_pr=True)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertFalse(custom["final"]["completed"])
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertIn("final_revision_snapshot_unavailable", result["unknowns"])
        self.assertIn("revision_snapshot_drift", result["unknowns"])

    def test_unavailable_final_pr_with_request_history_does_not_abort(self):
        result, _ = self.collect(
            2,
            fail_final_pr=True,
            events=[{
                "id": 88,
                "event": "review_requested",
                "created_at": "2026-12-31T12:00:00Z",
                "requested_reviewer": {"login": "Copilot"},
            }],
        )
        self.assertEqual(result["requests"][0]["reviewer"], "copilot")
        self.assertTrue(all(item["finalRequestCount"] == 0 for item in result["reviewers"]))

    def test_unavailable_final_pr_snapshot_invalidates_native_final_pair(self):
        result, _ = self.collect(2, fail_final_pr=True, native_pair=True)
        self.assertIsNone(result["pr"]["head"])
        self.assertFalse(result["coverage"]["sameRevisionPairCompleted"])
        self.assertTrue(all(not item["final"]["completed"] for item in result["reviewers"]))
        self.assertTrue(all(item["final"]["status"] == "unknown" for item in result["reviewers"]))

    def test_check_runs_require_trusted_app_exact_head_and_target_pr(self):
        bound_pr = {
            "number": 7,
            "url": "https://api.github.com/repos/mv2sa/example/pulls/7",
        }
        check_runs = [
            {
                "id": 81, "name": "copilot-pull-request-reviewer",
                "app": {"slug": "copilot-pull-request-reviewer"},
                "head_sha": H2, "status": "completed", "conclusion": "failure",
                "pull_requests": [{"number": 8}], "output": {"title": "failed"},
            },
            {
                "id": 82, "name": "copilot-pull-request-reviewer",
                "app": {"slug": "untrusted-app"},
                "head_sha": H2, "status": "in_progress", "conclusion": None,
                "pull_requests": [bound_pr], "output": {},
            },
            {
                "id": 83, "name": "copilot-pull-request-reviewer",
                "app": {"slug": "copilot-pull-request-reviewer"},
                "head_sha": H3, "status": "in_progress", "conclusion": None,
                "pull_requests": [bound_pr], "output": {},
            },
            {
                "id": 84, "name": "custom-name-is-not-trusted",
                "app": {"slug": "copilot-pull-request-reviewer"},
                "head_sha": H2, "status": "completed", "conclusion": "failure",
                "pull_requests": [bound_pr],
                "output": {"title": "rate limit", "annotations_count": 1},
            },
            {
                "id": 85, "name": "build-and-test",
                "app": {"slug": "github-actions"},
                "head_sha": H2, "status": "completed", "conclusion": "success",
                "pull_requests": [bound_pr], "output": {},
            },
            {
                "id": 86, "name": "copilot-pull-request-reviewer",
                "app": {"slug": "copilot-pull-request-reviewer"},
                "head_sha": H2, "status": "in_progress", "conclusion": None,
                "pull_requests": [{"number": 7}], "output": {},
            },
        ]
        result, calls = self.collect(
            2,
            check_runs=check_runs,
            annotation_rows=[{
                "id": 1, "path": "src/a.py", "start_line": 2, "end_line": 2,
                "message": "Finding",
            }],
        )
        copilot = next(item for item in result["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(copilot["finalFailureCategories"], [])
        self.assertEqual(result["headOnlyEvidence"]["checkRuns"][0]["id"], 84)
        self.assertEqual(result["headOnlyEvidence"]["failures"][0]["id"], 84)
        self.assertEqual(len(result["unboundChecks"]), 4)
        self.assertEqual(
            sum("check-runs/84/annotations?" in path for kind, path in calls if kind == "pages"),
            1,
        )

    def test_historical_failure_workflow_and_timeline_heads_are_checked(self):
        marker_comments = [
            {
                "id": 101,
                "created_at": "2026-12-31T12:00:00Z",
                "updated_at": "2026-12-31T12:00:00Z",
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": "<!-- pr-review-progress " + json.dumps({
                    "head": H3, "baseSha": BASE, "base": "main",
                    "startedAt": "2026-12-31T12:00:00Z",
                }) + " -->",
            },
            {
                "id": 102,
                "created_at": "2026-12-31T12:01:00Z",
                "updated_at": "2026-12-31T12:01:00Z",
                "user": {"login": REVIEW_BOT, "type": "Bot"},
                "body": "<!-- pr-review-attempt " + json.dumps({
                    "head": NEW_BASE, "baseSha": BASE, "base": "main",
                    "outcome": "failed", "failureCategory": "quota",
                }) + " -->",
            },
        ]
        result, calls = self.collect(
            2,
            native_failures=[{
                "id": 811,
                "actor": "copilot-pull-request-reviewer[bot]",
                "head": H1,
                "category": "quota",
                "at": "2026-12-31T11:59:00Z",
            }],
            events=[{
                "id": 812,
                "event": "copilot_work_started",
                "head_sha": BASE,
                "created_at": "2026-12-31T12:02:00Z",
            }],
            raw_comment_rows=marker_comments,
            check_runs={H1: [], H3: [], NEW_BASE: [], BASE: []},
        )
        queried_heads = {
            path.split("/commits/", 1)[1].split("/", 1)[0]
            for kind, path in calls
            if kind == "pages" and "/check-runs?" in path
        }
        self.assertTrue({H1, H3, NEW_BASE, BASE}.issubset(queried_heads))

    def test_unavailable_timeline_blocks_native_but_not_tuple_bound_report(self):
        native_reviews = [
            {
                "id": 2,
                "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
            {
                "id": 3,
                "user": {"type": "Bot", "login": "sourcery-ai[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
        ]
        result, _ = self.collect(
            2,
            native_pair=True,
            native_reviews=native_reviews,
            events_unavailable=True,
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertTrue(custom["final"]["completed"])
        self.assertNotIn("copilot", result["routes"]["successfulFinal"])
        self.assertFalse(result["coverage"]["sameRevisionPairCompleted"])
        self.assertIn("events_unavailable", result["unknowns"])

    def test_check_annotations_require_exact_count_and_valid_shape(self):
        check = {
            "id": 90,
            "name": "copilot-pull-request-reviewer",
            "app": {"slug": "copilot-pull-request-reviewer"},
            "head_sha": H2,
            "status": "completed",
            "conclusion": "success",
            "pull_requests": [{
                "number": 7,
                "url": "https://api.github.com/repos/mv2sa/example/pulls/7",
            }],
            "output": {"annotations_count": 2},
        }
        result, _ = self.collect(
            2,
            check_runs=[check],
            annotation_rows=[{
                "id": 1, "path": "src/a.py", "start_line": 2, "end_line": 2,
                "message": "Finding",
            }],
        )
        self.assertEqual(result["deduplication"]["uniqueCheckAnnotations"], 0)
        self.assertIn("check_annotation_count_mismatch", result["unknowns"])

        check["output"]["annotations_count"] = 1
        result, _ = self.collect(
            2,
            check_runs=[check],
            annotation_rows=[{
                "path": "", "start_line": 2, "end_line": 2, "message": None,
            }],
        )
        self.assertEqual(result["deduplication"]["uniqueCheckAnnotations"], 0)
        self.assertIn("malformed_check_annotation", result["unknowns"])

    def test_check_annotation_count_uses_unique_complete_ranges(self):
        check = {
            "id": 92,
            "name": "copilot-pull-request-reviewer",
            "app": {"slug": "copilot-pull-request-reviewer"},
            "head_sha": H2,
            "status": "completed",
            "conclusion": "success",
            "pull_requests": [{
                "number": 7,
                "url": "https://api.github.com/repos/mv2sa/example/pulls/7",
            }],
            "output": {"annotations_count": 1},
        }
        duplicate = {
            "path": "src/a.py", "start_line": 2, "end_line": 2,
            "message": "Finding",
        }
        result, _ = self.collect(
            2, check_runs=[check], annotation_rows=[duplicate, dict(duplicate)],
        )
        self.assertEqual(result["deduplication"]["uniqueCheckAnnotations"], 1)
        self.assertNotIn("check_annotation_count_mismatch", result["unknowns"])

        check["output"]["annotations_count"] = 2
        result, _ = self.collect(
            2, check_runs=[check], annotation_rows=[duplicate, dict(duplicate)],
        )
        self.assertEqual(result["deduplication"]["uniqueCheckAnnotations"], 0)
        self.assertIn("check_annotation_count_mismatch", result["unknowns"])

        result, _ = self.collect(
            2,
            check_runs=[check],
            annotation_rows=[
                dict(duplicate),
                {
                    "path": "src/a.py", "start_line": 2, "end_line": 3,
                    "message": "Finding",
                },
            ],
        )
        self.assertEqual(result["deduplication"]["uniqueCheckAnnotations"], 2)
        self.assertNotIn("check_annotation_count_mismatch", result["unknowns"])

    def test_conflicting_check_id_is_excluded_before_annotation_fetch(self):
        check_runs = []
        for check_head in (H2, H3):
            check_runs.append({
                "id": 91,
                "name": "copilot-pull-request-reviewer",
                "app": {"slug": "copilot-pull-request-reviewer"},
                "head_sha": check_head,
                "status": "completed",
                "conclusion": "success",
                "pull_requests": [{
                    "number": 7,
                    "url": "https://api.github.com/repos/mv2sa/example/pulls/7",
                }],
                "output": {"annotations_count": 1},
            })
        result, calls = self.collect(
            2,
            report_head=H3,
            check_runs=check_runs,
            annotation_rows=[{
                "id": 1, "path": "src/a.py", "start_line": 2, "end_line": 2,
                "message": "Finding",
            }],
        )
        self.assertFalse(any(
            "/check-runs/91/annotations?" in path
            for kind, path in calls if kind == "pages"
        ))
        self.assertEqual(result["deduplication"]["uniqueCheckAnnotations"], 0)
        self.assertTrue(any(
            item["reason"] == "conflicting_check_identity"
            for item in result["unboundChecks"]
        ))

    def test_inline_annotation_parent_uses_native_review_identity_only(self):
        result, _ = self.collect(
            2,
            native_pair=True,
            native_id_collision=True,
            inline_annotations=[{
                "id": 101,
                "pull_request_review_id": 1,
                "path": "src/a.py",
                "line": 2,
                "body": "Synthetic finding",
            }],
        )
        copilot = next(item for item in result["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["scope"]["status"], "unknown")
        self.assertEqual(copilot["final"]["scope"]["coveredPaths"], [])

    def test_verified_check_dedup_is_not_suppressed_by_unbound_same_id_observation(self):
        check = {
            "id": 87,
            "name": "copilot-pull-request-reviewer",
            "app": {"slug": "copilot-pull-request-reviewer"},
            "head_sha": H2,
            "status": "in_progress",
            "conclusion": None,
            "started_at": "2026-12-31T12:00:00Z",
            "pull_requests": [{
                "number": 7,
                "url": "https://api.github.com/repos/mv2sa/example/pulls/7",
            }],
            "output": {},
        }
        result, _ = self.collect(2, report_head=H1, check_runs=[check])
        copilot = next(item for item in result["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(
            result["headOnlyEvidence"]["checkRuns"][0]["id"],
            87,
        )
        self.assertEqual(len(result["unboundChecks"]), 1)
        self.assertEqual(result["unboundChecks"][0]["reason"], "returned_head_mismatch")

    def test_shared_github_actions_app_cannot_be_a_custom_reviewer_check(self):
        check = {
            "name": "Read-only PR review",
            "app": {"slug": "github-actions"},
        }
        self.assertIsNone(MOD["_check_reviewer"](check, "github-actions[bot]"))

    def test_check_pr_binding_requires_github_api_origin_and_casefolded_repo(self):
        check = {
            "head_sha": H2,
            "pull_requests": [{
                "number": 7,
                "url": "https://api.github.com/repos/MV2SA/Example/pulls/7",
            }],
        }
        self.assertTrue(MOD["_check_is_pr_bound"](check, "mv2sa/example", 7, H2))
        for url in (
            "https://api.github.com.evil/repos/mv2sa/example/pulls/7",
            "http://api.github.com/repos/mv2sa/example/pulls/7",
            "https://api.github.com/repos/mv2sa/example/pulls/8",
            "https://api.github.com/repos/mv2sa/example/pulls/7?redirect=1",
        ):
            with self.subTest(url=url):
                check["pull_requests"][0]["url"] = url
                self.assertFalse(
                    MOD["_check_is_pr_bound"](check, "mv2sa/example", 7, H2)
                )

    def test_dismissed_native_review_between_reads_no_longer_counts_completion(self):
        result, _ = self.collect(
            2,
            native_pair=True,
            native_reviews=[
                {
                    "id": 2,
                    "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                    "commit_id": H2, "state": "DISMISSED", "body": "Dismissed.",
                },
                {
                    "id": 3,
                    "user": {"type": "Bot", "login": "sourcery-ai[bot]"},
                    "commit_id": H2, "state": "COMMENTED", "body": "Review completed.",
                },
            ],
        )
        sourcery = next(item for item in result["reviewers"] if item["reviewer"] == "sourcery")
        self.assertNotIn("copilot", result["routes"]["successfulFinal"])
        self.assertFalse(sourcery["final"]["completed"])
        self.assertIn(3, [
            item["id"] for item in result["headOnlyEvidence"]["nativeReviews"]
        ])
        self.assertIn("native_review_reconciliation_incomplete", result["unknowns"])

    def test_conflicting_duplicate_native_review_id_is_rejected_in_either_order(self):
        valid = {
            "id": 2,
            "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
            "commit_id": H2,
            "state": "COMMENTED",
            "submitted_at": "2026-12-31T12:00:00Z",
            "body": "Review completed.",
        }
        conflict = dict(valid, body="Different review body.")
        for rows in ([valid, conflict], [conflict, valid]):
            with self.subTest(first_body=rows[0]["body"]):
                result, _ = self.collect(
                    2,
                    native_pair=True,
                    native_reviews=rows,
                )
                self.assertNotIn("copilot", result["routes"]["successfulFinal"])
                self.assertIn("native_review_reconciliation_incomplete", result["unknowns"])

    def test_new_native_failure_on_second_read_overrides_older_completion(self):
        native_reviews = [
            {
                "id": 2,
                "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
            {
                "id": 3,
                "user": {"type": "Bot", "login": "sourcery-ai[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
            {
                "id": 88,
                "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "submitted_at": "2026-12-31T12:01:00Z",
                "body": "Copilot was unable to review this pull request: quota exhausted.",
            },
        ]
        result, _ = self.collect(
            2,
            native_pair=True,
            native_review_submitted="2026-12-31T12:00:00Z",
            native_reviews=native_reviews,
            reparsed_extra_failures=[{
                "id": 88,
                "actor": "copilot-pull-request-reviewer[bot]",
                "head": H2,
                "submitted": "2026-12-31T12:01:00Z",
                "kind": "unable_to_review",
            }],
        )
        copilot = next(item for item in result["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(copilot["finalFailureCategories"], [])
        self.assertEqual(result["headOnlyEvidence"]["failures"][0]["id"], 88)

    def test_final_raw_review_only_failure_overrides_older_completion(self):
        native_reviews = [
            {
                "id": 2,
                "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
            {
                "id": 3,
                "user": {"type": "Bot", "login": "sourcery-ai[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "body": "Review completed.",
            },
            {
                "id": 89,
                "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                "commit_id": H2,
                "state": "COMMENTED",
                "submitted_at": "2026-12-31T12:01:00Z",
                "body": "Copilot was unable to review this pull request: quota exhausted.",
            },
        ]
        result, _ = self.collect(
            2,
            native_pair=True,
            native_review_submitted="2026-12-31T12:00:00Z",
            native_reviews=native_reviews,
        )
        copilot = next(item for item in result["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(copilot["finalFailureCategories"], [])
        self.assertEqual(result["headOnlyEvidence"]["failures"][0]["id"], 89)

    def test_partial_native_failure_enrichment_keeps_unmatched_failures(self):
        failure = dict(
            id=71, actor="copilot-pull-request-reviewer[bot]",
            head=H2, kind="unable_to_review",
        )
        result, _ = self.collect(
            2,
            native_failures=[failure, dict(failure), {
                "id": 72, "actor": "copilot-pull-request-reviewer[bot]",
                "head": H2, "kind": "unable_to_review",
            }, {
                "id": 73, "actor": "copilot-pull-request-reviewer[bot]",
                "head": H2, "kind": "unable_to_review", "category": "quota",
            }],
            native_reviews=[
                {
                    "id": 71,
                    "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                    "commit_id": H2, "state": "COMMENTED",
                    "body": "Copilot was unable to review this pull request: rate limit exceeded.",
                },
                {
                    "id": 73,
                    "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                    "commit_id": H2, "state": "COMMENTED",
                    "body": "Copilot was unable to review this pull request: rate limit exceeded.",
                },
            ],
        )
        self.assertEqual(result["failures"]["failedReports"], 3)
        self.assertEqual(result["failures"]["byCategory"], {
            "failure": 1, "quota": 1, "rate-limit": 1,
        })
        self.assertEqual(result["failures"]["evidenceGaps"], [{
            "id": 72, "source": "review", "reason": "native_review_not_reconfirmed",
        }])

    def test_native_failure_recheck_error_is_reported_without_aborting(self):
        result, _ = self.collect(
            2,
            native_failures=[{
                "id": 73, "actor": "copilot-pull-request-reviewer[bot]",
                "head": H2, "kind": "unable_to_review",
            }],
            native_review_unavailable=True,
        )
        self.assertEqual(result["failures"]["failedReports"], 1)
        self.assertEqual(result["failures"]["evidenceGaps"][0]["reason"],
                         "native_review_reconciliation_unavailable")
        self.assertIn("native_review_reconciliation_unavailable", result["unknowns"])
        copilot = next(item for item in result["reviewers"] if item["reviewer"] == "copilot")
        self.assertEqual(copilot["final"]["status"], "unknown")
        self.assertEqual(copilot["finalFailureCategories"], [])

    def test_historical_compare_uses_untruncated_file_inventory_without_total_count(self):
        result, _ = self.collect(
            2,
            report_head=H1,
            compare_files=[{"filename": "src/a.py"}, {"filename": "src/b.py"}],
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["firstRound"]["scope"]["status"], "complete")

    def test_historical_compare_at_documented_file_cap_stays_unknown(self):
        result, _ = self.collect(
            2,
            report_head=H1,
            compare_files=[{"filename": f"src/file-{index}.py"} for index in range(300)],
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["firstRound"]["scope"]["status"], "unknown")
        self.assertIn(f"scope_paths_incomplete:{H1[:12]}", result["unknowns"])

    def test_missing_compare_file_list_cannot_be_treated_as_empty_complete_diff(self):
        result, _ = self.collect(
            2, report_head=H1, malformed_compare=True,
        )
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["firstRound"]["scope"]["status"], "unknown")
        self.assertIn(f"scope_paths_incomplete:{H1[:12]}", result["unknowns"])

    def test_malformed_current_file_entry_cannot_pass_count_check(self):
        result, _ = self.collect(1, malformed_current_files=True)
        custom = next(item for item in result["reviewers"] if item["reviewer"] == "custom")
        self.assertEqual(custom["final"]["scope"]["status"], "unknown")
        self.assertIn("current_scope_paths_incomplete", result["unknowns"])


if __name__ == "__main__":
    unittest.main()
