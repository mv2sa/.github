import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MOD = runpy.run_path(str(ROOT / "scripts" / "review-exchanges.py"))
analyze = MOD["analyze"]
load_records = MOD["_load_records"]

FIXTURE = ROOT / "tests" / "fixtures" / "review-exchanges" / "multi-round.json"


class ReviewExchanges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = analyze(load_records(FIXTURE))
        cls.by_key = {
            (pair["number"], pair["reviewer"]): pair
            for pair in cls.report["pairs"]
        }

    def test_counts_revision_backed_corrections_and_deduplicates_replays(self):
        pair = self.by_key[(71, "reviewer-a[bot]")]
        self.assertEqual(pair["correction_exchange_count"], 2)
        self.assertEqual(pair["exchange_count_status"], "complete")
        self.assertEqual(pair["repeat_without_fixes"], 1)
        self.assertEqual(pair["duplicate_evidence_removed"], 1)
        self.assertEqual(pair["first_clean"]["head"], "3" * 40)
        self.assertEqual(pair["first_clean_round"], 4)
        self.assertEqual(pair["accepted_resolution"], "reviewer_accepted_new_revision")
        self.assertEqual(self.report["summary"]["duplicate_evidence_removed"], 1)

    def test_first_pass_clean_is_zero_exchanges_and_retries_are_separate(self):
        pair = self.by_key[(71, "custom")]
        self.assertTrue(pair["first_pass_clean"])
        self.assertEqual(pair["correction_exchange_count"], 0)
        self.assertEqual(pair["accepted_resolution"], "no_correction_requested")
        self.assertEqual(pair["provider_retry_attempts"], 1)
        self.assertEqual(pair["failed_provider_attempts"], 1)
        self.assertEqual(pair["elapsed_from_first_recorded_event_to_clean_seconds"], 0)

    def test_failed_attempt_censoring_and_closure_are_distinct(self):
        failed = self.by_key[(72, "reviewer-a[bot]")]
        closed = self.by_key[(73, "reviewer-a[bot]")]
        self.assertEqual(failed["outcome"], "censored")
        self.assertEqual(failed["failed_review_attempts"], 1)
        self.assertIsNone(failed["eventual_clean"])
        self.assertIsNone(failed["first_pass_clean"])
        self.assertEqual(failed["exchange_count_status"], "censored_lower_bound")
        self.assertEqual(failed["final_coverage"], "unknown")
        self.assertEqual(closed["outcome"], "closed_before_clean")
        self.assertTrue(closed["closed_before_clean"])
        self.assertFalse(closed["censored"])
        self.assertEqual(self.report["summary"]["censored"], 2)
        self.assertEqual(self.report["summary"]["closed_before_clean"], 1)

    def test_first_clean_history_survives_later_uncovered_revision(self):
        pair = self.by_key[(74, "reviewer-a[bot]")]
        self.assertEqual(pair["first_clean"]["head"], "7" * 40)
        self.assertTrue(pair["eventual_clean"])
        self.assertEqual(pair["correction_exchange_count"], 0)
        self.assertEqual(pair["first_clean_round"], 1)
        self.assertEqual(pair["final_coverage"], "invalidated_by_revision")

    def test_unknown_custom_benchmark_scope_is_not_clean_credit(self):
        pair = self.by_key[(75, "custom")]
        self.assertIsNone(pair["first_pass_clean"])
        self.assertIsNone(pair["eventual_clean"])
        self.assertIsNone(pair["correction_exchange_count"])
        self.assertEqual(pair["final_coverage"], "unknown")
        self.assertIn("benchmark_status_unknown", pair["evidence_gaps"])

    def test_incomplete_or_policy_only_approvals_are_not_clean(self):
        for metadata, reason in (
            ({"coverage": "INCOMPLETE"}, "incomplete_review_coverage"),
            ({"kind": "trust-boundary"}, "policy_only_review"),
        ):
            with self.subTest(metadata=metadata):
                record = {
                    "repo": "mv2sa/example",
                    "number": 90,
                    "head": "a" * 40,
                    "baseRef": "main",
                    "baseSha": "b" * 40,
                    "state": "open",
                    "evidence": [{
                        "source": "comment",
                        "actor": "custom",
                        "id": 1,
                        "head": "a" * 40,
                        "base": "main",
                        "baseSha": "b" * 40,
                        "submitted": "2026-03-10T10:00:00Z",
                        "state": "approved",
                        "benchmark": False,
                        **metadata,
                    }],
                }
                pair = analyze([record])["pairs"][0]
                self.assertIsNone(pair["first_pass_clean"])
                self.assertIsNone(pair["eventual_clean"])
                self.assertIsNone(pair["correction_exchange_count"])
                self.assertEqual(pair["final_coverage"], "unknown")
                self.assertIn(reason, pair["evidence_gaps"])

                approval = record["evidence"][0]
                blocker = dict(approval, id=2, submitted="2026-03-10T09:00:00Z", state="needs-changes")
                record["evidence"] = [blocker]
                self.assertEqual(analyze([record])["pairs"][0]["final_coverage"], "needs_changes")
                record["evidence"] = [blocker, approval]
                pair = analyze([record])["pairs"][0]
                self.assertIsNone(pair["eventual_clean"])
                self.assertEqual(pair["final_coverage"], "needs_changes")

                qualifying = dict(blocker, id=3, submitted="2026-03-10T11:00:00Z", state="approved")
                qualifying.pop(next(iter(metadata)))
                record["evidence"].append(qualifying)
                self.assertEqual(analyze([record])["pairs"][0]["final_coverage"], "covered")

    def test_denominators_censoring_cost_and_cap_stay_explicit(self):
        summary = self.report["summary"]
        self.assertEqual(summary["observed_pr_reviewer_starts"], 6)
        self.assertEqual(summary["first_pass_clean"]["observed_start_denominator"], 6)
        self.assertEqual(summary["eventual_clean"]["observed_start_denominator"], 6)
        self.assertEqual(summary["first_pass_clean"]["unknown_outcomes"], 2)
        self.assertEqual(summary["eventual_clean"]["unknown_outcomes"], 2)
        self.assertEqual(self.report["exchange_distribution"]["unknown_exchange_count"], 1)
        self.assertEqual(self.report["eligibility"]["status"], "unknown")
        self.assertIsNone(self.report["cost"]["usd"])
        self.assertEqual(self.report["cost"]["status"], "unknown")
        self.assertEqual(self.report["caps"]["status"], "unknown")

    def test_post_merge_review_does_not_extend_first_clean_history(self):
        pair = self.by_key[(71, "reviewer-a[bot]")]
        self.assertEqual(pair["first_clean"]["submitted"], "2026-03-01T12:00:00Z")
        self.assertEqual(pair["post_terminal_events_excluded"], 1)

    def test_conflicting_duplicate_id_makes_pair_unknown_without_double_counting(self):
        record = {
            "repo": "mv2sa/example",
            "number": 90,
            "head": "a" * 40,
            "baseRef": "main",
            "baseSha": "b" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-10T10:00:00Z",
                    "state": "APPROVED",
                },
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-10T10:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
                {
                    "source": "review",
                    "id": 3,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-10T11:00:00Z",
                    "state": "APPROVED",
                },
            ],
        }
        report = analyze([record])
        pair = report["pairs"][0]
        self.assertIsNone(pair["eventual_clean"])
        self.assertTrue(pair["conflicting_duplicate_evidence"])
        self.assertEqual(pair["final_coverage"], "unknown")
        self.assertEqual(report["exchange_distribution"]["unknown_exchange_count"], 1)

    def test_conflict_only_open_pair_is_unknown_in_round_aggregate(self):
        conflict_only = {
            "repo": "mv2sa/example",
            "number": 105,
            "head": "a" * 40,
            "baseRef": "main",
            "baseSha": "b" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-20T10:00:00Z",
                    "state": "APPROVED",
                },
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-20T10:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
            ],
        }
        round_anchor = {
            "repo": "mv2sa/example",
            "number": 106,
            "head": "c" * 40,
            "baseRef": "main",
            "baseSha": "d" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-b[bot]",
                    "head": "c" * 40,
                    "submitted": "2026-03-20T11:00:00Z",
                    "state": "CHANGES_REQUESTED",
                }
            ],
        }

        report = analyze([conflict_only, round_anchor])
        pair = next(pair for pair in report["pairs"] if pair["number"] == 105)
        self.assertTrue(pair["conflicting_duplicate_evidence"])
        self.assertTrue(pair["censored"])
        self.assertEqual(pair["review_rounds_observed"], 0)
        self.assertEqual(pair["provider_retry_status"], "unknown")
        self.assertEqual(
            report["unresolved_by_observed_review_round"]["rounds"]["1"]["unknown_by_round"],
            1,
        )

    def test_excluded_copies_conflict_with_eligible_event_ids(self):
        def custom_row(base_sha="c" * 40, **updates):
            return {
                "source": "comment",
                "id": 1,
                "actor": "custom",
                "head": "b" * 40,
                "submitted": "2026-03-20T10:00:00Z",
                "state": "approved",
                "base": "main",
                "baseSha": base_sha,
                "benchmark": False,
                "advisory": False,
                **updates,
            }

        exclusion_copies = {
            "benchmark": custom_row(benchmark=True),
            "advisory": custom_row(advisory=True),
            "scope": custom_row(base_sha="d" * 40),
        }
        for reason, excluded_copy in exclusion_copies.items():
            with self.subTest(reason=reason):
                record = {
                    "repo": "mv2sa/example",
                    "number": 107,
                    "head": "b" * 40,
                    "baseRef": "main",
                    "baseSha": "c" * 40,
                    "state": "open",
                    "evidence": [custom_row(), excluded_copy],
                }
                report = analyze([record])
                pair = report["pairs"][0]
                self.assertTrue(pair["conflicting_duplicate_evidence"])
                self.assertIsNone(pair["first_pass_clean"])
                self.assertIsNone(pair["eventual_clean"])
                self.assertIsNone(pair["correction_exchange_count"])
                self.assertEqual(pair["final_coverage"], "unknown")

    def test_ambiguous_order_does_not_choose_a_first_verdict(self):
        record = {
            "repo": "mv2sa/example",
            "number": 91,
            "head": "a" * 40,
            "baseRef": "main",
            "baseSha": "b" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-10T10:00:00Z",
                    "state": "APPROVED",
                },
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-10T10:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
                {
                    "source": "review",
                    "id": 3,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-10T11:00:00Z",
                    "state": "APPROVED",
                },
            ],
        }
        report = analyze([record])
        pair = report["pairs"][0]
        self.assertIsNone(pair["first_pass_clean"])
        self.assertIsNone(pair["eventual_clean"])
        self.assertIsNone(pair["correction_exchange_count"])
        self.assertEqual(pair["final_coverage"], "unknown")
        self.assertEqual(report["exchange_distribution"]["unknown_exchange_count"], 1)
        self.assertIsNone(pair["elapsed_from_first_recorded_event_to_clean_seconds"])
        self.assertEqual(
            report["elapsed_from_first_recorded_event_to_clean_seconds"]["n"],
            0,
        )

    def test_ambiguity_after_first_clean_does_not_rewrite_clean_history(self):
        record = {
            "repo": "mv2sa/example",
            "number": 96,
            "head": "c" * 40,
            "baseRef": "main",
            "baseSha": "d" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-14T10:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-14T11:00:00Z",
                    "state": "APPROVED",
                },
                {
                    "source": "review",
                    "id": 3,
                    "actor": "reviewer-a[bot]",
                    "head": "c" * 40,
                    "submitted": "2026-03-14T12:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
                {
                    "source": "review",
                    "id": 4,
                    "actor": "reviewer-a[bot]",
                    "head": "c" * 40,
                    "submitted": "2026-03-14T12:00:00Z",
                    "state": "COMMENTED",
                },
            ],
        }
        pair = analyze([record])["pairs"][0]
        self.assertFalse(pair["first_pass_clean"])
        self.assertEqual(pair["first_clean_history_status"], "complete")
        self.assertEqual(pair["correction_exchange_count"], 1)
        self.assertEqual(pair["exchange_count_status"], "complete")
        self.assertEqual(pair["final_coverage"], "needs_changes")

    def test_merged_custom_scope_uses_merge_time_reconstruction(self):
        base = {
            "repo": "mv2sa/example",
            "baseRef": "main",
            "baseSha": "d" * 40,
            "mergeBaseSha": "c" * 40,
            "state": "closed",
            "merged": True,
            "mergedAt": "2026-03-18T12:00:00Z",
            "missing": [],
        }

        def custom_row(event_id, head, at, state):
            return {
                "source": "comment",
                "id": event_id,
                "actor": "custom",
                "head": head,
                "submitted": at,
                "state": state,
                "base": "main",
                "baseSha": "c" * 40,
                "benchmark": False,
                "advisory": False,
            }

        valid = {
            **base,
            "number": 101,
            "head": "b" * 40,
            "evidence": [
                custom_row(1, "a" * 40, "2026-03-18T10:00:00Z", "changes_requested"),
                custom_row(2, "b" * 40, "2026-03-18T11:00:00Z", "approved"),
            ],
            "reconstruction": {
                "merged": True,
                "finalHead": "b" * 40,
                "missing": [],
                "atMerge": {
                    "finalRevision": [
                        {
                            "source": "comment",
                            "id": 2,
                            "actor": "custom",
                            "state": "approved",
                            "current": True,
                        }
                    ],
                    "priorRevisions": [
                        {
                            "head": "a" * 40,
                            "reviews": [
                                {
                                    "source": "comment",
                                    "id": 1,
                                    "actor": "custom",
                                    "state": "changes_requested",
                                }
                            ],
                        }
                    ],
                },
            },
        }
        unknown = {
            **base,
            "number": 102,
            "head": "e" * 40,
            "evidence": [
                custom_row(3, "e" * 40, "2026-03-18T11:00:00Z", "approved")
            ],
            "reconstruction": {
                "merged": True,
                "finalHead": "e" * 40,
                "missing": [],
                "atMerge": {
                    "finalRevision": [
                        {
                            "source": "comment",
                            "id": 3,
                            "actor": "custom",
                            "state": "approved",
                            "current": None,
                        }
                    ],
                    "priorRevisions": [],
                },
            },
        }
        out_of_scope = {
            **base,
            "number": 103,
            "head": "f" * 40,
            "evidence": [
                custom_row(4, "f" * 40, "2026-03-18T11:00:00Z", "approved")
            ],
            "reconstruction": {
                "merged": True,
                "finalHead": "f" * 40,
                "missing": [],
                "atMerge": {
                    "finalRevision": [
                        {
                            "source": "comment",
                            "id": 4,
                            "actor": "custom",
                            "state": "approved",
                            "current": False,
                        }
                    ],
                    "priorRevisions": [],
                },
            },
        }
        report = analyze([valid, unknown, out_of_scope])
        pairs = {pair["number"]: pair for pair in report["pairs"]}
        self.assertEqual(pairs[101]["correction_exchange_count"], 1)
        self.assertEqual(pairs[101]["accepted_resolution"], "reviewer_accepted_new_revision")
        self.assertEqual(pairs[101]["final_coverage"], "covered")
        self.assertEqual(pairs[101]["scope"]["base_sha"], "c" * 40)
        self.assertIsNone(pairs[102]["eventual_clean"])
        self.assertIsNone(pairs[102]["first_pass_clean"])
        self.assertEqual(pairs[102]["final_coverage"], "unknown")
        self.assertIsNone(pairs[102]["scope"]["base_sha"])
        self.assertNotIn(103, pairs)
        self.assertEqual(report["summary"]["out_of_scope_reviews_excluded"], 1)

    def test_conflicting_merged_scope_entries_remain_conflicts_in_either_order(self):
        for current_first in (True, False):
            with self.subTest(current_first=current_first):
                def custom_row(event_id, submitted, base_sha):
                    return {
                        "source": "comment",
                        "id": event_id,
                        "actor": "custom",
                        "head": "b" * 40,
                        "submitted": submitted,
                        "state": "approved",
                        "base": "main",
                        "baseSha": base_sha,
                        "benchmark": False,
                        "advisory": False,
                    }

                disputed_current_values = (
                    (True, False) if current_first else (False, True)
                )
                record = {
                    "repo": "mv2sa/example",
                    "number": 113,
                    "head": "b" * 40,
                    "baseRef": "main",
                    "baseSha": "d" * 40,
                    "mergeBaseSha": "c" * 40,
                    "state": "closed",
                    "merged": True,
                    "mergedAt": "2026-03-23T12:00:00Z",
                    "evidence": [
                        custom_row(9, "2026-03-23T10:00:00Z", "c" * 40),
                        custom_row(10, "2026-03-23T11:00:00Z", "c" * 40),
                        custom_row(10, "2026-03-23T11:00:00Z", "d" * 40),
                        custom_row(11, "2026-03-23T11:30:00Z", "c" * 40),
                    ],
                    "reconstruction": {
                        "merged": True,
                        "finalHead": "b" * 40,
                        "missing": [],
                        "atMerge": {
                            "finalRevision": [
                                {
                                    "source": "comment",
                                    "id": 9,
                                    "actor": "custom",
                                    "state": "approved",
                                    "current": True,
                                }
                            ]
                            + [
                                {
                                    "source": "comment",
                                    "id": 10,
                                    "actor": "custom",
                                    "state": "approved",
                                    "current": current,
                                }
                                for current in disputed_current_values
                            ]
                            + [
                                {
                                    "source": "comment",
                                    "id": 11,
                                    "actor": "custom",
                                    "state": "approved",
                                    "current": True,
                                }
                            ],
                            "priorRevisions": [],
                        },
                    },
                }
                pair = analyze([record])["pairs"][0]
                self.assertTrue(pair["conflicting_duplicate_evidence"])
                self.assertIsNone(pair["first_pass_clean"])
                self.assertIsNone(pair["first_clean"])
                self.assertEqual(pair["first_clean_history_status"], "incomplete")
                self.assertIsNone(pair["eventual_clean"])
                self.assertEqual(pair["final_coverage"], "unknown")

    def test_open_unresolved_pair_retains_censored_exchange_lower_bound(self):
        record = {
            "repo": "mv2sa/example",
            "number": 92,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "open",
            "merged": False,
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-11T10:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-11T11:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
            ],
        }
        pair = analyze([record])["pairs"][0]
        self.assertIsNone(pair["eventual_clean"])
        self.assertEqual(pair["outcome"], "censored")
        self.assertEqual(pair["correction_exchange_count"], 1)
        self.assertEqual(pair["exchange_count_status"], "censored_lower_bound")

    def test_malformed_review_heads_are_unknown_and_invalid_record_heads_rejected(self):
        for index, bad_head in enumerate(("unknown", "a" * 39), start=1):
            with self.subTest(bad_head=bad_head):
                record = {
                    "repo": "mv2sa/example",
                    "number": 108 + index,
                    "head": "b" * 40,
                    "baseRef": "main",
                    "baseSha": "c" * 40,
                    "state": "open",
                    "evidence": [
                        {
                            "source": "comment",
                            "id": index,
                            "actor": "custom",
                            "head": bad_head,
                            "submitted": "2026-03-21T10:00:00Z",
                            "state": "approved",
                            "base": "main",
                            "baseSha": "c" * 40,
                            "benchmark": False,
                            "advisory": False,
                        }
                    ],
                }
                pair = analyze([record])["pairs"][0]
                self.assertIsNone(pair["first_pass_clean"])
                self.assertIsNone(pair["eventual_clean"])
                self.assertIsNone(pair["correction_exchange_count"])
                self.assertEqual(pair["final_coverage"], "unknown")
                self.assertIn("invalid_review_head", pair["evidence_gaps"])

        with self.assertRaisesRegex(ValueError, "full 40-character current commit SHA"):
            analyze(
                [
                    {
                        "repo": "mv2sa/example",
                        "number": 110,
                        "head": "unknown",
                        "state": "open",
                        "evidence": [],
                    }
                ]
            )

    def test_empty_or_unavailable_attempt_evidence_is_not_zero_retries(self):
        empty_attempts = {
            "repo": "mv2sa/example",
            "number": 111,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-22T10:00:00Z",
                    "state": "APPROVED",
                    "route": {"status": "present", "attempts": []},
                }
            ],
        }
        dismissed_only = {
            "repo": "mv2sa/example",
            "number": 112,
            "head": "c" * 40,
            "baseRef": "main",
            "baseSha": "d" * 40,
            "state": "open",
            "evidence": [],
            "dismissedReviews": [
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-b[bot]",
                    "head": "c" * 40,
                    "submitted": "2026-03-22T11:00:00Z",
                    "state": "DISMISSED",
                }
            ],
        }
        report = analyze([empty_attempts, dismissed_only])
        pairs = {pair["number"]: pair for pair in report["pairs"]}
        self.assertEqual(pairs[111]["provider_retry_attempts"], 0)
        self.assertEqual(pairs[111]["provider_retry_status"], "unknown")
        self.assertEqual(pairs[112]["provider_retry_attempts"], 0)
        self.assertEqual(pairs[112]["provider_retry_status"], "unknown")
        self.assertEqual(report["summary"]["provider_retry_unknown_pairs"], 2)

    def test_missing_head_and_dismissal_do_not_receive_clean_coverage(self):
        missing_head_record = {
            "repo": "mv2sa/example",
            "number": 93,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": None,
                    "submitted": "2026-03-12T10:00:00Z",
                    "state": "APPROVED",
                }
            ],
        }
        missing_head = analyze([missing_head_record])["pairs"][0]
        self.assertIsNone(missing_head["first_pass_clean"])
        self.assertEqual(missing_head["final_coverage"], "unknown")
        self.assertIn("missing_review_head", missing_head["evidence_gaps"])

        dismissed_record = {
            "repo": "mv2sa/example",
            "number": 94,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-12T11:00:00Z",
                    "state": "APPROVED",
                }
            ],
            "dismissedReviews": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-12T10:00:00Z",
                    "state": "DISMISSED",
                }
            ],
        }
        dismissed_report = analyze([dismissed_record])
        dismissed = dismissed_report["pairs"][0]
        self.assertIsNone(dismissed["eventual_clean"])
        self.assertEqual(dismissed["first_clean_history_status"], "incomplete")
        self.assertIsNone(dismissed["elapsed_from_first_recorded_event_to_clean_seconds"])
        self.assertEqual(dismissed["final_coverage"], "unknown")
        self.assertEqual(
            dismissed_report["elapsed_from_first_recorded_event_to_clean_seconds"]["n"],
            0,
        )

    def test_merge_reconstruction_restores_review_dismissed_after_merge(self):
        record = {
            "repo": "mv2sa/example",
            "number": 95,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "closed",
            "merged": True,
            "mergedAt": "2026-03-13T12:00:00Z",
            "evidence": [
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-13T11:00:00Z",
                    "state": "APPROVED",
                }
            ],
            "dismissedReviews": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-13T10:00:00Z",
                    "state": "DISMISSED",
                }
            ],
            "reconstruction": {
                "merged": True,
                "finalHead": "b" * 40,
                "atMerge": {
                    "finalRevision": [
                        {
                            "source": "review",
                            "id": 1,
                            "actor": "reviewer-a[bot]",
                            "state": "CHANGES_REQUESTED",
                            "current": True,
                        },
                        {
                            "source": "review",
                            "id": 2,
                            "actor": "reviewer-a[bot]",
                            "state": "APPROVED",
                            "current": True,
                        },
                    ],
                    "priorRevisions": [],
                },
            },
        }
        report = analyze([record])
        pair = report["pairs"][0]
        self.assertFalse(pair["first_pass_clean"])
        self.assertTrue(pair["eventual_clean"])
        self.assertEqual(pair["first_clean"]["id"], 2)
        self.assertEqual(pair["first_clean_history_status"], "complete")
        self.assertEqual(pair["final_coverage"], "covered")

    def test_closed_pr_without_terminal_time_cannot_credit_clean_or_latency(self):
        record = {
            "repo": "mv2sa/example",
            "number": 97,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "closed",
            "merged": False,
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-15T10:00:00Z",
                    "state": "APPROVED",
                }
            ],
        }
        report = analyze([record])
        pair = report["pairs"][0]
        self.assertIsNone(pair["first_pass_clean"])
        self.assertIsNone(pair["eventual_clean"])
        self.assertIsNone(pair["first_clean_round"])
        self.assertIsNone(pair["elapsed_from_first_recorded_event_to_clean_seconds"])
        self.assertFalse(pair["closed_before_clean"])
        self.assertEqual(pair["final_coverage"], "unknown")
        self.assertEqual(
            report["elapsed_from_first_recorded_event_to_clean_seconds"]["n"],
            0,
        )

    def test_post_terminal_only_events_do_not_create_a_start(self):
        record = {
            "repo": "mv2sa/example",
            "number": 98,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "closed",
            "merged": True,
            "mergedAt": "2026-03-15T12:00:00Z",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-15T13:00:00Z",
                    "state": "APPROVED",
                }
            ],
        }
        report = analyze([record])
        self.assertEqual(report["pairs"], [])
        self.assertEqual(report["summary"]["observed_pr_reviewer_starts"], 0)
        self.assertEqual(report["summary"]["post_terminal_only_pairs_excluded"], 1)
        self.assertEqual(report["summary"]["post_terminal_only_events_excluded"], 1)

    def test_latest_changes_request_requires_a_later_revision_for_acceptance(self):
        record = {
            "repo": "mv2sa/example",
            "number": 99,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "a" * 40,
                    "submitted": "2026-03-16T10:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-16T11:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
                {
                    "source": "review",
                    "id": 3,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-16T12:00:00Z",
                    "state": "APPROVED",
                },
            ],
        }
        report = analyze([record])
        pair = report["pairs"][0]
        self.assertEqual(pair["correction_exchange_count"], 1)
        self.assertEqual(pair["repeat_without_fixes"], 1)
        self.assertEqual(pair["accepted_resolution"], "clean_without_new_revision")
        rounds = report["unresolved_by_observed_review_round"]["rounds"]
        self.assertEqual(rounds["1"]["not_clean_by_round"], 1)
        self.assertEqual(rounds["2"]["not_clean_by_round"], 1)
        self.assertEqual(rounds["3"]["clean_on_round"], 1)

    def test_headless_later_verdict_makes_final_coverage_unknown(self):
        record = {
            "repo": "mv2sa/example",
            "number": 100,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "open",
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-17T10:00:00Z",
                    "state": "APPROVED",
                },
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": None,
                    "submitted": "2026-03-17T11:00:00Z",
                    "state": "CHANGES_REQUESTED",
                },
            ],
        }
        pair = analyze([record])["pairs"][0]
        self.assertTrue(pair["eventual_clean"])
        self.assertEqual(pair["final_coverage"], "unknown")

    def test_unknown_second_round_does_not_retroactively_erase_first_round(self):
        record = {
            "repo": "mv2sa/example",
            "number": 104,
            "head": "b" * 40,
            "baseRef": "main",
            "baseSha": "c" * 40,
            "state": "closed",
            "closedAt": "2026-03-19T12:00:00Z",
            "merged": False,
            "evidence": [
                {
                    "source": "review",
                    "id": 1,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-19T10:00:00Z",
                    "state": "CHANGES_REQUESTED",
                }
            ],
            "dismissedReviews": [
                {
                    "source": "review",
                    "id": 2,
                    "actor": "reviewer-a[bot]",
                    "head": "b" * 40,
                    "submitted": "2026-03-19T11:00:00Z",
                    "state": "DISMISSED",
                }
            ],
        }
        report = analyze([record])
        pair = report["pairs"][0]
        self.assertEqual(pair["first_unknown_round"], 2)
        rounds = report["unresolved_by_observed_review_round"]["rounds"]
        self.assertEqual(rounds["1"]["not_clean_by_round"], 1)
        self.assertEqual(rounds["1"]["unknown_by_round"], 0)
        self.assertEqual(rounds["2"]["unknown_by_round"], 1)

    def test_unresolved_by_round_tracks_prefixes_through_first_clean(self):
        rounds = self.report["unresolved_by_observed_review_round"]
        self.assertEqual(rounds["observed_start_denominator"], 6)
        self.assertEqual(rounds["starts_without_review_result"], 1)
        self.assertEqual(rounds["rounds"]["1"]["clean_on_round"], 2)
        self.assertEqual(rounds["rounds"]["1"]["not_clean_by_round"], 3)
        self.assertEqual(rounds["rounds"]["2"]["future_clean_after_round"], 1)
        self.assertEqual(rounds["rounds"]["3"]["not_clean_by_round"], 3)
        self.assertEqual(rounds["rounds"]["4"]["clean_on_round"], 1)

    def test_cli_is_offline_and_supports_json_and_markdown(self):
        command = [sys.executable, "-B", str(ROOT / "scripts" / "review-exchanges.py"), str(FIXTURE)]
        result = subprocess.run(command, capture_output=True, text=True, cwd=ROOT, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        parsed = json.loads(result.stdout)
        self.assertEqual(parsed["record_kind"], "review_exchange_report")

        markdown = subprocess.run(
            command + ["--format", "markdown"],
            capture_output=True,
            text=True,
            cwd=ROOT,
            check=False,
        )
        self.assertEqual(markdown.returncode, 0, markdown.stderr)
        self.assertIn("# Review exchange report", markdown.stdout)
        self.assertIn("Cost and cap status: unknown", markdown.stdout)

    def test_cli_rejects_input_path_outside_working_directory(self):
        with tempfile.TemporaryDirectory() as outside:
            input_path = Path(outside) / "evidence.json"
            input_path.write_text("[]\n", encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(ROOT / "scripts" / "review-exchanges.py"),
                    str(input_path),
                ],
                capture_output=True,
                text=True,
                cwd=ROOT,
                check=False,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn(
            "Input path must resolve inside the current working directory.",
            result.stderr,
        )


if __name__ == "__main__":
    unittest.main()
