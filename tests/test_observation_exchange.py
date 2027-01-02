"""Exercise the normal collector-to-report path without touching GitHub."""

from datetime import timedelta
import unittest
from unittest.mock import Mock

from tests import test_delivery_collector as collector


C = collector.C
H1, H2, BASE = collector.H1, collector.H2, collector.BASE
START, READY, NOW = collector.START, collector.READY, collector.NOW
COPILOT = "copilot-pull-request-reviewer[bot]"
BOT = "spell-decomposer[bot]"
review = collector.hosted_review


class ObservationExchangeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = collector.CollectorTests()
        self.fixture.setUp()

    def collect(self, *, previous=None, at=NOW, **fields):
        scope = Mock(return_value={"paths": ["private-fixture-name.py"]})
        return self.fixture.observe(collector.record(at=at, compare_review_scope=scope, review_bot=BOT, **fields),
                                    previous=previous, now=at)

    def report(self, sample, *reviewers, at=NOW, at_start=START):
        expected = None
        if reviewers:
            frozen = sample["collection_evidence"]["start"]
            expected = [{"record_id": sample["record_id"], "window_start": at_start,
                         "protocol_digest": frozen["protocol_digest"], "at": frozen["at"],
                         "reviewers": list(reviewers), "evidence_ref": "synthetic exact-start policy receipt"}]
        return C.OBS.build_report(self.fixture.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(at),
                                  records=[sample], reviewer_expectations=expected)

    def test_scoped_correction_needs_sole_exact_start_expectation_for_pr_credit(self):
        sample = self.collect(
            state="closed", head=H2, merged_at=C.fmt_ts(NOW), merge_base_sha=BASE,
            comments=[review(31, H1, "2027-01-02T00:30:00Z", "needs-changes"), review(32, H2, READY, "approved")],
        )["record"]
        sample["missing_data"], sample["incomplete"] = [], False  # Independent source completeness in this fixture.
        sample["record_digest"] = C.BASE.record_digest(sample)
        report = self.report(sample, "custom")
        metric = report["primary_exchange_metric"]
        self.assertEqual(metric["eligible_denominator"], 1)
        self.assertEqual(metric["eventual_clean_count"], 1)
        self.assertEqual(metric["evaluated_clean_denominator"], 1)
        self.assertEqual(metric["median_exchanges"], 1)
        self.assertEqual(metric["first_pass_clean_count"], 0)
        self.assertEqual(report["sample_and_completeness"]["complete_records"], 1)

        for result in (self.report(sample), self.report(sample, "custom", at_start="2026-12-30T00:00:00Z"),
                       self.report(sample, "custom", COPILOT)):
            metric = result["primary_exchange_metric"]
            self.assertEqual(metric["eventual_clean_count"], 0)
            self.assertEqual(metric["observed_reviewer_diagnostics"]["by_reviewer"]["custom"]["eventual_clean"], 1)
        self.assertEqual(result["sample_and_completeness"]["paired_eligible_records"], 1)
        self.assertEqual(result["sample_and_completeness"]["same_revision_pairs"], 0)

        sample["pr"]["number"] = 25
        with self.assertRaisesRegex(C.OBS.ProtocolError, "identity or digest"):
            self.report(sample, "custom")

    def test_zero_exchanges_after_same_head_blocker_do_not_imply_first_pass_clean(self):
        sample = self.collect(
            state="closed", comments=[review(31, H1, "2027-01-02T00:30:00Z", "needs-changes"),
                                      review(32, H1, READY, "approved")],
        )["record"]
        metric = self.report(sample, "custom")["primary_exchange_metric"]
        self.assertEqual(metric["eventual_clean_count"], 1)
        self.assertEqual(metric["first_pass_clean_count"], 0)

    def test_invalid_comment_affects_final_coverage_without_erasing_earlier_clean(self):
        approved = review(31, H1, READY, "approved")
        invalid = review(32, H1, "2027-01-02T01:15:00Z", "approved")
        invalid["body"] = invalid["body"].replace(f'"head_sha": "{H1}"', f'"head_sha": "{H2}"', 1)
        sample = self.collect(state="closed", comments=[approved, invalid])["record"]
        projection = sample["collection_evidence"]["review_exchange"]
        # A known advisory row with no timestamp cannot invalidate another review's history.
        projection["rows"].append(dict(projection["rows"][0], id=33, advisory=True, submitted=None))
        sample["record_digest"] = C.BASE.record_digest(sample)
        metric = self.report(sample, "custom")["primary_exchange_metric"]
        self.assertEqual(metric["eventual_clean_count"], 1)
        self.assertEqual(metric["evaluated_clean_denominator"], 0)
        diagnostics = metric["observed_reviewer_diagnostics"]
        self.assertEqual(diagnostics["conflicting_pairs"], 0)
        self.assertEqual(diagnostics["first_clean_final_revision_unknown"], 1)

    def test_frozen_clean_survives_later_edit_or_missing_comment(self):
        approval = review(31, H1, READY, "approved")
        terminal = C.fmt_ts(NOW)
        fields = {"state": "closed", "merged_at": terminal, "closed_at": terminal, "merge_base_sha": BASE}
        prior = self.collect(comments=[approval], **fields)
        prior["record"].update(missing_data=[], incomplete=False)
        prior["record"]["record_digest"] = C.BASE.record_digest(prior["record"])
        cutoff = C.parse_ts(self.fixture.window["end"])
        unknown = dict(approval, _commentEditStatusKnown=False)

        for later in (NOW + timedelta(hours=2), cutoff + timedelta(hours=2)):
            edit_at = C.fmt_ts(later - timedelta(minutes=30))
            edited = dict(approval, _commentLastEditedAt=edit_at, updated_at=edit_at)
            for label, comments in (("edited", [edited]), ("missing", []), ("status unavailable", [unknown])):
                with self.subTest(later_state=label, after_cutoff=later > cutoff):
                    result = self.collect(at=later, previous=prior, comments=comments, **fields)
                    sample = result["record"]
                    if later <= cutoff:
                        # The interim fixture excludes unrelated source gaps.
                        sample = dict(sample, missing_data=[], incomplete=False)
                        sample["record_digest"] = C.BASE.record_digest(sample)
                    metric = self.report(sample, "custom", at=later)["primary_exchange_metric"]
                    self.assertEqual(metric["eventual_clean_count"], 1)
                    self.assertEqual(metric["median_exchanges"], 0)

    def test_completed_window_ignores_later_conflicts_invalidations_and_arrivals(self):
        approval = review(31, H1, READY, "approved")
        conflict = review(31, H1, READY, "needs-changes")
        invalid = dict(approval, body=approval["body"].replace(f'"head_sha": "{H1}"', f'"head_sha": "{H2}"', 1))
        late = review(32, H1, START, "needs-changes")
        terminal = C.fmt_ts(NOW)
        fields = {"state": "closed", "merged_at": terminal, "closed_at": terminal, "merge_base_sha": BASE}
        prior = self.collect(comments=[approval], **fields)
        cutoff = C.parse_ts(self.fixture.window["end"])
        after = cutoff + timedelta(hours=1)

        for label, comments in (("conflict", [approval, conflict]), ("invalid", [invalid]), ("late", [late, approval])):
            with self.subTest(change=label):
                changed = self.collect(at=after, previous=prior, comments=comments, **fields)
                current = changed["record"]["collection_evidence"]["review_exchange"]["rows"]
                if label != "late":
                    active = C.REVIEW_EVIDENCE.production_rows(current)
                    self.assertFalse(any(row.get("scope_verified") is True for row in active))
                replay = self.collect(at=after + timedelta(hours=1), previous=changed, comments=comments, **fields)
                for entry in (changed, replay):
                    metric = self.report(entry["record"], "custom", at=after + timedelta(hours=1))["primary_exchange_metric"]
                    self.assertEqual(metric["eventual_clean_count"], 1)
                    self.assertEqual(metric["first_pass_clean_count"], 1)

        for at in (cutoff - timedelta(hours=1), cutoff):
            with self.subTest(conflict_seen_by_cutoff=at):
                conflicted = self.collect(at=at, previous=prior, comments=[approval, conflict], **fields)
                changed = self.collect(at=after, previous=conflicted, comments=[approval], **fields)
                metric = self.report(changed["record"], "custom", at=after)["primary_exchange_metric"]
                self.assertEqual(metric["eventual_clean_count"], 0)
                self.assertEqual(metric["observed_reviewer_diagnostics"]["conflicting_pairs"], 1)

        first_read_after_cutoff = self.collect(at=after, comments=[approval], **fields)
        metric = self.report(first_read_after_cutoff["record"], "custom", at=after)["primary_exchange_metric"]
        self.assertEqual(metric["eventual_clean_count"], 0)
        self.assertEqual(metric["observed_reviewer_diagnostics"]["expected_starts_without_result"], 1)

    def test_open_result_needs_a_witness_through_the_completed_cutoff(self):
        approval = review(31, H1, READY, "approved")
        cutoff = C.parse_ts(self.fixture.window["end"])
        after = cutoff + timedelta(hours=1)
        in_gap = C.fmt_ts(cutoff - timedelta(minutes=30))
        later_edit = C.fmt_ts(cutoff + timedelta(minutes=30))
        prior = self.collect(at=cutoff - timedelta(hours=1), comments=[approval])
        edited = dict(approval, _commentLastEditedAt=in_gap, updated_at=in_gap)
        changed_later = dict(approval, _commentLastEditedAt=later_edit, updated_at=later_edit)
        retarget = collector.event("base_ref_changed", in_gap, number=36)

        for label, fields in (
            ("edited before cutoff", {"comments": [edited]}),
            ("retargeted before cutoff", {"comments": [approval], "events": [retarget],
                                          "base": {"ref": "maintenance", "sha": BASE}}),
            ("edited after an unwitnessed cutoff", {"comments": [changed_later]}),
            ("absent after an unwitnessed cutoff", {"comments": []}),
        ):
            with self.subTest(change=label):
                result = self.collect(at=after, previous=prior, **fields)
                metric = self.report(result["record"], "custom", at=after)["primary_exchange_metric"]
                self.assertEqual(metric["eventual_clean_count"], 0)
                self.assertEqual(metric["observed_reviewer_diagnostics"]["unknown_outcomes"], 1)

        at_cutoff = self.collect(at=cutoff, previous=prior, comments=[approval])
        result = self.collect(at=after, previous=at_cutoff, comments=[changed_later])
        metric = self.report(result["record"], "custom", at=after)["primary_exchange_metric"]
        self.assertEqual(metric["eventual_clean_count"], 1)

    def test_last_edit_date_cannot_supersede_the_last_unedited_witness(self):
        approval = review(31, H1, READY, "approved")
        terminal = NOW + timedelta(hours=3)
        cutoff = C.parse_ts(self.fixture.window["end"])
        after_cutoff = cutoff + timedelta(hours=2)
        prior = self.collect(comments=[approval])
        repeated_edit_at = C.fmt_ts(after_cutoff - timedelta(minutes=30))
        edited = dict(approval, _commentLastEditedAt=repeated_edit_at, updated_at=repeated_edit_at)
        fields = {"state": "closed", "merged_at": C.fmt_ts(terminal), "closed_at": C.fmt_ts(terminal),
                  "merge_base_sha": BASE}
        for previous in (None, prior):
            with self.subTest(has_prior_read=previous is not None):
                result = self.collect(at=after_cutoff, previous=previous, comments=[edited], **fields)
                metric = self.report(result["record"], "custom", at=after_cutoff)["primary_exchange_metric"]
                self.assertEqual(metric["eventual_clean_count"], 0)

        before_cutoff = cutoff - timedelta(hours=1)
        first_edit_at = C.fmt_ts(terminal - timedelta(minutes=30))
        first_edit = dict(approval, _commentLastEditedAt=first_edit_at, updated_at=first_edit_at)
        captured_edit = self.collect(at=before_cutoff, previous=prior, comments=[first_edit], **fields)
        result = self.collect(at=after_cutoff, previous=captured_edit, comments=[edited], **fields)
        metric = self.report(result["record"], "custom", at=after_cutoff)["primary_exchange_metric"]
        self.assertEqual(metric["eventual_clean_count"], 0)
        self.assertEqual(metric["observed_reviewer_diagnostics"]["unknown_outcomes"], 1)

    def test_failed_only_review_is_unknown_and_remains_in_denominators(self):
        failure = {"id": 50, "user": {"type": "Bot", "login": COPILOT}, "state": "COMMENTED",
                   "commit_id": H1, "submitted_at": READY, "body": "Copilot was unable to review this pull request"}
        sample = self.collect(state="closed", reviews=[failure])["record"]
        result = self.report(sample, COPILOT)
        metric = result["primary_exchange_metric"]
        self.assertEqual(result["sample_and_completeness"]["complete_records"], 0)
        self.assertEqual(metric["by_reviewer"][COPILOT]["eligible_observations"], 1)
        diagnostics = metric["observed_reviewer_diagnostics"]
        self.assertEqual(diagnostics["failure_categories"], {"unable_to_review": 1})
        self.assertEqual(diagnostics["unknown_outcomes"], 1)
        normalized = C.OBS._normalize_record(sample, self.fixture.protocol, 0, expected_reviewers={})
        primary, observed, _, _ = C.OBS.EXCHANGE.evaluate(
            normalized["exchange_record"], normalized, {"state": "closed", "at": C.fmt_ts(NOW)},
            C.parse_ts(START), NOW, inclusive=True, expected=[COPILOT],
        )
        self.assertIsNone(primary)
        self.assertIsNone(observed[0]["substantive_exchanges"])
        self.assertIsNone(observed[0]["first_clean_achieved"])

    def test_historical_base_advance_preserves_first_clean_but_requires_fresh_final_scope(self):
        for final_review in (None, "approved", "needs-changes"):
            with self.subTest(final_review=final_review):
                comments = [review(31, H1, "2027-01-02T00:30:00Z", "approved")]
                if final_review:
                    comments.append(review(32, H1, READY, final_review, base=H2))
                sample = self.collect(state="closed", merged_at=C.fmt_ts(NOW), merge_base_sha=H2,
                                      base={"ref": "main", "sha": H2}, comments=comments)["record"]
                metric = self.report(sample, "custom")["primary_exchange_metric"]
                self.assertEqual(metric["first_pass_clean_count"], 1)
                self.assertEqual(metric["final_coverage_invalidated_count"], int(final_review != "approved"))

    def test_wrong_base_does_not_gain_credit_after_pre_start_retarget(self):
        for base_ref, clean in (("maintenance", 0), ("main", 1)):
            with self.subTest(base_ref=base_ref):
                sample = self.collect(
                    created="2026-12-31T00:00:00Z", head=H2,
                    events=[collector.event("base_ref_changed", "2027-01-01T11:00:00Z"),
                            collector.event("ready_for_review", "2027-01-02T00:00:00Z", number=6)],
                    state="closed", merged_at=C.fmt_ts(NOW), merge_base_sha=BASE,
                    comments=[review(31, H1, READY, "approved", ref=base_ref)],
                )["record"]
                self.assertEqual(self.report(sample, "custom")["primary_exchange_metric"]["eventual_clean_count"], clean)

    def test_reopened_after_window_does_not_supply_earlier_coverage(self):
        earlier = self.collect()
        end = C.parse_ts(self.fixture.window["end"])
        later = end + timedelta(days=1)
        sample = self.collect(
            at=later, previous=earlier, head=H2, base={"ref": "maintenance", "sha": H2},
            comments=[review(33, H2, C.fmt_ts(later), "approved", base=H2, ref="maintenance")],
            events=[collector.event("closed", C.fmt_ts(end - timedelta(seconds=1))),
                    collector.event("reopened", C.fmt_ts(later), number=6)],
        )["record"]
        sample["missing_data"], sample["incomplete"] = [], False
        sample["record_digest"] = C.BASE.record_digest(sample)
        report = self.report(sample, "custom", at=later)
        self.assertEqual(report["primary_exchange_metric"]["eventual_clean_count"], 0)
        self.assertEqual(report["sample_and_completeness"]["complete_records"], 0)
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 1)

    def test_legacy_and_missing_head_records_retain_expected_reviewer_denominators(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                sample = self.collect(state="closed", head=None)["record"]
                if legacy:
                    sample["collection_evidence"].pop("review_exchange")
                    sample["record_digest"] = C.BASE.record_digest(sample)
                report = self.report(sample, COPILOT, "custom")
                metric = report["primary_exchange_metric"]
                self.assertEqual(metric["observed_reviewer_diagnostics"]["verified_expected_starts"], 2)
                self.assertEqual(metric["observed_reviewer_diagnostics"]["expected_starts_without_result"], 2)
                self.assertEqual(metric["by_reviewer"][COPILOT]["eligible_observations"], 1)
                self.assertEqual(report["sample_and_completeness"]["paired_eligible_records"], 1)
                self.assertEqual(report["sample_and_completeness"]["same_revision_pairs"], 0)

    def test_unchanged_revision_recaptured_at_close_supplies_final_coverage(self):
        approval = review(31, H1, READY, "approved")
        earlier = self.collect(comments=[approval])
        closed_at = NOW + timedelta(hours=1)
        sample = self.collect(at=closed_at, previous=earlier, state="closed", comments=[approval])["record"]
        sample["missing_data"], sample["incomplete"] = [], False
        sample["record_digest"] = C.BASE.record_digest(sample)
        metric = self.report(sample, "custom", at=closed_at)["primary_exchange_metric"]
        self.assertEqual(metric["eventual_clean_count"], 1)
        self.assertEqual(metric["evaluated_clean_denominator"], 1)
