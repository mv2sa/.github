"""Exercise the descriptive report with sanitized collector records."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import timedelta
import hashlib
import io
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
import unittest

from tests import test_delivery_collector as collector


D = runpy.run_path(str(collector.ROOT / "scripts/descriptive-observation.py"))
C = collector.C
START, READY, NOW = collector.START, collector.READY, collector.NOW
OBSERVED = "mv2sa/mv2sa"


class DescriptiveObservationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = collector.CollectorTests()
        self.fixture.setUp()
        self.protocol = self.fixture.protocol
        self.protocol["enrolled_repositories"]["repositories"][OBSERVED] = {
            "category": "profile", "primary_exchange_cohort": False,
        }
        self.fixture.window = C._window(self.protocol, START)
        self.end = C.parse_ts(self.fixture.window["end"])

    def record(self, number, *, at=NOW, **fields):
        raw = collector.record(number, at=at, **fields)
        return self.fixture.observe(raw, now=at)["record"]

    def report(self, records, *, evaluated=NOW, health=None):
        return D["build_report"](self.protocol, records, window_start=START, evaluated_at=C.fmt_ts(evaluated), health=health)

    def report_saved(self, records, *, completed_at=NOW, evaluated=NOW):
        data = json.dumps(records).encode("utf-8")
        return D["build_report"](
            self.protocol, data, window_start=START, evaluated_at=C.fmt_ts(evaluated),
            records_sha256=hashlib.sha256(data).hexdigest(), records_read_completed_at=C.fmt_ts(completed_at),
        )

    def as_observed_only(self, sample):
        observed = deepcopy(sample)
        observed["repository"]["repo"] = OBSERVED
        observed["record_id"] = f'delivery:v1:{OBSERVED}#{sample["pr"]["number"]}'
        observed["collection_evidence"]["start"]["eligibility"] = "observed_non_primary"
        observed["record_digest"] = C.BASE.record_digest(observed)
        return observed

    def test_primary_lifecycle_revision_and_observed_only_counts_are_separate(self):
        self.protocol["eligible_starts"]["require_primary_exchange_cohort"] = False
        self.protocol["eligible_starts"]["require_enrolled_repository"] = False
        self.fixture.window = C._window(self.protocol, START)
        merged = self.record(1, state="closed", merged_at=C.fmt_ts(NOW))
        closed = self.record(2, at=self.end, state="closed", closed_at=READY)
        open_at_close = self.record(3, at=self.end)
        unknown = self.record(4)
        observed = self.as_observed_only(merged)
        unenrolled = deepcopy(merged)
        unenrolled["repository"]["repo"] = "mv2sa/unenrolled-fixture"
        unenrolled["record_id"] = "delivery:v1:mv2sa/unenrolled-fixture#1"
        unenrolled["record_digest"] = C.BASE.record_digest(unenrolled)

        # The complete export was retained at window close. Its earlier snapshots
        # still establish lifecycle, but the export alone cannot date mutable reads
        # before the exclusive close boundary.
        report = self.report_saved([merged, closed, open_at_close, unknown, observed, unenrolled], completed_at=self.end,
                                   evaluated=self.end)
        self.assertEqual(report["report_kind"], "descriptive_observation_report")
        self.assertEqual(report["schema_version"], 1)
        primary = report["primary"]
        self.assertEqual(primary["starts"], 4)
        self.assertEqual(primary["lifecycle"], {"merged": 1, "closed_unmerged": 1, "abandoned": 0, "open": 1, "unknown": 1})
        self.assertEqual(primary["right_censored_at_close"], 1)
        self.assertEqual(primary["terminal_elapsed_seconds"]["records"], 2)
        self.assertEqual(primary["revisions"]["unknown_records"], 4)
        self.assertEqual(primary["review_activity"]["observed_reviewer_starts"], 0)
        self.assertIsNone(primary["verified_non_clean_outcomes"])
        self.assertNotIn("primary_exchange_metric", report)
        self.assertNotIn("verdict", report)
        with self.assertRaises(D["OP"].ProtocolError):
            D["OP"].verify_baseline_manifest(report, self.protocol)
        self.assertEqual(report["observed_only"]["by_repository"], {OBSERVED: 1})
        self.assertEqual(report["primary_exclusions"], {"non_primary_exchange_cohort": 1, "unenrolled_repository": 1})
        self.assertNotIn("unenrolled-fixture", json.dumps(report))

    def test_post_cutoff_observed_only_start_is_excluded_from_its_own_cohort(self):
        later = NOW + timedelta(hours=1)
        sample = self.as_observed_only(self.record(1, at=later, created=C.fmt_ts(later)))
        report = self.report([sample])
        self.assertEqual(report["primary"]["starts"], 0)
        self.assertEqual(report["observed_only"]["starts"], 0)
        self.assertEqual(report["primary_exclusions"], {})
        self.assertEqual(report["observed_only_exclusions"], {"post_window": 1})
        strict = C.OBS.build_report(self.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(NOW), records=[sample])
        self.assertEqual(strict["exclusions"]["by_reason"], {"post_window": 1})

    def test_later_revision_snapshot_and_review_cannot_fill_an_earlier_cutoff(self):
        later = NOW + timedelta(hours=2)
        review = {"id": 32, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": collector.H1, "submitted_at": C.fmt_ts(later)}
        sample = self.record(1, at=later, reviews=[review])
        report = self.report([sample])
        primary = report["primary"]
        self.assertEqual(primary["revisions"]["unknown_records"], 1)
        self.assertEqual(primary["review_activity"]["records_without_projection"], 1)
        self.assertEqual(primary["review_activity"]["observed_reviewer_starts"], 0)
        self.assertEqual(primary["missing_evidence_by_section"], {})
        self.assertEqual(primary["records_without_cutoff_missingness"], 1)
        self.assertIsNone(primary["right_censored_at_close"])

    def test_rejects_exports_bound_to_another_window_or_protocol(self):
        sample = self.record(1)
        with self.assertRaisesRegex(D["OP"].ProtocolError, "different window"):
            D["build_report"](self.protocol, [sample], window_start="2027-01-01T01:00:00Z",
                              evaluated_at=C.fmt_ts(NOW))
        sample["collection_evidence"]["start"]["protocol_digest"] = "f" * 12
        sample["record_digest"] = C.BASE.record_digest(sample)
        with self.assertRaisesRegex(D["OP"].ProtocolError, "different protocol"):
            self.report([sample])

    def test_rejects_backdated_collection_metadata_even_when_digest_is_unchanged(self):
        later = NOW + timedelta(hours=2)
        for fields in (("collected_at",), ("collected_at", "first_observed_at", "last_observed_at")):
            with self.subTest(fields=fields):
                sample = self.record(1, at=later)
                for field in fields:
                    sample[field] = C.fmt_ts(NOW)
                self.assertEqual(C.BASE.record_digest(sample), sample["record_digest"])
                with self.assertRaisesRegex(D["OP"].ProtocolError, "observation timestamp"):
                    self.report([sample])

    def test_merged_snapshot_without_a_bound_time_keeps_only_dated_terminal_evidence(self):
        sample = self.record(1, at=NOW + timedelta(hours=2), state="closed", merged_at=C.fmt_ts(NOW))
        original = self.report([sample])["primary"]
        for field in ("collected_at", "first_observed_at", "last_observed_at"):
            sample[field] = C.fmt_ts(NOW)
        self.assertEqual(C.BASE.record_digest(sample), sample["record_digest"])
        backdated = self.report([sample])["primary"]
        self.assertEqual(backdated, original)
        self.assertEqual(backdated["lifecycle"]["merged"], 1)
        self.assertEqual(backdated["terminal_elapsed_seconds"]["records"], 1)
        self.assertEqual(backdated["revisions"]["unknown_records"], 1)
        self.assertEqual(backdated["records_without_cutoff_missingness"], 1)
        self.assertEqual(backdated["review_activity"]["records_without_projection"], 1)

    def test_legacy_snapshot_without_a_bound_time_cannot_prove_open_lifecycle(self):
        sample = self.record(1)
        sample["collection_evidence"].pop("review_exchange")
        sample["record_digest"] = C.BASE.record_digest(sample)
        original = self.report([sample], evaluated=self.end)["primary"]
        for field in ("collected_at", "first_observed_at", "last_observed_at"):
            sample[field] = C.fmt_ts(self.end)
        self.assertEqual(C.BASE.record_digest(sample), sample["record_digest"])
        advanced = self.report([sample], evaluated=self.end)["primary"]
        self.assertEqual(advanced, original)
        self.assertEqual(advanced["lifecycle"]["unknown"], 1)
        self.assertEqual(advanced["right_censored_at_close"], 0)

    def test_saved_export_checksum_binds_the_exact_bytes_read_by_cli(self):
        sample = self.record(1, state="closed", merged_at=C.fmt_ts(NOW))
        data = (json.dumps([sample], indent=2) + "\r\n").encode("utf-8")
        with TemporaryDirectory() as directory:
            root = Path(directory)
            protocol = root / "protocol.json"
            records = root / "records.json"
            protocol.write_text(json.dumps(self.protocol), encoding="utf-8")
            records.write_bytes(data)
            args = ["--protocol", str(protocol), "--window-start", START, "--evaluated-at", C.fmt_ts(NOW),
                    "--records", str(records), "--records-sha256", hashlib.sha256(data).hexdigest(),
                    "--records-read-completed-at", C.fmt_ts(NOW)]
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(D["main"](args), 0, stderr.getvalue())
            report = json.loads(stdout.getvalue())
            self.assertTrue(report["saved_export_checksum_matched"])
            self.assertEqual(report["primary"]["revisions"]["records_with_snapshot"], 1)
            self.assertFalse(report["start_reconciliation"]["bound_to_report_population"])

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(D["main"](args[:-2]), 1)
            self.assertIn("requires both the checksum and read completion bound", errors.getvalue())

            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(D["main"](args[:-1] + [READY]), 1)
            self.assertIn("starts after the saved export read completion bound", errors.getvalue())

            for field in ("collected_at", "first_observed_at", "last_observed_at"):
                sample[field] = READY
            self.assertEqual(C.BASE.record_digest(sample), sample["record_digest"])
            records.write_bytes((json.dumps([sample], indent=2) + "\r\n").encode("utf-8"))
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(D["main"](args), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("checksum does not match", stderr.getvalue())

    def test_checkpoint_counts_do_not_certify_an_exact_population(self):
        sample = self.record(1)
        health = {"day_zero": {"reported_cutoff": READY, "independent_primary_starts": 1,
                               "independent_total_is_lower_bound": True}}
        earlier = self.report([sample], health=health)
        self.assertFalse(earlier["start_reconciliation"]["matching_cutoff_reported"])
        health["day_zero"].update(reported_cutoff=C.fmt_ts(NOW), independent_total_is_lower_bound=False)
        matching = self.report([sample], health=health)
        self.assertTrue(matching["start_reconciliation"]["matching_cutoff_reported"])
        self.assertFalse(matching["start_reconciliation"]["bound_to_report_population"])
        self.assertEqual(matching["readiness"], {"descriptive_operations": "unverified", "strict_h1": "held",
                                                "economics": "unverified"})

    def test_undated_review_is_excluded_from_a_used_projection(self):
        review = {"id": 32, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": collector.H1, "submitted_at": READY}
        peer = dict(review, id=33, user={"type": "Bot", "login": "coderabbitai[bot]"})
        sample = self.record(1, state="closed", merged_at=C.fmt_ts(NOW), reviews=[review, peer])
        evidence = sample["collection_evidence"]
        row = next(item for item in evidence["review_exchange"]["rows"] if item["id"] == 33)
        row["submitted"] = None
        sample["record_digest"] = C.BASE.record_digest(sample)
        primary = self.report_saved([sample])["primary"]
        self.assertEqual(primary["review_activity"]["records_with_projection"], 1)
        self.assertEqual(primary["review_activity"]["observed_reviewer_starts"], 1)
        self.assertEqual(primary["terminal_elapsed_seconds"]["records"], 1)

        del evidence["start"]
        sample["record_digest"] = C.BASE.record_digest(sample)
        primary = self.report([sample])["primary"]
        self.assertEqual(primary["starts_without_frozen_witness"], 1)
        self.assertEqual(primary["lifecycle"]["merged"], 1)
        self.assertEqual(primary["terminal_elapsed_seconds"]["records"], 0)

    def test_read_spanning_cutoff_does_not_supply_current_or_saved_snapshot(self):
        started, finished = NOW - timedelta(seconds=1), NOW + timedelta(seconds=1)
        review = {"id": 32, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": collector.H1, "submitted_at": READY}
        sample = self.record(1, at=started, reviews=[review])
        # A commit in the history need not have been the PR head at any time.
        sample["revisions"].append({"head_sha": collector.H2, "observed_source": "commit", "observed_at": READY})
        evidence = sample["collection_evidence"]
        evidence["review_exchange_at_cutoff"] = {
            "cutoff": C.fmt_ts(NOW), "collected_at": C.fmt_ts(started), "retargets": [],
            "projection": evidence["review_exchange"], "head_sha": collector.H1, "base_ref": "main",
        }
        sample["record_digest"] = C.BASE.record_digest(sample)
        cross_cutoff = self.report_saved([sample], completed_at=finished)["primary"]
        self.assertEqual(cross_cutoff["revisions"]["unknown_records"], 1)
        self.assertEqual(cross_cutoff["records_without_cutoff_missingness"], 1)
        self.assertEqual(cross_cutoff["review_activity"]["records_without_projection"], 1)
        same_cutoff = self.report_saved([sample])["primary"]
        self.assertEqual(same_cutoff["revisions"]["records_with_multiple_revision_ids"], 1)
        self.assertNotIn("multi_head_records", same_cutoff["revisions"])
        self.assertEqual(same_cutoff["review_activity"]["observed_reviewer_starts"], 1)
        self.assertEqual(self.report([sample])["primary"], cross_cutoff)

        later_export = self.record(1, at=finished, reviews=[review])
        later_export["collection_evidence"]["review_exchange_at_cutoff"] = evidence["review_exchange_at_cutoff"]
        later_export["record_digest"] = C.BASE.record_digest(later_export)
        later_primary = self.report_saved([later_export], completed_at=finished)["primary"]
        self.assertEqual(later_primary["review_activity"], cross_cutoff["review_activity"])

    def test_rejects_altered_revision_inputs_even_without_a_projection(self):
        sample = self.record(1)
        sample["revisions"].append({"head_sha": collector.H2, "observed_source": "unknown", "provenance_claimed": True})
        sample["collection_evidence"].pop("review_exchange", None)
        sample["record_digest"] = C.BASE.record_digest(sample)
        primary = self.report_saved([sample])["primary"]
        self.assertEqual(primary["review_activity"]["records_without_projection"], 1)
        self.assertEqual(primary["revisions"]["records_with_snapshot"], 1)
        self.assertEqual(primary["revisions"]["records_with_multiple_revision_ids"], 0)
        sample["revisions"].append({"head_sha": "3" * 40, "observed_source": "commit", "observed_at": READY})
        with self.assertRaisesRegex(D["OP"].ProtocolError, "identity or digest"):
            self.report([sample])
