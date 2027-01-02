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

    def test_primary_lifecycle_revision_and_observed_only_counts_are_separate(self):
        self.protocol["eligible_starts"]["require_primary_exchange_cohort"] = False
        self.fixture.window = C._window(self.protocol, START)
        review = {"id": 32, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": collector.H1, "submitted_at": READY}
        merged = self.record(1, state="closed", merged_at=C.fmt_ts(NOW), reviews=[review])
        merged["collection_evidence"]["review_exchange"]["revision_observed_at"] = merged["collected_at"]
        # A commit in the history need not have been the PR head at any time.
        merged["revisions"].append({"head_sha": collector.H2, "observed_source": "commit", "observed_at": READY})
        merged["record_digest"] = C.BASE.record_digest(merged)
        closed = self.record(2, at=self.end, state="closed", closed_at=READY)
        open_at_close = self.record(3, at=self.end)
        unknown = self.record(4)
        observed = deepcopy(merged)
        observed["repository"]["repo"] = OBSERVED
        observed["record_id"] = f"delivery:v1:{OBSERVED}#1"
        observed["collection_evidence"]["start"]["eligibility"] = "observed_non_primary"
        observed["record_digest"] = C.BASE.record_digest(observed)

        report = self.report([merged, closed, open_at_close, unknown, observed], evaluated=self.end)
        self.assertEqual(report["report_kind"], "descriptive_observation_report")
        self.assertEqual(report["schema_version"], 1)
        primary = report["primary"]
        self.assertEqual(primary["starts"], 4)
        self.assertEqual(primary["lifecycle"], {"merged": 1, "closed_unmerged": 1, "abandoned": 0, "open": 1, "unknown": 1})
        self.assertEqual(primary["right_censored_at_close"], 1)
        self.assertEqual(primary["terminal_elapsed_seconds"]["records"], 2)
        self.assertEqual(primary["revisions"]["records_with_multiple_revision_ids"], 1)
        self.assertNotIn("multi_head_records", primary["revisions"])
        self.assertEqual(primary["review_activity"]["observed_reviewer_starts"], 1)
        self.assertIsNone(primary["verified_non_clean_outcomes"])
        self.assertNotIn("primary_exchange_metric", report)
        self.assertNotIn("verdict", report)
        with self.assertRaises(D["OP"].ProtocolError):
            D["OP"].verify_baseline_manifest(report, self.protocol)
        self.assertEqual(report["observed_only"]["by_repository"], {OBSERVED: 1})
        self.assertEqual(report["primary_exclusions"], {"non_primary_exchange_cohort": 1})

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
        review = {"id": 32, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": collector.H1, "submitted_at": READY}
        sample = self.record(1, at=NOW + timedelta(hours=2), state="closed", merged_at=C.fmt_ts(NOW), reviews=[review])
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

        evidence = sample["collection_evidence"]
        evidence["review_exchange_at_cutoff"] = {
            "cutoff": C.fmt_ts(self.end), "collected_at": C.fmt_ts(NOW), "retargets": [],
            "projection": evidence["review_exchange"], "head_sha": collector.H1, "base_ref": "main",
        }
        sample["record_digest"] = C.BASE.record_digest(sample)
        frozen = self.report([sample], evaluated=self.end)["primary"]
        self.assertEqual(frozen["review_activity"]["observed_reviewer_starts"], 1)
        self.assertEqual(frozen["revisions"]["unknown_records"], 1)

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
                    "--records", str(records), "--records-sha256", hashlib.sha256(data).hexdigest()]
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(D["main"](args), 0, stderr.getvalue())
            report = json.loads(stdout.getvalue())
            self.assertTrue(report["saved_export_checksum_matched"])
            self.assertEqual(report["primary"]["revisions"]["records_with_snapshot"], 1)
            self.assertFalse(report["start_reconciliation"]["bound_to_report_population"])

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

    def test_missing_start_and_undated_reviews_do_not_create_verified_observations(self):
        review = {"id": 32, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": collector.H1, "submitted_at": READY}
        sample = self.record(1, state="closed", merged_at=C.fmt_ts(NOW), reviews=[review])
        evidence = sample["collection_evidence"]
        evidence["review_exchange"]["rows"][0]["submitted"] = None
        sample["record_digest"] = C.BASE.record_digest(sample)
        primary = self.report([sample])["primary"]
        self.assertEqual(primary["review_activity"]["observed_reviewer_starts"], 0)
        self.assertEqual(primary["terminal_elapsed_seconds"]["records"], 1)

        del evidence["start"]
        sample["record_digest"] = C.BASE.record_digest(sample)
        primary = self.report([sample])["primary"]
        self.assertEqual(primary["starts_without_frozen_witness"], 1)
        self.assertEqual(primary["lifecycle"]["merged"], 1)
        self.assertEqual(primary["terminal_elapsed_seconds"]["records"], 0)

    def test_rejects_altered_revision_inputs_even_without_a_projection(self):
        sample = self.record(1)
        sample["revisions"].append({"head_sha": collector.H2, "observed_source": "unknown", "provenance_claimed": True})
        sample["collection_evidence"].pop("review_exchange", None)
        sample["record_digest"] = C.BASE.record_digest(sample)
        primary = self.report([sample])["primary"]
        self.assertEqual(primary["review_activity"]["records_without_projection"], 1)
        self.assertEqual(primary["revisions"]["records_with_multiple_revision_ids"], 0)
        sample["revisions"].append({"head_sha": "3" * 40, "observed_source": "commit", "observed_at": READY})
        with self.assertRaisesRegex(D["OP"].ProtocolError, "identity or digest"):
            self.report([sample])
