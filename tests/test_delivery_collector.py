"""Offline collection, privacy, and recovery checks using sanitized GitHub-shaped inputs."""

import importlib.util
import io
import json
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("delivery_collector", ROOT / "scripts/delivery-collector.py")
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)

REPO = "mv2sa/fixture-repo"
H1, H2, BASE = "1" * 40, "2" * 40, "b" * 40
START = "2027-01-01T00:00:00Z"
READY = "2027-01-02T01:00:00Z"
NOW = C.parse_ts("2027-01-02T02:00:00Z")
CAP = {
    "id": 81, "node_id": "IC_kw_cap", "user": {"login": "spell-decomposer[bot]"},
    "created_at": READY, "updated_at": READY,
    "_commentEditStatusKnown": True, "_commentLastEditedAt": None,
    "body": '<h3>Code Review Summary</h3>\n#### Convergence checkpoint (round 4 of 4)\n'
            f'<!-- pr-review-provenance:v1 {{"schema_version":1,"trust":"platform_verified",'
            f'"head_sha":"{H1}","base_ref":"main","base_sha":"{BASE}","round":4,'
            '"mode":"full","verdict":"needs-changes"} -->\n'
            f'<!-- pr-review-meta {{"head":"{H1}","base":"main","baseSha":"{BASE}",'
            '"verdict":"needs-changes","round":4,"tradeoff":true} -->',
}


def event(kind, at=READY, number=5, **fields):
    return {"event": kind, "created_at": at, "id": number, **fields}


def graph_pull(number, *, created=START, ready=None, closed=None, draft=False, moved=False):
    return {
        "number": number, "createdAt": created, "closedAt": closed, "mergedAt": None, "isDraft": draft,
        "baseRefName": "main", "changedFiles": 1, "additions": 12, "deletions": 1, "author": {"__typename": "User"},
        "labels": {"nodes": [], "pageInfo": {"hasNextPage": False}},
        "draftHistory": {"nodes": [{"__typename": "ReadyForReviewEvent", "createdAt": ready}] if ready else []},
        "baseHistory": {"nodes": [{"createdAt": READY}] if moved else []},
    }


def record(number=1, *, at=NOW, events=(), comments=(), reviews=(), timeline=True,
           created=START, head=H1, draft=False, state="open", merged_at=None, central_reviewer=None,
           review_bot=None, merge_base_sha=None, compare_review_scope=None, **fields):
    pr = {
        "created_at": created, "updated_at": C.fmt_ts(at), "draft": draft,
        "state": state, "closed_at": C.fmt_ts(at) if state == "closed" else None,
        "merged_at": merged_at, "base": {"ref": "main", "sha": BASE}, "head": {"sha": head},
        "additions": 12, "deletions": 1, "changed_files": 1, "user": {"type": "User"},
        **fields,
    }
    return C.BASE.build_delivery_record(
        REPO, number, pr=pr, repo_meta={"default_branch": "main", "private": False},
        reviews=list(reviews), comments=list(comments), statuses=[], timeline_events=list(events),
        observed_at=at, timeline_available=timeline, include_collection_evidence=True,
        central_reviewer=central_reviewer,
        review_bot=review_bot,
        merge_base_sha=merge_base_sha,
        compare_review_scope=compare_review_scope,
    )


def hosted_review(identifier, head, submitted, verdict, *, base=BASE, ref="main", benchmark=False):
    metadata = {"schemaVersion": 2, "head": head, "base": ref, "baseSha": base, "verdict": verdict,
                "round": 1 if verdict == "needs-changes" else 2, "mode": "full", "coverage": "COMPLETE",
                "benchmark": benchmark, "reviewedPaths": ["private-fixture-name.py"],
                "reviewedPathsSource": "reviewer_inspection_attestation_v1"}
    model = {"provider": "azure", "model": "model-fixture", "effort": "medium"}
    provenance = {"schema_version": 1, "trust": "platform_verified", "head_sha": head,
                  "base_ref": ref, "base_sha": base, "round": metadata["round"], "mode": "full",
                  "verdict": verdict, "coverage": "COMPLETE", "configured": [model],
                  "attempts": [dict(model, outcome="succeeded", failure_category=None,
                                    http_status=None, exit_code=0)], "succeeded": model}
    return {"id": identifier, "node_id": f"IC_{identifier}", "user": {"login": "spell-decomposer[bot]"},
            "created_at": submitted, "updated_at": submitted,
            "_commentEditStatusKnown": True, "_commentLastEditedAt": None,
            "body": "<h3>Code Review Summary</h3>\nSource review prose\n"
                    f"<!-- pr-review-provenance:v1 {json.dumps(provenance)} -->\n"
                    f"<!-- pr-review-meta {json.dumps(metadata)} -->"}


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.protocol = json.loads((ROOT / "policy/observation-protocol.json").read_text())
        self.config = {"category": "infrastructure", "primary_exchange_cohort": True}
        self.protocol["enrolled_repositories"]["repositories"] = {REPO: self.config}
        self.window = C._window(self.protocol, START)
        self.inventory = {
            "schema_version": 1, "generated_at": START,
            "repositories": [{"repo": REPO, "default_branch": "main",
                              "branch_rules": {"protected": True}}],
        }

    def observe(self, value, *, previous=None, now=NOW, recovery_history=None):
        excluded = set(self.protocol["exclusions"]["excluded_labels"])
        private = C.private_record(value, {REPO}, {"size:S"} | excluded)
        return C.save_observation(previous, private, self.window, self.protocol, excluded, now,
                                   policy_available=True, recovery_history=recovery_history)

    def inspect_bucket(self, bucket):
        return C.LEDGER.repository_integrity(REPO, bucket, self.window, C.BASE.record_digest,
                                             C.valid_capture, C.parse_ts)

    def test_exchange_evidence_keeps_exact_attestation_without_review_text_or_paths(self):
        comment = hosted_review(31, H1, READY, "approved")
        native = {"id": 32, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": H1, "submitted_at": READY}
        for paths, verified in ((["private-fixture-name.py"], True),
                                (["private-fixture-name.py", "omitted.py"], False), ([], False)):
            with self.subTest(paths=paths):
                compare = Mock(return_value={"paths": paths})
                sample = self.observe(record(comments=[comment, comment], reviews=[native],
                                             review_bot="spell-decomposer[bot]", compare_review_scope=compare))
                projection = sample["record"]["collection_evidence"]["review_exchange"]
                self.assertEqual(len(projection["rows"]), 3)
                self.assertEqual([row["scope_verified"] for row in projection["rows"]], [verified, verified, False])
                compare.assert_called_once_with(REPO, BASE, H1)
                self.assertEqual(projection["revision_observed_at"], C.fmt_ts(NOW))
                for text in ("Source review prose", "private-fixture-name.py"):
                    self.assertNotIn(text, json.dumps(projection))

    def test_exchange_projection_represents_invalid_provenance_once_but_keeps_conflicting_copies(self):
        good = hosted_review(31, H1, READY, "approved")
        bad = dict(good, body=good["body"].replace(f'"head_sha": "{H1}"', f'"head_sha": "{H2}"', 1))
        compare = Mock(return_value={"paths": ["private-fixture-name.py"]})

        def capture(comments, *, at=NOW, previous=None):
            return self.observe(record(at=at, comments=comments, review_bot="spell-decomposer[bot]",
                                       compare_review_scope=compare), previous=previous, now=at)

        def rows(entry):
            projection = entry["record"]["collection_evidence"]["review_exchange"]
            return C.REVIEW_EVIDENCE.production_rows(projection["rows"])

        self.assertEqual([row["source"] for row in rows(capture([bad]))], ["invalid"])
        conflicted = capture([good, bad])
        self.assertEqual({row["source"] for row in rows(conflicted)}, {"comment", "invalid"})
        self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in rows(conflicted)))
        later = NOW + timedelta(hours=1)
        replay = capture([good], at=later, previous=conflicted)
        self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in rows(replay)))
        self.assertEqual(capture([good], at=later, previous=replay), replay)

    def test_conflicting_review_mode_or_attested_paths_withhold_scope_credit(self):
        reviewer = "spell-decomposer[bot]"
        approval = hosted_review(31, H1, READY, "approved")
        changed_mode = dict(approval, body=approval["body"].replace('"mode": "full"', '"mode": "delta"'))
        changed_paths = dict(approval, body=approval["body"].replace('"private-fixture-name.py"', '"other.py"'))
        compare = Mock(return_value={"paths": ["private-fixture-name.py"]})

        def capture(comments, *, at=NOW, previous=None, look_up=compare):
            return self.observe(record(at=at, comments=comments, review_bot=reviewer, compare_review_scope=look_up),
                                previous=previous, now=at)

        for label, variant in (("mode", changed_mode), ("paths", changed_paths)):
            with self.subTest(projection=label):
                copies = capture([approval, variant])["record"]["collection_evidence"]["review_exchange"]["rows"]
                rows = C.REVIEW_EVIDENCE.production_rows(copies)
                self.assertEqual(len(rows), 2)
                self.assertTrue(all(row.get("retained_conflict") and not row["scope_verified"] for row in rows))
                self.assertNotIn("other.py", json.dumps(rows))

        earliest = capture([approval], look_up=Mock(return_value=None))
        fresh = capture([approval], at=NOW + timedelta(hours=1), previous=earliest)
        rows = fresh["record"]["collection_evidence"]["review_exchange"]["rows"]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["scope_verified"])

    def test_projected_attempt_outcomes_are_categorical(self):
        approval = hosted_review(31, H1, READY, "approved")
        bad = dict(approval, body=approval["body"].replace('"outcome": "succeeded"',
                                                       '"outcome": "synthetic-relative-path.py"'))
        collected = self.observe(record(comments=[bad], review_bot="spell-decomposer[bot]",
                                        compare_review_scope=Mock(return_value={"paths": ["private-fixture-name.py"]})))
        projection = collected["record"]["collection_evidence"]["review_exchange"]
        self.assertEqual(projection["rows"][0]["route"]["attempts"], [{"outcome": "unknown"}])
        self.assertNotIn("synthetic-relative-path.py", json.dumps(projection))

    def test_invalid_provenance_keeps_known_non_production_lane(self):
        reviewer = "spell-decomposer[bot]"
        for lane in ("advisory", "benchmark"):
            with self.subTest(lane=lane):
                source = hosted_review(31, H1, READY, "approved", benchmark=lane == "benchmark")
                body = source["body"].replace(f'"head_sha": "{H1}"', f'"head_sha": "{H2}"', 1)
                if lane == "advisory":
                    body = body.replace("<!-- pr-review-meta ", "<!-- pr-review-advisory ")
                collected = self.observe(record(comments=[dict(source, body=body)], review_bot=reviewer))
                rows = collected["record"]["collection_evidence"]["review_exchange"]["rows"]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["source"], "invalid")
                self.assertIs(rows[0][lane], True)
                self.assertEqual(C.REVIEW_EVIDENCE.production_rows(rows), [])

    def test_edit_status_gap_keeps_only_an_agreeing_verified_non_production_lane(self):
        reviewer = "spell-decomposer[bot]"
        production = hosted_review(31, H1, READY, "approved")
        advisory = dict(production, body=production["body"].replace("<!-- pr-review-meta ", "<!-- pr-review-advisory "))
        benchmark = hosted_review(31, H1, READY, "approved", benchmark=True)
        route_benchmark = dict(production, body=production["body"].replace(
            '"trust": "platform_verified"', '"trust": "platform_verified", "trigger": "benchmark"'))
        bad_route = dict(benchmark, body=benchmark["body"].replace(f'"head_sha": "{H1}"', f'"head_sha": "{H2}"', 1))

        def capture(comments, *, hour=0, previous=None):
            at = NOW + timedelta(hours=hour)
            return self.observe(record(at=at, comments=comments, review_bot=reviewer), previous=previous, now=at)

        def rows(entry):
            return entry["record"]["collection_evidence"]["review_exchange"]["rows"]

        filter_production = C.REVIEW_EVIDENCE.production_rows
        for label, lane, comment in (("advisory", "advisory", advisory), ("metadata", "benchmark", benchmark),
                                     ("route", "benchmark", route_benchmark), ("invalid route", "benchmark", bad_route)):
            with self.subTest(marker=label):
                gap = dict(comment, _commentEditStatusKnown=False)
                prior = capture([comment])
                missing_status = capture([gap], hour=1, previous=prior)
                repeated = capture([gap], hour=2, previous=missing_status)
                for entry in (missing_status, repeated):
                    invalid, = rows(entry)
                    self.assertEqual(invalid["source"], "invalid")
                    self.assertTrue(invalid[lane])
                    self.assertFalse(invalid["scope_verified"])
                    self.assertEqual(filter_production(rows(entry)), [])

                # The unchecked marker cannot supply a lane by itself.
                legacy = capture([gap])
                self.assertEqual(len(filter_production(rows(legacy))), 1)
                rows(legacy)[0].pop("lane_claim", None)
                rows(legacy)[0].pop("claim_digest", None)
                legacy["record"]["record_digest"] = C.BASE.record_digest(legacy["record"])
                unclassified, = filter_production(rows(capture([gap], hour=1, previous=legacy)))
                self.assertFalse(unclassified.get("retained_conflict"))
                production_gap = dict(production, _commentEditStatusKnown=False)
                disagreeing = capture([production_gap], hour=1, previous=prior)
                self.assertEqual(len(filter_production(rows(disagreeing))), 2)
                self.assertTrue(all(row["retained_conflict"] for row in filter_production(rows(disagreeing))))
                duplicate = capture([gap, production_gap], hour=1, previous=prior)
                self.assertEqual(len(filter_production(rows(duplicate))), 3)
                self.assertTrue(all(row["retained_conflict"] for row in filter_production(rows(duplicate))))

                # A verified reread with a changed lane is also competing evidence.
                changed = capture([production], hour=3, previous=repeated)
                conflicts = filter_production(rows(changed))
                self.assertEqual(len(conflicts), 2)
                self.assertTrue(all(row["retained_conflict"] for row in conflicts))

                edited_at = C.fmt_ts(NOW)
                for edited in (dict(comment, _commentLastEditedAt=edited_at, updated_at=edited_at),
                               dict(gap, updated_at=edited_at)):
                    unresolved = filter_production(rows(capture([edited], hour=1, previous=prior)))
                    self.assertTrue(unresolved)
                    self.assertTrue(all(not row.get("scope_verified") for row in unresolved))

    def test_edit_status_gap_cannot_recover_lane_for_a_changed_claim(self):
        reviewer = "spell-decomposer[bot]"
        report = hosted_review(31, H1, READY, "approved", benchmark=True)

        def capture(comments, *, hour=0, previous=None):
            at = NOW + timedelta(hours=hour)
            value = record(at=at, comments=comments, review_bot=reviewer)
            return self.observe(value, previous=previous, now=at)

        def production(entry):
            rows = entry["record"]["collection_evidence"]["review_exchange"]["rows"]
            return C.REVIEW_EVIDENCE.production_rows(rows)

        prior = capture([report])
        unchanged_gap = dict(report, _commentEditStatusKnown=False)
        remembered = capture([unchanged_gap], hour=1, previous=prior)
        for label, changed in (
            ("head", report["body"].replace(H1, H2)),
            ("base", report["body"].replace(BASE, H2)),
            ("attestation", report["body"].replace("private-fixture-name.py", "different-fixture.py")),
            ("route", report["body"].replace('"provider": "azure"', '"provider": "fixture-provider"')),
        ):
            with self.subTest(claim=label):
                gap = dict(report, body=changed, _commentEditStatusKnown=False)
                for captured in (capture([report, gap]), capture([gap], hour=1, previous=prior)):
                    conflicts = production(captured)
                    self.assertEqual(len(conflicts), 2)
                    self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in conflicts))
                duplicates = production(capture([unchanged_gap, gap], hour=1, previous=prior))
                self.assertEqual(len(duplicates), 3)
                self.assertTrue(all(row["retained_conflict"] for row in duplicates))
                reread = production(capture([dict(report, body=changed)], hour=2, previous=remembered))
                self.assertEqual(len(reread), 2)
                self.assertTrue(all(row["retained_conflict"] for row in reread))

        rendered = dict(report, body=report["body"].replace("Source review prose", "Different fixture prose"),
                        _commentEditStatusKnown=False)
        self.assertEqual(production(capture([rendered], hour=1, previous=prior)), [])

    def test_edit_status_gap_cannot_clear_a_verified_production_claim(self):
        reviewer = "spell-decomposer[bot]"
        initial = hosted_review(31, H1, READY, "approved")
        changed = hosted_review(31, H2, READY, "approved")
        scope = Mock(return_value={"paths": ["private-fixture-name.py"]})

        def capture(comments, *, hour=0, previous=None, head=H1):
            at = NOW + timedelta(hours=hour)
            value = record(at=at, comments=comments, review_bot=reviewer, head=head, compare_review_scope=scope)
            return self.observe(value, previous=previous, now=at)

        def production(entry):
            rows = entry["record"]["collection_evidence"]["review_exchange"]["rows"]
            return C.REVIEW_EVIDENCE.production_rows(rows)

        prior = capture([initial])
        self.assertTrue(production(prior)[0]["scope_verified"])
        gap = dict(initial, _commentEditStatusKnown=False)
        unreadable = dict(gap, body="<h3>Code Review Summary</h3>\nMissing fixture metadata")
        for first_gap, second_gap in ((gap, unreadable), (unreadable, gap)):
            with self.subTest(first_readable=first_gap is gap):
                partial = capture([first_gap], hour=1, previous=prior)
                partial = capture([second_gap], hour=2, previous=partial)
                for claim in (initial, changed):
                    result = capture([claim], hour=3, previous=partial, head=H1 if claim is initial else H2)
                    rows = production(result)
                    if claim is initial:
                        self.assertEqual(len(rows), 1)
                        self.assertTrue(rows[0]["scope_verified"])
                    else:
                        self.assertEqual(len(rows), 2)
                        self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in rows))

    def test_invalid_provenance_cannot_replace_a_verified_same_lane_claim(self):
        reviewer = "spell-decomposer[bot]"
        benchmark = hosted_review(31, H1, READY, "approved", benchmark=True)
        invalid = dict(benchmark, body=benchmark["body"].replace(f'"head_sha": "{H1}"', f'"head_sha": "{H2}"', 1))
        prior = self.observe(record(comments=[benchmark], review_bot=reviewer))
        at = NOW + timedelta(hours=1)
        result = self.observe(record(at=at, comments=[invalid], review_bot=reviewer), previous=prior, now=at)
        rows = C.REVIEW_EVIDENCE.production_rows(result["record"]["collection_evidence"]["review_exchange"]["rows"])
        self.assertEqual({row["source"] for row in rows}, {"comment", "invalid"})
        self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in rows))

    def test_production_filter_ignores_undated_advisory_unless_the_identity_conflicts(self):
        analysis = {"source": "comment", "actor": "custom", "id": 31, "submitted": READY,
                    "scope_verified": True, "state": "approved"}
        advisory = dict(analysis, id=32, advisory=True, submitted=None)
        benchmark = dict(analysis, id=33, benchmark=True, submitted=None)
        keep = C.REVIEW_EVIDENCE.production_rows
        self.assertEqual(keep([analysis, advisory, benchmark]), [analysis])
        rows = keep([analysis, dict(advisory, id=31)])
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in rows))

    def test_fresh_reread_recovers_unavailable_edit_status_but_not_an_observed_edit(self):
        review = hosted_review(31, H1, READY, "approved")
        scope = Mock(return_value={"paths": ["private-fixture-name.py"]})
        for edit_at in (None, "2027-01-02T01:15:00Z"):
            with self.subTest(edit_at=edit_at):
                unreadable = dict(review, _commentEditStatusKnown=edit_at is not None,
                                  _commentLastEditedAt=edit_at, updated_at=edit_at or READY)
                earlier = self.observe(record(comments=[unreadable], review_bot="spell-decomposer[bot]",
                                             compare_review_scope=scope))
                later = NOW + timedelta(hours=1)
                restored = self.observe(record(at=later, comments=[review], review_bot="spell-decomposer[bot]",
                                               compare_review_scope=scope), previous=earlier, now=later)
                projection = restored["record"]["collection_evidence"]["review_exchange"]
                rows = C.REVIEW_EVIDENCE.production_rows(projection["rows"])
                self.assertEqual(projection["revision_observed_at"], C.fmt_ts(later))
                self.assertEqual(any(row["scope_verified"] for row in rows), edit_at is None)
                self.assertEqual(any(row["source"] == "invalid" for row in rows), edit_at is not None)

    def test_edit_status_recovery_does_not_depend_on_file_scope_lookup(self):
        reviewer = "spell-decomposer[bot]"
        review = hosted_review(31, H1, READY, "approved")
        missing_status = dict(review, _commentEditStatusKnown=False)
        compare = Mock(return_value={"paths": ["private-fixture-name.py"]})
        first = self.observe(record(comments=[missing_status], review_bot=reviewer, compare_review_scope=compare))

        without_attestation = dict(review, body=review["body"].replace(
            '["private-fixture-name.py"]', "null",
        ).replace('"reviewer_inspection_attestation_v1"', "null"))
        for reread, later_scope in ((review, True), (without_attestation, False)):
            with self.subTest(attested=later_scope):
                at = NOW + timedelta(hours=1)
                middle = self.observe(record(at=at, comments=[reread], review_bot=reviewer,
                                             compare_review_scope=Mock(return_value=None)), previous=first, now=at)
                rows = middle["record"]["collection_evidence"]["review_exchange"]["rows"]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["source"], "comment")
                self.assertFalse(rows[0]["scope_verified"])
                self.assertFalse(rows[0].get("retained_conflict"))
                later = at + timedelta(hours=1)
                complete = self.observe(record(at=later, comments=[reread], review_bot=reviewer,
                                                compare_review_scope=compare), previous=middle, now=later)
                rows = complete["record"]["collection_evidence"]["review_exchange"]["rows"]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["scope_verified"], later_scope)
                self.assertFalse(rows[0].get("retained_conflict"))

    def test_historical_scope_survives_repeated_edits_without_granting_current_scope(self):
        approval = hosted_review(31, H1, READY, "approved")
        scope = Mock(return_value={"paths": ["private-fixture-name.py"]})

        def capture(comment, at, previous=None, recovery_history=None):
            sample = record(at=at, comments=[comment], review_bot="spell-decomposer[bot]", compare_review_scope=scope)
            return self.observe(sample, now=at, previous=previous, recovery_history=recovery_history)

        def projected(entry):
            return entry["record"]["collection_evidence"]["review_exchange"]

        def scoped_at(entry, at, *, inclusive=False):
            rows = C.REVIEW_EVIDENCE.rows_at(projected(entry), at, inclusive=inclusive)
            return any(row.get("scope_verified") is True for row in C.REVIEW_EVIDENCE.production_rows(rows))

        prior = capture(approval, NOW)
        self.assertTrue(scoped_at(prior, NOW))  # Earlier projections do not need a history field.
        first_edit = dict(approval, _commentLastEditedAt=C.fmt_ts(NOW), updated_at=C.fmt_ts(NOW))
        edited = capture(first_edit, NOW + timedelta(hours=1), prior)
        later = NOW + timedelta(hours=2)
        second_edit = dict(approval, _commentLastEditedAt=C.fmt_ts(later), updated_at=C.fmt_ts(later))
        revised = capture(second_edit, later, edited)
        status_unavailable = dict(approval, _commentEditStatusKnown=False)
        gap = capture(status_unavailable, later + timedelta(hours=1), revised)

        for result in (edited, revised, gap):
            current, = C.REVIEW_EVIDENCE.production_rows(projected(result)["rows"])
            self.assertEqual(current["source"], "invalid")
            self.assertFalse(current.get("retained_conflict"))
            self.assertFalse(current["scope_verified"])
            self.assertEqual(C.parse_ts(current["edited_at"]), NOW)
            self.assertTrue(scoped_at(result, NOW))
            self.assertFalse(scoped_at(result, NOW, inclusive=True))

        for anchor, history in ((prior, edited), (edited, prior)):
            with self.subTest(anchor=anchor["last_attempt_at"]):
                repaired = capture(second_edit, later, anchor, recovery_history=[history["record"]])
                self.assertFalse(scoped_at(repaired, NOW))

    def test_invalid_reread_cannot_reclassify_an_existing_production_report(self):
        reviewer = "spell-decomposer[bot]"
        original = hosted_review(31, H1, READY, "approved")
        started = self.observe(record(comments=[original], review_bot=reviewer))
        for lane in ("advisory", "benchmark"):
            with self.subTest(lane=lane):
                replacement = hosted_review(31, H1, READY, "approved", benchmark=lane == "benchmark")
                body = replacement["body"].replace(f'"head_sha": "{H1}"', f'"head_sha": "{H2}"', 1)
                if lane == "advisory":
                    body = body.replace("<!-- pr-review-meta ", "<!-- pr-review-advisory ")
                at = NOW + timedelta(hours=1)
                updated = self.observe(record(at=at, comments=[dict(replacement, body=body)], review_bot=reviewer),
                                       previous=started, now=at)
                rows = updated["record"]["collection_evidence"]["review_exchange"]["rows"]
                production = C.REVIEW_EVIDENCE.production_rows(rows)
                self.assertEqual({row["source"] for row in production}, {"comment", "invalid"})
                self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in production))

    def test_exact_verified_scope_survives_only_a_missing_comparison(self):
        reviewer = "spell-decomposer[bot]"
        original = hosted_review(31, H1, READY, "approved")
        complete = Mock(return_value={"paths": ["private-fixture-name.py"]})
        started = self.observe(record(comments=[original], review_bot=reviewer, compare_review_scope=complete))
        edited_claim = dict(original, body=original["body"].replace('"private-fixture-name.py"', '"other.py"'))
        for claim, comparison, verified in (
            (original, None, True),
            (original, {"paths": ["private-fixture-name.py", "omitted.py"]}, False),
            (edited_claim, None, False),
        ):
            with self.subTest(verified=verified, comparison_available=comparison is not None, same_claim=claim is original):
                at = NOW + timedelta(hours=1)
                reread = self.observe(record(at=at, comments=[claim], review_bot=reviewer,
                                             compare_review_scope=Mock(return_value=comparison)),
                                      previous=started, now=at)
                rows = reread["record"]["collection_evidence"]["review_exchange"]["rows"]
                production = C.REVIEW_EVIDENCE.production_rows(rows)
                self.assertEqual(any(row["scope_verified"] for row in production), verified)
                self.assertEqual(any(row.get("retained_conflict") is True for row in production), claim is not original)

    def test_conflicting_attempted_providers_are_detected_without_storing_their_names(self):
        reviewer = "spell-decomposer[bot]"
        approval = hosted_review(31, H1, READY, "approved")
        prefix, _, remainder = approval["body"].partition("<!-- pr-review-provenance:v1 ")
        payload, _, metadata = remainder.partition(" -->\n")
        route = json.loads(payload)

        def claim(provider):
            failed = dict(route["attempts"][0], provider=provider, outcome="failed", failure_category="quota")
            provenance = dict(route, attempts=[failed, *route["attempts"]])
            return dict(approval, body=f"{prefix}<!-- pr-review-provenance:v1 {json.dumps(provenance)} -->\n{metadata}")

        compare = Mock(return_value={"paths": ["private-fixture-name.py"]})

        def capture(comments, *, at=NOW, previous=None, lookup=compare):
            return self.observe(record(at=at, comments=comments, review_bot=reviewer, compare_review_scope=lookup),
                                previous=previous, now=at)

        for path_prefix in ("", "/home/", "route/home/"):
            with self.subTest(provider_prefix=path_prefix):
                first = claim(path_prefix + "provider-fixture-one")
                changed = claim(path_prefix + "provider-fixture-two")
                earlier = capture([first])
                later = capture([changed], at=NOW + timedelta(hours=1), previous=earlier, lookup=Mock(return_value=None))
                for entry in (capture([first, changed]), later):
                    rows = entry["record"]["collection_evidence"]["review_exchange"]["rows"]
                    production = C.REVIEW_EVIDENCE.production_rows(rows)
                    self.assertEqual(len(production), 2)
                    self.assertTrue(all(row.get("retained_conflict") is True and not row["scope_verified"]
                                        for row in production))
                    self.assertNotIn("provider-fixture", json.dumps(rows))

        legacy = earlier["record"]["collection_evidence"]["review_exchange"]["rows"][0]
        legacy.pop("route_identity_digest")
        earlier["record"]["record_digest"] = C.BASE.record_digest(earlier["record"])
        refreshed = capture([first], at=NOW + timedelta(hours=1), previous=earlier)
        rows = refreshed["record"]["collection_evidence"]["review_exchange"]["rows"]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["scope_verified"])
        self.assertFalse(rows[0].get("retained_conflict"))

    def test_complete_scope_witness_survives_an_unrelated_source_gap(self):
        reviewer = "spell-decomposer[bot]"
        claim = hosted_review(31, H1, READY, "approved")
        wrapper = {"id": 32, "user": {"type": "Bot", "login": "fixture-wrapper[bot]"},
                   "state": "COMMENTED", "commit_id": H1, "submitted_at": READY,
                   "body": f"Spell Decomposer attached 1 inline blocker annotation(s) for HEAD `{H1}`."}
        complete = {"paths": ["private-fixture-name.py"]}

        def capture(at, result, reviews=(), previous=None, comment_present=True):
            return self.observe(record(at=at, comments=[claim] if comment_present else [], reviews=reviews, review_bot=reviewer,
                                       compare_review_scope=Mock(return_value=result)), previous=previous, now=at)

        def projection(entry):
            return entry["record"]["collection_evidence"]["review_exchange"]

        started = capture(NOW, complete)
        interrupted = capture(NOW + timedelta(hours=1), None, [wrapper], started)
        self.assertFalse(projection(interrupted)["source_complete"])
        self.assertFalse(projection(interrupted)["rows"][0]["scope_verified"])
        recovered = capture(NOW + timedelta(hours=2), None, previous=interrupted)
        self.assertTrue(projection(recovered)["source_complete"])
        self.assertTrue(projection(recovered)["rows"][0]["scope_verified"])

        # A scope check during an incomplete read cannot start a retention chain on its own.
        incomplete = capture(NOW, complete, [wrapper])
        no_prior_witness = capture(NOW + timedelta(hours=1), None, previous=incomplete)
        self.assertFalse(projection(no_prior_witness)["rows"][0]["scope_verified"])

        negative = capture(NOW + timedelta(hours=3), {"paths": ["private-fixture-name.py", "other.py"]},
                           previous=recovered)
        no_credit = capture(NOW + timedelta(hours=4), None, previous=negative)
        self.assertFalse(projection(no_credit)["rows"][0]["scope_verified"])

        for reviews, expected in (([wrapper], True), ([], False)):
            with self.subTest(incomplete_source=expected):
                missing = capture(NOW + timedelta(hours=1), None, reviews, started, comment_present=False)
                recovered = capture(NOW + timedelta(hours=2), None, previous=missing)
                self.assertEqual(projection(recovered)["rows"][0]["scope_verified"], expected)

    def test_ledger_repair_cannot_revive_scope_from_an_older_capture(self):
        reviewer = "spell-decomposer[bot]"
        claim = hosted_review(31, H1, READY, "approved")
        complete = {"paths": ["private-fixture-name.py"]}
        changed = {"paths": ["private-fixture-name.py", "other.py"]}

        def capture(hour, comparison, previous=None, recovery_history=None):
            at = NOW + timedelta(hours=hour)
            return self.observe(record(at=at, comments=[claim], review_bot=reviewer,
                                       compare_review_scope=Mock(return_value=comparison)),
                                previous=previous, now=at, recovery_history=recovery_history)

        verified = capture(0, complete)
        disproved = capture(1, changed, verified)
        for anchor, history in ((verified, disproved), (disproved, verified)):
            for comparison in (None, complete):
                with self.subTest(anchor=anchor["last_attempt_at"], has_comparison=comparison is not None):
                    repaired = capture(2, comparison, anchor, [history["record"]])
                    rows = repaired["record"]["collection_evidence"]["review_exchange"]["rows"]
                    self.assertEqual(len(rows), 1)
                    self.assertIs(rows[0]["scope_verified"], comparison is not None)

    def test_ledger_repair_keeps_claim_identity_through_a_missing_marker(self):
        reviewer = "spell-decomposer[bot]"
        merged = C.parse_ts(READY) + timedelta(minutes=30)
        merged_at = C.fmt_ts(merged)
        week = merged + timedelta(days=7)
        original = hosted_review(31, H1, READY, "approved")
        missing_marker = dict(original, body="<h3>Code Review Summary</h3>", _commentEditStatusKnown=False)
        changed = dict(original, body=original["body"].replace('"provider": "azure"', '"provider": "fixture-provider"'))
        paths = Mock(return_value={"paths": ["private-fixture-name.py"]})

        def capture(comment, at):
            return record(at=at, state="closed", closed_at=merged_at, merged_at=merged_at,
                          comments=[comment], review_bot=reviewer, compare_review_scope=paths)

        def rows(entry):
            projection = entry["record"]["collection_evidence"]["review_exchange"]
            return C.REVIEW_EVIDENCE.production_rows(projection["rows"])

        entry = self.observe(capture(original, week), now=week)
        saved = deepcopy(entry["captures"]["7"])
        verified = rows(entry)[0]["claim_digest"]
        entry["record"]["pr"]["additions"] = 999  # Only the milestone remains digest-verified.
        state = C.new_state(self.window, [REPO])
        state["repositories"][REPO]["pulls"]["1"] = entry

        def refresh(ledger, comment, at):
            C.collect(ledger, self.protocol, self.inventory, set(), at, lambda *_: capture(comment, at),
                      Mock(side_effect=AssertionError("explicit repair must not enumerate")),
                      lambda _: None, repair={REPO: {"1"}})
            return ledger["repositories"][REPO]["pulls"]["1"]

        repaired = refresh(state, missing_marker, week + timedelta(hours=1))
        self.assertEqual(repaired["captures"]["7"], saved)
        gap, = rows(repaired)
        self.assertFalse(gap["scope_verified"])
        self.assertNotIn("scope_history", gap)
        self.assertEqual(gap.get("verified_claim_digest"), verified)

        matching = refresh(deepcopy(state), original, week + timedelta(hours=2))
        unchanged, = rows(matching)
        self.assertTrue(unchanged["scope_verified"])
        disputed = refresh(state, changed, week + timedelta(hours=2))
        self.assertEqual(len(rows(disputed)), 2)
        self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in rows(disputed)))

    def test_repair_quarantines_disagreement_between_saved_gap_identities_in_either_order(self):
        reviewer = "spell-decomposer[bot]"
        first = hosted_review(31, H1, READY, "approved")
        second = hosted_review(31, H1, READY, "approved", base=H2)
        missing_marker = dict(first, body="<h3>Code Review Summary</h3>", _commentEditStatusKnown=False)
        paths = Mock(return_value={"paths": ["private-fixture-name.py"]})

        def capture(comment, hours, previous=None, recovery_history=None):
            at = NOW + timedelta(hours=hours)
            value = record(at=at, comments=[comment], review_bot=reviewer, compare_review_scope=paths)
            return self.observe(value, now=at, previous=previous, recovery_history=recovery_history)

        earlier = capture(missing_marker, 1, capture(first, 0))
        other = capture(missing_marker, 2, capture(second, 1))
        for anchor, history in ((earlier, other), (other, earlier)):
            with self.subTest(anchor=anchor["last_attempt_at"]):
                repair = capture(missing_marker, 3, anchor, [history["record"]])
                result = capture(first, 4, repair)
                projection = result["record"]["collection_evidence"]["review_exchange"]
                rows = C.REVIEW_EVIDENCE.production_rows(projection["rows"])
                self.assertGreaterEqual(len(rows), 2)
                self.assertTrue(all(row.get("retained_conflict") and not row["scope_verified"] for row in rows))

    def test_native_review_and_workflow_failure_ids_are_distinct(self):
        native_failure = {"id": 50, "user": {"type": "Bot", "login": "copilot-pull-request-reviewer[bot]"},
                          "state": "COMMENTED", "commit_id": H1, "submitted_at": READY,
                          "body": "Copilot was unable to review this pull request"}
        payload = {"head": H1, "base": "main", "baseSha": BASE, "outcome": "failed", "failureCategory": "quota"}
        workflow_failure = dict(hosted_review(50, H1, READY, "approved"),
                                body=f"<!-- pr-review-attempt {json.dumps(payload)} -->")
        sample = self.observe(record(reviews=[native_failure], comments=[workflow_failure],
                                     review_bot="spell-decomposer[bot]"))
        projection = sample["record"]["collection_evidence"]["review_exchange"]
        rows = C.REVIEW_EVIDENCE.production_rows(projection["rows"])
        self.assertEqual({C.REVIEW_EVIDENCE.platform_source(row) for row in rows}, {"comment", "review"})
        self.assertEqual({row["failure_category"] for row in rows}, {"quota", "unable_to_review"})
        self.assertTrue(all(not row.get("retained_conflict") for row in rows))

    def test_benchmark_workflow_failures_only_enter_production_as_conflicting_evidence(self):
        reviewer = "spell-decomposer[bot]"
        payload = {"head": H1, "base": "main", "baseSha": BASE, "outcome": "failed", "failureCategory": "quota"}
        comment = hosted_review(50, H1, READY, "approved")
        production = dict(comment, body=f"<!-- pr-review-attempt {json.dumps(payload)} -->")
        benchmark = dict(comment, body=f"<!-- pr-review-attempt {json.dumps(dict(payload, trigger='benchmark'))} -->")

        def capture(comments, *, at=NOW, previous=None):
            return self.observe(record(at=at, comments=comments, review_bot=reviewer), previous=previous, now=at)

        def rows(entry):
            return entry["record"]["collection_evidence"]["review_exchange"]["rows"]

        filter_production = C.REVIEW_EVIDENCE.production_rows
        for old, new in ((production, benchmark), (benchmark, production)):
            with self.subTest(benchmark_first=old is benchmark):
                duplicates = capture([old, new])
                prior = capture([old])
                reread = capture([new], at=NOW + timedelta(hours=1), previous=prior)
                for observed in (duplicates, reread):
                    projected = rows(observed)
                    self.assertEqual({row.get("benchmark") is True for row in projected}, {True, False})
                    disputed = filter_production(projected)
                    self.assertEqual(len(disputed), 2)
                    self.assertTrue(all(row["retained_conflict"] and not row["scope_verified"] for row in disputed))

        known_benchmark = rows(capture([benchmark]))
        self.assertEqual(len(known_benchmark), 1)
        self.assertTrue(known_benchmark[0]["benchmark"])
        self.assertEqual(filter_production(known_benchmark), [])
        known_production = filter_production(rows(capture([production])))
        self.assertEqual(len(known_production), 1)
        self.assertFalse(known_production[0].get("retained_conflict"))

    def test_malformed_workflow_attempt_cannot_hide_a_conflicting_failure(self):
        payload = {"head": H1, "base": "main", "baseSha": BASE, "outcome": "failed", "failureCategory": "quota"}
        comment = hosted_review(50, H1, READY, "approved")
        valid = dict(comment, body=f"<!-- pr-review-attempt {json.dumps(payload)} -->")
        production_rows = C.BASE._review_evidence_module("observation-review-evidence")["production_rows"]

        def capture(comments):
            sample = record(comments=comments, review_bot="spell-decomposer[bot]")
            return production_rows(sample["collection_evidence"]["review_exchange"]["rows"])

        for label, marker in (("head", json.dumps(dict(payload, head="invalid-fixture-head"))),
                              ("base", json.dumps(dict(payload, baseSha=None))),
                              ("outcome", json.dumps(dict(payload, outcome=None))),
                              ("run", json.dumps(dict(payload, runId="invalid-fixture-run"))),
                              ("payload", '{"head":'), ("shape", json.dumps([payload]))):
            with self.subTest(field=label):
                malformed = dict(comment, body=f"<!-- pr-review-attempt {marker} -->")
                for copies in ([valid, malformed], [malformed, valid]):
                    rows = capture(copies)
                    self.assertEqual({row["source"] for row in rows}, {"failure", "invalid"})
                    self.assertTrue(all(row.get("retained_conflict") is True for row in rows))
                invalid, = capture([malformed])
                self.assertEqual(invalid["source"], "invalid")
                self.assertFalse(invalid["scope_verified"])
                self.assertNotIn("invalid-fixture-head", json.dumps(invalid))

        malformed = dict(payload, head=None, trigger="benchmark")
        malformed_benchmark = dict(comment, body=f"<!-- pr-review-attempt {json.dumps(malformed)} -->")
        self.assertEqual(capture([malformed_benchmark]), [])
        multiline_payload = json.dumps(dict(payload, trigger="benchmark"), indent=2)
        multiline = dict(comment, body=f"<!-- pr-review-attempt {multiline_payload} -->")
        self.assertEqual(capture([multiline]), [])
        conflicts = capture([valid, multiline])
        self.assertEqual(len(conflicts), 2)
        self.assertTrue(all(row.get("retained_conflict") for row in conflicts))
        multiline_production = dict(comment, body=f"<!-- pr-review-attempt {json.dumps(payload, indent=2)} -->")
        production_unknown, = capture([multiline_production])
        self.assertEqual(production_unknown["source"], "invalid")
        broken_json = dict(comment, body='<!-- pr-review-attempt {\n"trigger": "benchmark",\n} -->')
        unknown, = capture([broken_json])
        self.assertIsNone(unknown.get("benchmark"))
        self.assertEqual(unknown["source"], "invalid")
        untrusted = dict(malformed_benchmark, user={"login": "untrusted-fixture[bot]"})
        failure, = capture([valid, untrusted])
        self.assertEqual(failure["failure_category"], "quota")
        self.assertFalse(failure.get("retained_conflict"))

        for marker in ('inline <!-- pr-review-attempt [] -->',
                       '<!-- pr-review-attempt {\n"outcome": "failed"\n} -->',
                       '<!-- pr-review-attempt ["<!-- fixture text"] -->'):
            with self.subTest(footer=marker):
                copies = capture([valid, dict(comment, body=marker)])
                self.assertEqual({row["source"] for row in copies}, {"failure", "invalid"})
                self.assertTrue(all(row.get("retained_conflict") is True for row in copies))

        for marker in ('<!-- pr-review-attempt [] -->\n<!-- other fixture footer -->',
                       '<!-- other footer quoting <!-- pr-review-attempt [] -->'):
            failure, = capture([valid, dict(comment, body=marker)])
            self.assertEqual(failure["source"], "failure")
            self.assertFalse(failure.get("retained_conflict"))

    def test_workflow_attempt_identity_disagreement_is_unresolved(self):
        payload = {"head": H1, "base": "main", "baseSha": BASE, "outcome": "failed", "failureCategory": "quota",
                   "commentId": 100001, "dispatchId": 100002, "runId": 100003}
        comment = hosted_review(50, H1, READY, "approved")
        production_rows = C.BASE._review_evidence_module("observation-review-evidence")["production_rows"]

        def claim(fields):
            return dict(comment, body=f"<!-- pr-review-attempt {json.dumps(fields)} -->")

        def capture(comments):
            sample = record(comments=comments, review_bot="spell-decomposer[bot]")
            return production_rows(sample["collection_evidence"]["review_exchange"]["rows"])

        original = claim(payload)
        for key in ("commentId", "dispatchId", "runId"):
            with self.subTest(identity=key):
                changed = claim(dict(payload, **{key: 100004}))
                for copies in ([original, changed], [changed, original]):
                    rows = capture(copies)
                    self.assertEqual(len(rows), 2)
                    self.assertTrue(all(row.get("retained_conflict") is True for row in rows))
                    self.assertTrue(all(key not in row for row in rows))

        rows = capture([original, claim(dict(reversed(list(payload.items()))))])
        self.assertEqual(len(rows), 2)
        self.assertFalse(any(row.get("retained_conflict") for row in rows))

    def test_first_ready_of_old_draft_survives_repeated_draft_transitions(self):
        snapshot = record(created="2026-12-17T10:00:00Z", draft=True, events=[
            event("ready_for_review"), event("convert_to_draft", "2027-01-02T01:30:00Z", 6)
        ])
        entry = self.observe(snapshot)
        self.assertEqual((entry["start_at"], entry["eligibility"]), (READY, "eligible"))
        normalized = C.OBS._normalize_record(entry["record"], self.protocol, 0)
        self.assertEqual(normalized["eligible_start_at"], READY)

    def test_draft_detection_and_half_open_boundary(self):
        self.assertEqual(self.observe(record(draft=True))["eligibility"], "draft_never_ready")
        self.assertIsNone(self.observe(record(created=self.window["end"])))
        self.assertIsNone(self.observe(record(created="2026-12-31T23:59:59Z")))
        entry = self.observe(record(draft=True, events=[event("convert_to_draft")]))
        normalized = C.OBS._normalize_record(entry["record"], self.protocol, 0)
        self.assertEqual(normalized["eligible_start_at"], START)
        self.assertFalse(normalized["draft_never_ready"])
        self.assertEqual(self.observe(record(timeline=False))["eligibility"], "unknown_start")

    def test_clear_cap_and_closed_reopened_outcomes_are_distinct(self):
        central = {"status": "configured", "login": "spell-decomposer[bot]"}
        capped = self.observe(record(comments=[CAP], central_reviewer=central))
        self.assertEqual(capped["observations"][-1]["detail"], "capped")
        closed_time = NOW + timedelta(days=1)
        abandoned = self.observe(record(
            at=closed_time, state="closed", events=[event("closed", C.fmt_ts(closed_time), state_reason="not_planned")]
        ), previous=capped, now=closed_time)
        reopened = self.observe(record(at=closed_time + timedelta(days=1), head=H2),
                                previous=abandoned, now=closed_time + timedelta(days=1))
        self.assertEqual([row["detail"] for row in reopened["observations"]], ["capped", "abandoned", "open"])
        self.assertEqual(len(reopened["record"]["collection_evidence"]["checkpoints"]), 1)
        self.assertEqual(self.observe(record(state="closed"))["observations"][-1]["detail"], "closed_unmerged")
        spoof = dict(CAP, user={"login": "untrusted-user"})
        self.assertEqual(
            self.observe(record(comments=[spoof], central_reviewer=central))["observations"][-1]["detail"],
            "open",
        )
        moved_base = self.observe(
            record(base={"ref": "main", "sha": H2}, central_reviewer=central),
            previous=capped,
        )
        self.assertEqual(moved_base["observations"][-1]["detail"], "open")
        self.assertEqual(len(moved_base["record"]["collection_evidence"]["checkpoints"]), 1)

    def test_only_validated_strictly_later_technical_approval_clears_cap(self):
        central = {"status": "configured", "login": "spell-decomposer[bot]"}
        base_entry = {
            "source": "comment",
            "id": 91,
            "actor": "custom",
            "head": H1,
            "base_ref": "main",
            "base_sha": BASE,
            "state": "approved",
            "current": True,
            "advisory": False,
            "benchmark": False,
        }

        def detail(entry):
            snapshot = record(comments=[CAP], central_reviewer=central)
            snapshot["review_evidence"]["entries"] = [entry]
            snapshot["source_watermark"] = list(C.BASE._raw_source_watermark(snapshot))
            snapshot["record_digest"] = C.BASE.record_digest(snapshot)
            return self.observe(snapshot)["observations"][-1]["detail"]

        for label, fields in (
            ("unflagged", {}),
            ("ineligible", {"technical_approval_eligible": False}),
        ):
            with self.subTest(label=label):
                self.assertEqual(
                    detail(dict(base_entry, submitted=C.fmt_ts(NOW), **fields)),
                    "capped",
                )

        self.assertEqual(
            detail(dict(
                base_entry,
                submitted=READY,
                technical_approval_eligible=True,
            )),
            "capped",
        )
        self.assertEqual(
            detail(dict(
                base_entry,
                submitted=C.fmt_ts(NOW),
                technical_approval_eligible=True,
            )),
            "open",
        )

    def test_checkpoint_requires_valid_nonbenchmark_revision_provenance(self):
        central = {"status": "configured", "login": "spell-decomposer[bot]"}

        def update_marker(comment_id, marker, changes):
            prefix = f"<!-- {marker} "
            start = CAP["body"].index(prefix)
            payload_start = start + len(prefix)
            payload_end = CAP["body"].index(" -->", payload_start)
            value = json.loads(CAP["body"][payload_start:payload_end])
            value.update(changes)
            return dict(
                CAP,
                id=comment_id,
                node_id=f"IC_kw_{comment_id}",
                body=CAP["body"][:payload_start]
                + json.dumps(value)
                + CAP["body"][payload_end:],
            )

        reports = [
            CAP,
            update_marker(82, "pr-review-meta", {"benchmark": True}),
            update_marker(83, "pr-review-provenance:v1", {"trigger": "benchmark"}),
            update_marker(84, "pr-review-provenance:v1", {"base_sha": H2}),
            update_marker(85, "pr-review-meta", {"kind": "trust-boundary"}),
        ]
        collected = record(comments=reports, central_reviewer=central)

        self.assertEqual(
            [row["id"] for row in collected["collection_evidence"]["checkpoints"]],
            [CAP["id"]],
        )

    def test_revision_refs_survive_restarts_without_remaining_current(self):
        review = {"id": 77, "user": {"type": "Bot", "login": "fixture-reviewer[bot]"},
                  "state": "APPROVED", "commit_id": H1, "submitted_at": READY}
        initial = self.observe(record(reviews=[review]))
        restart = json.loads(json.dumps(initial))
        revised = self.observe(record(head=H2), previous=restart)
        history, final = revised["record"]["revisions"]
        self.assertEqual(history["head_sha"], H1)
        self.assertEqual(history["review_refs"][0]["id"], 77)
        self.assertFalse(history["review_refs"][0]["current"])
        self.assertEqual(final["head_sha"], H2)
        self.assertTrue(final["is_final"])
        self.assertFalse(revised["record"]["review_evidence"]["at_merge_summary"]["approved_on_final"])
        self.assertEqual(self.observe(record(head=H2), previous=revised), revised)

    def test_follow_up_checkpoints_preserve_evidence_without_certifying_regressions(self):
        merged = record(state="closed", closed_at=READY, merged_at=READY, updated_at=READY)
        entry = self.observe(merged)
        self.assertIsNone(entry["follow_up"]["7"]["captured_at"])
        for days in (7, 30, 90):
            evaluated = C.parse_ts(READY) + timedelta(days=days)
            pending = self.inspect_bucket({"pulls": {"1": entry}}).pending["1"]
            self.assertTrue(C.due_for_refresh(entry, self.window, evaluated, lifecycle_pending=True, pending_deadlines=pending))
            refreshed = record(at=evaluated, state="closed", closed_at=READY, merged_at=READY, updated_at=READY)
            entry = self.observe(refreshed, previous=json.loads(json.dumps(entry)), now=evaluated)
            self.assertEqual(entry["follow_up"][str(days)]["captured_at"], C.fmt_ts(evaluated))
            self.assertEqual(entry["record"]["follow_up"]["observation_windows"][f"d{days}"]["status"],
                             "not_evaluated")
        self.assertEqual(len(entry["captures"]), 3)
        week, month, quarter = (entry["captures"][key] for key in ("7", "30", "90"))
        self.assertNotIn("review_exchange_at_cutoff", week["collection_evidence"])
        frozen = month["collection_evidence"].get("review_exchange_at_cutoff")
        self.assertIsNotNone(frozen)
        self.assertIs(frozen["projection"]["source_complete"], True)
        self.assertEqual(frozen["projection"]["rows"], [])
        self.assertEqual(quarter["collection_evidence"]["review_exchange_at_cutoff"], frozen)
        self.assertNotEqual(week["record_digest"], month["record_digest"])
        self.assertEqual(month["record_digest"], quarter["record_digest"])
        for days in (7, 30, 90):
            key = str(days)
            self.assertTrue(C.valid_capture(entry, key))
            self.assertEqual(entry["captures"][key]["collected_at"], entry["follow_up"][key]["due_at"])
        retry_at = C.parse_ts(READY) + timedelta(days=91)
        saved_30 = entry["captures"]["30"]
        saved_90 = entry["captures"]["90"]
        del entry["captures"]["7"]
        self.assertFalse(C.valid_capture(entry, "7"))
        refreshed = record(at=retry_at, state="closed", closed_at=READY, merged_at=READY, updated_at=READY)
        recovered = self.observe(refreshed, previous=json.loads(json.dumps(entry)), now=retry_at)
        self.assertEqual(recovered["captures"]["7"]["collected_at"], C.fmt_ts(retry_at))
        self.assertEqual(recovered["captures"]["30"], saved_30)
        self.assertEqual(recovered["captures"]["90"], saved_90)

    def test_due_capture_waits_for_required_policy_but_accepts_expected_admin_unknowns(self):
        state = C.new_state(self.window, [REPO])
        due = C.parse_ts(READY) + timedelta(days=7)
        snapshot = record(at=due, state="closed", closed_at=READY, merged_at=READY)
        run = lambda inv: C.collect(state, self.protocol, inv, set(), due, lambda *_: snapshot,
                                    lambda *_: {"1": {}}, lambda _: None)
        run(dict(self.inventory, repositories=[]))
        bucket = state["repositories"][REPO]
        self.assertIsNone(bucket["scanned_through"])
        self.assertIsNone(bucket["pulls"]["1"]["follow_up"]["7"]["captured_at"])
        for field, reason in (
            ("branch_rules.effective_rules", "api_error"),
            ("workflows.listed.yml", "not_found"),
            ("workflows.listed.yml", "file_too_large"),
            ("branch_rules.effective_rules", "not_found"),
            ("branch_rules.rulesets", "not_found"),
            ("branch_rules.rulesets.1", "not_found"),
            ("branch_rules.classic_protection", "not_found"),
        ):
            with self.subTest(field=field, reason=reason):
                self.inventory["repositories"][0]["unknowns"] = [{"field": field, "reason": reason}]
                run(self.inventory)
                self.assertTrue(bucket["failed"])
                self.assertIsNone(bucket["scanned_through"])
                self.assertIsNone(bucket.get("last_success_at"))
                self.assertFalse(C.valid_capture(bucket["pulls"]["1"], "7"))
        unknowns = [{"field": "workflows.actions_permissions", "reason": "forbidden"},
                    {"field": "branch_rules.classic_protection", "reason": "forbidden"}]
        self.inventory["repositories"][0]["unknowns"] = unknowns
        run(self.inventory)
        self.assertEqual(bucket["scanned_through"], C.fmt_ts(due))
        self.assertTrue(C.valid_capture(bucket["pulls"]["1"], "7"))
        self.assertEqual(bucket["policy"][-1]["inventory_unknowns"], unknowns)

    def test_shared_inventory_and_reviewer_adapter_failures_hold_follow_up_until_recovery(self):
        state = C.new_state(self.window, [REPO])
        due = C.parse_ts(READY) + timedelta(days=7)
        client = Mock()
        client.get_repo.return_value = C.INV.ApiResult(ok=True, data={"default_branch": "main"})
        client.get_branch_head_sha.return_value = C.INV.ApiResult(ok=False, reason="api_error")
        client.list_actions_variables.return_value = C.INV.ApiResult(ok=True, data=[])
        client.list_actions_secret_names.return_value = C.INV.ApiResult(ok=False, reason="forbidden")
        client.list_directory.return_value = C.INV.ApiResult(ok=True, data=[{"type": "file", "name": "fixture.yml"}])
        client.get_file_text.return_value = C.INV.ApiResult(ok=False, reason="requires_github_app_auth")
        inventory = self.inventory

        def run(central):
            snapshot = record(at=due, state="closed", closed_at=READY, merged_at=READY, central_reviewer=central)
            C.collect(state, self.protocol, inventory, set(), due, lambda *_: snapshot,
                      lambda *_: {"1": {}}, lambda _: None)
            return state["repositories"][REPO]

        inventory["central_review"], _ = C.INV.collect_central_review_config(client, "mv2sa")
        bucket = run({"status": "inactive"})
        self.assertIsNone(bucket["scanned_through"])
        self.assertFalse(C.valid_capture(bucket["pulls"]["1"], "7"))
        client.get_branch_head_sha.return_value = C.INV.ApiResult(ok=True, data=BASE)
        inventory["central_review"], _ = C.INV.collect_central_review_config(client, "mv2sa")
        unknowns = []
        C.INV._inspect_workflows(client, REPO, "main", "mv2sa", BASE, unknowns)
        inventory["repositories"][0]["unknowns"] = unknowns
        run({"status": "inactive"})
        self.assertIsNone(bucket["scanned_through"])
        self.assertFalse(C.valid_capture(bucket["pulls"]["1"], "7"))

        inventory["repositories"][0]["unknowns"] = []
        error = subprocess.TimeoutExpired("gh", 30, stderr=b"private diagnostics")
        with patch.object(C.BASE.REV.subprocess, "check_output", side_effect=["[]", error]):
            transient = C.BASE.REV.resolve_review_bot(REPO)
        run(transient)
        self.assertIsNone(bucket["scanned_through"])
        self.assertFalse(C.valid_capture(bucket["pulls"]["1"], "7"))
        forbidden = subprocess.CalledProcessError(1, "gh", stderr="gh: Resource not accessible by integration (HTTP 403)")
        with patch.object(C.BASE.REV.subprocess, "check_output", side_effect=["[]", forbidden]):
            expected = C.BASE.REV.resolve_review_bot(REPO)
        run(expected)
        self.assertEqual(bucket["scanned_through"], C.fmt_ts(due))
        self.assertTrue(C.valid_capture(bucket["pulls"]["1"], "7"))

    def test_reports_preserve_observed_start_and_replay_close_before_late_reopen(self):
        final = C.parse_ts(self.window["end"]) + timedelta(days=2)
        close = C.fmt_ts(C.parse_ts(self.window["end"]) - timedelta(days=1))
        initial = self.observe(record())
        retargeted = self.observe(record(
            at=final, base={"ref": "maintenance", "sha": H2},
            events=[event("closed", close), event("reopened", C.fmt_ts(final), 6)],
        ), previous=initial, now=final)
        draft = self.observe(record(2, draft=True, at=final), now=final)
        self.assertEqual(retargeted["outcomes_at_cutoff"]["end"]["state"], "closed")
        report = C.OBS.build_report(self.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(final),
                                    records=[retargeted["record"], draft["record"]])
        self.assertEqual(report["censoring"]["open_at_window_close"], 0)
        self.assertEqual(report["censoring"]["closed_without_merge_before_clean"], 1)
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 1)
        self.assertEqual(report["exclusions"]["by_reason"]["draft_never_ready"], 1)

    def test_checkpoint_and_attribution_counts_only_use_events_in_eligible_interval(self):
        end = self.window["end"]
        evaluated = C.parse_ts(end) + timedelta(days=3)

        def snapshot(number, checkpoint, review):
            return self.observe(record(
                number, at=evaluated, created="2026-12-20T10:00:00Z",
                events=[event("ready_for_review", READY)],
                comments=[dict(CAP, created_at=checkpoint, updated_at=checkpoint)],
                reviews=[{"id": 71, "user": {"type": "Bot", "login": "fixture-reviewer[bot]"},
                          "state": "COMMENTED", "commit_id": H1, "submitted_at": review}],
                central_reviewer={"status": "configured", "login": "spell-decomposer[bot]"},
            ), now=evaluated)["record"]

        before_ready = "2027-01-01T10:00:00Z"
        at_end = snapshot(1, end, end)
        historical = snapshot(2, before_ready, before_ready)
        eligible = snapshot(3, READY, READY)
        late = snapshot(4, C.fmt_ts(evaluated), C.fmt_ts(evaluated))
        report = C.OBS.build_report(self.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(evaluated),
                                    records=[at_end, historical, eligible, late])
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 4)
        self.assertEqual(report["sample_and_completeness"]["reviewer_attributed_records"], 1)
        self.assertEqual(report["censoring"]["convergence_cap_reached"], 1)

    def test_live_read_crossing_due_time_does_not_certify_the_earlier_snapshot(self):
        due = C.parse_ts(READY) + timedelta(days=7)
        clock = Mock(wraps=datetime)
        instant = due - timedelta(seconds=1)
        clock.now.side_effect = lambda *_: instant
        pull = {
            "created_at": START, "updated_at": READY, "closed_at": READY, "draft": False,
            "state": "closed", "merged_at": READY, "head": {"sha": H1},
            "base": {"ref": "main", "sha": BASE},
        }

        def request(path, **_kwargs):
            nonlocal instant
            if path.endswith("/pulls/1"):
                return pull, None
            if path == f"repos/{REPO}":
                return {"default_branch": "main"}, None
            if path.endswith("/check-runs?filter=all&per_page=100"):
                instant = due + timedelta(seconds=1)
            return [], None

        with patch.object(C.BASE, "datetime", clock), patch.object(C.BASE, "_gh_api_json", side_effect=request):
            snapshot = C.BASE.collect_pr_live(REPO, 1, central_reviewer={}, include_collection_evidence=True)
        self.assertGreater(instant, due)
        observed = C.parse_ts(snapshot["collected_at"])
        self.assertLess(observed, due)
        entry = self.observe(snapshot, now=observed)
        self.assertFalse(C.valid_capture(entry, "7"))
        pending = self.inspect_bucket({"pulls": {"1": entry}}).pending["1"]
        self.assertTrue(C.due_for_refresh(entry, self.window, instant, lifecycle_pending=False, pending_deadlines=pending))

    def test_retargeting_does_not_hide_known_exclusions_or_override_protocol(self):
        self.protocol["eligible_starts"]["require_non_zero_diff"] = False
        self.protocol = C.OBS.validate_protocol(self.protocol)
        self.window = C._window(self.protocol, START)
        later = C.parse_ts(self.window["end"]) + timedelta(days=1)
        changes = [event("base_ref_changed")]
        bot = self.observe(record(1, at=later, events=changes, user={"type": "Bot"}), now=later)
        synthetic = self.observe(record(2, at=later, events=changes, labels=[{"name": "pilot:synthetic"}]), now=later)
        no_diff = self.observe(record(3, at=later, changed_files=0, additions=0, deletions=0), now=later)
        rows = [item["record"] for item in (bot, synthetic, no_diff)]
        report = C.OBS.build_report(self.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(later), records=rows)
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 1)
        self.assertEqual(report["exclusions"]["by_reason"], {"bot_authored": 1, "pilot_or_synthetic": 1})

    def test_creation_time_rule_still_excludes_never_ready_drafts(self):
        self.protocol["window"]["eligible_start_timestamp_rule"] = "created_at_utc"
        self.protocol = C.OBS.validate_protocol(self.protocol)
        self.window = C._window(self.protocol, START)
        never_ready = self.observe(record(draft=True))
        opened_ready = self.observe(record(2, draft=True, events=[event("convert_to_draft")]))
        lightweight = {"repo": REPO, "pr_number": 3, "created_at": START, "draft": True, "state": "open"}
        self.assertEqual(never_ready["eligibility"], "draft_never_ready")
        self.assertEqual(opened_ready["eligibility"], "eligible")
        older = json.loads(json.dumps(never_ready))
        older["eligibility"] = "eligible"
        older["record"]["collection_evidence"]["start"]["eligibility"] = "eligible"
        older["record"]["record_digest"] = C.BASE.record_digest(older["record"])
        self.assertEqual(self.observe(record(draft=True), previous=older)["eligibility"], "draft_never_ready")
        report = C.OBS.build_report(self.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(NOW),
                                    records=[older["record"], opened_ready["record"], lightweight])
        self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 1)
        self.assertEqual(report["exclusions"]["by_reason"]["draft_never_ready"], 2)

    def test_draft_ready_after_close_is_excluded_and_has_no_follow_up_with_either_rule(self):
        for rule in ("ready_for_review_or_created_at_utc", "created_at_utc"):
            with self.subTest(rule=rule):
                self.protocol["window"]["eligible_start_timestamp_rule"] = rule
                self.protocol = C.OBS.validate_protocol(self.protocol)
                self.window = C._window(self.protocol, START)
                prior = self.observe(record(draft=True))
                late = C.parse_ts(self.window["end"]) + timedelta(hours=1)
                ready = C.fmt_ts(late)
                merged = C.fmt_ts(late + timedelta(days=1))
                run_at = C.parse_ts(merged) + timedelta(days=8)
                refreshed = record(at=run_at, state="closed", closed_at=merged, merged_at=merged,
                                   events=[event("ready_for_review", ready)])
                outcome = self.observe(refreshed, previous=prior, now=run_at)
                self.assertEqual(outcome["eligibility"], "post_window")
                self.assertEqual(outcome["captures"], {})
                report = C.OBS.build_report(self.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(run_at),
                                            records=[outcome["record"]])
                self.assertEqual(report["sample_and_completeness"]["eligible_starts"], 0)
                self.assertEqual(report["exclusions"]["by_reason"]["post_window"], 1)

    def test_report_cli_rejects_malformed_evidence_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "records.json"
            for evidence in ("invalid", {"start": []}, {"lifecycle": [None]}, {"lifecycle": [{"at": []}]},
                             {"lifecycle": [{"kind": "closed", "id": "invalid"}]}, {"checkpoints": [{"at": {}}]}):
                with self.subTest(evidence=evidence):
                    raw = record()
                    raw["repository"]["repo"] = "mv2sa/.github"
                    raw["collection_evidence"] = evidence
                    path.write_text(json.dumps([raw]))
                    with redirect_stderr(io.StringIO()) as errors, redirect_stdout(io.StringIO()):
                        result = C.OBS.main(["report", "--protocol", str(ROOT / "policy/observation-protocol.json"),
                                             "--day-zero", START, "--evaluated-at", C.fmt_ts(NOW), "--records", str(path)])
                    self.assertNotEqual(result, 0)
                    self.assertIn("collection_evidence", errors.getvalue())
                    self.assertNotIn("Traceback", errors.getvalue())

    def test_unversioned_and_unknown_comment_evidence_is_not_reported(self):
        for version in (None, 1, 3):
            with self.subTest(version=version):
                raw = record()
                evidence = raw["collection_evidence"]
                if version is None:
                    evidence.pop("trust_contract_version")
                else:
                    evidence["trust_contract_version"] = version
                evidence["checkpoints"] = [{
                    "id": 71, "head": H1, "round": 4, "cap": 4, "at": READY,
                    "base_ref": "main", "base_sha": BASE,
                }]
                evidence["benchmark_attempts"] = [{
                    "id": 72, "head": H1, "base_ref": "main", "base_sha": BASE, "at": READY,
                }]
                normalized = C.OBS._normalize_record(raw, self.protocol, 0)
                self.assertEqual(normalized["collection_evidence"]["checkpoints"], [])
                self.assertEqual(normalized["collection_evidence"]["benchmark_attempts"], [])

    def test_paginated_restart_backfill_preserves_older_observations(self):
        state = C.new_state(self.window, [REPO])
        first = record(number=1)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "private"
            with C.locked_directory(path) as fd:
                C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: first,
                          lambda *_: {"1": {}}, lambda current: C.save_state(path, fd, current))
            later = NOW + timedelta(days=16)
            missed = record(number=2, at=later, state="closed", created=READY)
            page = [{"number": i, "updated_at": C.fmt_ts(later), "created_at": self.window["end"]}
                    for i in range(3, 3 + C.PAGE_SIZE)]
            pages = [page, [{"number": 2, "updated_at": READY, "created_at": READY}]]
            calls = []

            def list_page(repo, offset):
                calls.append(offset)
                return pages[offset - 1]

            def fetch(repo, number):
                return {1: first, 2: missed}[number]

            with C.locked_directory(path) as fd:
                restart = C.read_state(fd)
                rescan = lambda repo, since: C.updated_pulls(repo, since, list_page)
                save = lambda current: C.save_state(path, fd, current)
                C.collect(restart, self.protocol, self.inventory, set(), later, fetch, rescan, save)
                persisted = C.read_state(fd)
                self.assertEqual(calls, [1, 2])
                self.assertEqual(set(persisted["repositories"][REPO]["pulls"]), {"1", "2"})
                self.assertEqual(persisted["repositories"][REPO]["pulls"]["2"]["observations"][0]["state"], "closed")
                self.assertEqual(stat.S_IMODE((path / "state.json").stat().st_mode), 0o600)
                C.collect(persisted, self.protocol, self.inventory, set(), later, fetch, rescan, save, backfill=True)
                self.assertEqual(C.read_state(fd), restart)

    def test_failed_scan_does_not_commit_cursor(self):
        state = C.new_state(self.window, [REPO])

        def unavailable(*_):
            raise C.CollectionError("pull_listing_unavailable")

        problems = C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: record(),
                             unavailable, lambda _: None)
        bucket = state["repositories"][REPO]
        self.assertEqual(problems["failed_listings"], 1)
        self.assertIsNone(bucket["scanned_through"])
        self.assertTrue(bucket["failed"])
        C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: record(),
                  lambda *_: {"1": {}}, lambda _: None)
        self.assertEqual(bucket["scanned_through"], C.fmt_ts(NOW))
        self.assertFalse(bucket["failed"])

    def test_failed_policy_and_prior_checks_do_not_advance_other_repo_cursors(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        state = C.new_state(C._window(self.protocol, START), [REPO, other])
        self.inventory["repositories"].append({"repo": other, "default_branch": "main"})
        flaky = record()
        flaky["missing_data"].append({"reason": "api_timeout", "section": "verification", "field": "check_runs:1111111"})
        C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: flaky,
                  lambda repo, _: {"1": {}} if repo == REPO else {}, lambda _: None)
        bucket = state["repositories"][REPO]
        self.assertIsNone(bucket["scanned_through"])
        self.assertEqual(state["repositories"][other]["scanned_through"], C.fmt_ts(NOW))
        flaky["missing_data"][-1]["reason"] = "not_found"
        self.assertFalse(C.source_failed(flaky))
        only_other = dict(self.inventory, repositories=self.inventory["repositories"][1:])
        C.collect(state, self.protocol, only_other, set(), NOW, lambda *_: flaky,
                  lambda *_: {}, lambda _: None)
        self.assertTrue(bucket["failed"])
        self.assertIsNone(bucket["scanned_through"])
        C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: flaky,
                  lambda *_: {}, lambda _: None)
        self.assertEqual(bucket["scanned_through"], C.fmt_ts(NOW))

    def test_unavailable_comment_edit_status_lookup_is_retryable(self):
        collected = record()
        collected["missing_data"].append({
            "section": "review_evidence",
            "field": "comment_edit_statuses",
            "reason": "unavailable",
        })

        self.assertTrue(C.source_failed(collected))

    def test_final_catch_up_refreshes_quiet_open_pr_and_keeps_late_close_outside_cutoff(self):
        state = C.new_state(self.window, [REPO])
        C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: record(),
                  lambda *_: {"1": {}}, lambda _: None)
        late = C.parse_ts(self.window["lifecycle_until"]) + timedelta(days=2)
        closed = record(at=late, state="closed", events=[event("closed", C.fmt_ts(late))])
        C.collect(state, self.protocol, self.inventory, set(), late, lambda *_: closed,
                  lambda *_: {}, lambda _: None)
        latest = state["repositories"][REPO]["pulls"]["1"]
        self.assertEqual(latest["observations"][-1]["state"], "closed")
        self.assertEqual(latest["outcomes_at_cutoff"]["lifecycle_until"]["state"], "open")
        self.assertIsNone(latest["outcomes_at_cutoff"]["lifecycle_until"]["at"])

    def test_window_cutoff_refreshes_quiet_closed_pr_absent_from_listing(self):
        state = C.new_state(self.window, [REPO])
        closed = record(state="closed", closed_at=READY)
        C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: closed,
                  lambda *_: {"1": {}}, lambda _: None)
        later = C.parse_ts(self.window["end"]) + timedelta(days=1)
        refreshed = record(at=later, state="closed", closed_at=READY)
        C.collect(state, self.protocol, self.inventory, set(), later, lambda *_: refreshed,
                  lambda *_: {}, lambda _: None)
        observed = state["repositories"][REPO]["pulls"]["1"]
        report = C.OBS.build_report(self.protocol, day_zero_utc=START, evaluated_at_utc=C.fmt_ts(later),
                                    records=[observed["record"]])
        self.assertEqual(observed["outcomes_at_cutoff"]["end"]["state"], "closed")
        self.assertEqual(report["censoring"]["closed_without_merge_before_clean"], 1)

    def test_failed_late_backfill_preserves_verified_cutoffs_and_retries_after_restart(self):
        state = C.new_state(self.window, [REPO])
        cutoff = C.parse_ts(self.window["lifecycle_until"])
        closed = record(at=cutoff, state="closed", closed_at=READY, events=[event("closed")])
        C.collect(state, self.protocol, self.inventory, set(), cutoff, lambda *_: closed,
                  lambda *_: {"1": {}}, lambda _: None)
        bucket = state["repositories"][REPO]
        original = bucket["pulls"]["1"]
        late = cutoff + timedelta(days=1)
        failed = record(at=late, state="closed", closed_at=READY, timeline=False)
        C.collect(state, self.protocol, self.inventory, set(), late, lambda *_: failed,
                  lambda *_: {"1": {}}, lambda _: None, backfill=True)
        self.assertEqual(bucket["pulls"]["1"], original)
        self.assertEqual(bucket["pending_pulls"], ["1"])
        restart = json.loads(json.dumps(state))
        successful = record(at=late, state="closed", closed_at=READY, events=[event("closed")])
        C.collect(restart, self.protocol, self.inventory, set(), late, lambda *_: successful,
                  lambda *_: {}, lambda _: None)
        recovered = restart["repositories"][REPO]
        self.assertEqual(recovered["pending_pulls"], [])
        self.assertFalse(recovered["backfill_pending"])
        self.assertEqual(recovered["pulls"]["1"]["record"]["collected_at"], C.fmt_ts(late))
        self.assertEqual(recovered["pulls"]["1"]["outcomes_at_cutoff"], original["outcomes_at_cutoff"])

    def test_live_merge_commit_read_failure_is_recorded(self):
        merge_sha = "f" * 40
        raw = {
            "created_at": START, "updated_at": READY, "closed_at": READY, "draft": False,
            "state": "closed", "merged_at": READY, "merge_commit_sha": merge_sha,
            "head": {"sha": H1}, "base": {"ref": "main", "sha": BASE},
        }

        def request(path, **_kwargs):
            if path.endswith(f"/commits/{merge_sha}"):
                return None, {"reason": "api_timeout"}
            if path.endswith("/pulls/1"):
                return raw, None
            if path == f"repos/{REPO}":
                return {"default_branch": "main"}, None
            return [], None

        with patch.object(C.BASE, "_gh_api_json", side_effect=request):
            collected = C.BASE.collect_pr_live(REPO, 1, central_reviewer={}, observed_at=NOW,
                                               include_collection_evidence=True)
        self.assertIn(("merge_commit", "api_timeout"), [(gap["field"], gap["reason"]) for gap in collected["missing_data"]])
        self.assertTrue(C.source_failed(collected))

    def test_policy_snapshots_keep_earlier_digests_without_repeat_rows(self):
        state = C.new_state(self.window, [REPO])
        for protected in (True, True, False):
            self.inventory["repositories"][0]["branch_rules"]["protected"] = protected
            C.collect(state, self.protocol, self.inventory, set(), NOW, lambda *_: None,
                      lambda *_: {}, lambda _: None)
        snapshots = state["repositories"][REPO]["policy"]
        self.assertEqual([policy["branch_protection_status"] for policy in snapshots], ["protected", "unprotected"])
        self.assertNotEqual(snapshots[0]["ref"]["digest"], snapshots[1]["ref"]["digest"])

    def test_private_storage_rejects_symlinks_and_open_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state"
            path.mkdir(mode=0o755)
            with self.assertRaisesRegex(C.CollectionError, "not_private"), C.locked_directory(path):
                self.fail("Should reject a shared state directory")
            path.chmod(0o700)
            with C.locked_directory(path) as fd:
                with self.assertRaisesRegex(C.CollectionError, "already_running"), C.locked_directory(path):
                    self.fail("Should hold an exclusive lock")
                (path / "state.json").symlink_to("/dev/null")
                with self.assertRaises(OSError):
                    C.read_state(fd)
                (path / "inventory.json").symlink_to("/dev/null")
                with self.assertRaises(OSError):
                    C.read_private_json(fd, "inventory.json")
                catalog = path / "catalog.json"
                catalog.write_text("{}")
                catalog.chmod(0o644)
                with self.assertRaisesRegex(C.CollectionError, "not_private"):
                    C.read_private_json(fd, "catalog.json")
                catalog.chmod(0o600)
                self.assertEqual(C.read_private_json(fd, "catalog.json"), {})

    def test_scrub_free_form_labels_diagnostics_and_unenrolled_links(self):
        raw = record(body="SECRET_SENTENCE Fixes mv2sa/unlisted#8\nFixes #9",
                     labels=[{"name": "private free-form label"}, {"name": "size:S"}])
        raw["missing_data"][0]["detail"] = "PRIVATE_DIAGNOSTIC"
        retained = self.observe(raw)["record"]
        serialized = json.dumps(retained)
        for forbidden in ("SECRET_SENTENCE", "PRIVATE_DIAGNOSTIC", "unlisted", "private free-form label"):
            self.assertNotIn(forbidden, serialized)
        self.assertEqual(retained["pr"]["labels"], ["size:S"])
        self.assertEqual(retained["follow_up"]["linked_issues"][0]["number"], 9)

    def test_expired_window_purges_despite_missing_overlay_without_contacting_github(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state"
            original = self.protocol
            state = C.new_state(C._window(original, "2020-01-01T00:00:00Z"),
                                original["enrolled_repositories"]["repositories"])
            with C.locked_directory(path) as fd:
                C.save_state(path, fd, state)
            with patch.object(C.INV, "collect_inventory") as inventory, patch("sys.stdout"):
                self.assertEqual(C.main(["--day-zero", "2020-01-01T00:00:00Z", "--state-dir", str(path)]), 0)
                inventory.assert_not_called()
            with C.locked_directory(path) as fd:
                self.assertEqual(C.read_state(fd)["repositories"], {})
                self.assertTrue(C.read_state(fd)["expired"])

    def test_unexpired_window_rejects_overlay_drift_without_overwriting_state(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state"
            today = C.fmt_ts(datetime.now(timezone.utc).replace(microsecond=0))
            original = self.protocol
            state = C.new_state(C._window(original, today), [REPO])
            with C.locked_directory(path) as fd:
                C.save_state(path, fd, state)
            with patch.object(C.INV, "collect_inventory") as inventory, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(C.main(["--day-zero", today, "--state-dir", str(path)]), 2)
                inventory.assert_not_called()
            self.assertIn("state_window_or_version_mismatch", errors.getvalue())
            with C.locked_directory(path) as fd:
                self.assertEqual(C.read_state(fd), state)

    def test_independent_pagination_finds_old_drafts_without_rest_watermark(self):
        calls = []
        old_draft = graph_pull(1, created="2026-12-01T03:00:00Z", ready=READY)
        pages = {
            None: ([graph_pull(3), graph_pull(2, moved=True)], "next"),
            "next": ([old_draft], None),
        }

        def page(repo, cursor):
            calls.append(cursor)
            nodes, after = pages[cursor]
            return {"defaultBranchRef": {"name": "main"}, "pullRequests": {
                "nodes": nodes, "pageInfo": {"hasNextPage": after is not None, "endCursor": after},
            }}

        result = C.HEALTH.enumerate_repository(REPO, self.protocol, C.parse_ts(START), NOW, True,
                                                C.OBS, C.parse_ts, page)
        self.assertEqual(result, {"starts": {"1": READY, "3": START}, "unknown": {"2"}})
        self.assertEqual(calls, [None, "next"])
        pages["next"] = ([], "next")
        with self.assertRaises(C.HEALTH.EnumerationError):
            C.HEALTH.enumerate_repository(REPO, self.protocol, C.parse_ts(START), NOW, True,
                                          C.OBS, C.parse_ts, page)

    def test_day_zero_health_repairs_silent_rest_drop_and_persists_the_recovery(self):
        state = C.new_state(self.window, [REPO])
        fetches = []
        saved = []

        def fetch(repo, number):
            fetches.append(number)
            return record(number)

        def enumerate_repo(*_):
            return {"starts": {"1": START, "2": START}, "unknown": set()}

        arguments = (state, self.protocol, self.inventory, set(), NOW, fetch,
                     lambda *_: {"1": {}}, lambda current: saved.append(json.loads(json.dumps(current))))
        _, report = C.collect_with_health(*arguments, enumerate_repo=enumerate_repo)
        self.assertEqual(report["checkpoint"], "day_zero")
        self.assertEqual(report["blockers"], {})
        self.assertEqual(report["repair_attempted"], {REPO: ["2"]})
        self.assertEqual(set(saved[-1]["repositories"][REPO]["pulls"]), {"1", "2"})
        self.assertEqual(fetches.count(2), 1)
        self.assertTrue(saved[-1]["health"]["day_zero"]["sample_size_risk"])
        _, repeat = C.collect_with_health(*arguments, enumerate_repo=Mock(side_effect=AssertionError("already checked")))
        self.assertIsNone(repeat)

    def test_missed_checkpoints_and_unavailable_enumeration_retry_at_window_close(self):
        state = C.new_state(self.window, [REPO])
        close = C.parse_ts(self.window["end"]) + timedelta(hours=18)

        def unavailable(*_):
            raise C.HEALTH.EnumerationError("fixture unavailable")

        args = (state, self.protocol, self.inventory, set(), close, lambda *_: None, lambda *_: {}, lambda _: None)
        _, blocked = C.collect_with_health(*args, enumerate_repo=unavailable)
        self.assertEqual(blocked["checkpoint"], "window_close")
        self.assertEqual(blocked["missed_checkpoints"], ["preflight", "day_zero", "week_1", "week_2", "week_3", "week_4"])
        self.assertEqual(blocked["stale_before_recovery"], [REPO])
        self.assertTrue(blocked["was_late"])
        self.assertEqual(blocked["blockers"], {REPO: {"independent_enumeration_failed": True}})
        self.assertTrue(blocked["independent_total_is_lower_bound"])
        _, recovered = C.collect_with_health(*args, enumerate_repo=lambda *_: {"starts": {}, "unknown": set()})
        self.assertEqual(recovered["status"], "complete")
        self.assertEqual(recovered["first_evaluated_at"], blocked["first_evaluated_at"])
        self.assertTrue(recovered["sample_size_risk"])
        self.assertEqual(recovered["stale_before_recovery"], [REPO])

    def test_weekly_health_retries_a_persistent_silent_drop_until_recovered(self):
        state = C.new_state(self.window, [REPO])
        state["health"] = {"day_zero": {"status": "complete"}}
        weekly = C.parse_ts(START) + timedelta(days=7)
        enumeration = lambda *_: {"starts": {"1": START}, "unknown": set()}

        def interrupted(*_):
            raise RuntimeError("fixture PR read unavailable")

        _, blocked = C.collect_with_health(state, self.protocol, self.inventory, set(), weekly, interrupted,
                                           lambda *_: {}, lambda _: None, enumerate_repo=enumeration)
        self.assertEqual(blocked["checkpoint"], "week_1")
        self.assertEqual(blocked["blockers"][REPO]["missing_starts"], ["1"])
        self.assertEqual(blocked["repair_attempted"], {REPO: ["1"]})
        restored_at = weekly + timedelta(hours=6)
        _, recovered = C.collect_with_health(
            state, self.protocol, self.inventory, set(), restored_at, lambda *_: record(at=restored_at),
            lambda *_: {}, lambda _: None, enumerate_repo=enumeration,
        )
        self.assertEqual(recovered["status"], "complete")
        self.assertEqual(recovered["first_evaluated_at"], C.fmt_ts(weekly))
        self.assertEqual(recovered["evaluated_at"], C.fmt_ts(restored_at))
        self.assertEqual(recovered["repair_attempted"], {REPO: ["1"]})

    def test_malformed_checkpoint_history_isolated_across_restarts(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        self.window = C._window(self.protocol, START)
        self.inventory["repositories"].append({"repo": other, "default_branch": "main"})
        preflight = {"status": "complete"}
        enumeration = {repo: {"starts": {}, "unknown": set()} for repo in (REPO, other)}
        malformed = (None, [], {"preflight": preflight, "day_zero": None},
                     {"preflight": preflight, "day_zero": {"status": "blocked", "first_evaluated_at": None}},
                     {"preflight": preflight, "day_zero": {"status": "blocked", "repair_attempted": {REPO: [None]}}})
        for history in malformed:
            with self.subTest(history=history), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "ledger"
                state = C.new_state(self.window, [REPO, other])
                state["health"] = history
                with C.locked_directory(path) as fd:
                    C.save_state(path, fd, state)
                args = ["--day-zero", START, "--state-dir", str(path)]
                with patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                        patch.object(C.INV, "collect_inventory", return_value=self.inventory), \
                        patch.object(C, "datetime", Mock(wraps=datetime)) as clock, \
                        patch.object(C, "updated_pulls", return_value={}), \
                        patch.object(C.HEALTH, "collect_independent", return_value=enumeration) as enumerate_independent:
                    for now in (NOW, NOW + timedelta(hours=1)):
                        clock.now.return_value = now
                        with redirect_stdout(io.StringIO()) as output:
                            self.assertEqual(C.main(args), 2)
                        self.assertTrue(json.loads(output.getvalue())["checkpoint_history_not_verified"])
                        with C.locked_directory(path) as fd:
                            current = C.read_state(fd)
                        self.assertEqual(current["health"], history)
                        for bucket in current["repositories"].values():
                            self.assertEqual(bucket["scanned_through"], C.fmt_ts(now))
                    enumerate_independent.assert_not_called()
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(C.main(args + ["--export-health"]), 0)
                    expected = {"checkpoint_history_not_verified": True}
                    if isinstance(history, dict):
                        expected["preflight"] = preflight
                        clock.now.return_value = C.parse_ts(START) + timedelta(days=7)
                        with redirect_stdout(io.StringIO()):
                            self.assertEqual(C.main(args), 2)
                        with C.locked_directory(path) as fd:
                            resumed_history = C.read_state(fd)["health"]
                        self.assertEqual(resumed_history["day_zero"], history["day_zero"])
                        self.assertEqual(resumed_history["week_1"]["missed_checkpoints"], ["day_zero"])
                    self.assertEqual(json.loads(output.getvalue()), expected)

    def test_primary_lower_bound_ignores_uncertainty_outside_primary_scope(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = dict(
            self.config, primary_exchange_cohort=False)
        self.window = C._window(self.protocol, START)
        state = C.new_state(self.window, [REPO, other])
        state["repositories"][REPO]["pulls"]["1"] = self.observe(record(1))
        primary = {"starts": {"1": START}, "unknown": set()}
        for secondary in (None, {"starts": {}, "unknown": {"1"}}):
            with self.subTest(secondary=secondary):
                report, _ = C.HEALTH.reconcile(
                    state, self.protocol, {REPO: primary, other: secondary}, NOW,
                    C.OBS, C.BASE, C.LEDGER, C.valid_capture, C.parse_ts, C.fmt_ts)
                self.assertEqual(report["independent_primary_starts"], 1)
                self.assertFalse(report["independent_total_is_lower_bound"])
                if secondary is None:
                    self.assertTrue(report["blockers"][other]["independent_enumeration_failed"])
                else:
                    self.assertEqual(report["expected_unknowns"]["independent_eligibility"], 1)

    def test_unconfirmed_frozen_primary_start_makes_count_a_lower_bound(self):
        cutoff = C.parse_ts(START) + timedelta(hours=1)
        report, repairs = self.health_report([self.observe(record(at=cutoff), now=cutoff)], cutoff, starts={})
        self.assertEqual(report["independent_primary_starts"], 0)
        self.assertTrue(report["independent_total_is_lower_bound"])
        self.assertEqual(report["expected_unknowns"]["collector_starts_not_confirmed_independently"], 1)
        self.assertEqual(report["blockers"], {})
        self.assertEqual(repairs, {})

    def test_health_reports_digests_missing_repositories_and_cohort_attrition(self):
        state = C.new_state(self.window, [REPO])
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        paired = self.observe(record(1))
        lost_pair = self.observe(record(2))
        corrupt = self.observe(record(3))
        for entry in (paired, lost_pair):
            reviews = entry["record"]["review_evidence"]["entries"]
            reviews.append({"source": "comment", "id": 91, "actor": "custom", "head": H1, "submitted": READY,
                            "current": True, "benchmark": True, "provenance_status": "present",
                            "succeeded_model": "fixture/model"})
            if entry is paired:
                reviews.append({"source": "review", "id": 92, "actor": "copilot-pull-request-reviewer[bot]",
                                "head": H1, "submitted": READY, "current": True})
            entry["record"]["record_digest"] = C.BASE.record_digest(entry["record"])
        corrupt["record"]["record_digest"] = "000000000000"
        state["repositories"][REPO]["pulls"] = {"1": paired, "2": lost_pair, "3": corrupt}
        independent = {REPO: {"starts": {"1": START, "2": START, "3": START}, "unknown": {"4"}},
                       other: {"starts": {}, "unknown": set()}}
        report, repairs = C.HEALTH.reconcile(state, self.protocol, independent, NOW, C.OBS, C.BASE, C.LEDGER,
                                            C.valid_capture, C.parse_ts, C.fmt_ts)
        self.assertEqual(repairs, {REPO: {"3"}})
        self.assertEqual(report["blockers"][REPO]["digest_discrepancies"], {"3": ["record_digest"]})
        self.assertEqual(report["blockers"][other], {"collector_missing": True})
        self.assertEqual(report["expected_unknowns"]["independent_eligibility"], 1)
        cohort = report["cohorts"][0]
        self.assertEqual((cohort["starts"], cohort["pairs_observed_assigned"], cohort["pairs_matched"],
                          cohort["pair_attrition"]), (2, 2, 1, 1))
        self.assertTrue(cohort["sample_size_risk"])

    def health_report(self, entries, now=NOW, **independent):
        state = C.new_state(self.window, [REPO])
        state["repositories"][REPO]["pulls"] = {str(entry["record"]["pr"]["number"]): entry for entry in entries}
        return C.HEALTH.reconcile(state, self.protocol, {REPO: {"unknown": set(), **independent}}, now,
                                  C.OBS, C.BASE, C.LEDGER, C.valid_capture, C.parse_ts, C.fmt_ts)

    def test_health_preflight_verifies_visibility_without_prospective_counts(self):
        state = C.new_state(self.window, [REPO])
        before = C.parse_ts(START) - timedelta(hours=1)
        _, report = C.collect_with_health(
            state, self.protocol, self.inventory, set(), before, Mock(side_effect=AssertionError("no pull fetch")),
            Mock(side_effect=AssertionError("no update scan")), lambda _: None,
            enumerate_repo=lambda *_: {"starts": {}, "unknown": set()},
        )
        self.assertEqual(report["checkpoint"], "preflight")
        self.assertEqual(report["status"], "complete")
        self.assertIsNone(report["sample_size_risk"])
        self.assertEqual(report["cohorts"], [])
        self.assertIsNone(state["repositories"][REPO]["scanned_through"])
        self.assertEqual(C.HEALTH.due_checkpoint(self.window, state["health"], NOW,
                                                 C.parse_ts, C.fmt_ts)["checkpoint"], "day_zero")

    def test_frozen_exclusion_does_not_mask_genuine_missing_start(self):
        synthetic = self.observe(record(labels=[{"name": "pilot:synthetic"}]))
        self.assertEqual(self.observe(record(), previous=synthetic)["eligibility"], "pilot_or_synthetic")
        report, repairs = self.health_report([synthetic], starts={"1": START, "2": START})
        self.assertEqual(report["independent_primary_starts"], 1)
        self.assertEqual(report["expected_unknowns"]["frozen_eligibility_conflicts"], 1)
        self.assertEqual(report["blockers"][REPO]["missing_starts"], ["2"])
        self.assertEqual(repairs, {REPO: {"2"}})

    def test_interim_health_respects_creation_time_readiness_rule(self):
        self.protocol["window"]["eligible_start_timestamp_rule"] = "created_at_utc"
        self.window = C._window(self.protocol, START)
        eligible = self.observe(record(events=[event("ready_for_review")]))
        report, _ = self.health_report([eligible], C.parse_ts(START) + timedelta(minutes=10), starts={})
        self.assertEqual(report["cohorts"], [])

    def test_historical_pair_requires_the_verified_benchmark_row(self):
        after = NOW + timedelta(days=2)
        merged = self.observe(record(at=after, state="closed", closed_at=READY, merged_at=READY), now=after)
        evidence = merged["record"]["review_evidence"]
        benchmark = {"id": 91, "source": "comment", "actor": "custom", "head": H1, "submitted": READY,
                     "current": False, "benchmark": True, "provenance_status": "present", "succeeded_model": "fixture/model"}
        ordinary = dict(benchmark, id=92, current=True, benchmark=False)
        native = dict(benchmark, id=93, source="review", actor="copilot-pull-request-reviewer[bot]")
        evidence["entries"] = [benchmark, ordinary, native]
        for result in ("unknown", "matched"):
            verified = ordinary if result == "unknown" else benchmark
            evidence["at_merge_summary"]["final_revision_refs"] = [dict(row, current=True) for row in (verified, native)]
            merged["record"]["record_digest"] = C.BASE.record_digest(merged["record"])
            report, _ = self.health_report([merged], after, starts={"1": START})
            self.assertEqual(report["cohorts"][0].get("pairs_matched", 0), int(result == "matched"))
            self.assertEqual(report["cohorts"][0].get("pair_coverage_unknown", 0), int(result == "unknown"))
        evidence["entries"] = [benchmark]
        evidence["dismissed_refs"] = [native]
        merged["record"]["record_digest"] = C.BASE.record_digest(merged["record"])
        report, _ = self.health_report([merged], after, starts={"1": START})
        self.assertEqual(report["cohorts"][0]["pairs_matched"], 1)
        evidence["at_merge_summary"]["final_revision_refs"] = [dict(benchmark, current=True)]
        merged["record"]["record_digest"] = C.BASE.record_digest(merged["record"])
        report, _ = self.health_report([merged], after, starts={"1": START})
        self.assertEqual(report["cohorts"][0]["pair_coverage_unknown"], 1)

    def test_only_unedited_configured_bot_benchmark_attempt_counts_and_survives_replay(self):
        payload = {"head": H1, "base": "main", "baseSha": BASE, "trigger": "benchmark", "outcome": "failed"}
        comment = {"id": 51, "created_at": READY, "updated_at": READY,
                   "_commentEditStatusKnown": True, "_commentLastEditedAt": None,
                   "user": {"login": "spell-decomposer[bot]"},
                   "body": f"<!-- pr-review-attempt {json.dumps(payload)} -->"}
        shared_actions = dict(comment, id=52, user={"login": "github-actions[bot]"})
        forged = dict(comment, id=53, user={"login": "fixture-human"})
        malformed_payload = dict(
            comment,
            id=54,
            body="<!-- pr-review-attempt [] -->",
        )
        malformed_timestamp = dict(comment, id=55, created_at="not-a-timestamp")
        edited = dict(comment, id=56, _commentLastEditedAt=READY)
        edit_status_unknown = dict(comment, id=57, _commentEditStatusKnown=False)
        original = self.observe(record(
            review_bot="spell-decomposer[bot]",
            comments=[
                comment, comment, shared_actions, forged, malformed_payload,
                malformed_timestamp, edited, edit_status_unknown,
            ],
        ))
        replay = self.observe(record(), previous=original)
        attempts = replay["record"]["collection_evidence"]["benchmark_attempts"]
        self.assertEqual([row["id"] for row in attempts], [51])
        report, _ = self.health_report([replay], starts={"1": START})
        self.assertEqual(report["cohorts"][0]["pairs_observed_assigned"], 1)
        self.assertEqual(report["cohorts"][0]["pair_attrition"], 1)
        replay["record"]["review_evidence"]["entries"] = [
            {"id": 91, "source": "comment", "actor": "custom", "head": H1, "base_ref": "main", "base_sha": BASE,
             "submitted": READY, "current": True, "benchmark": True, "provenance_status": "present",
             "succeeded_model": "fixture/model"},
            {"id": 92, "source": "review", "actor": "copilot-pull-request-reviewer[bot]", "head": H1,
             "submitted": READY, "current": True},
        ]
        replay["record"]["record_digest"] = C.BASE.record_digest(replay["record"])
        report, _ = self.health_report([replay], starts={"1": START})
        self.assertEqual(report["cohorts"][0]["pairs_observed_assigned"], 1)
        self.assertEqual(report["cohorts"][0]["pairs_matched"], 1)

    def test_legacy_comment_evidence_is_not_restored_during_history_merge(self):
        previous = self.observe(record())
        legacy = previous["record"]
        history = legacy["collection_evidence"]
        history.pop("trust_contract_version")
        history["lifecycle"] = [{
            "kind": "reopened", "id": 70, "at": READY, "head": None, "abandoned": False,
        }]
        history["checkpoints"] = [{
            "id": 71, "head": H1, "round": 4, "cap": 4, "at": READY,
            "base_ref": "main", "base_sha": BASE,
        }]
        history["benchmark_attempts"] = [{
            "id": 72, "head": H1, "base_ref": "main", "base_sha": BASE, "at": READY,
        }]
        legacy["source_watermark"] = list(C.BASE._raw_source_watermark(legacy))
        legacy["record_digest"] = C.BASE.record_digest(legacy)

        merged = self.observe(
            record(),
            previous=previous,
            recovery_history=[legacy],
        )["record"]
        self.assertEqual(
            merged["collection_evidence"]["trust_contract_version"],
            C.BASE.COLLECTION_EVIDENCE_TRUST_VERSION,
        )
        self.assertEqual(
            [item["id"] for item in merged["collection_evidence"]["lifecycle"]],
            [70],
        )
        self.assertEqual(merged["collection_evidence"]["checkpoints"], [])
        self.assertEqual(merged["collection_evidence"]["benchmark_attempts"], [])

    def test_incomplete_benchmark_cannot_match_native_review_on_open_or_merged_pr(self):
        for merged in (False, True):
            entry = self.observe(record(state="closed", closed_at=READY, merged_at=READY) if merged else record())
            for coverage in ("COMPLETE", "INCOMPLETE"):
                with self.subTest(merged=merged, coverage=coverage):
                    benchmark = {
                        "id": 91, "source": "comment", "actor": "custom", "head": H1, "submitted": READY,
                        "base": "main", "baseSha": BASE, "current": True, "benchmark": True,
                        "state": "approved", "provenance": "present", "coverage": coverage,
                    }
                    native = {
                        "id": 92, "source": "review", "actor": "copilot-pull-request-reviewer[bot]",
                        "head": H1, "submitted": READY, "current": True, "state": "commented",
                    }
                    summary = C.BASE.summarize_review_evidence(
                        {"evidence": [benchmark, native]},
                        {"merged": merged, "atMerge": {"finalRevision": [benchmark, native]}}, None,
                    )
                    self.assertEqual(summary["entries"][0]["coverage"], coverage)
                    entry["record"]["review_evidence"] = summary
                    entry["record"]["record_digest"] = C.BASE.record_digest(entry["record"])
                    report, _ = self.health_report([entry], starts={"1": START})
                    cohort = report["cohorts"][0]
                    self.assertEqual(cohort["pairs_observed_assigned"], 1)
                    self.assertEqual(cohort.get("pairs_matched", 0), int(coverage == "COMPLETE"))
                    self.assertEqual(cohort.get("pair_coverage_unknown", 0), int(coverage == "INCOMPLETE"))

    def test_post_cutoff_revision_change_cannot_confirm_a_historical_pair(self):
        end = C.parse_ts(self.window["end"])
        later = end + timedelta(days=2)
        prior = self.observe(record())
        changed = self.observe(record(at=later, head=H2), previous=prior, now=later)
        benchmark = {"id": 91, "source": "comment", "actor": "custom", "head": H2, "submitted": READY,
                     "current": True, "benchmark": True, "provenance_status": "present", "succeeded_model": "fixture/model"}
        native = dict(benchmark, id=92, source="review", actor="copilot-pull-request-reviewer[bot]")
        changed["record"]["review_evidence"]["entries"] = [benchmark, native]
        changed["record"]["record_digest"] = C.BASE.record_digest(changed["record"])
        report, _ = self.health_report([changed], later, starts={"1": START})
        self.assertEqual(report["cohorts"][0]["pair_coverage_unknown"], 1)
        self.assertEqual(report["cohorts"][0].get("pairs_matched", 0), 0)

    def test_same_revision_on_both_sides_does_not_verify_window_close(self):
        end = C.parse_ts(self.window["end"])
        later = end + timedelta(days=2)
        before = self.observe(record())
        after = self.observe(record(at=later), previous=before, now=later)
        self.assertEqual(len(after["observations"]), 1)
        benchmark = {"id": 91, "source": "comment", "actor": "custom", "head": H1, "submitted": READY,
                     "current": True, "benchmark": True, "provenance_status": "present"}
        after["record"]["review_evidence"]["entries"] = [
            benchmark, dict(benchmark, id=92, source="review", actor="copilot-pull-request-reviewer[bot]"),
        ]
        after["record"]["record_digest"] = C.BASE.record_digest(after["record"])
        report, _ = self.health_report([after], later, starts={"1": START})
        self.assertEqual(report["cohorts"][0]["pair_coverage_unknown"], 1)
        self.assertNotIn("pairs_matched", report["cohorts"][0])

    def test_scheduled_open_pair_uses_live_snapshot_time_before_but_not_across_window_end(self):
        end = C.parse_ts(self.window["end"])
        week = C.parse_ts(START) + timedelta(days=7)
        for now, matched in ((week, True), (end - timedelta(seconds=1), False)):
            with self.subTest(matched=matched):
                observed = now + timedelta(seconds=2, microseconds=147)
                snapshot = record(at=observed)
                benchmark = {"id": 91, "source": "comment", "actor": "custom", "head": H1, "submitted": READY,
                             "current": True, "benchmark": True, "provenance_status": "present",
                             "state": "approved", "advisory": False}
                snapshot["review_evidence"]["entries"] = [
                    benchmark, dict(benchmark, id=92, source="review", actor="copilot-pull-request-reviewer[bot]"),
                ]
                state = C.new_state(self.window, [REPO])
                _, report = C.collect_with_health(
                    state, self.protocol, self.inventory, set(), now, lambda *_: snapshot,
                    lambda *_: {"1": {}}, lambda _: None,
                    enumerate_repo=lambda *_: {"starts": {"1": START}, "unknown": set()},
                )
                self.assertEqual(report["reported_cutoff"], C.fmt_ts(now))
                cohort = report["cohorts"][0]
                self.assertEqual(cohort.get("pairs_matched", 0), int(matched))
                self.assertEqual(cohort.get("pair_coverage_unknown", 0), int(not matched))

    def test_closed_unmerged_pair_cannot_use_base_read_after_close(self):
        close = NOW + timedelta(days=2)
        later = close + timedelta(days=1)
        entry = self.observe(record(
            at=later, state="closed", closed_at=C.fmt_ts(close), base={"ref": "main", "sha": H2},
        ), now=later)
        benchmark = {"id": 91, "source": "comment", "actor": "custom", "head": H1, "submitted": READY,
                     "base_ref": "main", "base_sha": H2, "benchmark": True, "provenance_status": "present",
                     "current": True}
        native = dict(benchmark, id=92, source="review", actor="copilot-pull-request-reviewer[bot]")
        evidence = entry["record"]["review_evidence"]
        evidence["entries"] = [benchmark, native]
        self.assertEqual(evidence["at_merge_summary"]["scope"], "at_close")
        evidence["at_merge_summary"]["final_revision_refs"] = [benchmark, native]
        entry["record"]["record_digest"] = C.BASE.record_digest(entry["record"])
        report, _ = self.health_report([entry], later, starts={"1": START})
        self.assertEqual(report["cohorts"][0]["pair_coverage_unknown"], 1)
        self.assertNotIn("pairs_matched", report["cohorts"][0])

    def test_interim_snapshot_cannot_extend_pair_cutoff_past_unverified_open_state(self):
        cutoff = C.parse_ts(START) + timedelta(days=7)
        closed_at = C.fmt_ts(cutoff + timedelta(seconds=1))
        observed = cutoff + timedelta(seconds=3)
        payload = {"head": H1, "base": "main", "baseSha": BASE, "trigger": "benchmark", "outcome": "failed"}
        before = {"id": 51, "created_at": READY, "updated_at": READY,
                  "_commentEditStatusKnown": True, "_commentLastEditedAt": None,
                  "user": {"login": "spell-decomposer[bot]"},
                  "body": f"<!-- pr-review-attempt {json.dumps(payload)} -->"}
        after = dict(before, id=52, created_at=C.fmt_ts(cutoff + timedelta(seconds=2)),
                     updated_at=C.fmt_ts(cutoff + timedelta(seconds=2)),
                     body=f"<!-- pr-review-attempt {json.dumps(dict(payload, head=H2))} -->")
        for case, options in (
            ("closed", {"state": "closed", "closed_at": closed_at}),
            ("merged", {"state": "closed", "closed_at": closed_at, "merged_at": closed_at}),
            ("missing reopen", {"events": [event("closed", closed_at)]}),
            ("still open", {}),
        ):
            with self.subTest(case=case):
                snapshot = record(
                    at=observed,
                    comments=[before, after],
                    review_bot="spell-decomposer[bot]",
                    **options,
                )
                entry = self.observe(snapshot, now=observed)
                report, _ = self.health_report([entry], cutoff, starts={"1": START})
                self.assertEqual(report["reported_cutoff"], C.fmt_ts(cutoff))
                cohort = report["cohorts"][0]
                expected_assignments = 2 if case == "still open" else 1
                self.assertEqual(cohort["pairs_observed_assigned"], expected_assignments)
                self.assertEqual(cohort["pair_attrition"], expected_assignments)

    def test_health_ignores_reviews_after_a_close_followed_by_post_window_reopen(self):
        end = C.parse_ts(self.window["end"])
        closed = C.fmt_ts(end - timedelta(days=2))
        submitted = C.fmt_ts(end - timedelta(days=1))
        later = end + timedelta(days=2)
        reopened = self.observe(record(at=later, events=[event("closed", closed), event("reopened", C.fmt_ts(later), 6)]),
                                now=later)
        reopened["record"]["review_evidence"]["entries"] = [
            {"id": 91, "source": "comment", "actor": "custom", "head": H1, "submitted": submitted,
             "current": True, "benchmark": True, "provenance_status": "present", "succeeded_model": "fixture/model"},
        ]
        reopened["record"]["record_digest"] = C.BASE.record_digest(reopened["record"])
        report, _ = self.health_report([reopened], later, starts={"1": START})
        self.assertEqual(report["cohorts"][0]["attribution_unknown"], 1)
        self.assertEqual(report["cohorts"][0].get("pairs_observed_assigned", 0), 0)

    def test_refresh_cannot_reseal_corrupted_historical_references(self):
        state = C.new_state(self.window, [REPO])
        bucket = state["repositories"][REPO]
        corrupt = self.observe(record(head=H2))
        corrupt["record"]["revisions"].append({"head_sha": H1, "review_refs": [{"source": "review", "id": 99}]})
        bucket["pulls"]["1"] = corrupt
        _, report = C.collect_with_health(
            state, self.protocol, self.inventory, set(), NOW, lambda *_: record(head=H2),
            lambda *_: {"1": {}}, lambda _: None, enumerate_repo=lambda *_: {"starts": {"1": START}, "unknown": set()},
        )
        refreshed = bucket["pulls"]["1"]["record"]
        self.assertEqual([row["head_sha"] for row in refreshed["revisions"]], [H2])
        self.assertEqual(refreshed["record_digest"], C.BASE.record_digest(refreshed))
        self.assertEqual(report["blockers"][REPO]["digest_discrepancies"], {"1": ["unverified_history_after_digest_failure"]})

    def test_quiet_corruption_blocks_ordinary_runs_after_completed_window_close(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        self.window = C._window(self.protocol, START)
        cutoff = C.parse_ts(self.window["lifecycle_until"])
        state = C.new_state(self.window, [REPO, other])
        mark = C.fmt_ts(cutoff)
        for bucket in state["repositories"].values():
            bucket.update(scanned_through=mark, last_success_at=mark)
        old = self.observe(record(state="closed", closed_at=READY), now=NOW)
        old["record"]["revisions"].append({"head_sha": H2, "review_refs": [{"id": 99}]})
        state["repositories"][REPO]["pulls"]["1"] = old
        state["health"] = {"window_close": {"status": "complete"}}
        now = cutoff + timedelta(days=2)
        inventory = self.inventory
        inventory["repositories"].append({"repo": other, "default_branch": "main"})
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ledger"
            with C.locked_directory(path) as fd:
                C.save_state(path, fd, state)
            with patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                    patch.object(C.INV, "collect_inventory", return_value=inventory), \
                    patch.object(C, "datetime", Mock(wraps=datetime)) as clock, \
                    patch.object(C.HEALTH, "collect_independent", side_effect=AssertionError("not due")), \
                    patch.object(C.BASE, "collect_pr_live", side_effect=AssertionError("quiet and unlisted")), \
                    redirect_stdout(io.StringIO()) as output:
                clock.now.return_value = now
                self.assertEqual(C.main(["--day-zero", START, "--state-dir", str(path)]), 2)
                self.assertEqual(json.loads(output.getvalue())["repositories_with_unverified_history"], 1)
            with C.locked_directory(path) as fd:
                restart = C.read_state(fd)

        affected, healthy = (restart["repositories"][key] for key in (REPO, other))
        self.assertEqual(affected["unverified_history"], ["1"])
        self.assertEqual(affected["last_success_at"], mark)
        self.assertEqual(affected["scanned_through"], mark)
        self.assertEqual(healthy["last_success_at"], C.fmt_ts(now))
        self.assertEqual(restart["health"], state["health"])

        def list_with_failure(repo, _):
            if repo == REPO:
                raise C.CollectionError("fixture_listing_failure")
            return {}

        C.collect_with_health(
            restart, self.protocol, inventory, set(), now, lambda *_: record(at=now, state="closed", closed_at=READY),
            list_with_failure, lambda _: None, backfill=True,
            enumerate_repo=Mock(side_effect=AssertionError("not due")),
        )
        self.assertEqual(affected["scanned_through"], mark)
        self.assertTrue(affected["backfill_pending"])

        later = now + timedelta(hours=6)
        C.collect_with_health(
            restart, self.protocol, inventory, set(), later,
            lambda *_: record(at=later, state="closed", closed_at=READY),
            lambda repo, _: {"1": {}} if repo == REPO else {}, lambda _: None,
            enumerate_repo=Mock(side_effect=AssertionError("not due")),
        )
        self.assertEqual([row["head_sha"] for row in affected["pulls"]["1"]["record"]["revisions"]], [H1])
        self.assertTrue(affected["failed"])
        self.assertEqual(affected["unverified_history"], ["1"])
        self.assertEqual(affected["last_success_at"], mark)
        self.assertEqual(affected["scanned_through"], C.fmt_ts(later))
        self.assertFalse(affected["backfill_pending"])
        self.assertEqual(healthy["scanned_through"], C.fmt_ts(now))

    def test_missing_repository_history_cannot_be_exported_or_healthy_after_recreation(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        self.window = C._window(self.protocol, START)
        state = C.new_state(self.window, [REPO])
        now = C.parse_ts(self.window["lifecycle_until"]) + timedelta(days=2)
        state["repositories"][REPO]["scanned_through"] = C.fmt_ts(now - timedelta(days=1))
        state["health"] = {"window_close": {"status": "complete"}}
        self.inventory["repositories"].append({"repo": other, "default_branch": "main"})
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ledger"
            with C.locked_directory(path) as fd:
                C.save_state(path, fd, state)
            args = ["--day-zero", START, "--state-dir", str(path)]
            with patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                    patch.object(C.INV, "collect_inventory", return_value=self.inventory), \
                    patch.object(C, "datetime", Mock(wraps=datetime)) as clock, \
                    patch.object(C, "updated_pulls", return_value={}), \
                    patch.object(C.HEALTH, "collect_independent", side_effect=AssertionError("not due")), \
                    redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                clock.now.return_value = now
                self.assertEqual(C.main(args + ["--export-records"]), 2)
                self.assertEqual(output.getvalue(), "")
                self.assertIn("state_enrollment_history_not_verified", errors.getvalue())
                self.assertEqual(C.main(args), 2)
                self.assertEqual(json.loads(output.getvalue())["repositories_with_unverified_enrollment_history"], 1)
                output.seek(0)
                output.truncate(0)
                self.assertEqual(C.main(args + ["--export-health"]), 0)
                self.assertEqual(json.loads(output.getvalue())["current_repository_history_blockers"], [other])
            with C.locked_directory(path) as fd:
                persisted = C.read_state(fd)
        self.assertTrue(persisted["repositories"][other]["enrollment_history_missing"])
        self.assertIsNone(persisted["repositories"][other]["scanned_through"])
        self.assertEqual(persisted["health"], state["health"])

    def test_corrupted_follow_up_remains_blocked_and_is_not_replaced_by_a_new_capture(self):
        state = C.new_state(self.window, [REPO])
        now = C.parse_ts(self.window["lifecycle_until"]) + timedelta(days=2)
        merged = record(at=now, state="closed", closed_at=READY, merged_at=READY)
        entry = self.observe(merged, now=now)
        self.assertTrue(C.valid_capture(entry, "7"))
        entry["captures"]["7"]["pr"]["additions"] = 999
        original = entry["follow_up"]["7"]
        bucket = state["repositories"][REPO]
        bucket["pulls"]["1"] = entry
        bucket["scanned_through"] = self.window["lifecycle_until"]
        state["health"] = {"window_close": {"status": "complete"}}
        counts, health = C.collect_with_health(
            state, self.protocol, self.inventory, set(), now, lambda *_: merged,
            lambda *_: {"1": {}}, lambda _: None, backfill=True,
            enumerate_repo=Mock(side_effect=AssertionError("not due")),
        )
        collected = bucket["pulls"]["1"]
        self.assertEqual(counts["repositories_with_unverified_history"], 1)
        self.assertTrue(bucket["failed"])
        self.assertIsNone(health)
        self.assertEqual(collected["follow_up"]["7"], original)
        self.assertEqual(collected["captures"]["7"]["pr"]["additions"], 999)
        self.assertTrue(C.valid_capture(collected, "30"))
        self.assertEqual(self.inspect_bucket(bucket).unverified_history, {"1"})

    def test_capture_copied_to_another_milestone_stays_quarantined(self):
        state = C.new_state(self.window, [REPO])
        week = C.parse_ts(READY) + timedelta(days=7)
        month = C.parse_ts(READY) + timedelta(days=30)
        first = record(at=week, state="closed", closed_at=READY, merged_at=READY)
        entry = self.observe(first, now=week)
        entry["follow_up"]["30"] = dict(entry["follow_up"]["7"])
        entry["captures"]["30"] = entry["captures"]["7"]
        self.assertTrue(C.valid_capture(entry, "7"))
        self.assertFalse(C.valid_capture(entry, "30"))
        bucket = state["repositories"][REPO]
        bucket["pulls"]["1"] = entry
        snapshot = record(at=month, state="closed", closed_at=READY, merged_at=READY)
        C.collect(state, self.protocol, self.inventory, set(), month, lambda *_: snapshot,
                  lambda *_: {"1": {}}, lambda _: None)
        retained = bucket["pulls"]["1"]
        self.assertTrue(C.valid_capture(retained, "7"))
        self.assertFalse(C.valid_capture(retained, "30"))
        self.assertEqual(retained["follow_up"]["30"], entry["follow_up"]["30"])
        self.assertEqual(retained["captures"]["30"], entry["captures"]["30"])
        self.assertTrue(bucket["failed"])
        self.assertEqual(bucket["unverified_history"], ["1"])
        self.assertEqual(self.inspect_bucket(bucket).bad_captures, {"1": {"30"}})

    def test_capture_from_another_pull_or_repository_is_quarantined(self):
        week = C.parse_ts(READY) + timedelta(days=7)
        month = C.parse_ts(READY) + timedelta(days=30)
        for other_repo in (False, True):
            with self.subTest(other_repo=other_repo):
                state = C.new_state(self.window, [REPO])
                snapshot = record(at=week, state="closed", closed_at=READY, merged_at=READY)
                entry = self.observe(snapshot, now=week)
                other = self.observe(record(
                    1 if other_repo else 2, at=week, state="closed", closed_at=READY, merged_at=READY,
                ), now=week)
                foreign_capture = other["captures"]["7"]
                if other_repo:
                    foreign_capture["repository"]["repo"] = "mv2sa/other-fixture"
                    foreign_capture["record_digest"] = C.BASE.record_digest(foreign_capture)
                    other["follow_up"]["7"]["record_digest"] = foreign_capture["record_digest"]
                entry["follow_up"]["7"] = other["follow_up"]["7"]
                entry["captures"]["7"] = foreign_capture
                self.assertTrue(C.valid_capture(entry, "7"))
                bucket = state["repositories"][REPO]
                bucket["pulls"]["1"] = entry
                integrity = self.inspect_bucket(bucket)
                self.assertEqual(integrity.bad_captures, {"1": {"7"}})
                self.assertEqual(integrity.unverified_history, {"1"})
                refreshed = record(at=month, state="closed", closed_at=READY, merged_at=READY)
                C.collect(state, self.protocol, self.inventory, set(), month, lambda *_: refreshed,
                          lambda *_: {"1": {}}, lambda _: None)
                retained = bucket["pulls"]["1"]
                self.assertTrue(bucket["failed"])
                self.assertEqual(bucket["unverified_history"], ["1"])
                self.assertEqual(retained["captures"]["7"], foreign_capture)
                self.assertTrue(C.valid_capture(retained, "30"))

    def test_current_record_from_another_pull_cannot_replace_owned_history(self):
        week = C.parse_ts(READY) + timedelta(days=7)
        month = C.parse_ts(READY) + timedelta(days=30)
        state = C.new_state(self.window, [REPO])
        entry = self.observe(record(at=week, state="closed", closed_at=READY, merged_at=READY), now=week)
        capture = json.loads(json.dumps(entry["captures"]["7"]))
        foreign = self.observe(record(2, at=week, state="closed", closed_at=READY, merged_at=READY), now=week)
        entry["record"] = foreign["record"]
        bucket = state["repositories"][REPO]
        bucket["pulls"]["1"] = entry
        report, repairs = C.HEALTH.reconcile(
            state, self.protocol, {REPO: {"starts": {"1": START}, "unknown": set()}}, week,
            C.OBS, C.BASE, C.LEDGER, C.valid_capture, C.parse_ts, C.fmt_ts,
        )
        self.assertEqual(report["blockers"][REPO]["digest_discrepancies"], {"1": ["record_identity"]})
        self.assertEqual(repairs, {REPO: {"1"}})

        counts = C.collect(state, self.protocol, self.inventory, set(), month, lambda *_: record(2, at=month),
                           lambda *_: {"1": {}}, lambda _: None)
        self.assertEqual(counts["mismatched_pulls"], 1)
        self.assertEqual(bucket["pending_pulls"], ["1"])
        self.assertIs(bucket["pulls"]["1"], entry)

        refreshed = record(at=month, state="closed", closed_at=READY, merged_at=READY)
        C.collect(state, self.protocol, self.inventory, set(), month, lambda *_: refreshed,
                  lambda *_: {"1": {}}, lambda _: None)
        repaired = bucket["pulls"]["1"]
        self.assertEqual(repaired["record"]["pr"]["number"], 1)
        self.assertEqual(repaired["captures"]["7"], capture)
        self.assertTrue(C.valid_capture(repaired, "7"))
        self.assertEqual(bucket["unverified_history"], ["1"])

    def test_corrupt_current_record_does_not_skip_unblocked_follow_up_after_lifecycle_cutoff(self):
        cutoff = C.parse_ts(self.window["lifecycle_until"])
        merge = cutoff - timedelta(days=10)
        week = merge + timedelta(days=7)
        month = merge + timedelta(days=30)
        merged_at = C.fmt_ts(merge)
        for corrupt in (None, record(2, at=week, state="closed", closed_at=merged_at, merged_at=merged_at)):
            with self.subTest(missing_record=corrupt is None):
                state = C.new_state(self.window, [REPO])
                first = record(at=week, state="closed", closed_at=merged_at, merged_at=merged_at)
                entry = self.observe(first, now=week)
                capture = json.loads(json.dumps(entry["captures"]["7"]))
                entry["record"] = corrupt
                bucket = state["repositories"][REPO]
                bucket["scanned_through"] = C.fmt_ts(cutoff)
                bucket["pulls"]["1"] = entry
                fetch = Mock(return_value=record(at=month, state="closed", closed_at=merged_at, merged_at=merged_at))
                C.collect(state, self.protocol, self.inventory, set(), month, fetch,
                          Mock(side_effect=AssertionError("scan period ended")), lambda _: None)
                fetch.assert_called_once_with(REPO, 1)
                repaired = bucket["pulls"]["1"]
                self.assertEqual(repaired["captures"]["7"], capture)
                self.assertTrue(C.valid_capture(repaired, "7"))
                self.assertTrue(C.valid_capture(repaired, "30"))
                self.assertEqual(repaired["follow_up"]["30"]["captured_at"], C.fmt_ts(month))
                self.assertTrue(bucket["failed"])
                self.assertEqual(bucket["unverified_history"], ["1"])
                self.assertEqual(bucket["scanned_through"], C.fmt_ts(cutoff))

    def test_canonical_deadline_recovers_after_cutoff_without_reusing_damaged_history(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        self.inventory["repositories"].append({"repo": other, "default_branch": "main"})
        self.window = C._window(self.protocol, START)
        cutoff = C.parse_ts(self.window["lifecycle_until"])
        merge = cutoff - timedelta(days=10)
        week, month = merge + timedelta(days=7), merge + timedelta(days=30)
        merged_at = C.fmt_ts(merge)
        first = record(at=week, state="closed", closed_at=merged_at, merged_at=merged_at)
        for defect in ("pending", "missing", "history", "history_element", "frozen_start", "current"):
            with self.subTest(defect=defect):
                entry = self.observe(first, now=week)
                saved = json.loads(json.dumps(entry["captures"]["7"]))
                if defect == "missing":
                    del entry["follow_up"]["30"]
                else:
                    entry["follow_up"]["30"]["due_at"] = self.window["expires_at"]
                if defect == "history":
                    entry["observations"] = None
                if defect == "history_element":
                    entry["observations"].append(None)
                if defect == "frozen_start":
                    del entry["record"]["collection_evidence"]["start"]["eligibility"]
                    entry["record"]["record_digest"] = C.BASE.record_digest(entry["record"])
                if defect == "current":
                    entry["record"] = None
                state = C.new_state(self.window, [REPO, other])
                for bucket in state["repositories"].values():
                    bucket["scanned_through"] = C.fmt_ts(cutoff)
                bucket = state["repositories"][REPO]
                bucket["pulls"]["1"] = entry
                no_scan = Mock(side_effect=AssertionError("lifecycle scan complete"))
                no_fetch = Mock(side_effect=AssertionError("canonical date not reached"))
                C.collect(state, self.protocol, self.inventory, set(), month - timedelta(hours=1),
                          no_fetch, no_scan, lambda _: None)
                no_fetch.assert_not_called()
                self.assertEqual(bucket["unverified_history"], ["1"])
                self.assertFalse(C.valid_capture(bucket["pulls"]["1"], "30"))

                retry = Mock(side_effect=RuntimeError("source unavailable"))
                C.collect(state, self.protocol, self.inventory, set(), month, retry, no_scan, lambda _: None)
                retry.assert_called_once_with(REPO, 1)
                self.assertEqual(bucket["pending_pulls"], ["1"])
                self.assertEqual(bucket["pulls"]["1"]["captures"]["7"], saved)
                restart = json.loads(json.dumps(state))
                later = month + timedelta(hours=1)
                owned = Mock(return_value=record(at=later, state="closed", closed_at=merged_at, merged_at=merged_at))
                C.collect(restart, self.protocol, self.inventory, set(), later, owned, no_scan, lambda _: None)
                owned.assert_called_once_with(REPO, 1)
                affected, healthy = (restart["repositories"][key] for key in (REPO, other))
                refreshed = affected["pulls"]["1"]
                self.assertEqual(refreshed["captures"]["7"], saved)
                self.assertTrue(C.valid_capture(refreshed, "30"))
                self.assertEqual(refreshed["follow_up"]["30"]["captured_at"], C.fmt_ts(later))
                self.assertEqual(affected["scanned_through"], C.fmt_ts(cutoff))
                self.assertEqual(affected["pending_pulls"], [])
                self.assertTrue(affected["failed"])
                self.assertEqual(self.inspect_bucket(affected).unverified_history, {"1"})
                self.assertEqual(healthy["last_success_at"], C.fmt_ts(later))

    def test_malformed_pull_rows_are_quarantined_across_collection_health_and_export(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        self.inventory["repositories"].append({"repo": other, "default_branch": "main"})
        self.window = C._window(self.protocol, START)
        state = C.new_state(self.window, [REPO, other])
        state["repositories"][REPO]["pulls"] = {"1": None, "2": ["damaged"]}
        state["health"] = {"window_close": {"status": "complete"}}
        now = C.parse_ts(self.window["lifecycle_until"]) + timedelta(days=1)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ledger"
            with C.locked_directory(path) as fd:
                C.save_state(path, fd, state)
            args = ["--day-zero", START, "--state-dir", str(path)]
            with patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                    patch.object(C.INV, "collect_inventory", return_value=self.inventory), \
                    patch.object(C, "updated_pulls", side_effect=lambda repo, _: {"1": {}, "2": {}} if repo == REPO else {}), \
                    patch.object(C.BASE.REV, "resolve_review_bot", side_effect=AssertionError("quarantined pulls")), \
                    patch.object(C.BASE, "collect_pr_live", side_effect=AssertionError("quarantined pulls")), \
                    patch.object(C, "datetime", Mock(wraps=datetime)) as clock:
                clock.now.return_value = now
                with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                    self.assertEqual(C.main(args + ["--export-records"]), 2)
                    self.assertEqual(output.getvalue(), "")
                    self.assertEqual(errors.getvalue().strip(), "state_pull_history_not_verified")
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(C.main(args + ["--export-health"]), 0)
                    self.assertEqual(json.loads(output.getvalue())["current_integrity_blockers"], {REPO: ["1", "2"]})
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(C.main(args), 2)
                    self.assertEqual(json.loads(output.getvalue())["repositories_with_unverified_history"], 1)
            with C.locked_directory(path) as fd:
                restored = C.read_state(fd)

        affected = restored["repositories"][REPO]
        self.assertEqual(affected["pulls"], {"1": None, "2": ["damaged"]})
        self.assertEqual(affected["unverified_history"], ["1", "2"])
        self.assertEqual(restored["repositories"][other]["last_success_at"], C.fmt_ts(now))
        independent = {repo: {"starts": {}, "unknown": set()} for repo in (REPO, other)}
        report, _ = C.HEALTH.reconcile(restored, self.protocol, independent, now, C.OBS, C.BASE, C.LEDGER,
                                      C.valid_capture, C.parse_ts, C.fmt_ts)
        self.assertEqual(report["blockers"][REPO]["digest_discrepancies"],
                         {key: ["follow_up_capture", "record_identity"] for key in ("1", "2")})
        self.assertNotIn(other, report["blockers"])

    def test_scheduled_health_quarantines_malformed_milestone_without_stopping_other_repositories(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        self.inventory["repositories"].append({"repo": other, "default_branch": "main"})
        self.window = C._window(self.protocol, START)
        now = C.parse_ts(READY) + timedelta(days=8)
        snapshot = record(at=now, state="closed", closed_at=READY, merged_at=READY)
        for damage in ("missing_snapshot", "retained_snapshot", "invalid_maps"):
            with self.subTest(damage=damage):
                state = C.new_state(self.window, [REPO, other])
                entry = self.observe(snapshot, now=now)
                entry["follow_up"]["7"] = None
                if damage == "missing_snapshot":
                    del entry["captures"]["7"]
                if damage == "invalid_maps":
                    entry["follow_up"] = None
                    entry["captures"] = []
                original_metadata = json.loads(json.dumps(entry["follow_up"]))
                original_captures = json.loads(json.dumps(entry["captures"]))
                affected, healthy = state["repositories"][REPO], state["repositories"][other]
                affected["pulls"]["1"] = entry
                counts, report = C.collect_with_health(
                    state, self.protocol, self.inventory, set(), now, lambda *_: snapshot,
                    lambda repo, _: {"1": {}} if repo == REPO else {}, lambda _: None,
                    enumerate_repo=lambda repo, *_: {"starts": {"1": START} if repo == REPO else {}, "unknown": set()},
                )
                self.assertEqual(counts["repositories_with_unverified_history"], 1)
                self.assertIn("follow_up_capture", report["blockers"][REPO]["digest_discrepancies"]["1"])
                self.assertTrue(affected["failed"])
                self.assertEqual(affected["unverified_history"], ["1"])
                retained = affected["pulls"]["1"]
                self.assertEqual(retained["follow_up"], original_metadata)
                self.assertEqual(retained["captures"], original_captures)
                self.assertEqual(healthy["last_success_at"], C.fmt_ts(now))

    def test_unreadable_repository_is_preserved_while_another_repository_collects(self):
        other = "mv2sa/other-fixture"
        self.protocol["enrolled_repositories"]["repositories"][other] = self.config
        self.inventory["repositories"].append({"repo": other, "default_branch": "main"})
        self.window = C._window(self.protocol, START)
        for damage in (None, {"pulls": None}, {"pulls": {"not-a-pr": None}},
                       {"pending_pulls": None}, {"unverified_history": ["not-a-pr"]}, {"policy": [None]},
                       {"scanned_through": "0001-01-01T00:00:00Z"},
                       {"scanned_through": "2099-01-01T00:00:00Z"},
                       {"last_success_at": "2099-01-01T00:00:00Z"}):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as temporary:
                state = C.new_state(self.window, [REPO, other])
                original = dict(state["repositories"][REPO], **damage) if damage is not None else None
                state["repositories"][REPO] = original
                path = Path(temporary) / "ledger"
                with C.locked_directory(path) as fd:
                    C.save_state(path, fd, state)
                args = ["--day-zero", START, "--state-dir", str(path)]
                with patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                        patch.object(C.INV, "collect_inventory", return_value=self.inventory), \
                        patch.object(C, "updated_pulls", return_value={}) as enumerate_pulls, \
                        patch.object(C.HEALTH, "collect_independent", return_value={
                            repo: {"starts": {}, "unknown": set()} for repo in (REPO, other)
                        }), \
                        patch.object(C, "datetime", Mock(wraps=datetime)) as clock:
                    clock.now.return_value = NOW
                    with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                        self.assertEqual(C.main(args + ["--export-records"]), 2)
                        self.assertEqual(output.getvalue(), "")
                        self.assertEqual(errors.getvalue().strip(), "state_repository_history_not_verified")
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(C.main(args), 2)
                        self.assertEqual(json.loads(output.getvalue())["repositories_with_unreadable_history"], 1)
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(C.main(args + ["--export-health"]), 0)
                        health = json.loads(output.getvalue())
                        self.assertEqual(health["current_repository_history_blockers"], [REPO])
                        self.assertEqual(health["day_zero"]["blockers"], {REPO: {"repository_history_not_verified": True}})
                        self.assertTrue(health["day_zero"]["independent_total_is_lower_bound"])
                self.assertEqual([call.args[0] for call in enumerate_pulls.call_args_list], [other])
                with C.locked_directory(path) as fd:
                    restored = C.read_state(fd)["repositories"]
                self.assertEqual(restored[REPO], original)
                self.assertEqual(restored[other]["scanned_through"], C.fmt_ts(NOW))

    def test_read_timestamps_and_latest_observation_cannot_disagree(self):
        for key, value in (("collected_at", C.fmt_ts(NOW + timedelta(days=30))),
                           ("first_observed_at", "2027-01-02T03:00:00Z"), ("state", "merged"),
                           ("head_sha", H2), ("base_sha", H2), ("draft", True)):
            with self.subTest(key=key):
                entry = self.observe(record())
                if key in ("collected_at", "first_observed_at"):
                    entry["record"][key] = value
                    self.assertEqual(C.BASE.record_digest(entry["record"]), entry["record"]["record_digest"])
                else:
                    entry["observations"][-1][key] = value
                self.assertEqual(self.inspect_bucket({"pulls": {"1": entry}}).corrupt, {"1": "observation_history"})

    def test_capture_must_describe_its_actual_read_in_the_active_window(self):
        week = C.parse_ts(READY) + timedelta(days=7)
        for defect in ("missing_first_read", "shifted_read", "foreign_window", "foreign_protocol"):
            with self.subTest(defect=defect):
                entry = self.observe(record(at=week, state="closed", closed_at=READY, merged_at=READY), now=week)
                capture = entry["captures"]["7"]
                if defect == "missing_first_read":
                    del capture["first_observed_at"]
                elif defect == "shifted_read":
                    capture["collected_at"] = C.fmt_ts(week - timedelta(seconds=1))
                else:
                    start = capture["collection_evidence"]["start"]
                    if defect == "foreign_window":
                        start["window_start"] = "2026-12-31T00:00:00Z"
                    else:
                        start["protocol_digest"] = "a" * 64
                    capture["record_digest"] = C.BASE.record_digest(capture)
                    entry["follow_up"]["7"]["record_digest"] = capture["record_digest"]
                    self.assertTrue(C.valid_capture(entry, "7"))
                self.assertEqual(self.inspect_bucket({"pulls": {"1": entry}}).bad_captures, {"1": {"7"}})

    def test_export_rejects_both_corrupt_current_record_and_unverified_replacement(self):
        state = C.new_state(self.window, [REPO])
        entry = self.observe(record())
        entry["record"]["pr"]["additions"] += 1
        state["repositories"][REPO]["pulls"]["1"] = entry
        later = NOW + timedelta(days=1)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ledger"
            with patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                    patch.object(C, "datetime", Mock(wraps=datetime)) as clock:
                clock.now.return_value = later
                for rebuilt in (False, True):
                    with self.subTest(rebuilt=rebuilt):
                        if rebuilt:
                            C.collect(state, self.protocol, self.inventory, set(), later,
                                      lambda *_: record(at=later), lambda *_: {"1": {}}, lambda _: None)
                            current = state["repositories"][REPO]["pulls"]["1"]["record"]
                            self.assertEqual(current["record_digest"], C.BASE.record_digest(current))
                        with C.locked_directory(path) as fd:
                            C.save_state(path, fd, state)
                        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                            self.assertEqual(C.main(["--day-zero", START, "--state-dir", str(path), "--export-records"]), 2)
                        self.assertEqual(output.getvalue(), "")
                        self.assertEqual(errors.getvalue().strip(), "state_pull_history_not_verified")

    def test_replacing_corrupt_current_record_keeps_verified_earlier_milestones(self):
        state = C.new_state(self.window, [REPO])
        week = C.parse_ts(READY) + timedelta(days=7)
        month = C.parse_ts(READY) + timedelta(days=30)
        first = record(at=week, state="closed", closed_at=READY, merged_at=READY)
        entry = self.observe(first, now=week)
        before = json.loads(json.dumps(entry["captures"]["7"]))
        metadata = dict(entry["follow_up"]["7"])
        entry["record"]["pr"]["additions"] = 999
        bucket = state["repositories"][REPO]
        bucket["pulls"]["1"] = entry
        refreshed = record(at=month, state="closed", closed_at=READY, merged_at=READY)
        C.collect(state, self.protocol, self.inventory, set(), month, lambda *_: refreshed,
                  lambda *_: {"1": {}}, lambda _: None)
        recovered = bucket["pulls"]["1"]
        self.assertEqual(recovered["captures"]["7"], before)
        self.assertEqual(recovered["follow_up"]["7"], metadata)
        self.assertTrue(C.valid_capture(recovered, "7"))
        self.assertTrue(C.valid_capture(recovered, "30"))
        self.assertEqual(recovered["follow_up"]["30"]["captured_at"], C.fmt_ts(month))
        self.assertTrue(bucket["failed"])
        self.assertEqual(bucket["unverified_history"], ["1"])

    def test_recovery_preserves_verified_refs_and_follow_up_obligations_after_later_exclusion(self):
        cutoff = C.parse_ts(self.window["lifecycle_until"])
        merge = cutoff - timedelta(days=10)
        week = merge + timedelta(days=7)
        merged_at = C.fmt_ts(merge)
        review = {"id": 77, "commit_id": H1, "submitted_at": READY, "state": "COMMENTED",
                  "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"}}
        for wrapper_only in (False, True):
            with self.subTest(wrapper_only=wrapper_only):
                state = C.new_state(self.window, [REPO])
                first = record(at=week, state="closed", closed_at=merged_at, merged_at=merged_at, reviews=[review])
                entry = self.observe(first, now=week)
                saved_capture = json.loads(json.dumps(entry["captures"]["7"]))
                if wrapper_only:
                    later = week + timedelta(hours=1)
                    current = record(at=later, state="closed", closed_at=merged_at, merged_at=merged_at,
                                     reviews=[dict(review, id=78)])
                    entry = self.observe(current, previous=entry, now=later)
                    entry["observations"] = None
                else:
                    entry["record"]["pr"]["additions"] = 999
                state["repositories"][REPO].update(pulls={"1": entry}, scanned_through=C.fmt_ts(cutoff))
                for days in (30, 90):
                    now = merge + timedelta(days=days)
                    state = json.loads(json.dumps(state))
                    bucket = state["repositories"][REPO]
                    snapshot = record(at=now, state="closed", closed_at=merged_at, merged_at=merged_at,
                                      labels=[{"name": "pilot:synthetic"}])
                    C.collect(state, self.protocol, self.inventory, set(), now, lambda *_: snapshot,
                              Mock(side_effect=AssertionError("scan period ended")), lambda _: None)
                    refreshed = bucket["pulls"]["1"]
                    self.assertEqual(refreshed["eligibility"], "eligible")
                    self.assertEqual(refreshed["captures"]["7"], saved_capture)
                    self.assertTrue(C.valid_capture(refreshed, str(days)))
                    refs = {r["id"]: r["current"] for rev in refreshed["record"]["revisions"] for r in rev["review_refs"]}
                    self.assertEqual(refs, {77: False, 78: False} if wrapper_only else {77: False})
                    self.assertEqual(bucket["unverified_history"], ["1"])
                    self.assertNotIn("pending_conflicts", bucket)
                    self.assertTrue(bucket["failed"])

    def test_conflicting_verified_merge_evidence_is_not_overwritten(self):
        week = C.parse_ts(READY) + timedelta(days=7)
        later = week + timedelta(days=30)
        first = self.observe(record(at=week, state="closed", closed_at=READY, merged_at=READY), now=week)
        different_merge = C.fmt_ts(C.parse_ts(READY) + timedelta(days=1))
        later_record = record(at=later, state="closed", closed_at=different_merge, merged_at=different_merge)
        entry = self.observe(later_record, now=later)
        entry["captures"]["7"] = first["captures"]["7"]
        entry["follow_up"]["7"] = first["follow_up"]["7"]
        state = C.new_state(self.window, [REPO])
        bucket = state["repositories"][REPO]
        bucket["pulls"]["1"] = entry
        self.assertEqual(self.inspect_bucket(bucket).conflicting, {"1"})
        untouched = json.loads(json.dumps(entry))
        C.collect(state, self.protocol, self.inventory, set(), later,
                  Mock(side_effect=AssertionError("conflicting history cannot be rebuilt")),
                  lambda *_: {"1": {}}, lambda _: None)
        self.assertEqual(bucket["pulls"]["1"], untouched)
        self.assertEqual(bucket["unverified_history"], ["1"])

    def test_damaged_and_verified_milestones_survive_conflicting_terminal_refresh(self):
        state = C.new_state(self.window, [REPO])
        week = C.parse_ts(READY) + timedelta(days=7)
        month = C.parse_ts(READY) + timedelta(days=30)
        quarter = C.parse_ts(READY) + timedelta(days=90)
        first = record(at=week, state="closed", closed_at=READY, merged_at=READY)
        original = self.observe(first, now=week)
        month_record = record(at=month, state="closed", closed_at=READY, merged_at=READY)
        original = self.observe(month_record, previous=original, now=month)
        original["captures"]["30"]["pr"]["deletions"] = 999
        original["record"]["pr"]["additions"] = 999
        history = json.loads(json.dumps(original["captures"]))
        metadata = json.loads(json.dumps(original["follow_up"]))
        state["repositories"][REPO]["pulls"]["1"] = original
        eligible = record(at=quarter, state="closed", closed_at=READY, merged_at=READY)
        C.collect(state, self.protocol, self.inventory, set(), quarter, lambda *_: eligible,
                  lambda *_: {"1": {}}, lambda _: None)
        restart = json.loads(json.dumps(state))
        rebuilt = restart["repositories"][REPO]["pulls"]["1"]
        self.assertEqual(rebuilt["captures"]["7"], history["7"])
        self.assertEqual(rebuilt["captures"]["30"], history["30"])
        self.assertEqual(rebuilt["follow_up"]["7"], metadata["7"])
        self.assertEqual(rebuilt["follow_up"]["30"], metadata["30"])
        self.assertEqual(rebuilt["follow_up"]["90"]["captured_at"], C.fmt_ts(quarter))
        self.assertTrue(C.valid_capture(rebuilt, "90"))

        later = quarter + timedelta(hours=6)
        no_longer_merged = record(at=later, state="closed", closed_at=READY)
        C.collect(restart, self.protocol, self.inventory, set(), later, lambda *_: no_longer_merged,
                  lambda *_: self.fail("explicit repair must not enumerate"), lambda _: None, repair={REPO: {"1"}})
        bucket = restart["repositories"][REPO]
        replaced = bucket["pulls"]["1"]
        self.assertEqual(replaced["record"]["pr"]["state"], "merged")
        self.assertEqual(bucket["pending_pulls"], [])
        self.assertEqual(bucket["conflict_evidence"],
                         {"1": {"kind": "merge", "reported_at": None, "event_id": None, "observed_at": C.fmt_ts(later)}})
        report, repairs = C.HEALTH.reconcile(
            restart, self.protocol, {REPO: {"starts": {"1": START}, "unknown": set()}}, later,
            C.OBS, C.BASE, C.LEDGER, C.valid_capture, C.parse_ts, C.fmt_ts,
        )
        self.assertEqual(report["blockers"][REPO]["unresolved_source_conflicts"], ["1"])
        self.assertEqual(report["blockers"][REPO]["missing_starts"], ["1"])
        self.assertEqual(repairs, {})
        self.assertEqual(replaced["captures"], rebuilt["captures"])
        self.assertEqual(replaced["follow_up"], rebuilt["follow_up"])
        self.assertTrue(C.valid_capture(replaced, "7"))
        self.assertFalse(C.valid_capture(replaced, "30"))
        self.assertTrue(C.valid_capture(replaced, "90"))
        integrity = self.inspect_bucket(bucket)
        self.assertEqual(integrity.bad_captures, {"1": {"30"}})
        self.assertEqual(integrity.unverified_history, {"1"})

    def test_partial_read_preserves_merge_conflicts_across_restart(self):
        week = C.parse_ts(READY) + timedelta(days=7)
        later = week + timedelta(days=1)
        changed_merge = C.fmt_ts(C.parse_ts(READY) + timedelta(hours=1))
        for reported, stale, prior_partial, conflicting in (
            (changed_merge, False, False, True),
            (changed_merge, True, False, True),
            (None, False, False, True),
            (None, False, True, True),
            (None, True, False, False),
            (READY, False, False, False),
        ):
            with self.subTest(reported=reported, stale=stale, prior_partial=prior_partial), \
                    tempfile.TemporaryDirectory() as temporary, \
                    patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                    patch.object(C, "datetime", Mock(wraps=datetime)) as clock:
                clock.now.return_value = later
                state = C.new_state(self.window, [REPO])
                bucket = state["repositories"][REPO]
                first = record(at=week, state="closed", closed_at=READY, merged_at=READY)
                outage = {"section": "review_evidence", "field": "reviews", "reason": "api_timeout"}
                if prior_partial:
                    first["missing_data"].append(outage)
                bucket["pulls"]["1"] = self.observe(first, now=week)
                before = json.loads(json.dumps(bucket["pulls"]["1"]))
                self.assertEqual(before["source_failed"], prior_partial)
                self.assertEqual(bool(before["captures"]), not prior_partial)
                partial = record(at=later, state="closed", closed_at=reported or READY, merged_at=reported,
                                 updated_at=READY if stale else C.fmt_ts(later))
                partial["missing_data"].append(outage)
                C.collect(state, self.protocol, self.inventory, set(), later, lambda *_: partial,
                          lambda *_: {"1": {}}, lambda _: None)
                self.assertEqual(bucket["pulls"]["1"], before)
                self.assertTrue(bucket["failed"])
                if conflicting:
                    self.assertEqual(bucket["conflict_evidence"], {"1": {
                        "kind": "merge", "reported_at": reported,
                        "observed_at": C.fmt_ts(later), "event_id": None,
                    }})
                else:
                    self.assertNotIn("conflict_evidence", bucket)
                    self.assertEqual(bucket["pending_pulls"], ["1"])

                path = Path(temporary) / "ledger"
                with C.locked_directory(path) as fd:
                    C.save_state(path, fd, state)
                with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                    result = C.main(["--day-zero", START, "--state-dir", str(path), "--export-records"])
                    if conflicting:
                        self.assertEqual(result, 2)
                        self.assertEqual(output.getvalue(), "")
                        self.assertEqual(errors.getvalue().strip(), "state_pull_history_not_verified")
                    else:
                        self.assertEqual(result, 0)
                        self.assertEqual(json.loads(output.getvalue()), [before["record"]])

    def test_missing_contradictory_event_on_a_later_read_cannot_clear_export_quarantine(self):
        cutoff = C.parse_ts(self.window["lifecycle_until"])
        merge = cutoff - timedelta(days=10)
        week, month = merge + timedelta(days=7), merge + timedelta(days=30)
        merged_at = C.fmt_ts(merge)
        created = C.fmt_ts(C.parse_ts(START) - timedelta(days=1))
        earlier = C.fmt_ts(C.parse_ts(START) - timedelta(hours=12))
        first = self.observe(record(at=week, created=created, state="closed", closed_at=merged_at, merged_at=merged_at,
                                    events=[event("ready_for_review")]), now=week)
        self.assertEqual(first["start_at"], READY)
        self.assertTrue(C.valid_capture(first, "7"))
        state = C.new_state(self.window, [REPO])
        bucket = state["repositories"][REPO]
        bucket.update(scanned_through=C.fmt_ts(cutoff), pulls={"1": first})
        original = json.loads(json.dumps(first))
        fresh = record(at=month, created=created, state="closed", closed_at=merged_at, merged_at=merged_at,
                       events=[event("ready_for_review"), event("ready_for_review", earlier, 4)])
        self.assertEqual(C.review_start(fresh)[0], earlier)
        counts = C.collect(state, self.protocol, self.inventory, set(), month, lambda *_: fresh,
                           Mock(side_effect=AssertionError("scan period ended")), lambda _: None)
        self.assertEqual(counts["conflicting_pulls"], 1)
        self.assertEqual(bucket["pending_pulls"], [])
        self.assertEqual(bucket["pending_conflicts"], ["1"])
        expected_conflict = {"kind": "start", "reported_at": earlier, "event_id": 4, "observed_at": C.fmt_ts(month)}
        self.assertEqual(bucket["conflict_evidence"], {"1": expected_conflict})
        self.assertTrue(bucket["failed"])
        self.assertEqual(bucket["pulls"]["1"], original)
        self.assertNotIn("30", bucket["pulls"]["1"]["captures"])
        self.assertEqual(self.inspect_bucket(bucket).unverified_history, set())

        later = month + timedelta(hours=1)
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(C.OBS, "validate_protocol", return_value=self.protocol), \
                patch.object(C, "datetime", Mock(wraps=datetime)) as clock:
            clock.now.return_value = later
            path = Path(temporary) / "ledger"
            args = ["--day-zero", START, "--state-dir", str(path), "--export-records"]
            with C.locked_directory(path) as fd:
                C.save_state(path, fd, state)
                restored = C.read_state(fd)
            with redirect_stdout(io.StringIO()) as records, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(C.main(args), 2)
                self.assertEqual(records.getvalue(), "")
                self.assertEqual(errors.getvalue().strip(), "state_pull_history_not_verified")

            fresh = record(at=later, created=created, state="closed", closed_at=merged_at, merged_at=merged_at,
                           events=[event("ready_for_review")])
            fetch = Mock(return_value=fresh)
            C.collect(restored, self.protocol, self.inventory, set(), later, fetch,
                      Mock(side_effect=AssertionError("scan period ended")), lambda _: None)
            fetch.assert_not_called()
            repaired = restored["repositories"][REPO]
            self.assertEqual(repaired["pending_conflicts"], ["1"])
            self.assertEqual(repaired["conflict_evidence"], {"1": expected_conflict})
            self.assertEqual(repaired["pulls"]["1"], original)
            with C.locked_directory(path) as fd:
                C.save_state(path, fd, restored)
            with redirect_stdout(io.StringIO()) as records, redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(C.main(args), 2)
                self.assertEqual(records.getvalue(), "")
                self.assertEqual(errors.getvalue().strip(), "state_pull_history_not_verified")

if __name__ == "__main__":
    unittest.main()
