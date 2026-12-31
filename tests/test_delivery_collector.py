"""Offline collection, privacy, and recovery checks using sanitized GitHub-shaped inputs."""

import importlib.util
import json
import stat
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch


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
    "id": 81, "user": {"login": "github-actions[bot]"}, "created_at": READY,
    "body": '<h3>Code Review Summary</h3>\n#### Convergence checkpoint (round 4 of 4)\n'
            f'<!-- pr-review-meta {{"head":"{H1}","verdict":"needs-changes","round":4,"tradeoff":true}} -->',
}


def event(kind, at=READY, number=5, **fields):
    return {"event": kind, "created_at": at, "id": number, **fields}


def record(number=1, *, at=NOW, events=(), comments=(), reviews=(), timeline=True,
           created=START, head=H1, draft=False, state="open", merged_at=None, **fields):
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
    )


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

    def observe(self, value, *, previous=None, now=NOW):
        private = C.private_record(value, {REPO}, {"size:S"})
        return C.save_observation(previous, private, self.window, self.config, set(), now)

    def test_first_ready_of_old_draft_survives_repeated_draft_transitions(self):
        snapshot = record(created="2026-12-17T10:00:00Z", draft=True, events=[
            event("ready_for_review"), event("convert_to_draft", "2027-01-02T01:30:00Z", 6)
        ])
        entry = self.observe(snapshot)
        self.assertEqual((entry["start_at"], entry["eligibility"]), (READY, "eligible"))
        normalized = C.OBS._normalize_record(entry["record"], self.protocol, 0)
        self.assertEqual(normalized["eligible_start_at"], READY)

    def test_draft_detection_and_half_open_boundary(self):
        self.assertIsNone(self.observe(record(draft=True)))
        self.assertIsNone(self.observe(record(created=self.window["end"])))
        self.assertIsNone(self.observe(record(created="2026-12-31T23:59:59Z")))
        entry = self.observe(record(draft=True, events=[event("convert_to_draft")]))
        normalized = C.OBS._normalize_record(entry["record"], self.protocol, 0)
        self.assertEqual(normalized["eligible_start_at"], START)
        self.assertFalse(normalized["draft_never_ready"])
        self.assertEqual(self.observe(record(timeline=False))["eligibility"], "unknown_start")

    def test_clear_cap_and_closed_reopened_outcomes_are_distinct(self):
        capped = self.observe(record(comments=[CAP]))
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
        self.assertEqual(self.observe(record(comments=[spoof]))["observations"][-1]["detail"], "open")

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
        merged = record(state="closed", merged_at=READY)
        entry = self.observe(merged)
        self.assertIsNone(entry["follow_up"]["7"]["captured_at"])
        for days in (7, 30, 90):
            evaluated = C.parse_ts(READY) + timedelta(days=days)
            self.assertTrue(C.due_for_refresh(entry, self.window, evaluated))
            entry = self.observe(merged, previous=entry, now=evaluated)
            self.assertEqual(entry["follow_up"][str(days)]["captured_at"], C.fmt_ts(evaluated))
            self.assertEqual(entry["record"]["follow_up"]["observation_windows"][f"d{days}"]["status"],
                             "not_evaluated")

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

    def test_expired_window_purges_without_contacting_github(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state"
            protocol = Path(temporary) / "protocol.json"
            protocol.write_text((ROOT / "policy/observation-protocol.json").read_text())
            original = C.OBS.validate_protocol(json.loads(protocol.read_text()))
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


if __name__ == "__main__":
    unittest.main()
