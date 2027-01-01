"""Offline collection, privacy, and recovery checks using sanitized GitHub-shaped inputs."""

import importlib.util
import io
import json
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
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


def record(number=1, *, at=NOW, events=(), comments=(), reviews=(), timeline=True,
           created=START, head=H1, draft=False, state="open", merged_at=None, central_reviewer=None, **fields):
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
        excluded = set(self.protocol["exclusions"]["excluded_labels"])
        private = C.private_record(value, {REPO}, {"size:S"} | excluded)
        return C.save_observation(previous, private, self.window, self.protocol, excluded, now,
                                   policy_available=True)

    def inspect_bucket(self, bucket):
        return C.LEDGER.repository_integrity(REPO, bucket, self.window, C.BASE.record_digest,
                                             C.valid_capture, C.parse_ts)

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
        self.assertEqual(len({capture["record_digest"] for capture in entry["captures"].values()}), 1)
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
                    redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                clock.now.return_value = now
                self.assertEqual(C.main(args + ["--export-records"]), 2)
                self.assertEqual(output.getvalue(), "")
                self.assertIn("state_enrollment_history_not_verified", errors.getvalue())
                self.assertEqual(C.main(args), 2)
                self.assertEqual(json.loads(output.getvalue())["repositories_with_unverified_enrollment_history"], 1)
            with C.locked_directory(path) as fd:
                persisted = C.read_state(fd)
        self.assertTrue(persisted["repositories"][other]["enrollment_history_missing"])
        self.assertIsNone(persisted["repositories"][other]["scanned_through"])
        self.assertEqual(persisted["health"], state["health"])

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

    def test_malformed_pull_rows_are_quarantined_across_collection_and_export(self):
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
                    self.assertEqual(C.main(args), 2)
                    self.assertEqual(json.loads(output.getvalue())["repositories_with_unverified_history"], 1)
            with C.locked_directory(path) as fd:
                restored = C.read_state(fd)

        affected = restored["repositories"][REPO]
        self.assertEqual(affected["pulls"], {"1": None, "2": ["damaged"]})
        self.assertEqual(affected["unverified_history"], ["1", "2"])
        self.assertEqual(restored["repositories"][other]["last_success_at"], C.fmt_ts(now))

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
                        patch.object(C, "datetime", Mock(wraps=datetime)) as clock:
                    clock.now.return_value = NOW
                    with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as errors:
                        self.assertEqual(C.main(args + ["--export-records"]), 2)
                        self.assertEqual(output.getvalue(), "")
                        self.assertEqual(errors.getvalue().strip(), "state_repository_history_not_verified")
                    with redirect_stdout(io.StringIO()) as output:
                        self.assertEqual(C.main(args), 2)
                        self.assertEqual(json.loads(output.getvalue())["repositories_with_unreadable_history"], 1)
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
