"""Focused offline regression tests for scripts/delivery-baseline.py (items 4.1 and 4.2)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "delivery-baseline.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("delivery_baseline", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


db = _load_module()

H1 = "1" * 40
H2 = "2" * 40
H3 = "3" * 40
BASE = "b" * 40
MERGE_COMMIT = "c" * 40


def _make_provenance_block(
    head: str = H2,
    base_ref: str = "main",
    merge_base: str = BASE,
    *,
    recorded_at: str = "2026-01-01T10:30:00Z",
    change_kind: str = "fix_round",
    authorship_mode: str = "ai_assisted",
    telemetry_status: str = "auto_collected",
    missing_reason: str | None = None,
    revisions: list[dict] | None = None,
    extra_dev_role: str = "primary_author",
    provider: str = "openai",
    model: str = "gpt-6.3-astra",
    effort: str = "high",
) -> tuple[str, dict]:
    payload = {
        "schema_version": 1,
        "trust": "author_claimed",
        "authorship_mode": authorship_mode,
        "telemetry_status": telemetry_status,
        "missing_reason": missing_reason,
        "current": {
            "head_sha": head,
            "base_ref": base_ref,
            "merge_base_sha": merge_base,
            "observed_base_sha": merge_base,
            "change_kind": change_kind,
            "recorded_at": recorded_at,
            "development": [
                {
                    "role": extra_dev_role,
                    "actor_type": "ai",
                    "configured": {"provider": provider, "model": model, "effort": effort},
                    "attempts": [
                        {
                            "provider": provider,
                            "model": model,
                            "effort": effort,
                            "outcome": "succeeded",
                            "failure_category": None,
                        }
                    ],
                    "succeeded": [{"provider": provider, "model": model, "effort": effort}],
                }
            ],
            "internal_review": {
                "mode": "independent_subagent",
                "strategy": "single_pass_code",
                "passes": [
                    {
                        "pass": 1,
                        "role": "code",
                        "independence": "independent_subagent",
                        "scope": "full_diff",
                        "head_sha": head,
                        "configured": {"provider": "azure", "model": "gpt-6.2-sol", "effort": "medium"},
                        "attempts": [
                            {
                                "provider": "azure",
                                "model": "gpt-6.2-sol",
                                "effort": "medium",
                                "outcome": "succeeded",
                                "failure_category": None,
                            }
                        ],
                        "succeeded": {"provider": "azure", "model": "gpt-6.2-sol", "effort": "medium"},
                        "coverage": "full",
                        "blocking_findings": 0,
                    }
                ],
            },
            "coarse_tokens": {
                "granularity": "1k",
                "input": 20000,
                "cache_read": 50000,
                "cache_write": 0,
                "output": 4000,
                "reasoning": 1000,
            },
        },
        "revisions": revisions
        if revisions is not None
        else [
            {
                "head_sha": H1,
                "merge_base_sha": merge_base,
                "change_kind": "initial",
                "recorded_at": "2026-01-01T10:00:00Z",
                "dev_succeeded": [{"provider": provider, "model": model, "effort": effort}],
                "internal_review_mode": "self_review",
                "internal_review_succeeded": [],
                "coarse_tokens": None,
            }
        ],
    }
    block = f"<!-- pr-provenance:v1\n{json.dumps(payload, indent=2)}\n-->"
    return block, payload


def _custom_review_comment(
    cid: int,
    *,
    head: str,
    verdict: str,
    round_num: int,
    created_at: str,
    user: str = "spell-decomposer[bot]",
    mode: str = "full",
    trigger: str | None = None,
    handled_comment_id: int | None = None,
) -> dict:
    prov = {
        "schema_version": 1,
        "trust": "platform_verified",
        "head_sha": head,
        "base_ref": "main",
        "base_sha": BASE,
        "round": round_num,
        "mode": mode,
        "verdict": verdict,
        "configured": [{"provider": "azure", "model": "gpt-6.3-astra", "effort": "medium"}],
        "attempts": [
            {
                "provider": "azure",
                "model": "gpt-6.3-astra",
                "effort": "medium",
                "outcome": "succeeded",
                "failure_category": None,
                "http_status": None,
                "exit_code": 0,
            }
        ],
        "succeeded": {"provider": "azure", "model": "gpt-6.3-astra", "effort": "medium"},
    }
    if trigger:
        prov["trigger"] = trigger
    if handled_comment_id is not None:
        prov["handled_comment_id"] = handled_comment_id
    meta = {
        "schemaVersion": 2,
        "head": head,
        "base": "main",
        "baseSha": BASE,
        "verdict": verdict,
        "round": round_num,
        "mode": mode,
        "succeededModel": "azure/gpt-6.3-astra",
    }
    body = (
        "<h3>Code Review Summary</h3>\n"
        "Summary text that must never be leaked into baseline records.\n"
        f"<!-- pr-review-provenance:v1 {json.dumps(prov)} -->\n"
        f"<!-- pr-review-meta {json.dumps(meta)} -->"
    )
    return {
        "id": cid,
        "created_at": created_at,
        "user": {"login": user, "type": "Bot"},
        "body": body,
    }


def _inventory_fixture(repo: str = "mv2sa/example") -> dict:
    """Authentic scripts/inventory-rules.py v1 schema fixture."""
    return {
        "schema_version": 1,
        "generated_at": "2026-01-01T09:00:00Z",
        "repositories": [
            {
                "repo": repo,
                "visibility": "public",
                "default_branch": "main",
                "branch_rules": {"status": "known", "protected": True},
                "required_checks": {
                    "status": "known",
                    "contexts": ["Validate", "mv2sa/review-gate"],
                    "requires_pr_provenance": False,
                    "requires_review_gate": True,
                },
                "copilot": {
                    "ruleset_rule": {"status": "known", "enabled": True},
                    "account_allowance": {"status": "unknown", "reason": "not_exposed_by_api"},
                },
                "provenance": {
                    "enabled": True,
                    "effective_mode": "strict",
                    "scope": "maintainers",
                    "status_check": "not_required",
                },
                "reviewers": {
                    "review_gate": {"effective_mode": "required"},
                    "per_repo_review": {"mode": "disabled"},
                    "central_review": {"effective_mode": "enabled", "policy_eligible": True},
                },
                "workflows": {
                    "pin_summary": "current",
                    "reusable_callers": [
                        {
                            "caller_file": ".github/workflows/pr-intake.yml",
                            "target_workflow": "pr-intake.yml",
                            "uses": "mv2sa/.github/.github/workflows/pr-intake.yml@" + ("a" * 40),
                            "pin_status": "current",
                        }
                    ],
                },
                "unknowns": [{"field": "copilot.account_allowance", "reason": "not_exposed_by_api"}],
            }
        ],
    }


def _full_snapshot(*, with_agent_spans: bool = False) -> dict:
    """Two-round merged PR with CI, blocking review, fix commit, re-CI, approval, owner hold, and merge wait."""
    prov_block, prov_payload = _make_provenance_block(head=H2, recorded_at="2026-01-01T10:30:00Z")
    digest = db.REV.digest12(prov_payload)
    pr_body = (
        "## What and why\n\nPart of #46 and Fixes mv2sa/example#12.\n"
        "Secret narrative that must not appear in output.\n\n"
        "## Provenance\n\n"
        f"{prov_block}\n"
    )

    # Timeline (10:00 -> 11:00 = 3600s total):
    # 10:00:00 PR created (H1)
    # 10:00:00 -> 10:02:00 CI on H1 (two overlapping checks: 10:00-10:01:30 and 10:00:30-10:02:00 => 120s merged)
    # 10:00:00 -> 10:10:00 Round-1 custom review (needs-changes) on H1 (submitted 10:10:00)
    # 10:10:00 -> 10:30:00 Correction window (fix commit H2 committed/pushed at 10:30:00)
    # 10:30:00 -> 10:32:00 Re-CI on H2 (Validate 120s)
    # 10:30:00 -> 10:35:00 Round-2 custom review (approved) on H2 (submitted 10:35:00)
    # 10:35:00 -> 10:45:00 Owner tradeoff hold (labeled 10:35, approved by owner at 10:45)
    # 10:45:00 -> 11:00:00 Merge wait (gate success at 10:45, merged by owner at 11:00)
    snapshot = {
        "repo": "mv2sa/example",
        "number": 42,
        "collected_at": "2026-01-01T12:00:00Z",
        "review_bot": "spell-decomposer[bot]",
        "central_reviewer": {"status": "configured", "login": "spell-decomposer[bot]", "source": "cli"},
        "repo_meta": {
            "full_name": "mv2sa/example",
            "default_branch": "main",
            "visibility": "public",
            "private": False,
            "archived": False,
        },
        "pr": {
            "number": 42,
            "html_url": "https://github.com/mv2sa/example/pull/42",
            "state": "closed",
            "draft": False,
            "created_at": "2026-01-01T10:00:00Z",
            "updated_at": "2026-01-01T11:00:00Z",
            "closed_at": "2026-01-01T11:00:00Z",
            "merged_at": "2026-01-01T11:00:00Z",
            "head": {"sha": H2},
            "base": {"ref": "main", "sha": BASE},
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 2,
            "changed_files": 3,
            "additions": 200,
            "deletions": 10,
            "user": {"login": "mv2sa", "type": "User"},
            "labels": [{"name": "reviewer:custom"}, {"name": "review:approved"}],
            "body": pr_body,
        },
        "merge_commit": {
            "sha": MERGE_COMMIT,
            "parents": [{"sha": BASE}, {"sha": H2}],
        },
        "commits": [
            {"sha": H1, "commit": {"committer": {"date": "2026-01-01T09:58:00Z"}}},
            {"sha": H2, "commit": {"committer": {"date": "2026-01-01T10:30:00Z"}}},
        ],
        "reviews": [
            {
                "id": 9001,
                "commit_id": H1,
                "state": "COMMENTED",
                "submitted_at": "2026-01-01T10:05:00Z",
                "body": "Copilot was unable to review this pull request due to quota.",
                "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
            {
                "id": 9002,
                "commit_id": H2,
                "state": "APPROVED",
                "submitted_at": "2026-01-01T10:34:00Z",
                "body": "Looks good.",
                "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
        ],
        "comments": [
            _custom_review_comment(
                5001, head=H1, verdict="needs-changes", round_num=1, created_at="2026-01-01T10:10:00Z", mode="full"
            ),
            _custom_review_comment(
                5002, head=H2, verdict="approved", round_num=2, created_at="2026-01-01T10:35:00Z", mode="delta"
            ),
        ],
        "statuses": [
            {
                "id": 7001,
                "context": "mv2sa/pr-provenance",
                "state": "success",
                "created_at": "2026-01-01T10:31:00Z",
                "description": f"#42@main | OK v1 sha256:{digest}",
                "creator": {"login": "github-actions[bot]"},
                "target_url": "https://github.com/mv2sa/example/actions/runs/1",
            },
            {
                "id": 7002,
                "context": "mv2sa/review-gate",
                "state": "success",
                "created_at": "2026-01-01T10:45:00Z",
                "description": "#42@main | Ready to merge",
                "creator": {"login": "github-actions[bot]"},
                "target_url": "https://github.com/mv2sa/example/actions/runs/2",
            },
        ],
        "check_runs": [
            {
                "id": 8001,
                "head_sha": H1,
                "name": "Validate",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:00:00Z",
                "completed_at": "2026-01-01T10:01:30Z",
                "app": {"slug": "github-actions"},
            },
            {
                "id": 8002,
                "head_sha": H1,
                "name": "Lint",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:00:30Z",
                "completed_at": "2026-01-01T10:02:00Z",
                "app": {"slug": "github-actions"},
            },
            {
                "id": 8003,
                "head_sha": H2,
                "name": "Validate",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:30:00Z",
                "completed_at": "2026-01-01T10:32:00Z",
                "app": {"slug": "github-actions"},
            },
        ],
        "issue_events": [
            {
                "id": 6001,
                "event": "labeled",
                "created_at": "2026-01-01T10:35:00Z",
                "actor": {"login": "github-actions[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6002,
                "event": "labeled",
                "created_at": "2026-01-01T10:45:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "label": {"name": "human:tradeoff-approved"},
            },
            {
                "id": 6003,
                "event": "merged",
                "created_at": "2026-01-01T11:00:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "commit_id": MERGE_COMMIT,
            },
        ],
        "timeline_events": [
            {
                "event": "committed",
                "sha": H2,
                "committer": {"date": "2026-01-01T10:30:00Z"},
            },
            {
                "id": 6010,
                "event": "review_requested",
                "created_at": "2026-01-01T10:30:10Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "requested_reviewer": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
            {
                "id": 6011,
                "event": "copilot_work_started",
                "created_at": "2026-01-01T10:31:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
            },
            {
                "event": "cross-referenced",
                "created_at": "2026-01-01T11:05:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "source": {
                    "issue": {
                        "number": 46,
                        "repository": {"full_name": "mv2sa/.github"},
                    }
                },
            },
        ],
        "inventory": _inventory_fixture("mv2sa/example"),
    }
    if with_agent_spans:
        snapshot["agent_spans"] = [
            {"start": "2026-01-01T09:40:00Z", "end": "2026-01-01T09:58:00Z", "phase": "initial_dev"},
            {"start": "2026-01-01T10:12:00Z", "end": "2026-01-01T10:28:00Z", "phase": "fix_round"},
        ]
    return snapshot


class DeliveryBaselineRecordTests(unittest.TestCase):
    """Item 4.1: Versioned record join by reference, privacy, deduplication, and missing data."""

    def test_joins_all_domains_by_reference_and_respects_privacy(self):
        rec = db.build_from_snapshot(_full_snapshot(with_agent_spans=True))
        self.assertEqual(rec["schema_version"], 1)
        self.assertEqual(rec["record_kind"], "delivery_baseline")
        self.assertEqual(rec["record_id"], "delivery:v1:mv2sa/example#42")
        self.assertFalse(rec["incomplete"])

        # Policy joined by reference to inventory snapshot.
        self.assertEqual(rec["policy"]["status"], "linked")
        self.assertEqual(rec["policy"]["ref"]["repo"], "mv2sa/example")
        self.assertEqual(len(rec["policy"]["ref"]["digest"]), 12)
        self.assertEqual(rec["policy"]["branch_protection_status"], "protected")
        self.assertEqual(rec["policy"]["copilot_status"], "enabled")
        self.assertEqual(rec["policy"]["workflow_pin_summary"], "current")
        self.assertEqual(rec["policy"]["reviewer_mode"]["review_gate_mode"], "required")
        self.assertEqual(rec["policy"]["pinned_workflows"][0]["pin_status"], "current")

        # Authorship extracted from pr-provenance:v1 and verified against witness digest.
        self.assertEqual(rec["authorship"]["trust"], "author_claimed")
        self.assertEqual(rec["authorship"]["witness_status"], "verified")
        self.assertEqual(rec["authorship"]["authorship_mode"], "ai_assisted")
        self.assertEqual(rec["authorship"]["head_matches_pr"], True)
        self.assertEqual(rec["authorship"]["development"][0]["succeeded_models"], ["openai/gpt-6.3-astra#high"])
        self.assertEqual(rec["authorship"]["internal_review"]["mode"], "independent_subagent")
        self.assertEqual(rec["authorship"]["internal_review"]["succeeded_models"], ["azure/gpt-6.2-sol#medium"])

        # Review evidence reuses review-evidence.py (Copilot stub -> failures, custom + Copilot -> entries).
        self.assertEqual(len(rec["review_evidence"]["entries"]), 3)
        self.assertEqual(len(rec["review_evidence"]["failures"]), 1)
        self.assertTrue(rec["review_evidence"]["at_merge_summary"]["approved_on_final"])

        # Revisions joined chronologically with final head last.
        self.assertEqual([r["head_sha"] for r in rec["revisions"]], [H1, H2])
        self.assertFalse(rec["revisions"][0]["is_final"])
        self.assertTrue(rec["revisions"][1]["is_final"])
        self.assertEqual(rec["revisions"][1]["merge_base_sha"], BASE)

        # Verification checks & required checks coverage.
        self.assertEqual(rec["verification"]["status"], "present")
        self.assertEqual(rec["verification"]["required_checks_coverage"], "verified")

        # Follow-up refs captured while 4.4 windows remain deferred; 4.3 cost deferred.
        self.assertEqual(rec["follow_up"]["status"], "deferred_4_4")
        self.assertEqual(rec["follow_up"]["observation_windows"]["d7"]["status"], "not_evaluated")
        self.assertEqual(
            {(x["repo"], x["number"], x["relation"]) for x in rec["follow_up"]["linked_issues"]},
            {("mv2sa/example", 46, "part_of"), ("mv2sa/example", 12, "fixes")},
        )
        self.assertEqual(rec["follow_up"]["cross_references"][0]["repo"], "mv2sa/.github")
        self.assertEqual(rec["cost"]["status"], "deferred")
        self.assertEqual(rec["cost"]["deferred_item"], "4.3")

        # Privacy check: raw PR narrative and review comment text must NEVER appear in serialized output.
        serialized = json.dumps(rec)
        self.assertNotIn("Secret narrative", serialized)
        self.assertNotIn("Summary text that must never be leaked", serialized)

    def test_intra_record_deduplication_handles_duplicate_events_and_null_ids(self):
        snap = _full_snapshot(with_agent_spans=True)
        # Duplicate reviews, comments, statuses, check runs, commits, and overlapping events/timeline.
        snap["reviews"] = snap["reviews"] + [snap["reviews"][0]]
        snap["comments"] = snap["comments"] + [snap["comments"][0]]
        snap["statuses"] = snap["statuses"] + [snap["statuses"][0]]
        snap["check_runs"] = snap["check_runs"] + [snap["check_runs"][0]]
        snap["commits"] = snap["commits"] + [snap["commits"][0]]
        # Duplicate labeled event across issue_events and timeline_events, plus duplicate id=None committed/cross-ref.
        snap["timeline_events"] = snap["timeline_events"] + [
            snap["issue_events"][0],
            snap["timeline_events"][0],
            snap["timeline_events"][-1],
        ]

        deduped = db.build_from_snapshot(snap)
        baseline = db.build_from_snapshot(_full_snapshot(with_agent_spans=True))

        self.assertEqual(deduped["deduplication"]["duplicate_reviews_removed"], 1)
        self.assertEqual(deduped["deduplication"]["duplicate_comments_removed"], 1)
        self.assertEqual(deduped["deduplication"]["duplicate_statuses_removed"], 1)
        self.assertEqual(deduped["deduplication"]["duplicate_check_runs_removed"], 1)
        self.assertEqual(deduped["deduplication"]["duplicate_commits_removed"], 1)
        self.assertEqual(deduped["deduplication"]["duplicate_events_removed"], 3)
        self.assertEqual(deduped["deduplication"]["total_duplicates_removed"], 8)

        # Joined entity counts and timing must match the clean baseline identically.
        self.assertEqual(len(deduped["review_evidence"]["entries"]), len(baseline["review_evidence"]["entries"]))
        self.assertEqual(len(deduped["revisions"]), len(baseline["revisions"]))
        self.assertEqual(len(deduped["follow_up"]["cross_references"]), len(baseline["follow_up"]["cross_references"]))
        self.assertEqual(deduped["timing"]["timeline_partition"], baseline["timing"]["timeline_partition"])

    def test_cross_record_ledger_merge_idempotency_monotonicity_and_conflicts(self):
        # 1. Open PR snapshot at H1.
        open_snap = _full_snapshot(with_agent_spans=True)
        open_snap["pr"]["state"] = "open"
        open_snap["pr"]["merged_at"] = None
        open_snap["pr"]["closed_at"] = None
        open_snap["pr"]["updated_at"] = "2026-01-01T10:15:00Z"
        open_snap["pr"]["head"] = {"sha": H1}
        open_snap["revisions_only_h1"] = True
        open_snap["commits"] = [open_snap["commits"][0]]
        open_snap["comments"] = [open_snap["comments"][0]]
        open_snap["observed_at"] = "2026-01-01T10:15:00Z"
        open_snap["collected_at"] = "2026-01-01T10:15:00Z"
        rec_open = db.build_from_snapshot(open_snap)

        # 2. Merged PR snapshot (newer state + new revision H2).
        merged_snap = _full_snapshot(with_agent_spans=True)
        merged_snap["collected_at"] = "2026-01-01T12:00:00Z"
        rec_merged = db.build_from_snapshot(merged_snap)

        # Re-inserting identical record with later collected_at is unchanged (digest ignores collected_at).
        rec_merged_later = json.loads(json.dumps(rec_merged))
        rec_merged_later["collected_at"] = "2026-01-02T00:00:00Z"
        same = db.merge_records([rec_merged], [rec_merged_later])
        self.assertEqual(same["stats"]["unchanged"], 1)
        self.assertEqual(len(same["records"]), 1)
        self.assertEqual(same["records"][0]["last_observed_at"], "2026-01-02T00:00:00Z")

        # Upgrading open -> merged updates cleanly and preserves first_observed_at.
        upgraded = db.merge_records([rec_open], [rec_merged])
        self.assertEqual(upgraded["stats"]["updated"], 1)
        self.assertEqual(upgraded["records"][0]["pr"]["state"], "merged")
        self.assertEqual(upgraded["records"][0]["first_observed_at"], "2026-01-01T10:15:00Z")

        # Replaying older open snapshot against merged record is skipped (never regresses).
        stale = db.merge_records(upgraded["records"], [rec_open])
        self.assertEqual(stale["stats"]["skipped_stale"], 1)
        self.assertEqual(stale["records"][0]["pr"]["state"], "merged")

        # Divergent content at identical watermark is flagged as a conflict and existing is preserved.
        divergent = json.loads(json.dumps(rec_merged))
        divergent["pr"]["additions"] = 999
        conflict = db.merge_records([rec_merged], [divergent])
        self.assertEqual(conflict["stats"]["conflicts"], 1)
        self.assertEqual(conflict["conflicts"][0]["reason"], "divergent_content_at_identical_watermark")
        self.assertEqual(conflict["records"][0]["pr"]["additions"], 200)

        # Open (censored) PR advancing observed_at updates cleanly without flagging a false conflict.
        open_snap_later = json.loads(json.dumps(open_snap))
        open_snap_later["observed_at"] = "2026-01-01T10:25:00Z"
        open_snap_later["collected_at"] = "2026-01-01T10:25:00Z"
        rec_open_later = db.build_from_snapshot(open_snap_later)
        open_upd = db.merge_records([rec_open], [rec_open_later])
        self.assertEqual(open_upd["stats"]["updated"], 1)
        self.assertEqual(open_upd["stats"]["conflicts"], 0)
        self.assertEqual(open_upd["records"][0]["timing"]["window"]["total_pr_elapsed_seconds"], 1500)

    def test_missing_data_and_privacy_leak_fail_explicitly(self):
        # Missing inventory, repo_meta, provenance, check_runs, timeline, and agent spans.
        minimal_snap = {
            "repo": "mv2sa/example",
            "number": 9,
            "collected_at": "2026-01-01T12:00:00Z",
            "timeline_available": False,
            "check_runs_available": False,
            "statuses_available": False,
            "pr": {
                "number": 9,
                "state": "closed",
                "draft": False,
                "created_at": "2026-01-01T10:00:00Z",
                "updated_at": "2026-01-01T10:30:00Z",
                "closed_at": "2026-01-01T10:30:00Z",
                "merged_at": "2026-01-01T10:30:00Z",
                "head": {"sha": H1},
                "base": {"ref": "main", "sha": BASE},
                "user": {"login": "mv2sa", "type": "User"},
                "labels": [],
                "body": "",
            },
        }
        rec = db.build_from_snapshot(minimal_snap)
        self.assertTrue(rec["incomplete"])
        self.assertEqual(rec["policy"]["status"], "missing")
        self.assertEqual(rec["authorship"]["authorship_mode"], "unknown")
        self.assertEqual(rec["verification"]["status"], "unavailable")
        self.assertIsNone(rec["timing"]["timeline_partition"]["active_agent_work"]["seconds"])
        self.assertEqual(rec["timing"]["timeline_partition"]["active_agent_work"]["status"], "unknown")
        self.assertIsNone(rec["timing"]["timeline_partition"]["ci_wait"]["seconds"])
        self.assertEqual(rec["timing"]["timeline_partition"]["ci_wait"]["status"], "unknown")
        self.assertEqual(rec["timing"]["timeline_partition"]["unknown"]["seconds"], 1800)

        reasons = {(m["section"], m["reason"]) for m in rec["missing_data"]}
        self.assertIn(("policy", "not_provided"), reasons)
        self.assertIn(("authorship", "body_block_absent"), reasons)
        self.assertIn(("repository", "unavailable"), reasons)
        self.assertIn(("timing", "no_agent_session_telemetry"), reasons)

        # Privacy leak inside pr-provenance:v1 is detected and redacted rather than emitted.
        bad_block, _ = _make_provenance_block(
            head=H1,
            provider="/home/alice/secret",
            model="ghp_" + ("x" * 24),
        )
        leak_snap = _full_snapshot(with_agent_spans=True)
        leak_snap["pr"]["body"] = f"## Provenance\n\n{bad_block}\n"
        leak_rec = db.build_from_snapshot(leak_snap)
        leak_reasons = {m["reason"] for m in leak_rec["missing_data"]}
        self.assertIn("privacy_leak_detected", leak_reasons)
        self.assertIn("provenance_head_mismatch", leak_reasons)
        self.assertIn("digest_mismatch", leak_reasons)
        dumped = json.dumps(leak_rec)
        self.assertNotIn("/home/alice/secret", dumped)
        self.assertNotIn("ghp_" + ("x" * 24), dumped)


class DeliveryTimingAndOverheadTests(unittest.TestCase):
    """Item 4.2: Active work vs waiting separation, owner interruptions, per-review overhead, unknown time."""

    def test_exact_timeline_partition_separates_active_work_and_waiting_buckets(self):
        rec = db.build_from_snapshot(_full_snapshot(with_agent_spans=True))
        timing = rec["timing"]
        part = timing["timeline_partition"]

        # Total elapsed: 10:00 -> 11:00 = 3600s.
        self.assertEqual(timing["window"]["total_pr_elapsed_seconds"], 3600)
        self.assertFalse(timing["window"]["censored"])

        # Pre-PR active agent work: 09:40 -> 09:58 = 1080s (measured separately).
        self.assertEqual(timing["unknown_accounting"]["pre_pr_active_work"]["seconds"], 1080)
        self.assertEqual(timing["unknown_accounting"]["pre_pr_active_work"]["status"], "measured")

        # Inside PR:
        # - active_agent_work: 10:12 -> 10:28 = 960s
        # - correction_wait: (10:10->10:12) + (10:28->10:30) = 240s
        # - ci_wait: (10:00->10:02 merged parallel checks = 120s) + (10:30->10:32 = 120s) = 240s
        # - review_wait: (10:02->10:10 = 480s) + (10:32->10:35 = 180s) = 660s
        # - owner_wait: 10:35->10:45 = 600s
        # - merge_wait: 10:45->11:00 = 900s
        # - unknown: 0s
        self.assertEqual(part["active_agent_work"]["seconds"], 960)
        self.assertEqual(part["correction_wait"]["seconds"], 240)
        self.assertEqual(part["ci_wait"]["seconds"], 240)
        self.assertEqual(part["review_wait"]["seconds"], 660)
        self.assertEqual(part["owner_wait"]["seconds"], 600)
        self.assertEqual(part["merge_wait"]["seconds"], 900)
        self.assertEqual(part["unknown"]["seconds"], 0)

        # Partition sum invariant: exact equality to total_pr_elapsed_seconds.
        total_partition = sum(v["seconds"] for v in part.values() if v["seconds"] is not None)
        self.assertEqual(total_partition, timing["window"]["total_pr_elapsed_seconds"])

        # Raw category totals preserve parallel overlap (CI 10:00-10:02 & 10:30-10:32 overlapped review_wait).
        self.assertEqual(timing["category_totals"]["ci_wait"], 240)
        self.assertEqual(timing["category_totals"]["review_wait"], 900)  # 600s (R1) + 300s (R2)
        self.assertGreater(timing["parallel_overlap_seconds"], 0)

    def test_unknown_active_work_reported_explicitly_without_agent_spans(self):
        rec = db.build_from_snapshot(_full_snapshot(with_agent_spans=False))
        timing = rec["timing"]
        part = timing["timeline_partition"]

        self.assertIsNone(part["active_agent_work"]["seconds"])
        self.assertEqual(part["active_agent_work"]["status"], "unknown")
        self.assertEqual(timing["unknown_accounting"]["pre_pr_active_work"]["status"], "unknown")
        self.assertIsNone(timing["unknown_accounting"]["pre_pr_active_work"]["seconds"])
        # Without agent spans, the 20m correction window is explicitly flagged as unseparated.
        self.assertEqual(part["correction_wait"]["seconds"], 1200)
        self.assertEqual(part["correction_wait"]["status"], "partial")
        self.assertEqual(timing["unknown_accounting"]["unseparated_active_vs_wait_seconds"], 1200)

        # Non-null partition buckets still sum exactly to total PR elapsed time.
        non_null_sum = sum(v["seconds"] for v in part.values() if v["seconds"] is not None)
        self.assertEqual(non_null_sum, 3600)

    def test_owner_interruptions_distinguish_mid_flight_from_merge_and_ignore_bots(self):
        snap = _full_snapshot(with_agent_spans=True)
        # Add an owner manual `/review` command comment, a non-command owner comment, and a bot comment.
        snap["comments"].extend([
            {
                "id": 5100,
                "created_at": "2026-01-01T10:36:00Z",
                "user": {"login": "mv2sa", "type": "User"},
                "author_association": "OWNER",
                "body": "/review",
            },
            {
                "id": 5101,
                "created_at": "2026-01-01T10:37:00Z",
                "user": {"login": "mv2sa", "type": "User"},
                "author_association": "OWNER",
                "body": "Accepting the tradeoff here.",
            },
            {
                "id": 5102,
                "created_at": "2026-01-01T10:38:00Z",
                "user": {"login": "coderabbitai[bot]", "type": "Bot"},
                "body": "Bot note.",
            },
        ])
        rec = db.build_from_snapshot(snap)
        oi = rec["timing"]["owner_interruptions"]

        # Mid-flight: human:tradeoff-approved (1) + /review command (1) + human comment (1) = 3.
        # Automated Copilot review_requested (event 6010) and bot comments MUST NOT count as owner interruptions!
        # Final merge (event 6003) is counted in manual_merges (1), separate from mid_flight_count.
        self.assertEqual(oi["mid_flight_count"], 3)
        self.assertEqual(oi["by_category"]["tradeoff_or_hold_resolutions"], 1)
        self.assertEqual(oi["by_category"]["manual_review_commands"], 1)
        self.assertEqual(oi["by_category"]["human_comments"], 1)
        self.assertEqual(oi["by_category"]["manual_merges"], 1)
        self.assertEqual(oi["total_owner_actions"], 4)
        self.assertEqual(oi["owner_wait_seconds"], 600)

    def test_per_review_overhead_captures_queue_exec_correction_reci_and_failures(self):
        rec = db.build_from_snapshot(_full_snapshot(with_agent_spans=True))
        pro = rec["timing"]["per_review_overhead"]

        # 3 completed reviews (custom R1, Copilot R2, custom R2) + 1 Copilot failure stub = 4 rows.
        self.assertEqual(pro["reviews_count"], 4)

        by_id = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in pro["reviews"]}

        # Custom Round 1 (needs-changes at 10:10 on H1):
        # review_wait = 600s, follow_up_correction = 1200s (10:10->10:30), re_ci on H2 = 120s => total = 1920s.
        r1 = by_id[("comment", 5001)]
        self.assertEqual(r1["review_wait_seconds"], 600)
        self.assertEqual(r1["follow_up_correction_seconds"], 1200)
        self.assertEqual(r1["re_ci_seconds"], 120)
        self.assertEqual(r1["total_known_overhead_seconds"], 1920)
        self.assertEqual(r1["follow_up_head"], H2)

        # Copilot Round 2 (approved at 10:34 on H2):
        # review_requested at 10:30:10, copilot_work_started at 10:31:00, submitted at 10:34:00:
        # queue_wait = 50s, execution = 180s, review_wait = 230s, no follow-up correction.
        cop = by_id[("review", 9002)]
        self.assertEqual(cop["trigger_source"], "review_requested")
        self.assertEqual(cop["queue_wait_seconds"], 50)
        self.assertEqual(cop["execution_seconds"], 180)
        self.assertEqual(cop["review_wait_seconds"], 230)
        self.assertIsNone(cop["follow_up_correction_seconds"])

        # Copilot failure stub recorded with outcome=failed.
        fail = by_id[("failure", 9001)]
        self.assertEqual(fail["review_ref"]["outcome"], "failed")
        self.assertEqual(pro["by_reviewer"]["copilot-pull-request-reviewer[bot]"]["failed_reviews"], 1)

    def test_clock_skew_post_merge_exclusion_and_draft_unknown_time(self):
        snap = _full_snapshot(with_agent_spans=False)
        # Add a skewed check run (completed_at < started_at) and a post-merge check run.
        snap["check_runs"].extend([
            {
                "id": 8901,
                "head_sha": H2,
                "name": "Skewed Check",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:30:10Z",
                "completed_at": "2026-01-01T10:30:09Z",
                "app": {"slug": "github-actions"},
            },
            {
                "id": 8902,
                "head_sha": H2,
                "name": "Post-Merge Deploy Check",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T11:05:00Z",
                "completed_at": "2026-01-01T11:10:00Z",
                "app": {"slug": "github-actions"},
            },
        ])
        # Shift PR start 10m earlier as draft (09:50 -> 10:00 ready_for_review) without agent spans.
        snap["pr"]["created_at"] = "2026-01-01T09:50:00Z"
        snap["timeline_events"].append({
            "id": 6099,
            "event": "ready_for_review",
            "created_at": "2026-01-01T10:00:00Z",
            "actor": {"login": "mv2sa", "type": "User"},
        })

        rec = db.build_from_snapshot(snap)
        timing = rec["timing"]

        # Clock skew logged as anomaly, never negative duration.
        self.assertTrue(any(a["kind"] == "clock_skew" and a["id"] == 8901 for a in timing["anomalies"]))
        # Post-merge check run excluded from pre-merge CI wait (stays 240s, not 540s).
        self.assertEqual(timing["timeline_partition"]["ci_wait"]["seconds"], 240)
        # 10m draft period without agent telemetry is explicitly accounted as unknown.
        self.assertEqual(timing["timeline_partition"]["unknown"]["seconds"], 600)
        self.assertEqual(
            timing["unknown_accounting"]["unknown_intervals"][0]["reason"],
            "draft_without_agent_telemetry",
        )
        # Total elapsed 09:50 -> 11:00 = 4200s == sum of non-null partition buckets.
        non_null_sum = sum(v["seconds"] for v in timing["timeline_partition"].values() if v["seconds"] is not None)
        self.assertEqual(non_null_sum, 4200)

    def test_cli_stdin_snapshot_and_dedupe_modes(self):
        snap = _full_snapshot(with_agent_spans=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            orig_stdin = sys.stdin
            try:
                sys.stdin = io.StringIO(json.dumps(snap))
                rc = db.main(["--stdin-snapshot", "--format", "json"])
            finally:
                sys.stdin = orig_stdin
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["record_id"], "delivery:v1:mv2sa/example#42")

        # Markdown formatting smoke test & offline --dedupe CLI mode.
        md = db.format_markdown([out])
        self.assertIn("mv2sa/example#42", md)
        self.assertIn("16m 0s", md)

        with tempfile.TemporaryDirectory() as tmpdir:
            p1 = Path(tmpdir) / "ledger.jsonl"
            p2 = Path(tmpdir) / "incoming.jsonl"
            # Multi-record (>=2 line) JSONL ledger must parse without JSONDecodeError.
            snap2 = _full_snapshot(with_agent_spans=True)
            snap2["number"] = 43
            snap2["pr"]["number"] = 43
            out2 = db.build_from_snapshot(snap2)
            p1.write_text(json.dumps(out) + "\n" + json.dumps(out2) + "\n", encoding="utf-8")
            p2.write_text(json.dumps(out) + "\n", encoding="utf-8")
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = db.main(["--dedupe", str(p1), "--incoming", str(p2), "--format", "json"])
            self.assertEqual(rc2, 0)
            merged = json.loads(buf2.getvalue())
            self.assertEqual(merged["stats"]["unchanged"], 1)
            self.assertEqual(len(merged["records"]), 2)

    def test_disputed_review_identity_and_untrusted_provenance_do_not_leak_or_override_platform_truth(self):
        snap = _full_snapshot(with_agent_spans=True)
        # Replace Round-2 review comment with conflicting meta vs provenance succeeded model.
        c2 = snap["comments"][1]
        c2["body"] = c2["body"].replace('"succeededModel": "azure/gpt-6.3-astra"', '"succeededModel": "openai/fake-model"')
        # Inject non-allowlisted role, Bearer token in model, and tampered earlier claimed recorded_at.
        bad_block, _ = _make_provenance_block(
            head=H2,
            recorded_at="2026-01-01T10:01:00Z",
            extra_dev_role="Bearer supersecrettokenvalue1234567890",
            provider="openai",
            model="arbitrary text with spaces",
            effort="invalid_effort",
        )
        snap["pr"]["body"] = f"## Provenance\n\n{bad_block}\n"

        rec = db.build_from_snapshot(snap)
        # Conflicting review must NOT credit declared_model as succeeded_model.
        r2 = next(e for e in rec["review_evidence"]["entries"] if e["id"] == 5002)
        self.assertEqual(r2["provenance_status"], "conflict")
        self.assertIsNone(r2["succeeded_model"])
        self.assertEqual(r2["declared_model"], "openai/fake-model")

        # Strict allowlists block arbitrary strings and Bearer tokens from authorship.
        dev0 = rec["authorship"]["development"][0]
        self.assertEqual(dev0["role"], "unknown")
        self.assertEqual(dev0["succeeded_models"], ["openai/unknown#unknown"])
        dumped = json.dumps(rec)
        self.assertNotIn("supersecrettokenvalue", dumped)
        self.assertNotIn("arbitrary text with spaces", dumped)

        # Author-claimed recorded_at must NOT overwrite platform-verified commit observed_at on H2.
        rev_h2 = next(r for r in rec["revisions"] if r["head_sha"] == H2)
        self.assertEqual(rev_h2["observed_at"], "2026-01-01T10:30:00Z")
        self.assertEqual(rev_h2["observed_source"], "commit")
        self.assertEqual(rev_h2["claimed_recorded_at"], "2026-01-01T10:01:00Z")

    def test_partition_invariant_holds_when_check_runs_unavailable_with_prior_checks(self):
        # 1. Final-head check fetch failed while prior-head checks succeeded -> retain observed CI as "partial".
        snap = _full_snapshot(with_agent_spans=True)
        snap["check_runs_available"] = False
        snap["check_runs"] = [c for c in snap["check_runs"] if c["head_sha"] == H1]
        snap["checked_revisions"] = [H1]
        rec = db.build_from_snapshot(snap)
        part = rec["timing"]["timeline_partition"]
        self.assertEqual(part["ci_wait"]["status"], "partial")
        self.assertEqual(part["ci_wait"]["reason"], "final_head_check_runs_unavailable")
        self.assertEqual(part["ci_wait"]["seconds"], 120)
        self.assertEqual(rec["timing"]["status"], "partial")
        non_null_sum = sum(v["seconds"] for v in part.values() if v["seconds"] is not None)
        self.assertEqual(non_null_sum, rec["timing"]["window"]["total_pr_elapsed_seconds"])

        # 2. Wholly unavailable check runs -> ci_wait is "unknown" (seconds=None), partition still sums cleanly.
        snap_none = _full_snapshot(with_agent_spans=True)
        snap_none["check_runs_available"] = False
        snap_none["check_runs"] = []
        snap_none["checked_revisions"] = []
        rec_none = db.build_from_snapshot(snap_none)
        part_none = rec_none["timing"]["timeline_partition"]
        self.assertIsNone(part_none["ci_wait"]["seconds"])
        self.assertEqual(part_none["ci_wait"]["status"], "unknown")
        non_null_sum_none = sum(v["seconds"] for v in part_none.values() if v["seconds"] is not None)
        self.assertEqual(non_null_sum_none, rec_none["timing"]["window"]["total_pr_elapsed_seconds"])

    def test_force_pushed_revision_and_opened_ready_then_draft_preserve_review_wait(self):
        # 1. Force-pushed away H1 (absent from commits/timeline) must not produce false-zero review_wait.
        snap = _full_snapshot(with_agent_spans=True)
        snap["commits"] = [c for c in snap["commits"] if c["sha"] != H1]
        rec = db.build_from_snapshot(snap)
        r1 = next(r for r in rec["timing"]["per_review_overhead"]["reviews"] if r["review_ref"]["id"] == 5001)
        self.assertEqual(r1["trigger_source"], "pr_created")
        self.assertEqual(r1["review_wait_seconds"], 600)

        # 2. PR opened READY at 10:00, reviewed at 10:10, converted to draft at 10:15 -> ready at 10:20.
        snap2 = _full_snapshot(with_agent_spans=True)
        snap2["timeline_events"].extend([
            {"id": 6201, "event": "convert_to_draft", "created_at": "2026-01-01T10:15:00Z", "actor": {"login": "mv2sa", "type": "User"}},
            {"id": 6202, "event": "ready_for_review", "created_at": "2026-01-01T10:20:00Z", "actor": {"login": "mv2sa", "type": "User"}},
        ])
        rec2 = db.build_from_snapshot(snap2)
        r1_b = next(r for r in rec2["timing"]["per_review_overhead"]["reviews"] if r["review_ref"]["id"] == 5001)
        self.assertEqual(r1_b["trigger_source"], "pr_created")
        self.assertEqual(r1_b["review_wait_seconds"], 600)

    def test_non_owner_human_request_does_not_corrupt_wait_and_multi_round_owner_requests_close(self):
        snap = _full_snapshot(with_agent_spans=True)
        # Clear tradeoff labels so we isolate human review requests cleanly.
        snap["issue_events"] = [e for e in snap["issue_events"] if e.get("event") == "merged"]
        snap["timeline_events"].extend([
            # Non-owner human requested -> must NOT keep owner_wait open until merge.
            {
                "id": 6301,
                "event": "review_requested",
                "created_at": "2026-01-01T10:05:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "requested_reviewer": {"login": "external-dev", "type": "User"},
            },
            # Owner requested in Round 1 (10:36 -> responds 10:40 = 240s) and Round 2 (10:42 -> responds 10:45 = 180s).
            {
                "id": 6302,
                "event": "review_requested",
                "created_at": "2026-01-01T10:36:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "requested_reviewer": {"login": "mv2sa", "type": "User"},
            },
            {
                "id": 6303,
                "event": "review_requested",
                "created_at": "2026-01-01T10:42:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "requested_reviewer": {"login": "mv2sa", "type": "User"},
            },
        ])
        snap["reviews"].extend([
            {
                "id": 9301,
                "commit_id": H2,
                "state": "COMMENTED",
                "submitted_at": "2026-01-01T10:40:00Z",
                "user": {"login": "mv2sa", "type": "User"},
                "author_association": "OWNER",
            },
            {
                "id": 9302,
                "commit_id": H2,
                "state": "APPROVED",
                "submitted_at": "2026-01-01T10:45:00Z",
                "user": {"login": "mv2sa", "type": "User"},
                "author_association": "OWNER",
            },
        ])
        rec = db.build_from_snapshot(snap)
        part = rec["timing"]["timeline_partition"]
        # Owner wait = 240s + 180s = 420s; merge_wait (10:45->11:00) = 900s preserved!
        self.assertEqual(part["owner_wait"]["seconds"], 420)
        self.assertEqual(part["merge_wait"]["seconds"], 900)

    def test_ledger_merge_preserves_last_observed_idempotent_followup_union_and_post_merge_updates(self):
        # 1. Open PR has linked issue #99; later merged PR removed #99 from body.
        open_snap = _full_snapshot(with_agent_spans=True)
        open_snap["pr"]["state"] = "open"
        open_snap["pr"]["merged_at"] = None
        open_snap["pr"]["closed_at"] = None
        open_snap["pr"]["updated_at"] = "2026-01-01T10:15:00Z"
        open_snap["pr"]["body"] = "Refs #99\n" + open_snap["pr"]["body"]
        open_snap["observed_at"] = "2026-01-01T10:15:00Z"
        open_snap["collected_at"] = "2026-01-01T10:15:00Z"
        rec_open = db.build_from_snapshot(open_snap)

        merged_snap = _full_snapshot(with_agent_spans=True)
        merged_snap["collected_at"] = "2026-01-01T12:00:00Z"
        rec_merged = db.build_from_snapshot(merged_snap)

        # Merge open -> merged (unions #99 into follow_up.linked_issues).
        m1 = db.merge_records([rec_open], [rec_merged])
        self.assertEqual(m1["stats"]["updated"], 1)
        self.assertTrue(any(x["number"] == 99 for x in m1["records"][0]["follow_up"]["linked_issues"]))

        # Replaying the exact same incoming merged snapshot later must be unchanged (NO false conflict) and advance last_observed_at.
        rec_merged_replay = json.loads(json.dumps(rec_merged))
        rec_merged_replay["collected_at"] = "2026-01-02T00:00:00Z"
        m2 = db.merge_records(m1["records"], [rec_merged_replay])
        self.assertEqual(m2["stats"]["unchanged"], 1)
        self.assertEqual(m2["stats"]["conflicts"], 0)
        self.assertEqual(m2["records"][0]["last_observed_at"], "2026-01-02T00:00:00Z")

        # Reloading m2["records"] into merge_records must NOT regress last_observed_at back to collected_at.
        m3 = db.merge_records(m2["records"], [])
        self.assertEqual(m3["records"][0]["last_observed_at"], "2026-01-02T00:00:00Z")

        # Post-merge update (updated_at advances due to new cross-reference) updates cleanly instead of colliding.
        post_snap = _full_snapshot(with_agent_spans=True)
        post_snap["pr"]["updated_at"] = "2026-01-03T00:00:00Z"
        post_snap["collected_at"] = "2026-01-03T01:00:00Z"
        post_snap["timeline_events"].append({
            "event": "cross-referenced",
            "created_at": "2026-01-03T00:00:00Z",
            "actor": {"login": "mv2sa", "type": "User"},
            "source": {"issue": {"number": 77, "repository": {"full_name": "mv2sa/.github"}}},
        })
        rec_post = db.build_from_snapshot(post_snap)
        m4 = db.merge_records(m3["records"], [rec_post])
        self.assertEqual(m4["stats"]["updated"], 1)
        self.assertEqual(m4["stats"]["conflicts"], 0)
        self.assertTrue(any(x["number"] == 77 for x in m4["records"][0]["follow_up"]["cross_references"]))

    def test_malformed_provenance_field_types_do_not_crash_and_mark_incomplete(self):
        snap = _full_snapshot(with_agent_spans=True)
        bad_payload = {
            "schema_version": 1,
            "trust": "author_claimed",
            "authorship_mode": ["ai_assisted"],
            "telemetry_status": {"bad": True},
            "missing_reason": [123],
            "current": {
                "head_sha": [H2],
                "change_kind": {"nested": "initial"},
                "development": "not-a-list",
                "internal_review": {
                    "mode": ["self_review"],
                    "strategy": 42,
                    "passes": [{"pass": 1, "succeeded": 999}],
                },
            },
            "revisions": "not-a-list",
        }
        snap["pr"]["body"] = f"<!-- pr-provenance:v1\n{json.dumps(bad_payload)}\n-->\n"
        rec = db.build_from_snapshot(snap)
        self.assertTrue(rec["incomplete"])
        self.assertEqual(rec["authorship"]["authorship_mode"], "unknown")
        self.assertEqual(rec["authorship"]["internal_review"]["mode"], "unknown")
        self.assertTrue(any(m["reason"] == "malformed_provenance_field" for m in rec["missing_data"]))

    def test_ledger_update_preserves_per_sha_historical_verification_and_review_refs(self):
        # Open snapshot has check_runs & review on H1.
        open_snap = _full_snapshot(with_agent_spans=True)
        open_snap["pr"]["state"] = "open"
        open_snap["pr"]["merged_at"] = None
        open_snap["pr"]["closed_at"] = None
        open_snap["pr"]["updated_at"] = "2026-01-01T10:15:00Z"
        open_snap["pr"]["head"] = {"sha": H1}
        open_snap["commits"] = [open_snap["commits"][0]]
        open_snap["comments"] = [open_snap["comments"][0]]
        open_snap["statuses"] = []
        open_snap["check_runs"] = [c for c in open_snap["check_runs"] if c["head_sha"] == H1]
        open_snap["observed_at"] = "2026-01-01T10:15:00Z"
        rec_open = db.build_from_snapshot(open_snap)

        # Later merged snapshot still has H1 in commits, but prior checks on H1 were omitted (--no-prior-checks).
        merged_snap = _full_snapshot(with_agent_spans=True)
        merged_snap["check_runs"] = [c for c in merged_snap["check_runs"] if c["head_sha"] == H2]
        rec_merged = db.build_from_snapshot(merged_snap)

        h1_before = next(r for r in rec_merged["revisions"] if r["head_sha"] == H1)
        self.assertEqual(h1_before["verification_refs"], [])

        merged = db.merge_records([rec_open], [rec_merged])
        self.assertEqual(merged["stats"]["updated"], 1)
        h1_after = next(r for r in merged["records"][0]["revisions"] if r["head_sha"] == H1)
        self.assertEqual({v["id"] for v in h1_after["verification_refs"]}, {8001, 8002})
        self.assertEqual({r["id"] for r in h1_after["review_refs"]}, {5001})

    def test_required_checks_coverage_uses_effective_at_merge_outcomes_and_branch_scope(self):
        # 1. Passing Validate followed by failing rerun BEFORE merge -> NOT verified ("partial").
        snap = _full_snapshot(with_agent_spans=True)
        snap["check_runs"].append({
            "id": 8990,
            "head_sha": H2,
            "name": "Validate",
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-01-01T10:33:00Z",
            "completed_at": "2026-01-01T10:34:00Z",
            "app": {"slug": "github-actions"},
        })
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["verification"]["required_checks_coverage"], "partial")
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)

        # 2. Passing commit status cannot mask a failing check run with the same required name.
        snap["statuses"].append({
            "id": 7990,
            "context": "Validate",
            "state": "success",
            "created_at": "2026-01-01T10:35:00Z",
            "description": "passing status",
            "creator": {"login": "github-actions[bot]"},
        })
        rec_masked = db.build_from_snapshot(snap)
        self.assertEqual(rec_masked["verification"]["required_checks_coverage"], "partial")

        # 3. Failing rerun AFTER merge does NOT invalidate at-merge verified coverage.
        snap_post = _full_snapshot(with_agent_spans=True)
        snap_post["check_runs"].append({
            "id": 8991,
            "head_sha": H2,
            "name": "Validate",
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-01-01T11:05:00Z",
            "completed_at": "2026-01-01T11:06:00Z",
            "app": {"slug": "github-actions"},
        })
        rec_post = db.build_from_snapshot(snap_post)
        self.assertEqual(rec_post["verification"]["required_checks_coverage"], "verified")

        # 4. Target branch != inventory default_branch keeps repo ref but marks branch rules & coverage unknown.
        snap_rel = _full_snapshot(with_agent_spans=True)
        snap_rel["pr"]["base"]["ref"] = "release/1.0"
        rec_rel = db.build_from_snapshot(snap_rel)
        self.assertEqual(rec_rel["policy"]["status"], "partial")
        self.assertFalse(rec_rel["policy"]["branch_scope_match"])
        self.assertEqual(rec_rel["policy"]["branch_protection_status"], "unknown")
        self.assertEqual(rec_rel["policy"]["required_checks"], "unknown")
        self.assertEqual(rec_rel["verification"]["required_checks_coverage"], "unknown")

    def test_hosted_review_telemetry_conflict_and_stale_final_coverage_mark_incomplete(self):
        # 1. Conflicting hosted review provenance on otherwise complete PR -> incomplete: True.
        snap = _full_snapshot(with_agent_spans=True)
        snap["comments"][1]["body"] = snap["comments"][1]["body"].replace(
            '"succeededModel": "azure/gpt-6.3-astra"',
            '"succeededModel": "openai/other-model"',
        )
        rec = db.build_from_snapshot(snap)
        self.assertTrue(rec["incomplete"])
        self.assertTrue(any(m["reason"] == "hosted_review_telemetry_unavailable" for m in rec["missing_data"]))

        # 2. Final revision having ONLY a stale (base-mismatched) custom review -> no verified final coverage.
        snap_stale = _full_snapshot(with_agent_spans=True)
        snap_stale["reviews"] = []
        snap_stale["comments"] = [
            _custom_review_comment(
                5002, head=H2, verdict="approved", round_num=2, created_at="2026-01-01T10:35:00Z", mode="delta"
            )
        ]
        snap_stale["comments"][0]["body"] = snap_stale["comments"][0]["body"].replace(
            f'"baseSha": "{BASE}"',
            f'"baseSha": "{"d" * 40}"',
        )
        rec_stale = db.build_from_snapshot(snap_stale)
        self.assertTrue(rec_stale["incomplete"])
        self.assertTrue(any(m["reason"] == "no_verified_final_revision_coverage" for m in rec_stale["missing_data"]))

    def test_partial_endpoint_failures_and_prior_check_truncation_report_unknown(self):
        # 1. Comments/reviews unavailable -> owner_interruptions is partial, not measured.
        snap = _full_snapshot(with_agent_spans=True)
        snap["comments_available"] = False
        snap["reviews_available"] = False
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["timing"]["owner_interruptions"]["status"], "partial")
        self.assertTrue(rec["incomplete"])

        # 2. Prior revision H2 not in checked_revisions -> re_ci_seconds is None (unknown), not 0.
        snap_unck = _full_snapshot(with_agent_spans=True)
        snap_unck["checked_revisions"] = [H1]
        rec_unck = db.build_from_snapshot(snap_unck)
        r1 = next(r for r in rec_unck["timing"]["per_review_overhead"]["reviews"] if r["review_ref"]["id"] == 5001)
        self.assertIsNone(r1["re_ci_seconds"])
        self.assertIn("re_ci_seconds", r1["unknown_fields"])

        # 3. Live collect_pr_live exceeding PRIOR_CHECKS_CAP records prior_revisions_truncated.
        many_commits = [{"sha": f"{i:040x}", "commit": {"committer": {"date": "2026-01-01T10:00:00Z"}}} for i in range(1, 20)]
        pr_obj = _full_snapshot()["pr"]

        def fake_gh(path, *, paginate=False):
            if path.endswith("/pulls/42"):
                return pr_obj, None
            if path.endswith("/commits?per_page=100"):
                return many_commits, None
            if "check-runs" in path:
                return [{"check_runs": []}], None
            if path == "repos/mv2sa/example":
                return _full_snapshot()["repo_meta"], None
            return [], None

        with mock.patch.object(db, "_gh_api_json", side_effect=fake_gh):
            live_rec = db.collect_pr_live(
                "mv2sa/example",
                42,
                central_reviewer={"status": "inactive", "login": None, "source": "cli"},
            )
        self.assertTrue(any(m["reason"] == "prior_revisions_truncated" for m in live_rec["missing_data"]))
        self.assertEqual(live_rec["timing"]["timeline_partition"]["ci_wait"]["status"], "partial")
        self.assertEqual(live_rec["timing"]["status"], "partial")

    def test_agent_spans_scoping_empty_vs_all_invalid(self):
        # Valid empty telemetry -> measured 0s.
        snap_empty = _full_snapshot(with_agent_spans=False)
        snap_empty["agent_spans"] = []
        rec_empty = db.build_from_snapshot(snap_empty)
        self.assertEqual(rec_empty["timing"]["timeline_partition"]["active_agent_work"]["status"], "measured")
        self.assertEqual(rec_empty["timing"]["timeline_partition"]["active_agent_work"]["seconds"], 0)

        # All-invalid spans -> unknown (None), never measured 0s.
        snap_bad = _full_snapshot(with_agent_spans=False)
        snap_bad["agent_spans"] = [{"start": "2026-01-01T10:20:00Z", "end": "2026-01-01T10:10:00Z"}]
        rec_bad = db.build_from_snapshot(snap_bad)
        self.assertEqual(rec_bad["timing"]["timeline_partition"]["active_agent_work"]["status"], "unknown")
        self.assertIsNone(rec_bad["timing"]["timeline_partition"]["active_agent_work"]["seconds"])
        self.assertEqual(rec_bad["timing"]["timeline_partition"]["active_agent_work"]["reason"], "all_agent_spans_invalid")

        # Batch scoping helper rejects unscoped array and routes PR-keyed dict cleanly.
        with self.assertRaises(ValueError):
            db._spans_for_pr([{"start": "2026-01-01T10:00:00Z", "end": "2026-01-01T10:05:00Z"}], "mv2sa/example", 42, batch_mode=True)
        scoped = db._spans_for_pr(
            {"mv2sa/example#42": [{"start": "2026-01-01T10:00:00Z", "end": "2026-01-01T10:05:00Z"}]},
            "mv2sa/example",
            42,
            batch_mode=True,
        )
        self.assertEqual(len(scoped or []), 1)
        self.assertIsNone(db._spans_for_pr({"mv2sa/example#42": []}, "mv2sa/example", 99, batch_mode=True))

    def test_same_head_repeat_review_supersession_gate_blocker_and_ci_recovery(self):
        # 1. Second same-HEAD Copilot review without a new request/start must NOT reuse Round-1 request/start.
        snap = _full_snapshot(with_agent_spans=True)
        snap["reviews"].append({
            "id": 9003,
            "commit_id": H2,
            "state": "APPROVED",
            "submitted_at": "2026-01-01T10:36:00Z",
            "body": "Re-reviewed.",
            "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
        })
        rec = db.build_from_snapshot(snap)
        by_id = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec["timing"]["per_review_overhead"]["reviews"]}
        self.assertIsNone(by_id[("review", 9003)]["review_wait_seconds"])
        self.assertIn("trigger_at", by_id[("review", 9003)]["unknown_fields"])

        # 2. Same-HEAD blocking custom review superseded by approval closes correction cleanly and preserves merge_wait.
        snap_sup = _full_snapshot(with_agent_spans=True)
        snap_sup["issue_events"] = [e for e in snap_sup["issue_events"] if e.get("event") == "merged"]
        snap_sup["statuses"] = [snap_sup["statuses"][0]]
        snap_sup["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        snap_sup["comments"].insert(
            1,
            _custom_review_comment(50015, head=H2, verdict="needs-changes", round_num=2, created_at="2026-01-01T10:33:00Z", mode="delta"),
        )
        snap_sup["comments"][2] = _custom_review_comment(
            5002, head=H2, verdict="approved", round_num=3, created_at="2026-01-01T10:35:00Z", mode="delta"
        )
        rec_sup = db.build_from_snapshot(snap_sup)
        by_id_sup = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec_sup["timing"]["per_review_overhead"]["reviews"]}
        self.assertEqual(by_id_sup[("comment", 50015)]["follow_up_correction_seconds"], 120)
        # Merge wait from 10:35 -> 11:00 (1500s) is preserved instead of displaced by correction!
        self.assertEqual(rec_sup["timing"]["timeline_partition"]["merge_wait"]["seconds"], 1500)

        # 3. Approved PR with explicitly failing mv2sa/review-gate must NOT accrue merge_wait.
        snap_gate_fail = _full_snapshot(with_agent_spans=True)
        snap_gate_fail["statuses"][1]["state"] = "failure"
        rec_gf = db.build_from_snapshot(snap_gate_fail)
        self.assertEqual(rec_gf["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)

        # 4. Failed CI check recovered by same-HEAD passing rerun closes correction and enables merge_wait.
        snap_ci_rec = _full_snapshot(with_agent_spans=True)
        snap_ci_rec["issue_events"] = [e for e in snap_ci_rec["issue_events"] if e.get("event") == "merged"]
        snap_ci_rec["statuses"] = [snap_ci_rec["statuses"][0]]
        snap_ci_rec["check_runs"] = [
            c for c in snap_ci_rec["check_runs"] if c["head_sha"] != H2
        ] + [
            {
                "id": 8501,
                "head_sha": H2,
                "name": "Validate",
                "status": "completed",
                "conclusion": "failure",
                "started_at": "2026-01-01T10:30:00Z",
                "completed_at": "2026-01-01T10:31:00Z",
                "app": {"slug": "github-actions"},
            },
            {
                "id": 8502,
                "head_sha": H2,
                "name": "Validate",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:36:00Z",
                "completed_at": "2026-01-01T10:37:00Z",
                "app": {"slug": "github-actions"},
            },
        ]
        # Update required_checks to Validate only so recovery completes required checks.
        snap_ci_rec["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        rec_ci_rec = db.build_from_snapshot(snap_ci_rec)
        # Merge wait begins at 10:37:00 -> 11:00:00 = 1380s (not masked by earlier failure!).
        self.assertEqual(rec_ci_rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 1380)

    def test_fractional_microsecond_partition_preserves_exact_sum_and_cli_conflict_exit(self):
        # 1,200 us window split into 600 us active_agent_work + 600 us unknown -> exact 0.0006 + 0.0006 == 0.0012.
        snap = {
            "repo": "mv2sa/example",
            "number": 77,
            "collected_at": "2026-01-01T12:00:00Z",
            "pr": {
                "number": 77,
                "state": "closed",
                "draft": False,
                "created_at": "2026-01-01T10:00:00.000000Z",
                "updated_at": "2026-01-01T10:00:00.001200Z",
                "closed_at": "2026-01-01T10:00:00.001200Z",
                "merged_at": "2026-01-01T10:00:00.001200Z",
                "head": {"sha": H1},
                "base": {"ref": "main", "sha": BASE},
                "user": {"login": "mv2sa", "type": "User"},
                "labels": [],
                "body": "",
            },
            "reviews": [],
            "comments": [],
            "statuses": [],
            "issue_events": [],
            "timeline_events": [],
            "check_runs": [],
            "commits": [],
            "agent_spans": [
                {"start": "2026-01-01T10:00:00.000000Z", "end": "2026-01-01T10:00:00.000600Z"}
            ],
        }
        rec = db.build_from_snapshot(snap)
        part = rec["timing"]["timeline_partition"]
        self.assertEqual(rec["timing"]["window"]["total_pr_elapsed_seconds"], 0.0012)
        self.assertEqual(part["active_agent_work"]["seconds"], 0.0006)
        self.assertEqual(part["unknown"]["seconds"], 0.0006)
        self.assertAlmostEqual(
            sum(v["seconds"] for v in part.values() if v["seconds"] is not None),
            rec["timing"]["window"]["total_pr_elapsed_seconds"],
            places=6,
        )

        # CLI --dedupe and --merge-ledger surface conflicts on stderr and exit 2 for jsonl & markdown.
        base_rec = db.build_from_snapshot(_full_snapshot(with_agent_spans=True))
        div_rec = json.loads(json.dumps(base_rec))
        div_rec["pr"]["additions"] = 999
        with tempfile.TemporaryDirectory() as tmpdir:
            p_ex = Path(tmpdir) / "existing.jsonl"
            p_in = Path(tmpdir) / "incoming.jsonl"
            p_ex.write_text(json.dumps(base_rec) + "\n", encoding="utf-8")
            p_in.write_text(json.dumps(div_rec) + "\n", encoding="utf-8")

            for fmt in ("jsonl", "markdown"):
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = db.main(["--dedupe", str(p_ex), "--incoming", str(p_in), "--format", fmt])
                self.assertEqual(rc, 2)
                self.assertIn("merge conflict(s)", err_buf.getvalue())
                self.assertIn("delivery:v1:mv2sa/example#42", err_buf.getvalue())

            # Also test --merge-ledger with --stdin-snapshot producing a divergent record in jsonl mode.
            div_snap = _full_snapshot(with_agent_spans=True)
            div_snap["pr"]["additions"] = 999
            out_buf2, err_buf2 = io.StringIO(), io.StringIO()
            orig_stdin = sys.stdin
            try:
                sys.stdin = io.StringIO(json.dumps(div_snap))
                with contextlib.redirect_stdout(out_buf2), contextlib.redirect_stderr(err_buf2):
                    rc2 = db.main(["--stdin-snapshot", "--merge-ledger", str(p_ex), "--format", "jsonl"])
            finally:
                sys.stdin = orig_stdin
            self.assertEqual(rc2, 2)
            self.assertIn("merge conflict(s)", err_buf2.getvalue())

    def test_overflowing_provenance_timestamp_does_not_crash_and_records_missing(self):
        snap = _full_snapshot(with_agent_spans=True)
        bad_block, _ = _make_provenance_block(
            head=H2,
            recorded_at="0001-01-01T00:00:00+01:00",
            revisions=[
                {
                    "head_sha": H1,
                    "merge_base_sha": BASE,
                    "change_kind": "initial",
                    "recorded_at": "0001-01-01T00:00:00+01:00",
                    "dev_succeeded": [],
                    "internal_review_mode": "none",
                    "internal_review_succeeded": [],
                    "coarse_tokens": None,
                }
            ],
        )
        snap["pr"]["body"] = f"## Provenance\n\n{bad_block}\n"
        rec = db.build_from_snapshot(snap)
        self.assertIsNone(rec["authorship"]["recorded_at"])
        self.assertTrue(rec["incomplete"])
        ts_missing = [m for m in rec["missing_data"] if m["reason"] == "malformed_provenance_timestamp"]
        self.assertEqual(len(ts_missing), 2)

    def test_merge_cutoff_spanning_rerun_unavailable_source_and_optional_failure_readiness(self):
        # 1. Rerun started BEFORE merge (10:59) and completed AFTER merge (11:02) is pending at merge -> "partial", no merge_wait.
        snap_span = _full_snapshot(with_agent_spans=True)
        snap_span["check_runs"].append({
            "id": 8995,
            "head_sha": H2,
            "name": "Validate",
            "status": "completed",
            "conclusion": "success",
            "started_at": "2026-01-01T10:59:00Z",
            "completed_at": "2026-01-01T11:02:00Z",
            "app": {"slug": "github-actions"},
        })
        rec_span = db.build_from_snapshot(snap_span)
        self.assertEqual(rec_span["verification"]["required_checks_coverage"], "partial")
        self.assertEqual(rec_span["verification"]["final_head_summary"]["pending"], 1)
        self.assertEqual(rec_span["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)

        # 2. Check runs unavailable with passing Validate status -> cannot certify "verified" (must be "partial").
        snap_no_cr = _full_snapshot(with_agent_spans=True)
        snap_no_cr["check_runs_available"] = False
        snap_no_cr["check_runs"] = []
        snap_no_cr["statuses"].append({
            "id": 7995,
            "context": "Validate",
            "state": "success",
            "created_at": "2026-01-01T10:32:00Z",
            "description": "passing status",
            "creator": {"login": "github-actions[bot]"},
        })
        rec_no_cr = db.build_from_snapshot(snap_no_cr)
        self.assertEqual(rec_no_cr["verification"]["required_checks_coverage"], "partial")
        self.assertEqual(rec_no_cr["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)

        # 3. Statuses unavailable with passing Validate check run -> cannot certify "verified" (must be "partial").
        snap_no_st = _full_snapshot(with_agent_spans=True)
        snap_no_st["statuses_available"] = False
        snap_no_st["statuses"] = []
        snap_no_st["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        rec_no_st = db.build_from_snapshot(snap_no_st)
        self.assertEqual(rec_no_st["verification"]["required_checks_coverage"], "partial")

        # 4. Failing optional (non-required) check does NOT suppress merge_wait when policy required checks all pass.
        snap_opt = _full_snapshot(with_agent_spans=True)
        snap_opt["check_runs"].append({
            "id": 8996,
            "head_sha": H2,
            "name": "Optional Advisory Lint",
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-01-01T10:31:00Z",
            "completed_at": "2026-01-01T10:32:00Z",
            "app": {"slug": "github-actions"},
        })
        rec_opt = db.build_from_snapshot(snap_opt)
        self.assertEqual(rec_opt["verification"]["required_checks_coverage"], "verified")
        self.assertEqual(rec_opt["timing"]["timeline_partition"]["merge_wait"]["seconds"], 900)

    def test_commented_and_advisory_reviews_do_not_close_blocking_correction_window(self):
        # 1. CHANGES_REQUESTED (10:31) -> COMMENTED (10:33) -> APPROVED (10:35) on H2:
        #    correction stays open through COMMENTED and closes at APPROVED (240s, not 120s).
        snap = _full_snapshot(with_agent_spans=True)
        snap["issue_events"] = [e for e in snap["issue_events"] if e.get("event") == "merged"]
        snap["statuses"] = [snap["statuses"][0]]
        snap["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        snap["reviews"] = [
            {
                "id": 9501,
                "commit_id": H2,
                "state": "CHANGES_REQUESTED",
                "submitted_at": "2026-01-01T10:31:00Z",
                "body": "Fix bug.",
                "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
            {
                "id": 9502,
                "commit_id": H2,
                "state": "COMMENTED",
                "submitted_at": "2026-01-01T10:33:00Z",
                "body": "Clarifying note.",
                "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
            {
                "id": 9503,
                "commit_id": H2,
                "state": "APPROVED",
                "submitted_at": "2026-01-01T10:35:00Z",
                "body": "Approved now.",
                "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
        ]
        rec = db.build_from_snapshot(snap)
        by_id = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec["timing"]["per_review_overhead"]["reviews"]}
        self.assertEqual(by_id[("review", 9501)]["follow_up_correction_seconds"], 240)

        # 2. Advisory approval after blocking custom review on same HEAD must NOT close correction prematurely.
        snap_adv = _full_snapshot(with_agent_spans=True)
        snap_adv["issue_events"] = [e for e in snap_adv["issue_events"] if e.get("event") == "merged"]
        snap_adv["statuses"] = [snap_adv["statuses"][0]]
        snap_adv["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        adv_comment = _custom_review_comment(
            5099, head=H2, verdict="approved", round_num=3, created_at="2026-01-01T10:34:00Z", mode="delta"
        )
        adv_comment["body"] = adv_comment["body"].replace("<!-- pr-review-meta ", "<!-- pr-review-advisory ")
        snap_adv["comments"] = [
            snap_adv["comments"][0],
            _custom_review_comment(5098, head=H2, verdict="needs-changes", round_num=2, created_at="2026-01-01T10:32:00Z", mode="delta"),
            adv_comment,
        ]
        rec_adv = db.build_from_snapshot(snap_adv)
        by_id_adv = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec_adv["timing"]["per_review_overhead"]["reviews"]}
        # Unresolved through merge (10:32 -> 11:00 = 1680s), NOT closed at advisory 10:34 (120s).
        self.assertEqual(by_id_adv[("comment", 5098)]["follow_up_correction_seconds"], 1680)

    def test_partially_rejected_agent_spans_mark_record_incomplete_and_preserve_unseparated_uncertainty(self):
        snap = _full_snapshot(with_agent_spans=True)
        snap["agent_spans"].append({"start": "2026-01-01T10:25:00Z", "end": "2026-01-01T10:20:00Z"})
        rec = db.build_from_snapshot(snap)
        self.assertTrue(rec["incomplete"])
        self.assertTrue(any(m["reason"] == "some_agent_spans_invalid" for m in rec["missing_data"]))
        part = rec["timing"]["timeline_partition"]
        self.assertEqual(part["active_agent_work"]["status"], "partial")
        self.assertEqual(part["correction_wait"]["status"], "partial")
        self.assertEqual(
            rec["timing"]["unknown_accounting"]["unseparated_active_vs_wait_seconds"],
            part["correction_wait"]["seconds"],
        )


if __name__ == "__main__":
    unittest.main()
