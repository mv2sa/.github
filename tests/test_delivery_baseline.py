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
MERGED = "2026-01-02T00:00:00Z"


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
    coverage: str | None = None,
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
    if coverage is not None:
        meta["coverage"] = coverage
        prov["coverage"] = coverage
    body = (
        "<h3>Code Review Summary</h3>\n"
        "Summary text that must never be leaked into baseline records.\n"
        f"<!-- pr-review-provenance:v1 {json.dumps(prov)} -->\n"
        f"<!-- pr-review-meta {json.dumps(meta)} -->"
    )
    return {
        "id": cid,
        "node_id": f"IC_kw_{cid}",
        "created_at": created_at,
        "updated_at": created_at,
        "_commentEditStatusKnown": True,
        "_commentLastEditedAt": None,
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


def _refresh_snapshot_comment_edit_statuses(snapshot: dict) -> None:
    comments = snapshot.get("comments") or []
    snapshot["comment_edit_statuses_available"] = True
    snapshot["comment_edit_statuses"] = {
        comment["node_id"]: comment.get("_commentLastEditedAt")
        for comment in comments
        if isinstance(comment, dict)
        and isinstance(comment.get("node_id"), str)
        and comment.get("_commentEditStatusKnown") is True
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
        "checked_revisions": [H1, H2],
    }
    if with_agent_spans:
        snapshot["agent_spans"] = [
            {"start": "2026-01-01T09:40:00Z", "end": "2026-01-01T09:58:00Z", "phase": "initial_dev"},
            {"start": "2026-01-01T10:12:00Z", "end": "2026-01-01T10:28:00Z", "phase": "fix_round"},
        ]
    return snapshot


class DeliveryBaselineRecordTests(unittest.TestCase):
    """Item 4.1: Versioned record join by reference, privacy, deduplication, and missing data."""

    def test_central_reviewer_fallback_requires_configured_status(self):
        trusted = {"status": "configured", "login": "spell-decomposer[bot]"}
        self.assertEqual(db._resolve_bot_login(None, trusted), "spell-decomposer[bot]")
        for status in ("unverified", "unknown", "inactive", None):
            with self.subTest(status=status):
                reviewer = {"status": status, "login": "spell-decomposer[bot]"}
                self.assertIsNone(db._resolve_bot_login(None, reviewer))

    def test_technical_approval_eligibility_requires_valid_current_full_evidence(self):
        eligible = {
            "source": "comment",
            "actor": "custom",
            "head": H2,
            "base": "main",
            "baseSha": BASE,
            "state": "approved",
            "current": True,
            "advisory": False,
            "benchmark": False,
            "mode": "full",
            "coverage": "COMPLETE",
            "provenance": "present",
            "kind": None,
            "route": {
                "status": "present",
                "revisionBinding": {"headSha": H2, "baseSha": BASE, "baseRef": "main"},
            },
        }
        self.assertTrue(db._technical_approval_eligible(eligible))
        summarized = db.summarize_review_evidence(
            {"evidence": [dict(eligible, id=1, submitted="2026-01-01T10:00:00Z", round=2)]},
            {"merged": False, "latest": {}},
            {"status": "configured", "login": "spell-decomposer[bot]"},
            include_cap_clear_eligibility=True,
        )
        self.assertTrue(summarized["entries"][0]["technical_approval_eligible"])
        for case, changes in (
            ("stale", {"current": False}),
            ("other actor", {"actor": "copilot"}),
            ("advisory", {"advisory": True}),
            ("benchmark", {"benchmark": True}),
            ("benchmark trigger", {"trigger": "benchmark"}),
            ("incomplete", {"coverage": "INCOMPLETE"}),
            ("missing coverage", {"coverage": None}),
            ("delta", {"mode": "delta"}),
            ("base sync", {"mode": "base-sync"}),
            ("policy only", {"kind": "policy-only"}),
            ("trust boundary", {"kind": "trust-boundary"}),
            ("missing provenance", {"provenance": "absent", "route": {"status": "absent"}}),
            (
                "conflicting base",
                {
                    "route": {
                        "status": "present",
                        "revisionBinding": {"headSha": H2, "baseSha": H1, "baseRef": "main"},
                    },
                },
            ),
        ):
            with self.subTest(case=case):
                self.assertFalse(db._technical_approval_eligible({**eligible, **changes}))

    def test_shared_actions_identity_cannot_publish_review_evidence(self):
        shared = _custom_review_comment(
            5000,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T12:00:00Z",
            user="github-actions[bot]",
        )
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }
        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[shared],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )

        self.assertEqual(evidence["evidence"], [])
        self.assertEqual(evidence["invalid"], [])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])

    def test_markerless_edited_publisher_comment_invalidates_older_approval(self):
        approval = _custom_review_comment(
            5001,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T10:00:00Z",
        )
        edited = _custom_review_comment(
            5002,
            head=H2,
            verdict="needs-changes",
            round_num=2,
            created_at="2026-01-01T11:00:00Z",
        )
        edited["body"] = "publisher comment with review markers removed"
        edited["updated_at"] = "2026-01-01T11:30:00Z"
        edited["_commentLastEditedAt"] = edited["updated_at"]
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }

        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[approval, edited],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )

        self.assertEqual(evidence["invalid"][0]["reason"], "edited_publisher_comment")
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])

    def test_missing_or_truncated_review_metadata_invalidates_older_approval(self):
        approval = _custom_review_comment(
            5001,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T10:00:00Z",
        )
        malformed = _custom_review_comment(
            5002,
            head=H2,
            verdict="approved",
            round_num=3,
            created_at="2026-01-01T11:00:00Z",
        )
        malformed["body"] = "<h3>Code Review Summary</h3>\nreport with truncated metadata <!-- pr-review-meta {"
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }

        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[approval, malformed],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )

        self.assertEqual(evidence["invalid"][0]["reason"], "malformed_review_meta")
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])

    def test_missing_authoritative_comment_edit_status_invalidates_review_credit(self):
        snapshot = _full_snapshot()
        _refresh_snapshot_comment_edit_statuses(snapshot)
        snapshot["comment_edit_statuses"].pop(snapshot["comments"][1]["node_id"])
        record = db.build_from_snapshot(snapshot)

        self.assertFalse(record["review_evidence"]["at_merge_summary"]["approved_on_final"])
        self.assertIn(
            "comment_edit_status_unavailable",
            [item["reason"] for item in record["review_evidence"]["invalid"]],
        )

    def test_unsupported_later_verdict_cannot_leave_older_approval_credited(self):
        approval = _custom_review_comment(
            5001,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T10:00:00Z",
        )
        unsupported = _custom_review_comment(
            5002,
            head=H2,
            verdict="approved",
            round_num=3,
            created_at="2026-01-01T11:00:00Z",
        )
        marker = "<!-- pr-review-meta "
        prefix, metadata = unsupported["body"].rsplit(marker, 1)
        metadata = json.loads(metadata.removesuffix(" -->"))
        metadata["verdict"] = "approved-with-note"
        unsupported["body"] = prefix + marker + json.dumps(metadata) + " -->"
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }

        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[approval, unsupported],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )

        self.assertEqual(evidence["invalid"][0]["reason"], "malformed_review_meta")
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])

    def test_delivery_evidence_preserves_trust_boundary_kind_for_aggregate_coverage(self):
        policy_only = _custom_review_comment(
            5001,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T10:00:00Z",
        )
        marker = "<!-- pr-review-meta "
        prefix, metadata = policy_only["body"].rsplit(marker, 1)
        metadata = json.loads(metadata.removesuffix(" -->"))
        metadata["kind"] = "trust-boundary"
        policy_only["body"] = prefix + marker + json.dumps(metadata) + " -->"
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }
        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[policy_only],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )
        aggregate = db.REV.report([(evidence, reconstruction)])

        self.assertEqual(evidence["evidence"][0]["kind"], "trust-boundary")
        self.assertEqual(aggregate["pairs"]["customOnly"], [])
        self.assertEqual(aggregate["finalCoverage"]["covered"], 0)
        self.assertEqual(aggregate["finalCoverage"]["uncovered"], [f"mv2sa/example#42@{H2[:7]}"])

    def test_malformed_or_duplicate_review_provenance_is_not_legacy_absence(self):
        for mutation in ("malformed", "duplicate"):
            with self.subTest(mutation=mutation):
                review = _custom_review_comment(
                    5001,
                    head=H2,
                    verdict="approved",
                    round_num=2,
                    created_at="2026-01-01T12:00:00Z",
                )
                marker = "<!-- pr-review-provenance:v1 "
                if mutation == "malformed":
                    start = review["body"].index(marker)
                    end = review["body"].index(" -->", start) + len(" -->")
                    review["body"] = (
                        review["body"][:start]
                        + marker
                        + "{not-json} -->"
                        + review["body"][end:]
                    )
                else:
                    review["body"] = review["body"].replace(
                        "<!-- pr-review-meta ",
                        marker + "{} -->\n<!-- pr-review-meta ",
                        1,
                    )
                pr = {
                    "head": {"sha": H2},
                    "base": {"sha": BASE, "ref": "main"},
                    "state": "closed",
                    "merged_at": MERGED,
                    "merge_commit_sha": MERGE_COMMIT,
                    "commits": 1,
                    "user": {"type": "User"},
                }
                evidence, reconstruction = db.collect_review_evidence_from_payloads(
                    "mv2sa/example",
                    42,
                    pr,
                    reviews=[],
                    comments=[review],
                    statuses=[],
                    events=[],
                    review_bot="spell-decomposer[bot]",
                    merge_base_sha=BASE,
                )
                self.assertEqual(evidence["invalid"][0]["reason"], "invalid_review_provenance_malformed")
                self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])

    def test_invalid_provenance_edit_time_orders_merge_state(self):
        approval = _custom_review_comment(
            5002,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T12:00:00Z",
        )
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }
        for edited_at, approved_at_merge in (
            ("2026-01-01T12:30:00Z", False),
            ("2026-01-03T00:00:00Z", True),
        ):
            with self.subTest(edited_at=edited_at):
                edited = _custom_review_comment(
                    5003,
                    head=H2,
                    verdict="approved",
                    round_num=2,
                    created_at="2026-01-01T11:00:00Z",
                )
                edited["updated_at"] = edited_at
                edited["last_edited_at"] = edited_at
                edited["body"] = edited["body"].replace(
                    '"verdict": "approved"',
                    '"verdict": "needs-changes"',
                    1,
                )
                _, reconstruction = db.collect_review_evidence_from_payloads(
                    "mv2sa/example",
                    42,
                    pr,
                    reviews=[],
                    comments=[approval, edited],
                    statuses=[],
                    events=[],
                    review_bot="spell-decomposer[bot]",
                    merge_base_sha=BASE,
                )
                self.assertEqual(
                    reconstruction["atMerge"]["approvedOnFinal"],
                    approved_at_merge,
                )
                if edited_at > MERGED:
                    self.assertFalse(reconstruction["latest"]["approvedOnFinal"])

    def test_post_merge_verdict_edit_cannot_credit_the_report_at_creation_time(self):
        edited = _custom_review_comment(
            5003,
            head=H2,
            verdict="needs-changes",
            round_num=2,
            created_at="2026-01-01T18:00:00Z",
        )
        edited_at = "2026-01-03T00:00:00Z"
        edited["updated_at"] = edited_at
        edited["last_edited_at"] = edited_at
        edited["body"] = edited["body"].replace(
            '"verdict": "needs-changes"',
            '"verdict": "approved"',
        )
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }

        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[edited],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )

        self.assertEqual(evidence["evidence"], [])
        self.assertEqual(
            evidence["invalid"][0],
            {
                "id": 5003,
                "actor": "custom",
                "submitted": "2026-01-01T18:00:00Z",
                "editedAt": edited_at,
                "reason": "edited_publisher_comment",
            },
        )
        self.assertFalse(reconstruction["atMerge"]["approvedOnFinal"])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])

    def test_edited_lookalike_from_untrusted_publisher_is_not_a_review_blocker(self):
        lookalike = _custom_review_comment(
            5004,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T18:00:00Z",
            user="untrusted[bot]",
        )
        lookalike["updated_at"] = "2026-01-03T00:00:00Z"
        lookalike["last_edited_at"] = lookalike["updated_at"]
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }

        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[lookalike],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )

        self.assertEqual(evidence["evidence"], [])
        self.assertEqual(evidence["invalid"], [])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])

    def test_post_merge_invalid_review_is_not_rewritten_into_merge_time_state(self):
        post_merge = {
            "id": 5003,
            "created_at": "2026-01-03T00:00:00Z",
            "updated_at": "2026-01-03T00:00:00Z",
            "user": {"login": "spell-decomposer[bot]", "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\n"
                "<!-- pr-review-meta {not-json} -->"
            ),
        }
        pr = {
            "head": {"sha": H2},
            "base": {"sha": BASE, "ref": "main"},
            "state": "closed",
            "merged_at": MERGED,
            "merge_commit_sha": MERGE_COMMIT,
            "commits": 1,
            "user": {"type": "User"},
        }
        evidence, reconstruction = db.collect_review_evidence_from_payloads(
            "mv2sa/example",
            42,
            pr,
            reviews=[],
            comments=[
                _custom_review_comment(
                    5002,
                    head=H2,
                    verdict="approved",
                    round_num=2,
                    created_at="2026-01-01T12:00:00Z",
                ),
                post_merge,
            ],
            statuses=[],
            events=[],
            review_bot="spell-decomposer[bot]",
            merge_base_sha=BASE,
        )
        self.assertEqual(evidence["invalid"][0]["actor"], "custom")
        self.assertEqual(
            evidence["invalid"][0]["submitted"],
            "2026-01-03T00:00:00Z",
        )
        self.assertTrue(reconstruction["atMerge"]["approvedOnFinal"])
        self.assertFalse(reconstruction["latest"]["approvedOnFinal"])

    def test_joins_all_domains_by_reference_and_respects_privacy(self):
        # 1. Real inventory-rules.py shape (context names without app bindings) reports matched_unattested, never verified.
        snap_real_inv = _full_snapshot(with_agent_spans=True)
        rec_real = db.build_from_snapshot(snap_real_inv)
        self.assertEqual(rec_real["verification"]["required_checks_coverage"], "matched_unattested")
        self.assertFalse(rec_real["verification"]["required_checks_source_attested"])
        self.assertTrue(rec_real["incomplete"])

        # 2. Source-bound inventory verifies all domains completely with incomplete == False.
        snap_bound = _full_snapshot(with_agent_spans=True)
        snap_bound["inventory"]["repositories"][0]["required_checks"]["checks"] = [
            {"context": "Validate", "app": "github-actions"},
            {"context": "mv2sa/review-gate", "app": "github-actions"},
        ]
        rec = db.build_from_snapshot(snap_bound)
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
        self.assertTrue(all(
            "technical_approval_eligible" not in row
            for row in rec["review_evidence"]["entries"]
        ))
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

    def test_hosted_workflow_revision_requires_run_proof_and_endpoint_sha_binding(self):
        workflow_sha = "f" * 40
        run_id = 9901
        snap = _full_snapshot(with_agent_spans=True)
        snap["statuses_head_sha"] = H2
        snap["statuses"].append({
            "id": 7990,
            "context": "mv2sa/pr-provenance",
            "state": "success",
            "created_at": "2026-01-01T10:31:00Z",
            "description": "#42@main | OK v1 sha256:0123456789ab",
            "creator": {"login": "github-actions[bot]"},
            "target_url": (
                "https://github.com/MV2SA/Example/actions/runs/"
                f"{run_id}#mv2sa-workflow-sha={workflow_sha}"
            ),
        })
        snap["workflow_run_metadata"] = [{
            "id": run_id,
            "run_attempt": 1,
            "repository": {"full_name": "MV2SA/Example"},
            "created_at": "2026-01-01T10:30:00Z",
            "updated_at": "2026-01-01T10:40:00Z",
            "referenced_workflows": [{
                "path": f"mv2sa/.github/.github/workflows/pr-intake.yml@{workflow_sha}",
                "ref": "refs/heads/main",
                "sha": workflow_sha,
            }],
        }]
        record = db.build_from_snapshot(snap)
        evidence = record["verification"]["hosted_workflow_revision_evidence"]
        self.assertEqual(evidence["status"], "present")
        self.assertEqual(evidence["revisions"][0]["commit_sha"], workflow_sha)
        self.assertEqual(evidence["revisions"][0]["run_id"], run_id)

        pinned_without_ref = json.loads(json.dumps(snap))
        del pinned_without_ref["workflow_run_metadata"][0]["referenced_workflows"][0]["ref"]
        pinned_evidence = db.build_from_snapshot(pinned_without_ref)["verification"][
            "hosted_workflow_revision_evidence"
        ]
        self.assertEqual(pinned_evidence["status"], "present")
        self.assertEqual(pinned_evidence["revisions"][0]["commit_sha"], workflow_sha)

        unpinned_without_ref = json.loads(json.dumps(pinned_without_ref))
        unpinned_without_ref["workflow_run_metadata"][0]["referenced_workflows"][0][
            "path"
        ] = "mv2sa/.github/.github/workflows/pr-intake.yml@refs/heads/main"
        self.assertEqual(
            db.build_from_snapshot(unpinned_without_ref)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )

        missing_endpoint_binding = dict(snap)
        missing_endpoint_binding.pop("statuses_head_sha")
        self.assertEqual(
            db.build_from_snapshot(missing_endpoint_binding)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )

        contradictory_row = dict(snap)
        contradictory_row["statuses"] = [
            {**status, "sha": H1}
            if status.get("id") == 7990 else status
            for status in snap["statuses"]
        ]
        self.assertEqual(
            db.build_from_snapshot(contradictory_row)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )

        mismatched_run = dict(snap)
        mismatched_run["workflow_run_metadata"] = [
            {**snap["workflow_run_metadata"][0], "repository": {"full_name": "mv2sa/elsewhere"}}
        ]
        self.assertEqual(
            db.build_from_snapshot(mismatched_run)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )

        changed_after_cutoff = json.loads(json.dumps(snap))
        changed_after_cutoff["timeline_events"].append({
            "id": 8801,
            "event": "base_ref_changed",
            "created_at": "2026-01-01T11:01:00Z",
        })
        self.assertEqual(
            db.build_from_snapshot(changed_after_cutoff)["verification"][
                "hosted_workflow_revision_evidence"
            ]["status"],
            "unknown",
        )

    def test_status_endpoint_must_match_pr_head_before_any_status_join(self):
        snap = _full_snapshot(with_agent_spans=True)
        snap["statuses_head_sha"] = H1
        snap["statuses"].extend([
            {
                "id": 7991,
                "sha": H1,
                "context": "Validate",
                "state": "success",
                "created_at": "2026-01-01T10:30:00Z",
                "description": "old head success",
                "creator": {"login": "github-actions[bot]"},
            },
            {
                "id": 7992,
                "sha": H2,
                "context": "Validate",
                "state": "failure",
                "created_at": "2026-01-01T10:31:00Z",
                "description": "current head failure",
                "creator": {"login": "github-actions[bot]"},
            },
        ])
        record = db.build_from_snapshot(snap)
        self.assertEqual(record["merge"]["gate_status_at_merge"], "unknown")
        self.assertEqual(record["merge"]["provenance_status_at_merge"], "unknown")
        self.assertFalse(
            any(ref["source"] == "commit_status" for ref in record["verification"]["refs"])
        )
        self.assertTrue(
            any(
                item["field"] == "commit_statuses" and item["reason"] == "endpoint_head_mismatch"
                for item in record["missing_data"]
            ),
            record["missing_data"],
        )

    def test_legacy_v1_digest_replay_remains_idempotent_and_real_divergence_conflicts(self):
        fresh = db.build_from_snapshot(_full_snapshot(with_agent_spans=True))
        legacy = json.loads(json.dumps(fresh))
        for key in ("context_status", "context_digest", "context_witness_status", "context"):
            legacy["authorship"].pop(key, None)
        legacy["verification"].pop("hosted_workflow_revision_evidence", None)
        legacy["record_digest"] = db.record_digest(legacy)
        self.assertEqual(legacy["record_digest"], db.record_digest(legacy))
        self.assertEqual(legacy["record_digest"], fresh["record_digest"])

        replay = db.merge_records([legacy], [fresh])
        self.assertEqual(replay["stats"]["unchanged"], 1)
        self.assertEqual(replay["stats"]["conflicts"], 0)
        self.assertEqual(db.record_digest(replay["records"][0]), legacy["record_digest"])

        divergent = json.loads(json.dumps(fresh))
        divergent["pr"]["additions"] += 1
        divergent["source_watermark"] = list(legacy["source_watermark"])
        conflict = db.merge_records([legacy], [divergent])
        self.assertEqual(conflict["stats"]["conflicts"], 1)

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
        self.assertEqual(rec_post["verification"]["required_checks_coverage"], "matched_unattested")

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
        self.assertEqual(rec_opt["verification"]["required_checks_coverage"], "matched_unattested")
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

    def test_r4_p0_1_unvalidated_inputs_oversized_issue_malformed_stdin_and_missing_head(self):
        # 1. Oversized 5000-digit issue ref in PR body must not raise ValueError; valid ref still captured.
        snap = _full_snapshot(with_agent_spans=True)
        snap["pr"]["body"] = f"Fixes #{'9' * 5000}\nPart of #46\n" + snap["pr"]["body"]
        rec = db.build_from_snapshot(snap)
        nums = {x["number"] for x in rec["follow_up"]["linked_issues"]}
        self.assertIn(46, nums)

        # 2. Snapshot missing pr.head.sha does not crash REV.report; records missing_or_invalid_head_sha.
        snap_no_head = _full_snapshot(with_agent_spans=True)
        snap_no_head["pr"]["head"] = {}
        rec_nh = db.build_from_snapshot(snap_no_head)
        self.assertTrue(rec_nh["incomplete"])
        self.assertTrue(any(m["reason"] == "missing_or_invalid_head_sha" for m in rec_nh["missing_data"]))

        # 3. Malformed JSON on --stdin-snapshot exits cleanly with code 1 and stderr message (no traceback).
        out_buf, err_buf = io.StringIO(), io.StringIO()
        orig_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO("{not valid json")
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = db.main(["--stdin-snapshot"])
        finally:
            sys.stdin = orig_stdin
        self.assertEqual(rc, 1)
        self.assertIn("ERROR:", err_buf.getvalue())

    def test_r4_p0_2_ledger_source_watermark_accepts_new_verification_after_historical_union(self):
        # 1. Open snapshot observes H3 (later force-pushed away) + H1.
        open_snap = _full_snapshot(with_agent_spans=True)
        open_snap["pr"]["state"] = "open"
        open_snap["pr"]["merged_at"] = None
        open_snap["pr"]["closed_at"] = None
        open_snap["pr"]["updated_at"] = "2026-01-01T10:15:00Z"
        open_snap["pr"]["head"] = {"sha": H1}
        open_snap["commits"] = [
            {"sha": H3, "commit": {"committer": {"date": "2026-01-01T09:50:00Z"}}},
            open_snap["commits"][0],
        ]
        open_snap["comments"] = [open_snap["comments"][0]]
        open_snap["observed_at"] = "2026-01-01T10:15:00Z"
        rec_open = db.build_from_snapshot(open_snap)

        # 2. First merged snapshot has H1+H2 (H3 gone) and 2 check runs.
        m1_snap = _full_snapshot(with_agent_spans=True)
        m1_snap["check_runs"] = m1_snap["check_runs"][:2]
        rec_m1 = db.build_from_snapshot(m1_snap)

        merged1 = db.merge_records([rec_open], [rec_m1])
        self.assertEqual(merged1["stats"]["updated"], 1)
        # Unioned record now has 3 revisions (H3 preserved + H1 + H2), while source_watermark keeps M1's 2 revisions.
        self.assertEqual(len(merged1["records"][0]["revisions"]), 3)

        # 3. Second merged snapshot at SAME updated_at discovers a 3rd check run (still only H1+H2).
        # Must UPDATE cleanly (NOT skipped_stale despite having 2 revisions < 3 unioned revisions!).
        m2_snap = _full_snapshot(with_agent_spans=True)
        rec_m2 = db.build_from_snapshot(m2_snap)
        merged2 = db.merge_records(merged1["records"], [rec_m2])
        self.assertEqual(merged2["stats"]["updated"], 1)
        self.assertEqual(merged2["stats"]["skipped_stale"], 0)
        self.assertEqual(len(merged2["records"][0]["revisions"]), 3)
        self.assertTrue(any(r["id"] == 8003 for r in merged2["records"][0]["verification"]["refs"]))

    def test_r4_p0_3_verification_names_and_anomalies_enforce_privacy_boundary(self):
        snap = _full_snapshot(with_agent_spans=True)
        secret_name = "Build /home/alice/private-repo ghp_" + ("z" * 24)
        skew_secret = "Skew ses_abcdef123456 /Users/bob/app"
        snap["check_runs"].extend([
            {
                "id": 8801,
                "head_sha": H2,
                "name": secret_name,
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:30:00Z",
                "completed_at": "2026-01-01T10:31:00Z",
                "app": {"slug": "github-actions"},
            },
            {
                "id": 8802,
                "head_sha": H2,
                "name": skew_secret,
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:31:10Z",
                "completed_at": "2026-01-01T10:31:05Z",
                "app": {"slug": "github-actions"},
            },
        ])
        snap["statuses"].append({
            "id": 7801,
            "context": "ci /home/alice/secret-status",
            "state": "success",
            "created_at": "2026-01-01T10:31:00Z",
            "creator": {"login": "github-actions[bot]"},
        })
        rec = db.build_from_snapshot(snap)
        serialized = json.dumps(rec)
        self.assertNotIn("/home/alice", serialized)
        self.assertNotIn("/Users/bob", serialized)
        self.assertNotIn("ghp_" + ("z" * 24), serialized)
        self.assertNotIn("ses_abcdef123456", serialized)
        self.assertTrue(any(r["name"].startswith("redacted:") for r in rec["verification"]["refs"]))
        self.assertTrue(any(a["name"].startswith("redacted:") for a in rec["timing"]["anomalies"]))

    def test_r4_p1_4_overlapping_attempts_share_effective_selection_across_verif_readiness_correction(self):
        # Older Validate attempt starts 10:30, fails 10:50; newer Validate starts 10:35, passes 10:40.
        snap = _full_snapshot(with_agent_spans=True)
        snap["issue_events"] = [e for e in snap["issue_events"] if e.get("event") == "merged"]
        snap["statuses"] = [snap["statuses"][0]]
        snap["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        snap["check_runs"] = [c for c in snap["check_runs"] if c["head_sha"] != H2] + [
            {
                "id": 8601,
                "head_sha": H2,
                "name": "Validate",
                "status": "completed",
                "conclusion": "failure",
                "started_at": "2026-01-01T10:30:00Z",
                "completed_at": "2026-01-01T10:50:00Z",
                "app": {"slug": "github-actions"},
            },
            {
                "id": 8602,
                "head_sha": H2,
                "name": "Validate",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:35:00Z",
                "completed_at": "2026-01-01T10:40:00Z",
                "app": {"slug": "github-actions"},
            },
        ]
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["verification"]["required_checks_coverage"], "matched_unattested")
        # Superseded older failure at 10:50 must NOT open correction_wait or wipe merge_wait (10:40 -> 11:00 = 1200s;
        # CI ran 10:30-10:50 so disjoint partition gives ci_wait 10:30-10:50 and merge_wait 10:50-11:00 = 600s,
        # while raw merge_wait category_total = 1200s and correction_wait on H2 = 0!).
        self.assertEqual(rec["timing"]["category_totals"]["merge_wait"], 1200)
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 600)

    def test_r4_p1_5_source_binding_peer_gate_rejection_post_cutoff_policy_and_skipped_check(self):
        # 1. Peer PR's mv2sa/review-gate status on same SHA must NOT satisfy this PR's required check.
        snap_peer = _full_snapshot(with_agent_spans=True)
        snap_peer["statuses"][1]["description"] = "#999@main | Ready to merge"
        rec_peer = db.build_from_snapshot(snap_peer)
        self.assertEqual(rec_peer["verification"]["required_checks_coverage"], "partial")

        # 2. App-bound required check rejects wrong-app check with the same name.
        snap_app = _full_snapshot(with_agent_spans=True)
        snap_app["inventory"]["repositories"][0]["required_checks"] = {
            "status": "known",
            "checks": [{"context": "Validate", "app": "trusted-ci"}],
        }
        rec_app = db.build_from_snapshot(snap_app)
        self.assertEqual(rec_app["verification"]["required_checks_coverage"], "partial")
        self.assertTrue(rec_app["verification"]["required_checks_source_attested"])

        # 3. Post-cutoff inventory snapshot reports matched_unattested_against_current_policy (or verified_against_current_policy when app-bound).
        snap_post_pol = _full_snapshot(with_agent_spans=True)
        snap_post_pol["inventory"]["generated_at"] = "2026-01-05T00:00:00Z"
        rec_pp = db.build_from_snapshot(snap_post_pol)
        self.assertEqual(rec_pp["policy"]["policy_temporal_scope"], "current_policy_post_cutoff")
        self.assertEqual(rec_pp["verification"]["required_checks_coverage"], "matched_unattested_against_current_policy")
        snap_post_pol["inventory"]["repositories"][0]["required_checks"]["checks"] = [
            {"context": "Validate", "app": "github-actions"},
            {"context": "mv2sa/review-gate", "app": "github-actions"},
        ]
        rec_pp_bound = db.build_from_snapshot(snap_post_pol)
        self.assertEqual(rec_pp_bound["verification"]["required_checks_coverage"], "verified_against_current_policy")

        # 4. GitHub-accepted skipped required check & required review_bot check completion timestamp in readiness.
        snap_skip = _full_snapshot(with_agent_spans=True)
        snap_skip["issue_events"] = [e for e in snap_skip["issue_events"] if e.get("event") == "merged"]
        snap_skip["statuses"] = [snap_skip["statuses"][0]]
        snap_skip["inventory"]["repositories"][0]["required_checks"]["checks"] = [
            {"context": "Validate", "app": "github-actions"},
            {"context": "CodeRabbit", "app": "coderabbitai"},
        ]
        snap_skip["check_runs"] = [c for c in snap_skip["check_runs"] if c["head_sha"] != H2] + [
            {
                "id": 8701,
                "head_sha": H2,
                "name": "Validate",
                "status": "completed",
                "conclusion": "skipped",
                "started_at": "2026-01-01T10:30:00Z",
                "completed_at": "2026-01-01T10:30:05Z",
                "app": {"slug": "github-actions"},
            },
            {
                "id": 8702,
                "head_sha": H2,
                "name": "CodeRabbit",
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-01-01T10:35:00Z",
                "completed_at": "2026-01-01T10:40:00Z",
                "app": {"slug": "coderabbitai"},
            },
        ]
        rec_skip = db.build_from_snapshot(snap_skip)
        self.assertEqual(rec_skip["verification"]["required_checks_coverage"], "verified")
        # Readiness waits for required CodeRabbit completion at 10:40 -> merge_wait = 1200s (not 1500s from 10:35).
        self.assertEqual(rec_skip["timing"]["timeline_partition"]["merge_wait"]["seconds"], 1200)

    def test_numeric_required_check_app_uses_cutoff_runs_on_the_returned_head(self):
        snapshot = _full_snapshot(with_agent_spans=True)
        required = {"context": "Validate", "app_id": 41}
        snapshot["inventory"]["repositories"][0]["required_checks"] = {
            "status": "known", "contexts": ["Validate"], "checks": [required],
        }
        matched_run = dict(snapshot["check_runs"][-1], app={"id": 41, "slug": "github-actions"})
        snapshot["check_runs"][-1] = matched_run
        record = db.build_from_snapshot(snapshot)
        self.assertEqual(record["verification"]["required_checks_coverage"], "verified_against_policy_snapshot")
        self.assertTrue(record["incomplete"])
        self.assertEqual(record["timing"]["status"], "partial")
        self.assertEqual(record["policy"]["required_check_app_ids"], [required])
        check_ref = next(row for row in record["verification"]["refs"] if row["id"] == matched_run["id"])
        self.assertEqual(check_ref["app_id"], 41)

        # A check matching an earlier snapshot is not proof the App remained required at merge.
        snapshot["inventory"]["generated_at"] = snapshot["pr"]["merged_at"]
        concurrent = db.build_from_snapshot(snapshot)
        self.assertEqual(concurrent["verification"]["required_checks_coverage"], "verified_against_policy_snapshot")
        self.assertTrue(concurrent["incomplete"])
        snapshot["inventory"]["repositories"][0]["required_checks"]["checks"] = [dict(required, app_id=42)]
        changed_rule = db.build_from_snapshot(snapshot)
        self.assertEqual(changed_rule["verification"]["required_checks_coverage"], "partial")
        snapshot["inventory"]["repositories"][0]["required_checks"]["checks"] = [required]

        other_app = dict(matched_run, id=9001, app={"id": 42, "slug": "github-actions"}, conclusion="failure",
                         started_at="2026-01-01T10:52:00Z", completed_at="2026-01-01T10:54:00Z")
        snapshot["check_runs"].append(other_app)
        mixed = db.build_from_snapshot(snapshot)
        self.assertEqual(mixed["verification"]["required_checks_coverage"], "verified_against_policy_snapshot")
        for bucket in ("correction_wait", "merge_wait"):
            self.assertEqual(mixed["timing"]["category_totals"][bucket], record["timing"]["category_totals"][bucket])
        snapshot["check_runs"].pop()

        for changes in ({"app": {"slug": "github-actions"}}, {"app": {"id": 42, "slug": "github-actions"}},
                        {"head_sha": None}, {"head_sha": H1}, {"started_at": "2026-01-01T11:01:00Z",
                                                             "completed_at": "2026-01-01T11:02:00Z"}):
            with self.subTest(changes=changes):
                snapshot["check_runs"][-1] = dict(matched_run, **changes)
                partial = db.build_from_snapshot(snapshot)
                self.assertEqual(partial["verification"]["required_checks_coverage"], "partial")
                self.assertTrue(partial["incomplete"])

        # A run finishing later is still known to be in progress at the cutoff.
        snapshot["check_runs"][-1] = dict(matched_run, completed_at="2026-01-01T11:01:00Z")
        pending = db.build_from_snapshot(snapshot)
        self.assertEqual(pending["verification"]["required_checks_coverage"], "partial")
        pending_ref = next(row for row in pending["verification"]["refs"] if row["id"] == matched_run["id"])
        self.assertEqual(pending_ref["at_merge_status"], "in_progress")

        snapshot["check_runs"][-1] = matched_run
        snapshot["inventory"]["generated_at"] = "2026-01-05T00:00:00Z"
        post_cutoff = db.build_from_snapshot(snapshot)
        self.assertEqual(post_cutoff["verification"]["required_checks_coverage"], "verified_against_current_policy")
        self.assertTrue(post_cutoff["incomplete"])
        self.assertEqual(post_cutoff["timing"]["timeline_partition"]["merge_wait"]["status"], "partial")
        self.assertEqual(post_cutoff["timing"]["status"], "partial")

        # A same-name status exposes a creator account ID, never the required GitHub App ID.
        snapshot["statuses"].append({
            "id": 9002, "context": "Validate", "state": "success", "created_at": "2026-01-01T10:34:00Z",
            "creator": {"id": 41, "login": "github-actions[bot]"},
        })
        verification = db.build_from_snapshot(snapshot)["verification"]
        self.assertEqual(verification["required_checks_coverage"], "partial")

    def test_numeric_app_match_withholds_an_older_pass_when_rerun_scope_is_unknown(self):
        snapshot = _full_snapshot(with_agent_spans=True)
        inventory = snapshot["inventory"]
        inventory["generated_at"] = "2026-01-05T00:00:00Z"
        inventory["repositories"][0]["required_checks"]["checks"] = [{"context": "Validate", "app_id": 41}]
        runs = snapshot["check_runs"]
        matched_run = dict(runs[-1], app={"id": 41, "slug": "github-actions"})
        runs[-1] = matched_run
        rerun = dict(matched_run, id=9001, conclusion="failure", started_at="2026-01-01T10:52:00Z",
                     completed_at="2026-01-01T10:54:00Z")
        for changes, expected in (
            ({"head_sha": None}, "partial"),
            ({"head_sha": "invalid"}, "partial"),
            ({"id": None}, "partial"),
            ({"app": {"slug": "github-actions"}}, "partial"),
            ({"started_at": None, "completed_at": None}, "partial"),
            ({"started_at": None, "completed_at": "2026-01-01T11:02:00Z"}, "partial"),
            ({"started_at": "2026-01-01T11:02:00Z", "completed_at": "2026-01-01T10:22:00Z"}, "partial"),
            ({"started_at": matched_run["started_at"]}, "partial"),
            ({"head_sha": H1}, "verified_against_current_policy"),
            ({"head_sha": None, "app": {"id": 42, "slug": "github-actions"}}, "verified_against_current_policy"),
            ({"started_at": None, "completed_at": "2026-01-01T10:22:00Z"}, "verified_against_current_policy"),
            ({"head_sha": None, "started_at": "2026-01-01T10:20:00Z",
              "completed_at": "2026-01-01T10:22:00Z"}, "verified_against_current_policy"),
            ({"head_sha": None, "started_at": "2026-01-01T11:01:00Z",
              "completed_at": "2026-01-01T11:02:00Z"}, "verified_against_current_policy"),
        ):
            with self.subTest(changes=changes):
                snapshot["check_runs"] = runs + [dict(rerun, **changes)]
                verification = db.build_from_snapshot(snapshot)["verification"]
                self.assertEqual(verification["required_checks_coverage"], expected)

        # A completion time does not order a pass against an overlapping failure.
        end_only_pass = dict(matched_run, started_at=None, completed_at="2026-01-01T10:53:00Z")
        for failure_head in (None, H2):
            for failure_id in (7001, 9001):
                failure = dict(rerun, id=failure_id, head_sha=failure_head)
                for attempts in ([end_only_pass, failure], [failure, end_only_pass]):
                    with self.subTest(failure_head=failure_head, failure_id=failure_id, first=attempts[0]["id"]):
                        snapshot["check_runs"] = runs[:-1] + attempts
                        verification = db.build_from_snapshot(snapshot)["verification"]
                        self.assertEqual(verification["required_checks_coverage"], "partial")

        # A distinct App or head cannot supersede the only applicable check.
        for unrelated in (dict(rerun, head_sha=H1), dict(rerun, app={"id": 42, "slug": "github-actions"})):
            snapshot["check_runs"] = runs[:-1] + [end_only_pass, unrelated]
            verification = db.build_from_snapshot(snapshot)["verification"]
            self.assertEqual(verification["required_checks_coverage"], "verified_against_current_policy")

    def test_correction_wait_is_partial_when_app_binding_is_from_after_merge(self):
        snapshot = _full_snapshot(with_agent_spans=True)
        inventory = snapshot["inventory"]
        inventory["generated_at"] = "2026-01-05T00:00:00Z"
        inventory["repositories"][0]["required_checks"]["checks"] = [{"context": "Validate", "app_id": 42}]
        runs = snapshot["check_runs"]
        runs[-1] = dict(runs[-1], app={"id": 42, "slug": "github-actions"})
        runs.append(dict(runs[-1], id=9001, app={"id": 41, "slug": "github-actions"}, conclusion="failure",
                         started_at="2026-01-01T10:27:00Z", completed_at="2026-01-01T10:29:00Z"))
        record = db.build_from_snapshot(snapshot)
        self.assertEqual(record["verification"]["required_checks_coverage"], "verified_against_current_policy")
        correction_wait = record["timing"]["timeline_partition"]["correction_wait"]
        self.assertEqual(correction_wait["status"], "partial")
        self.assertEqual(correction_wait["reason"], "required_check_app_policy_interval_unverified")

    def test_numeric_app_match_retains_idless_attempts_from_distinct_publishers(self):
        snapshot = _full_snapshot(with_agent_spans=True)
        snapshot["inventory"]["repositories"][0]["required_checks"]["checks"] = [
            {"context": "Validate", "app_id": 41},
        ]
        runs = snapshot["check_runs"]
        runs[-1] = dict(runs[-1], app={"id": 41, "slug": "github-actions"})
        competing = dict(runs[-1], id=None, conclusion="failure", started_at="2026-01-01T10:52:00Z",
                         completed_at="2026-01-01T10:54:00Z")
        unrelated = dict(competing, app={"id": 42, "slug": "github-actions"})
        for attempts in ([unrelated, competing], [competing, unrelated]):
            with self.subTest(first_app=attempts[0]["app"]["id"]):
                snapshot["check_runs"] = runs + attempts
                verification = db.build_from_snapshot(snapshot)["verification"]
                self.assertEqual(verification["required_checks_coverage"], "partial")

    def test_required_app_and_correction_wait_order_mixed_timestamp_precision(self):
        snapshot = _full_snapshot(with_agent_spans=True)
        # Isolate CI correction attribution from review-triggered correction intervals.
        snapshot["reviews"] = []
        snapshot["comments"] = []
        snapshot["issue_events"] = [event for event in snapshot["issue_events"] if event["event"] == "merged"]
        snapshot["inventory"]["repositories"][0]["required_checks"]["checks"] = [
            {"context": "Validate", "app_id": 41},
        ]
        runs = snapshot["check_runs"]
        later_pass = dict(runs[-1], app={"id": 41, "slug": "github-actions"}, started_at="2026-01-01T10:30:00.500000Z")
        runs[-1] = later_pass
        passed = db.build_from_snapshot(snapshot)
        earlier_failure = dict(later_pass, id=9001, conclusion="failure", started_at="2026-01-01T10:30:00Z",
                               completed_at="2026-01-01T10:33:00Z")
        snapshot["check_runs"] = runs + [earlier_failure]
        mixed = db.build_from_snapshot(snapshot)
        self.assertEqual(mixed["verification"]["required_checks_coverage"], "verified_against_policy_snapshot")
        self.assertEqual(passed["timing"]["category_totals"]["correction_wait"], 0)
        self.assertEqual(mixed["timing"]["category_totals"]["correction_wait"],
                         passed["timing"]["category_totals"]["correction_wait"])

    def test_observed_app_binding_from_partial_policy_cannot_verify_timing(self):
        snapshot = _full_snapshot(with_agent_spans=True)
        binding = {"context": "Validate", "app_id": 41}
        snapshot["inventory"]["repositories"][0]["required_checks"] = {
            "status": "unknown", "reason": "not_found", "contexts": "unknown", "checks": [binding],
        }
        runs = snapshot["check_runs"]
        runs[-1] = dict(runs[-1], app={"id": 41, "slug": "github-actions"})
        record = db.build_from_snapshot(snapshot)
        self.assertEqual(record["verification"]["required_checks_coverage"], "unknown")
        self.assertFalse(record["verification"]["required_checks_source_attested"])
        self.assertEqual(record["timing"]["status"], "partial")
        for bucket in ("correction_wait", "merge_wait"):
            self.assertEqual(record["timing"]["timeline_partition"][bucket]["status"], "partial")
        self.assertEqual(record["policy"]["required_checks"], "unknown")
        self.assertEqual(record["policy"]["required_check_app_ids"], [binding])
        self.assertTrue(record["incomplete"])
        self.assertIn("required_check_app_at_cutoff_unverified", {item["reason"] for item in record["missing_data"]})

    def test_r4_p1_6_missing_revision_coverage_propagates_to_incomplete_and_dependent_buckets(self):
        # Complete snapshot with H1+H2, final head checked, but checked_revisions omits H1 -> incomplete: True!
        snap = _full_snapshot(with_agent_spans=True)
        snap["checked_revisions"] = [H2]
        rec = db.build_from_snapshot(snap)
        self.assertTrue(rec["incomplete"])
        self.assertEqual(rec["timing"]["timeline_partition"]["ci_wait"]["status"], "partial")
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["status"], "partial")
        self.assertTrue(any(m["reason"] == "missing_revision_check_runs" for m in rec["missing_data"]))

        # Null (unavailable) check_runs in snapshot is distinguished from explicit empty list [].
        snap_null = _full_snapshot(with_agent_spans=True)
        snap_null["check_runs"] = None
        del snap_null["checked_revisions"]
        rec_null = db.build_from_snapshot(snap_null)
        self.assertIsNone(rec_null["timing"]["timeline_partition"]["ci_wait"]["seconds"])
        self.assertEqual(rec_null["timing"]["timeline_partition"]["ci_wait"]["status"], "unknown")

    def test_r4_p1_7_non_authoritative_reviews_advisory_blocking_base_mismatch_and_late_comment(self):
        # 1. Advisory needs-changes must NOT open a blocking correction window.
        snap = _full_snapshot(with_agent_spans=True)
        snap["issue_events"] = [e for e in snap["issue_events"] if e.get("event") == "merged"]
        snap["statuses"] = [snap["statuses"][0]]
        snap["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        adv_block = _custom_review_comment(
            5801, head=H2, verdict="needs-changes", round_num=3, created_at="2026-01-01T10:36:00Z", mode="delta"
        )
        adv_block["body"] = adv_block["body"].replace("<!-- pr-review-meta ", "<!-- pr-review-advisory ")
        snap["comments"].append(adv_block)
        # 2. Late COMMENTED review at 10:50 must NOT postpone merge_wait (which starts at 10:35 -> 11:00 = 1500s).
        snap["reviews"].append({
            "id": 9801,
            "commit_id": H2,
            "state": "COMMENTED",
            "submitted_at": "2026-01-01T10:50:00Z",
            "body": "Late non-decision note.",
            "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
        })
        rec = db.build_from_snapshot(snap)
        by_id = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec["timing"]["per_review_overhead"]["reviews"]}
        self.assertIsNone(by_id[("comment", 5801)]["follow_up_correction_seconds"])
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 1500)

        # 3. Same-HEAD approval on a DIFFERENT baseSha must NOT close an earlier blocking review's correction window.
        snap_base = _full_snapshot(with_agent_spans=True)
        snap_base["issue_events"] = [e for e in snap_base["issue_events"] if e.get("event") == "merged"]
        snap_base["statuses"] = [snap_base["statuses"][0]]
        snap_base["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        wrong_base_ok = _custom_review_comment(
            5803, head=H2, verdict="approved", round_num=3, created_at="2026-01-01T10:34:00Z", mode="delta"
        )
        wrong_base_ok["body"] = wrong_base_ok["body"].replace(f'"baseSha": "{BASE}"', f'"baseSha": "{"d" * 40}"')
        snap_base["comments"] = [
            snap_base["comments"][0],
            _custom_review_comment(5802, head=H2, verdict="needs-changes", round_num=2, created_at="2026-01-01T10:32:00Z", mode="delta"),
            wrong_base_ok,
        ]
        rec_base = db.build_from_snapshot(snap_base)
        by_id_b = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec_base["timing"]["per_review_overhead"]["reviews"]}
        self.assertEqual(by_id_b[("comment", 5802)]["follow_up_correction_seconds"], 1680)

    def test_r4_p1_8_post_approval_draft_excluded_and_closed_unmerged_cutoff_respected(self):
        # 1. Approved at 10:45, converted back to draft 10:50 -> 10:55, merged 11:00:
        #    merge_wait = (10:45-10:50) + (10:55-11:00) = 600s, NOT 900s!
        snap_draft = _full_snapshot(with_agent_spans=True)
        snap_draft["timeline_events"].extend([
            {"id": 6801, "event": "convert_to_draft", "created_at": "2026-01-01T10:50:00Z", "actor": {"login": "mv2sa", "type": "User"}},
            {"id": 6802, "event": "ready_for_review", "created_at": "2026-01-01T10:55:00Z", "actor": {"login": "mv2sa", "type": "User"}},
        ])
        rec_draft = db.build_from_snapshot(snap_draft)
        self.assertEqual(rec_draft["timing"]["timeline_partition"]["merge_wait"]["seconds"], 600)
        self.assertEqual(rec_draft["timing"]["timeline_partition"]["unknown"]["seconds"], 300)

        # 2. Closed-unmerged PR at 11:00 with a failing check run AFTER closure (11:05) keeps pre-close merge_wait (900s).
        snap_closed = _full_snapshot(with_agent_spans=True)
        snap_closed["pr"]["merged_at"] = None
        snap_closed["pr"]["merge_commit_sha"] = None
        snap_closed["check_runs"].append({
            "id": 8850,
            "head_sha": H2,
            "name": "Validate",
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-01-01T11:05:00Z",
            "completed_at": "2026-01-01T11:06:00Z",
            "app": {"slug": "github-actions"},
        })
        rec_closed = db.build_from_snapshot(snap_closed)
        self.assertEqual(rec_closed["verification"]["required_checks_coverage"], "matched_unattested")
        self.assertEqual(rec_closed["timing"]["timeline_partition"]["merge_wait"]["seconds"], 900)

    def test_r4_p1_9_backdated_local_commit_without_push_event_reports_unknown_transition(self):
        # H2 committed locally at 10:05 (before Round-1 review at 10:10), pushed later with no force_push or check_run on H2.
        snap = _full_snapshot(with_agent_spans=False)
        snap["commits"][1]["commit"]["committer"]["date"] = "2026-01-01T10:05:00Z"
        snap["timeline_events"] = [e for e in snap["timeline_events"] if e.get("event") != "committed"]
        snap["check_runs"] = [c for c in snap["check_runs"] if c["head_sha"] != H2]
        rec = db.build_from_snapshot(snap)
        by_id = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec["timing"]["per_review_overhead"]["reviews"]}
        r1 = by_id[("comment", 5001)]
        self.assertEqual(r1["follow_up_head"], H2)
        self.assertIsNone(r1["follow_up_correction_seconds"])
        self.assertIn("revision_push_time_unknown", r1["unknown_fields"])

    def test_r4_p1_10_owner_hold_only_closes_on_authorized_applicable_resolution(self):
        # 1. Generic human:reviewed label or unauthorized non-owner human:tradeoff-approved / unlabel must NOT close hold.
        snap = _full_snapshot(with_agent_spans=True)
        snap["issue_events"] = [
            {
                "id": 6901,
                "event": "labeled",
                "created_at": "2026-01-01T10:35:00Z",
                "actor": {"login": "github-actions[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6902,
                "event": "labeled",
                "created_at": "2026-01-01T10:38:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "label": {"name": "human:reviewed"},
            },
            {
                "id": 6903,
                "event": "labeled",
                "created_at": "2026-01-01T10:40:00Z",
                "actor": {"login": "external-user", "type": "User"},
                "author_association": "NONE",
                "label": {"name": "human:tradeoff-approved"},
            },
            {
                "id": 6904,
                "event": "unlabeled",
                "created_at": "2026-01-01T10:42:00Z",
                "actor": {"login": "external-user", "type": "User"},
                "author_association": "NONE",
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6905,
                "event": "labeled",
                "created_at": "2026-01-01T10:50:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "label": {"name": "human:tradeoff-approved"},
            },
            {
                "id": 6906,
                "event": "merged",
                "created_at": "2026-01-01T11:00:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "commit_id": MERGE_COMMIT,
            },
        ]
        rec = db.build_from_snapshot(snap)
        # Hold runs 10:35 -> 10:50 = 900s (ignoring human:reviewed at 10:38 and external user at 10:40/10:42!).
        self.assertEqual(rec["timing"]["timeline_partition"]["owner_wait"]["seconds"], 900)
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 600)

    def test_local_p1_1_peer_pr_and_unfinalized_provenance_status_rejected(self):
        # 1. Peer-PR mv2sa/pr-provenance status on same SHA (witness=None) must NOT satisfy required check or merge_wait.
        snap_peer = _full_snapshot(with_agent_spans=True)
        snap_peer["inventory"]["repositories"][0]["required_checks"]["contexts"] = [
            "Validate",
            "mv2sa/review-gate",
            "mv2sa/pr-provenance",
        ]
        snap_peer["statuses"][0]["description"] = snap_peer["statuses"][0]["description"].replace("#42@", "#999@")
        rec_peer = db.build_from_snapshot(snap_peer)
        self.assertEqual(rec_peer["verification"]["required_checks_coverage"], "partial")
        self.assertEqual(rec_peer["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)

        # 2. Unfinalized mv2sa/pr-provenance status (state=success, superseded by peer PR / witnessFinalized=False)
        #    must NOT satisfy required check or merge_wait.
        snap_unfin = _full_snapshot(with_agent_spans=True)
        snap_unfin["inventory"]["repositories"][0]["required_checks"]["contexts"] = [
            "Validate",
            "mv2sa/review-gate",
            "mv2sa/pr-provenance",
        ]
        snap_unfin["statuses"].append({
            "id": 7099,
            "context": "mv2sa/pr-provenance",
            "state": "success",
            "created_at": "2026-01-01T10:32:00Z",
            "description": "#999@main | OK v1 sha256:abcdef012345",
            "creator": {"login": "github-actions[bot]"},
            "target_url": "https://github.com/mv2sa/example/actions/runs/99",
        })
        rec_unfin = db.build_from_snapshot(snap_unfin)
        self.assertEqual(rec_unfin["verification"]["required_checks_coverage"], "partial")
        self.assertEqual(rec_unfin["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)

    def test_local_p1_2_same_head_prior_revision_and_missing_base_final_head(self):
        # 1. Prior revision (H1 != pr.head.sha) same-HEAD blocking custom review superseded by same-HEAD approval
        #    (matching baseSha) closes follow_up_correction_seconds at the approval (10:15, 300s), not at H2 (10:30, 1200s).
        snap_prior = _full_snapshot(with_agent_spans=True)
        snap_prior["comments"].insert(
            1,
            _custom_review_comment(
                50012, head=H1, verdict="approved", round_num=2, created_at="2026-01-01T10:15:00Z", mode="delta"
            ),
        )
        snap_prior["comments"][2] = _custom_review_comment(
            5002, head=H2, verdict="approved", round_num=3, created_at="2026-01-01T10:35:00Z", mode="delta"
        )
        rec_prior = db.build_from_snapshot(snap_prior)
        by_id_prior = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec_prior["timing"]["per_review_overhead"]["reviews"]}
        self.assertEqual(by_id_prior[("comment", 5001)]["follow_up_correction_seconds"], 300)

        # 2. Final head (H2) custom approval missing base/baseSha (current is None) must NOT close blocking review.
        snap_nobase = _full_snapshot(with_agent_spans=True)
        snap_nobase["issue_events"] = [e for e in snap_nobase["issue_events"] if e.get("event") == "merged"]
        snap_nobase["statuses"] = [snap_nobase["statuses"][0]]
        snap_nobase["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        no_base_ok = _custom_review_comment(
            5092, head=H2, verdict="approved", round_num=3, created_at="2026-01-01T10:34:00Z", mode="delta"
        )
        no_base_ok["body"] = (
            no_base_ok["body"]
            .replace('"base": "main", ', "")
            .replace(f'"baseSha": "{BASE}", ', "")
        )
        snap_nobase["comments"] = [
            snap_nobase["comments"][0],
            _custom_review_comment(5091, head=H2, verdict="needs-changes", round_num=2, created_at="2026-01-01T10:32:00Z", mode="delta"),
            no_base_ok,
        ]
        rec_nb = db.build_from_snapshot(snap_nobase)
        by_id_nb = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec_nb["timing"]["per_review_overhead"]["reviews"]}
        # Stays unresolved through merge (10:32 -> 11:00 = 1680s), not closed at 10:34 (120s).
        self.assertEqual(by_id_nb[("comment", 5091)]["follow_up_correction_seconds"], 1680)

        # 3. An unknown-base, same-head blocking report must still supersede an older approval.
        snap_unknown_blocker = _full_snapshot(with_agent_spans=True)
        unknown_blocker = _custom_review_comment(
            5094,
            head=H2,
            verdict="needs-changes",
            round_num=3,
            created_at="2026-01-01T10:36:00Z",
            mode="delta",
        )
        unknown_blocker["body"] = (
            unknown_blocker["body"]
            .replace('"base": "main", ', "")
            .replace(f'"baseSha": "{BASE}", ', "")
        )
        unknown_blocker["body"] = "\n".join(
            line for line in unknown_blocker["body"].splitlines()
            if not line.startswith("<!-- pr-review-provenance:v1 ")
        )
        snap_unknown_blocker["comments"] = [
            _custom_review_comment(
                5093,
                head=H2,
                verdict="approved",
                round_num=2,
                created_at="2026-01-01T10:34:00Z",
                mode="delta",
            ),
            unknown_blocker,
        ]
        rec_unknown_blocker = db.build_from_snapshot(snap_unknown_blocker)
        self.assertFalse(
            rec_unknown_blocker["review_evidence"]["at_merge_summary"]["approved_on_final"]
        )

    def test_local_p1_3_app_bound_status_bot_suffix_and_scoped_failure_correction(self):
        # 1. App-bound commit status {"context": "mv2sa/review-gate", "app": "github-actions"} matches github-actions[bot].
        # 2. Unrelated app's failing "Validate" check does NOT open failure-driven correction_wait for
        #    {"context": "Validate", "app": "github-actions"} or wipe merge_wait.
        snap = _full_snapshot(with_agent_spans=True)
        snap["inventory"]["repositories"][0]["required_checks"] = {
            "status": "known",
            "checks": [
                {"context": "Validate", "app": "github-actions"},
                {"context": "mv2sa/review-gate", "app": "github-actions"},
            ],
        }
        snap["check_runs"].append({
            "id": 8910,
            "head_sha": H2,
            "name": "Validate",
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-01-01T10:46:00Z",
            "completed_at": "2026-01-01T10:47:00Z",
            "app": {"slug": "untrusted-ci"},
        })
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["verification"]["required_checks_coverage"], "verified")
        # Merge wait from 10:45 -> 11:00 (900s), minus the 60s CI overlap (10:46-10:47) = 840s;
        # critically, the untrusted failure at 10:47 must NOT open a correction_wait wiping 10:47 -> 11:00!
        self.assertEqual(rec["timing"]["category_totals"]["merge_wait"], 900)
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 840)

    def test_local_p1_4_closed_unmerged_custom_only_at_close_scope_and_post_close_exclusion(self):
        # Closed-unmerged PR with custom-only final approval (no GitHub PR review) and post-close activity:
        # retains atClose approval & merge_wait, sets scope=="at_close", and ignores post-close reviews/gates.
        snap = _full_snapshot(with_agent_spans=True)
        snap["pr"]["merged_at"] = None
        snap["pr"]["merge_commit_sha"] = None
        snap["reviews"] = []
        # Post-close blocking custom review and failing gate must be excluded from atClose.
        snap["comments"].append(
            _custom_review_comment(
                5999, head=H2, verdict="needs-changes", round_num=3, created_at="2026-01-01T11:05:00Z", mode="delta"
            )
        )
        snap["statuses"].append({
            "id": 7999,
            "context": "mv2sa/review-gate",
            "state": "failure",
            "created_at": "2026-01-01T11:06:00Z",
            "description": "#42@main | Blocked post-close",
            "creator": {"login": "github-actions[bot]"},
            "target_url": "https://github.com/mv2sa/example/actions/runs/9",
        })
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["review_evidence"]["at_merge_summary"]["scope"], "at_close")
        self.assertTrue(rec["review_evidence"]["at_merge_summary"]["approved_on_final"])
        final_ids = [r["id"] for r in rec["review_evidence"]["at_merge_summary"]["final_revision_refs"]]
        self.assertIn(5002, final_ids)
        self.assertNotIn(5999, final_ids)
        self.assertEqual(rec["verification"]["required_checks_coverage"], "matched_unattested")
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 900)

    def test_local_p1_5_missing_issue_events_and_backdated_commit_with_server_check_bound(self):
        # 1. Missing issue_events_available=False marks both review_wait and merge_wait "partial" (not "measured").
        snap_no_iev = _full_snapshot(with_agent_spans=True)
        snap_no_iev["issue_events_available"] = False
        snap_no_iev["issue_events"] = []
        rec_no_iev = db.build_from_snapshot(snap_no_iev)
        self.assertEqual(rec_no_iev["timing"]["timeline_partition"]["review_wait"]["status"], "partial")
        self.assertEqual(rec_no_iev["timing"]["timeline_partition"]["merge_wait"]["status"], "partial")
        self.assertTrue(rec_no_iev["incomplete"])

        # 2. Backdated local commit H2 (committer date 10:05 < R1 10:10) WITH server-observed check_run on H2 at 10:30:
        #    anchors H2 transition via check_run_started (10:10 -> 10:30 = 1200s) instead of reporting unknown!
        snap_bd = _full_snapshot(with_agent_spans=False)
        snap_bd["commits"][1]["commit"]["committer"]["date"] = "2026-01-01T10:05:00Z"
        snap_bd["timeline_events"] = [e for e in snap_bd["timeline_events"] if e.get("event") != "committed"]
        rec_bd = db.build_from_snapshot(snap_bd)
        by_id_bd = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec_bd["timing"]["per_review_overhead"]["reviews"]}
        r1 = by_id_bd[("comment", 5001)]
        self.assertEqual(r1["follow_up_head"], H2)
        self.assertEqual(r1["follow_up_correction_seconds"], 1200)
        self.assertNotIn("revision_push_time_unknown", r1["unknown_fields"])

    def test_r5_p0_1_unchanged_ledger_branches_preserve_higher_source_watermark(self):
        # Three-observation monotonic watermark test covering candidate["record_digest"] == cur_digest
        # AND cur_digest == inc_digest branches.
        open_snap = _full_snapshot(with_agent_spans=True)
        open_snap["pr"]["state"] = "open"
        open_snap["pr"]["merged_at"] = None
        open_snap["pr"]["closed_at"] = None
        open_snap["pr"]["updated_at"] = "2026-01-01T10:15:00Z"
        open_snap["pr"]["head"] = {"sha": H1}
        open_snap["commits"] = [
            {"sha": H3, "commit": {"committer": {"date": "2026-01-01T09:50:00Z"}}},
            open_snap["commits"][0],
        ]
        open_snap["comments"] = [open_snap["comments"][0]]
        open_snap["observed_at"] = "2026-01-01T10:15:00Z"
        rec_open = db.build_from_snapshot(open_snap)

        # Obs 2: merged with H1+H2 (H3 absent from source -> source_watermark rev_count=2), updated_at=11:00.
        m1_snap = _full_snapshot(with_agent_spans=True)
        rec_m1 = db.build_from_snapshot(m1_snap)
        merged1 = db.merge_records([rec_open], [rec_m1])
        self.assertEqual(merged1["stats"]["updated"], 1)
        self.assertEqual(len(merged1["records"][0]["revisions"]), 3)

        # Obs 3: independently observes all 3 revisions (H3+H1+H2) -> normalized content matches merged1
        # (unchanged!), but source_watermark is strictly higher (rev_count=3 > 2).
        m_same_higher = json.loads(json.dumps(merged1["records"][0]))
        m_same_higher["source_watermark"] = list(db._raw_source_watermark(m_same_higher))
        m_same_higher["collected_at"] = "2026-01-01T12:10:00Z"
        merged2 = db.merge_records(merged1["records"], [m_same_higher])
        self.assertEqual(merged2["stats"]["unchanged"], 1)
        self.assertEqual(merged2["records"][0]["source_watermark"], m_same_higher["source_watermark"])

        # Also exercise candidate["record_digest"] == cur_digest branch with higher source watermark:
        # incoming omits historical H3 (so cur_digest != inc_digest, while merging cur's H3 reproduces cur_digest!)
        # and carries a strictly higher source_watermark (verif_count + 2).
        m_cand_higher = json.loads(json.dumps(merged2["records"][0]))
        m_cand_higher["revisions"] = [r for r in m_cand_higher["revisions"] if r["head_sha"] != H3]
        for idx, r in enumerate(m_cand_higher["revisions"], start=1):
            r["index"] = idx
        m_cand_higher["source_watermark"][5] += 2
        m_cand_higher["collected_at"] = "2026-01-01T12:15:00Z"
        self.assertNotEqual(db.record_digest(m_cand_higher), db.record_digest(merged2["records"][0]))
        merged2b = db.merge_records(merged2["records"], [m_cand_higher])
        self.assertEqual(merged2b["stats"]["unchanged"], 1)
        self.assertEqual(merged2b["records"][0]["source_watermark"], m_cand_higher["source_watermark"])

        # Obs 4: divergent stale replay with intermediate watermark (verif_count + 1 < + 2) must be skipped_stale!
        stale_div = json.loads(json.dumps(rec_m1))
        stale_div["pr"]["additions"] = 999
        stale_div["source_watermark"] = list(merged2["records"][0]["source_watermark"])
        stale_div["source_watermark"][5] += 1  # strictly between merged2 and m_cand_higher!
        merged3 = db.merge_records(merged2b["records"], [stale_div])
        self.assertEqual(merged3["stats"]["skipped_stale"], 1)
        self.assertEqual(merged3["stats"]["updated"], 0)
        self.assertEqual(merged3["records"][0]["pr"]["additions"], 200)

    def test_r5_p1_2_live_revision_discovery_ignores_untrusted_copied_review_markers(self):
        fake_sha = "f" * 40
        snap = _full_snapshot(with_agent_spans=True)
        fetched_check_paths: list[str] = []

        untrusted_copied_comment = {
            "id": 99001,
            "created_at": "2026-01-01T10:20:00Z",
            "user": {"login": "random-user", "type": "User"},
            "body": (
                "<h3>Code Review Summary</h3>\nQuoted marker:\n"
                f'<!-- pr-review-meta {{"schemaVersion":2,"head":"{fake_sha}","verdict":"approved"}} -->'
            ),
        }
        bot_without_prefix = {
            "id": 99002,
            "created_at": "2026-01-01T10:21:00Z",
            "user": {"login": "spell-decomposer[bot]", "type": "Bot"},
            "body": (
                "Not a review summary\n"
                f'<!-- pr-review-meta {{"schemaVersion":2,"head":"{fake_sha}","verdict":"approved"}} -->'
            ),
        }
        bot_missing_verdict = {
            "id": 99003,
            "created_at": "2026-01-01T10:22:00Z",
            "user": {"login": "spell-decomposer[bot]", "type": "Bot"},
            "body": (
                "<h3>Code Review Summary</h3>\nMalformed marker missing verdict:\n"
                f'<!-- pr-review-meta {{"schemaVersion":2,"head":"{fake_sha}"}} -->'
            ),
        }

        def fake_gh(path, *, paginate=False):
            if path.endswith("/pulls/42"):
                return snap["pr"], None
            if path == "repos/mv2sa/example":
                return snap["repo_meta"], None
            if "/reviews" in path:
                return snap["reviews"], None
            if "/comments" in path:
                return list(snap["comments"]) + [untrusted_copied_comment, bot_without_prefix, bot_missing_verdict], None
            if "/commits?per_page=100" in path:
                return snap["commits"], None
            if "/statuses" in path:
                return snap["statuses"], None
            if "/check-runs" in path:
                fetched_check_paths.append(path)
                return [{"check_runs": []}], None
            if "/events" in path:
                return snap["issue_events"], None
            if "/timeline" in path:
                return snap["timeline_events"], None
            if f"/commits/{MERGE_COMMIT}" in path:
                return snap["merge_commit"], None
            return [], None

        with mock.patch.object(db, "_gh_api_json", side_effect=fake_gh):
            live_rec = db.collect_pr_live(
                "mv2sa/example",
                42,
                central_reviewer={"status": "configured", "login": "spell-decomposer[bot]", "source": "cli"},
            )
        self.assertFalse(any(fake_sha in p for p in fetched_check_paths))
        self.assertNotIn(fake_sha, [r["head_sha"] for r in live_rec["revisions"]])

    def test_r5_p1_3_real_inventory_unattested_coverage_and_governance_check_run_rejection(self):
        # 1. Real inventory-rules.py output shape ("contexts" without app bindings) -> matched_unattested + partial merge_wait.
        snap = _full_snapshot(with_agent_spans=True)
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["verification"]["required_checks_coverage"], "matched_unattested")
        self.assertFalse(rec["verification"]["required_checks_source_attested"])
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["status"], "partial")
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["reason"], "required_checks_source_unattested")
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 900)
        self.assertEqual(rec["timing"]["status"], "partial")
        self.assertTrue(any(m["reason"] == "required_checks_source_unattested" for m in rec["missing_data"]))

        # 2. Same-name check run "mv2sa/review-gate" MUST NOT satisfy required governance context when status is absent,
        #    and a failing arbitrary "mv2sa/review-gate" check run MUST NOT open a bogus correction_wait.
        snap_spoof = _full_snapshot(with_agent_spans=True)
        snap_spoof["statuses"] = [snap_spoof["statuses"][0]]  # remove mv2sa/review-gate commit status
        snap_spoof["check_runs"].append({
            "id": 8955,
            "head_sha": H2,
            "name": "mv2sa/review-gate",
            "status": "completed",
            "conclusion": "success",
            "started_at": "2026-01-01T10:44:00Z",
            "completed_at": "2026-01-01T10:45:00Z",
            "app": {"slug": "github-actions"},
        })
        rec_spoof = db.build_from_snapshot(snap_spoof)
        self.assertEqual(rec_spoof["verification"]["required_checks_coverage"], "partial")
        self.assertEqual(rec_spoof["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)
        self.assertEqual(rec_spoof["timing"]["timeline_partition"]["merge_wait"]["status"], "partial")
        self.assertTrue(any(m["reason"] == "required_checks_source_unattested" for m in rec_spoof["missing_data"]))

        snap_gov_fail = _full_snapshot(with_agent_spans=True)
        snap_gov_fail["check_runs"].append({
            "id": 8956,
            "head_sha": H2,
            "name": "mv2sa/review-gate",
            "status": "completed",
            "conclusion": "failure",
            "started_at": "2026-01-01T10:46:00Z",
            "completed_at": "2026-01-01T10:47:00Z",
            "app": {"slug": "untrusted-app"},
        })
        rec_gov_fail = db.build_from_snapshot(snap_gov_fail)
        self.assertEqual(rec_gov_fail["timing"]["category_totals"]["merge_wait"], 900)
        self.assertEqual(rec_gov_fail["timing"]["timeline_partition"]["merge_wait"]["seconds"], 840)

    def test_r5_p1_4_omitted_checked_revisions_on_multi_revision_snapshot_is_partial_and_unknown_reci(self):
        # Multi-revision offline snapshot (H1 + H2) with ONLY H2 check runs and checked_revisions OMITTED.
        snap = _full_snapshot(with_agent_spans=True)
        del snap["checked_revisions"]
        snap["check_runs"] = [c for c in snap["check_runs"] if c["head_sha"] == H2]
        rec = db.build_from_snapshot(snap)
        # Observed H2 CI interval (120s) is retained, marked partial (not measured), incomplete=True, re_ci_seconds=None.
        self.assertEqual(rec["timing"]["timeline_partition"]["ci_wait"]["seconds"], 120)
        self.assertEqual(rec["timing"]["timeline_partition"]["ci_wait"]["status"], "partial")
        self.assertTrue(rec["incomplete"])
        self.assertTrue(any(m["reason"] == "missing_revision_check_runs" for m in rec["missing_data"]))
        r1 = next(r for r in rec["timing"]["per_review_overhead"]["reviews"] if r["review_ref"]["id"] == 5001)
        self.assertIsNone(r1["re_ci_seconds"])
        self.assertIn("re_ci_seconds", r1["unknown_fields"])

    def test_r5_p1_5_conflicting_post_feedback_commit_date_does_not_override_force_push(self):
        # 1. Feedback at 10:10, local fix committed at 10:15, explicit force-push at 10:30 -> correction MUST end at 10:30 (1200s, not 300s).
        snap = _full_snapshot(with_agent_spans=False)
        snap["commits"][1]["commit"]["committer"]["date"] = "2026-01-01T10:15:00Z"
        for ev in snap["timeline_events"]:
            if ev.get("event") == "committed" and ev.get("sha") == H2:
                ev["committer"]["date"] = "2026-01-01T10:15:00Z"
        snap["timeline_events"].append({
            "id": 6950,
            "event": "head_ref_force_pushed",
            "created_at": "2026-01-01T10:30:00Z",
            "after": H2,
            "actor": {"login": "mv2sa", "type": "User"},
        })
        rec = db.build_from_snapshot(snap)
        by_id = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec["timing"]["per_review_overhead"]["reviews"]}
        self.assertEqual(by_id[("comment", 5001)]["follow_up_correction_seconds"], 1200)
        self.assertNotIn("revision_push_time_estimated", by_id[("comment", 5001)]["unknown_fields"])

        # 2. Commit-only follow-up (no force_push, no check_run_started on H2) flags revision_push_time_estimated
        #    and downgrades correction_wait / timing.status to partial + incomplete=True.
        snap_est = _full_snapshot(with_agent_spans=True)
        snap_est["check_runs"] = [c for c in snap_est["check_runs"] if c["head_sha"] != H2]
        # Post-cutoff force-push MUST NOT suppress in-window boundaries!
        snap_est["timeline_events"].append({
            "id": 6951,
            "event": "head_ref_force_pushed",
            "created_at": "2026-01-01T11:10:00Z",
            "after": H2,
            "actor": {"login": "mv2sa", "type": "User"},
        })
        rec_est = db.build_from_snapshot(snap_est)
        by_id_est = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec_est["timing"]["per_review_overhead"]["reviews"]}
        self.assertEqual(by_id_est[("comment", 5001)]["follow_up_correction_seconds"], 1200)
        self.assertIn("revision_push_time_estimated", by_id_est[("comment", 5001)]["unknown_fields"])
        self.assertEqual(rec_est["timing"]["timeline_partition"]["correction_wait"]["status"], "partial")
        self.assertEqual(rec_est["timing"]["timeline_partition"]["correction_wait"]["reason"], "revision_push_time_estimated")
        self.assertEqual(rec_est["timing"]["status"], "partial")
        self.assertTrue(rec_est["incomplete"])

    def test_r5_p1_6_closed_unmerged_terminal_reconstruction_consistent_across_merge_and_report(self):
        # Closed-unmerged PR at 11:00 with pre-close success gate & provenance and post-close failing gate/provenance/review.
        snap = _full_snapshot(with_agent_spans=True)
        snap["pr"]["merged_at"] = None
        snap["pr"]["merge_commit_sha"] = None
        snap["reviews"] = []
        snap["comments"].append(
            _custom_review_comment(
                5998, head=H2, verdict="needs-changes", round_num=3, created_at="2026-01-01T11:05:00Z", mode="delta"
            )
        )
        snap["statuses"].extend([
            {
                "id": 7997,
                "context": "mv2sa/review-gate",
                "state": "failure",
                "created_at": "2026-01-01T11:06:00Z",
                "description": "#42@main | Blocked post-close",
                "creator": {"login": "github-actions[bot]"},
                "target_url": "https://github.com/mv2sa/example/actions/runs/9",
            },
            {
                "id": 7998,
                "context": "mv2sa/pr-provenance",
                "state": "failure",
                "created_at": "2026-01-01T11:07:00Z",
                "description": "#42@main | Failed post-close",
                "creator": {"login": "github-actions[bot]"},
                "target_url": "https://github.com/mv2sa/example/actions/runs/10",
            },
        ])
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["review_evidence"]["at_merge_summary"]["scope"], "at_close")
        self.assertTrue(rec["review_evidence"]["at_merge_summary"]["approved_on_final"])
        self.assertEqual(rec["merge"]["gate_status_at_merge"], "success")
        self.assertEqual(rec["merge"]["provenance_status_at_merge"], "success")
        self.assertEqual(rec["authorship"]["witness_status"], "verified")
        self.assertGreaterEqual(rec["merge"]["post_merge_events_count"], 1)
        self.assertFalse(any(m["reason"] == "no_verified_final_revision_coverage" for m in rec["missing_data"]))

    def test_r5_p1_7_same_head_supersession_uses_historical_merge_base_when_live_base_advances(self):
        # Historical merge_base_sha is BASE, both blocking and approving custom reviews on H2 target BASE,
        # while live pr.base.sha has advanced to a newer commit after merge.
        snap = _full_snapshot(with_agent_spans=True)
        snap["issue_events"] = [e for e in snap["issue_events"] if e.get("event") == "merged"]
        snap["statuses"] = [snap["statuses"][0]]
        snap["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        snap["pr"]["base"]["sha"] = "e" * 40  # live main advanced post-merge!
        snap["comments"] = [
            snap["comments"][0],
            _custom_review_comment(5851, head=H2, verdict="needs-changes", round_num=2, created_at="2026-01-01T10:32:00Z", mode="delta"),
            _custom_review_comment(5852, head=H2, verdict="approved", round_num=3, created_at="2026-01-01T10:34:00Z", mode="delta"),
        ]
        rec = db.build_from_snapshot(snap)
        by_id = {(r["review_ref"]["source"], r["review_ref"]["id"]): r for r in rec["timing"]["per_review_overhead"]["reviews"]}
        # Supersession uses historical atMerge base (BASE), closing at 10:34 (120s), NOT extending to 11:00 (1680s)!
        self.assertEqual(by_id[("comment", 5851)]["follow_up_correction_seconds"], 120)
        self.assertEqual(rec["timing"]["timeline_partition"]["merge_wait"]["seconds"], 1560)

    def test_r5_p1_8_owner_hold_rejects_non_intake_bot_and_non_admin_collaborator(self):
        # 1. Non-intake bot unlabeling hold + non-admin COLLABORATOR applying approval / unlabeling hold must NOT close hold;
        #    collaborator uncertainty is preserved in missing_data and owner_wait.status == "partial".
        snap = _full_snapshot(with_agent_spans=True)
        snap["issue_events"] = [
            {
                "id": 6971,
                "event": "labeled",
                "created_at": "2026-01-01T10:35:00Z",
                "actor": {"login": "github-actions[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6972,
                "event": "unlabeled",
                "created_at": "2026-01-01T10:38:00Z",
                "actor": {"login": "other-integration[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6973,
                "event": "labeled",
                "created_at": "2026-01-01T10:40:00Z",
                "actor": {"login": "collab-user", "type": "User"},
                "author_association": "COLLABORATOR",
                "label": {"name": "human:tradeoff-approved"},
            },
            {
                "id": 6974,
                "event": "unlabeled",
                "created_at": "2026-01-01T10:41:00Z",
                "actor": {"login": "collab-user", "type": "User"},
                "author_association": "COLLABORATOR",
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6975,
                "event": "labeled",
                "created_at": "2026-01-01T10:50:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "label": {"name": "human:tradeoff-approved"},
            },
            {
                "id": 6976,
                "event": "merged",
                "created_at": "2026-01-01T11:00:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "commit_id": MERGE_COMMIT,
            },
        ]
        rec = db.build_from_snapshot(snap)
        self.assertEqual(rec["timing"]["timeline_partition"]["owner_wait"]["seconds"], 900)
        self.assertEqual(rec["timing"]["timeline_partition"]["owner_wait"]["status"], "partial")
        self.assertEqual(
            rec["timing"]["timeline_partition"]["owner_wait"]["reason"],
            "owner_hold_resolver_permission_unverified",
        )
        self.assertEqual(rec["timing"]["status"], "partial")
        self.assertTrue(any(m["reason"] == "owner_hold_resolver_permission_unverified" for m in rec["missing_data"]))
        self.assertTrue(rec["incomplete"])

        # 2. github-actions[bot] unlabeling human:tradeoff-review IS authorized (pr-intake.yml:822),
        #    while github-actions[bot] labeling human:tradeoff-approved is NOT.
        snap_bot = _full_snapshot(with_agent_spans=True)
        snap_bot["issue_events"] = [
            {
                "id": 6981,
                "event": "labeled",
                "created_at": "2026-01-01T10:35:00Z",
                "actor": {"login": "github-actions[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6982,
                "event": "labeled",
                "created_at": "2026-01-01T10:38:00Z",
                "actor": {"login": "github-actions[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-approved"},
            },
            {
                "id": 6983,
                "event": "unlabeled",
                "created_at": "2026-01-01T10:45:00Z",
                "actor": {"login": "github-actions[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6984,
                "event": "merged",
                "created_at": "2026-01-01T11:00:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "commit_id": MERGE_COMMIT,
            },
        ]
        rec_bot = db.build_from_snapshot(snap_bot)
        self.assertEqual(rec_bot["timing"]["timeline_partition"]["owner_wait"]["seconds"], 600)
        self.assertEqual(rec_bot["timing"]["timeline_partition"]["owner_wait"]["status"], "measured")

        # 3. Association-free human label removal (typical of GitHub /issues/{n}/events when another admin acts)
        #    cannot establish permission offline -> preserves uncertainty across owner_wait, merge_wait, timing, and missing_data!
        snap_no_assoc = _full_snapshot(with_agent_spans=True)
        snap_no_assoc["inventory"]["repositories"][0]["required_checks"]["checks"] = [
            {"context": "Validate", "app": "github-actions"},
            {"context": "mv2sa/review-gate", "app": "github-actions"},
        ]
        snap_no_assoc["issue_events"] = [
            {
                "id": 6991,
                "event": "labeled",
                "created_at": "2026-01-01T10:35:00Z",
                "actor": {"login": "github-actions[bot]", "type": "Bot"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6992,
                "event": "unlabeled",
                "created_at": "2026-01-01T10:42:00Z",
                "actor": {"login": "other-admin", "type": "User"},
                "label": {"name": "human:tradeoff-review"},
            },
            {
                "id": 6993,
                "event": "merged",
                "created_at": "2026-01-01T11:00:00Z",
                "actor": {"login": "mv2sa", "type": "User"},
                "commit_id": MERGE_COMMIT,
            },
        ]
        rec_na = db.build_from_snapshot(snap_no_assoc)
        self.assertEqual(rec_na["timing"]["timeline_partition"]["owner_wait"]["status"], "partial")
        self.assertEqual(
            rec_na["timing"]["timeline_partition"]["owner_wait"]["reason"],
            "owner_hold_resolver_permission_unverified",
        )
        self.assertEqual(rec_na["timing"]["timeline_partition"]["merge_wait"]["status"], "partial")
        self.assertEqual(
            rec_na["timing"]["timeline_partition"]["merge_wait"]["reason"],
            "owner_hold_resolver_permission_unverified",
        )
        self.assertEqual(rec_na["timing"]["status"], "partial")
        self.assertTrue(any(m["reason"] == "owner_hold_resolver_permission_unverified" for m in rec_na["missing_data"]))
        self.assertTrue(rec_na["incomplete"])

        # 4. Empty required_checks list keeps policy.required_checks_source_bound == verification.required_checks_source_attested == False.
        snap_empty_req = _full_snapshot(with_agent_spans=True)
        snap_empty_req["inventory"]["repositories"][0]["required_checks"] = {"status": "known", "contexts": []}
        rec_er = db.build_from_snapshot(snap_empty_req)
        self.assertEqual(
            rec_er["policy"]["required_checks_source_bound"],
            rec_er["verification"]["required_checks_source_attested"],
        )
        self.assertFalse(rec_er["policy"]["required_checks_source_bound"])

    def test_r5_codeant_9_unavailable_reviews_emit_none_total_overhead_not_zero(self):
        # Both unavailable -> total_known_overhead_seconds is None, status == "unknown".
        snap_none = _full_snapshot(with_agent_spans=True)
        snap_none["reviews_available"] = False
        snap_none["reviews"] = []
        snap_none["comments_available"] = False
        snap_none["comments"] = []
        rec_none = db.build_from_snapshot(snap_none)
        oh_none = rec_none["timing"]["per_review_overhead"]
        self.assertEqual(oh_none["status"], "unknown")
        self.assertIsNone(oh_none["total_known_overhead_seconds"])

        # One unavailable with 0 observed reviews -> total_known_overhead_seconds is None, status == "partial".
        snap_part = _full_snapshot(with_agent_spans=True)
        snap_part["reviews_available"] = False
        snap_part["reviews"] = []
        snap_part["comments_available"] = True
        snap_part["comments"] = []
        rec_part = db.build_from_snapshot(snap_part)
        oh_part = rec_part["timing"]["per_review_overhead"]
        self.assertEqual(oh_part["status"], "partial")
        self.assertIsNone(oh_part["total_known_overhead_seconds"])

        # Both available with 0 reviews -> genuinely measured 0.
        snap_zero = _full_snapshot(with_agent_spans=True)
        snap_zero["reviews_available"] = True
        snap_zero["reviews"] = []
        snap_zero["comments_available"] = True
        snap_zero["comments"] = []
        rec_zero = db.build_from_snapshot(snap_zero)
        oh_zero = rec_zero["timing"]["per_review_overhead"]
        self.assertEqual(oh_zero["status"], "measured")
        self.assertEqual(oh_zero["total_known_overhead_seconds"], 0)

        # Observed reviews whose overheads are all unknown (None) emit None (not 0).
        snap_unk_oh = _full_snapshot(with_agent_spans=True)
        snap_unk_oh["comments"] = []
        snap_unk_oh["reviews"] = [
            {
                "id": 9951,
                "commit_id": H1,
                "state": "COMMENTED",
                "submitted_at": "2026-01-01T10:05:00Z",
                "body": "Note.",
                "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
            {
                "id": 9952,
                "commit_id": H1,
                "state": "APPROVED",
                "submitted_at": "2026-01-01T10:06:00Z",
                "body": "Same-head repeat without new request.",
                "user": {"login": "copilot-pull-request-reviewer[bot]", "type": "Bot"},
            },
        ]
        # Remove PR-open trigger by making PR draft at open and never ready -> both reviews have trigger_at=None -> total_overhead=None!
        snap_unk_oh["pr"]["draft"] = True
        snap_unk_oh["timeline_events"] = []
        rec_unk_oh = db.build_from_snapshot(snap_unk_oh)
        oh_unk = rec_unk_oh["timing"]["per_review_overhead"]
        self.assertIsNone(oh_unk["total_known_overhead_seconds"])
        self.assertIsNone(oh_unk["by_reviewer"]["copilot-pull-request-reviewer[bot]"]["total_known_overhead_seconds"])

    def test_incomplete_coverage_approval_does_not_supersede_same_head_blocker(self):
        # 1. Same-HEAD approval marked INCOMPLETE must NOT close a blocking correction window or accrue merge_wait.
        snap_inc = _full_snapshot(with_agent_spans=True)
        snap_inc["issue_events"] = [e for e in snap_inc["issue_events"] if e.get("event") == "merged"]
        snap_inc["statuses"] = [snap_inc["statuses"][0]]
        snap_inc["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        snap_inc["comments"].insert(
            1,
            _custom_review_comment(
                50015, head=H2, verdict="needs-changes", round_num=2, created_at="2026-01-01T10:33:00Z", mode="delta"
            ),
        )
        snap_inc["comments"][2] = _custom_review_comment(
            5002,
            head=H2,
            verdict="approved",
            round_num=3,
            created_at="2026-01-01T10:35:00Z",
            mode="delta",
            coverage="INCOMPLETE",
        )
        rec_inc = db.build_from_snapshot(snap_inc)
        by_id_inc = {
            (r["review_ref"]["source"], r["review_ref"]["id"]): r
            for r in rec_inc["timing"]["per_review_overhead"]["reviews"]
        }
        # Blocking review remains open through merge at 11:00 (27m = 1620s), not closed at 10:35 (120s).
        self.assertEqual(by_id_inc[("comment", 50015)]["follow_up_correction_seconds"], 1620)
        self.assertEqual(rec_inc["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)
        self.assertFalse(rec_inc["merge"]["approved_on_final_at_merge"])

        # 2. Positive control: a subsequent COMPLETE approval on the same HEAD supersedes the blocker cleanly.
        snap_comp = _full_snapshot(with_agent_spans=True)
        snap_comp["issue_events"] = [e for e in snap_comp["issue_events"] if e.get("event") == "merged"]
        snap_comp["statuses"] = [snap_comp["statuses"][0]]
        snap_comp["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
        snap_comp["comments"].insert(
            1,
            _custom_review_comment(
                50015, head=H2, verdict="needs-changes", round_num=2, created_at="2026-01-01T10:33:00Z", mode="delta"
            ),
        )
        snap_comp["comments"][2] = _custom_review_comment(
            5002,
            head=H2,
            verdict="approved",
            round_num=3,
            created_at="2026-01-01T10:35:00Z",
            mode="delta",
            coverage="COMPLETE",
        )
        rec_comp = db.build_from_snapshot(snap_comp)
        by_id_comp = {
            (r["review_ref"]["source"], r["review_ref"]["id"]): r
            for r in rec_comp["timing"]["per_review_overhead"]["reviews"]
        }
        self.assertEqual(by_id_comp[("comment", 50015)]["follow_up_correction_seconds"], 120)
        self.assertEqual(rec_comp["timing"]["timeline_partition"]["merge_wait"]["seconds"], 1500)
        self.assertTrue(rec_comp["merge"]["approved_on_final_at_merge"])

    def test_disputed_and_policy_only_approvals_do_not_close_correction_windows(self):
        scenarios = ("conflicting_provenance", "incomplete_provenance", "trust_boundary")
        for scenario in scenarios:
            with self.subTest(scenario=scenario):
                snap = _full_snapshot(with_agent_spans=True)
                snap["issue_events"] = [e for e in snap["issue_events"] if e.get("event") == "merged"]
                snap["statuses"] = [snap["statuses"][0]]
                snap["inventory"]["repositories"][0]["required_checks"]["contexts"] = ["Validate"]
                blocker = _custom_review_comment(
                    50015,
                    head=H2,
                    verdict="needs-changes",
                    round_num=2,
                    created_at="2026-01-01T10:33:00Z",
                    mode="delta",
                )
                approval = _custom_review_comment(
                    5002,
                    head=H2,
                    verdict="approved",
                    round_num=3,
                    created_at="2026-01-01T10:35:00Z",
                    mode="delta",
                )

                if scenario == "conflicting_provenance":
                    marker = "<!-- pr-review-provenance:v1 "
                    prefix, payload = approval["body"].split(marker, 1)
                    payload, suffix = payload.split(" -->", 1)
                    provenance = json.loads(payload)
                    provenance["verdict"] = "needs-changes"
                    approval["body"] = prefix + marker + json.dumps(provenance) + " -->" + suffix
                elif scenario == "incomplete_provenance":
                    marker = "<!-- pr-review-provenance:v1 "
                    prefix, payload = approval["body"].split(marker, 1)
                    payload, suffix = payload.split(" -->", 1)
                    provenance = json.loads(payload)
                    provenance.pop("base_sha")
                    approval["body"] = prefix + marker + json.dumps(provenance) + " -->" + suffix
                else:
                    marker = "<!-- pr-review-meta "
                    prefix, payload = approval["body"].split(marker, 1)
                    payload, suffix = payload.split(" -->", 1)
                    metadata = json.loads(payload)
                    metadata["kind"] = "trust-boundary"
                    approval["body"] = prefix + marker + json.dumps(metadata) + " -->" + suffix

                snap["comments"].insert(1, blocker)
                snap["comments"][2] = approval
                record = db.build_from_snapshot(snap)
                by_id = {
                    (row["review_ref"]["source"], row["review_ref"]["id"]): row
                    for row in record["timing"]["per_review_overhead"]["reviews"]
                }

                self.assertEqual(by_id[("comment", 50015)]["follow_up_correction_seconds"], 1620)
                self.assertFalse(record["merge"]["approved_on_final_at_merge"])
                self.assertEqual(record["timing"]["timeline_partition"]["merge_wait"]["seconds"], 0)

    def test_later_unbound_blocker_does_not_preserve_older_approval(self):
        snap = _full_snapshot(with_agent_spans=True)
        prior_approval = _custom_review_comment(
            5002,
            head=H2,
            verdict="approved",
            round_num=2,
            created_at="2026-01-01T10:32:00Z",
            mode="delta",
        )
        unbound_blocker = _custom_review_comment(
            50015,
            head=H2,
            verdict="needs-changes",
            round_num=3,
            created_at="2026-01-01T10:33:00Z",
            mode="delta",
        )
        marker = "<!-- pr-review-meta "
        prefix, payload = unbound_blocker["body"].split(marker, 1)
        payload, suffix = payload.split(" -->", 1)
        metadata = json.loads(payload)
        metadata.pop("baseSha")
        unbound_blocker["body"] = (
            prefix + marker + json.dumps(metadata) + " -->" + suffix
        )
        snap["comments"] = [prior_approval, unbound_blocker]
        _refresh_snapshot_comment_edit_statuses(snap)

        record = db.build_from_snapshot(snap)
        self.assertFalse(record["merge"]["approved_on_final_at_merge"])


if __name__ == "__main__":
    unittest.main()
