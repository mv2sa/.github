"""Focused offline regression tests for scripts/regression-linkage.py (item 4.4 Scope A).

Explicitly tests BOTH:
  - confirmed regressions (reverts, causal regression fixes, reopened closing issues,
    merge-commit deployment failures & incidents), AND
  - unrelated changes / negative controls (unrelated PRs/commits, neutral cross-references,
    non-closing issue reopens, unrelated branch deploy failures, pre-merge events),
  plus probable/uncertain confidence tiers, exact 7/30/90-day boundaries, immature vs
  incomplete windows, deduplication, and fail-closed privacy/input guards.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "regression-linkage.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("regression_linkage", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


rl = _load_module()

H1 = "1" * 40
H2 = "2" * 40
BASE = "b" * 40
MERGE_SHA = "c" * 40
REVERT_SHA = "d" * 40
FIX_SHA = "e" * 40
OTHER_SHA = "f" * 40
DEPLOY_SHA2 = "9" * 40


def _baseline_pr(
    *,
    repo: str = "mv2sa/example",
    number: int = 42,
    merged: bool = True,
    merged_at: str | None = "2026-01-01T12:00:00Z",
    merge_sha: str | None = MERGE_SHA,
    base_ref: str = "main",
    linked_issues: list[dict] | None = None,
    cross_references: list[dict] | None = None,
) -> dict:
    return {
        "schema_version": 1,
        "record_kind": "delivery_baseline",
        "record_id": f"delivery:v1:{repo.lower()}#{number}",
        "record_digest": "112233445566",
        "repository": {"repo": repo, "default_branch": "main", "private": False},
        "pr": {
            "number": number,
            "state": "merged" if merged else "open",
            "head_sha": H2,
            "base_ref": base_ref,
            "base_sha": BASE,
            "merged": merged,
            "merged_at": merged_at if merged else None,
            "merge_commit_sha": merge_sha if merged else None,
        },
        "revisions": [{"head_sha": H1}, {"head_sha": H2}],
        "follow_up": {
            "status": "deferred_4_4",
            "linked_issues": linked_issues if linked_issues is not None else [],
            "cross_references": cross_references if cross_references is not None else [],
        },
    }


def _complete_snapshot(
    *,
    repo: str = "mv2sa/example",
    target_pr_files: dict[str, list[str]] | None = None,
    commits: list[dict] | None = None,
    pull_requests: list[dict] | None = None,
    issue_timelines: dict[str, dict] | None = None,
    deployments: list[dict] | None = None,
    deploy_check_runs: list[dict] | None = None,
    incidents: list[dict] | None = None,
    sources_available: dict[str, bool] | None = None,
    truncated: dict[str, bool] | None = None,
) -> dict:
    return {
        "schema_version": 1,
        "repositories": {
            repo: {
                "sources_available": sources_available
                if sources_available is not None
                else {"commits": True, "pull_requests": True, "issue_timelines": True, "deployments": True},
                "truncated": truncated
                if truncated is not None
                else {"commits": False, "pull_requests": False, "issue_timelines": False, "deployments": False},
                "target_pr_files": target_pr_files if target_pr_files is not None else {"42": ["src/auth.py", "tests/test_auth.py"]},
                "commits": commits if commits is not None else [],
                "pull_requests": pull_requests if pull_requests is not None else [],
                "issue_timelines": issue_timelines if issue_timelines is not None else {},
                "deployments": deployments if deployments is not None else [],
                "deploy_check_runs": deploy_check_runs if deploy_check_runs is not None else [],
                "incidents": incidents if incidents is not None else [],
            }
        },
    }


class RegressionLinkageTests(unittest.TestCase):
    def test_confirmed_regressions_across_all_four_classes_and_exact_7_30_90d_horizons(self):
        base = _baseline_pr(
            linked_issues=[
                {"repo": "mv2sa/example", "number": 12, "relation": "fixes", "source": "pr_body"}
            ]
        )
        snap = _complete_snapshot(
            commits=[
                # Merge commit of revert PR #55 (must deduplicate with PR #55, NOT double-count!)
                {
                    "sha": REVERT_SHA,
                    "committed_at": "2026-01-04T12:00:00Z",  # +3d -> d7, d30, d90
                    "subject": 'Revert "feat(auth): enforce token check (#42)"',
                    "body": f"This reverts commit {MERGE_SHA}.",
                    "branch": "main",
                },
                # Direct commit causal regression fix at exact +30d boundary (included in d30 & d90, excluded from d7!)
                {
                    "sha": FIX_SHA,
                    "committed_at": "2026-01-31T12:00:00Z",  # exact +30d
                    "subject": "fix(auth): repair crash caused by #42",
                    "body": "Fixes regression introduced in #42.",
                    "branch": "main",
                    "files": ["src/auth.py"],
                },
            ],
            pull_requests=[
                {
                    "number": 55,
                    "state": "merged",
                    "merged": True,
                    "created_at": "2026-01-04T10:00:00Z",
                    "merged_at": "2026-01-04T12:00:00Z",  # +3d
                    "merge_commit_sha": REVERT_SHA,
                    "base_ref": "main",
                    "title": 'Revert "feat(auth): enforce token check"',
                    "body": "Reverts mv2sa/example#42",
                    "labels": [],
                    "files": ["src/auth.py"],
                },
                # Merged causal regression fix PR at +45d -> d90 only
                {
                    "number": 60,
                    "state": "merged",
                    "merged": True,
                    "created_at": "2026-02-15T10:00:00Z",
                    "merged_at": "2026-02-15T12:00:00Z",  # +45d
                    "merge_commit_sha": "a" * 40,
                    "base_ref": "main",
                    "title": "fix(auth): handle empty scope after #42",
                    "body": "Regression from #42 broke empty scope parsing.",
                    "labels": ["regression"],
                    "files": ["src/auth.py"],
                },
            ],
            issue_timelines={
                "12": {
                    "available": True,
                    "events": [
                        {"id": 1001, "event": "closed", "created_at": "2026-01-01T12:00:02Z", "commit_id": MERGE_SHA},
                        {"id": 1002, "event": "reopened", "created_at": "2026-01-08T12:00:00Z"},  # exact +7d -> d7, d30, d90
                    ],
                }
            },
            deployments=[
                {
                    "id": 7001,
                    "sha": MERGE_SHA,
                    "environment": "production",
                    "created_at": "2026-01-01T12:10:00Z",
                    "status": "failure",
                    "status_at": "2026-01-01T12:15:00Z",  # +15m -> d7, d30, d90
                    "included_prs": [42],
                }
            ],
        )
        # Evaluate after 90 complete days -> all 3 windows mature_complete!
        rec = rl.evaluate_pr_regressions(base, snap, evaluated_at="2026-04-05T00:00:00Z")
        self.assertFalse(rec["incomplete"])
        self.assertEqual(rec["incomplete_windows"], [])
        self.assertEqual(rec["immature_windows"], [])
        # Confirmed links: revert #55 (deduped with REVERT_SHA), reopened #12, deployment #7001 (+3d, +7d, +15m => 3 in d7),
        # + direct fix commit FIX_SHA (+30d => 4 in d30), + fix PR #60 (+45d => 5 in d90)!
        self.assertEqual(len(rec["links"]["confirmed"]), 5)
        self.assertEqual(len(rec["links"]["probable"]), 0)
        self.assertEqual(len(rec["links"]["uncertain"]), 0)
        self.assertEqual(rec["windows"]["d7"]["confirmed_count"], 3)
        self.assertEqual(rec["windows"]["d30"]["confirmed_count"], 4)
        self.assertEqual(rec["windows"]["d90"]["confirmed_count"], 5)
        self.assertEqual(rec["follow_up_escapes"], {"7d": 3, "30d": 4, "90d": 5})
        self.assertEqual(rec["windows"]["d7"]["by_class_confirmed"], {"deployment_failure": 1, "reopened_issue": 1, "revert": 1})
        # Privacy check: zero raw PR titles/bodies/commit messages in output JSON!
        dumped = json.dumps(rec)
        self.assertNotIn("enforce token check", dumped)
        self.assertNotIn("empty scope parsing", dumped)

    def test_unrelated_changes_and_neutral_references_produce_zero_false_positives(self):
        base = _baseline_pr(
            linked_issues=[
                {"repo": "mv2sa/example", "number": 12, "relation": "fixes", "source": "pr_body"}
            ]
        )
        snap = _complete_snapshot(
            commits=[
                # Target's own merge commit -> excluded
                {"sha": MERGE_SHA, "committed_at": "2026-01-01T12:00:00Z", "subject": "feat(auth): #42", "branch": "main"},
                # Pre-merge commit -> excluded
                {"sha": "7" * 40, "committed_at": "2025-12-31T12:00:00Z", "subject": "fix: regression from #42", "branch": "main"},
                # Post-90d commit (+90d + 1s) -> excluded
                {"sha": "8" * 40, "committed_at": "2026-04-01T12:00:01Z", "subject": "fix: regression from #42", "branch": "main"},
                # Unrelated feature commit on other files
                {"sha": OTHER_SHA, "committed_at": "2026-01-03T12:00:00Z", "subject": "feat(ui): add dark mode", "branch": "main", "files": ["src/ui.py"]},
            ],
            pull_requests=[
                # Neutral cross-reference ("Builds on #42", "Part of #42") even touching overlapping code file!
                {
                    "number": 71,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-05T12:00:00Z",
                    "merge_commit_sha": "5" * 40,
                    "base_ref": "main",
                    "title": "feat(auth): add refresh rotation",
                    "body": "Builds on #42 to add refresh token rotation.",
                    "labels": ["enhancement"],
                    "files": ["src/auth.py"],
                },
                # Routine refactor mentioning #42 neutrally
                {
                    "number": 72,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-06T12:00:00Z",
                    "merge_commit_sha": "6" * 40,
                    "base_ref": "main",
                    "title": "refactor(auth): simplify helpers",
                    "body": "See also #42. Part of #42 cleanup.",
                    "labels": [],
                    "files": ["src/auth.py"],
                },
                # Unrelated bugfix on different files
                {
                    "number": 73,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-07T12:00:00Z",
                    "merge_commit_sha": "4" * 40,
                    "base_ref": "main",
                    "title": "fix(billing): handle zero tax",
                    "body": "Fixes #999.",
                    "labels": ["bug"],
                    "files": ["src/billing.py"],
                },
                # Change targeting a different base branch -> excluded
                {
                    "number": 74,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-02T12:00:00Z",
                    "merge_commit_sha": "3" * 40,
                    "base_ref": "release/v1",
                    "title": "fix: regression from #42",
                    "body": "Regression from #42",
                    "labels": ["regression"],
                    "files": ["src/auth.py"],
                },
            ],
            issue_timelines={
                "12": {
                    "available": True,
                    "events": [
                        {"id": 1001, "event": "closed", "created_at": "2026-01-01T12:00:01Z", "commit_id": MERGE_SHA},
                    ],
                }
            },
            deployments=[
                # Successful deploy of MERGE_SHA -> not a failure
                {"id": 7010, "sha": MERGE_SHA, "environment": "production", "status": "success", "status_at": "2026-01-01T12:20:00Z", "included_prs": [42]},
                # Failed deploy of an unrelated PR -> not linked to #42
                {"id": 7011, "sha": OTHER_SHA, "environment": "production", "status": "failure", "status_at": "2026-01-03T12:20:00Z", "included_prs": [73]},
            ],
        )
        rec = rl.evaluate_pr_regressions(base, snap, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec["links"]["confirmed"], [])
        self.assertEqual(rec["links"]["probable"], [])
        self.assertEqual(rec["links"]["uncertain"], [])
        self.assertEqual(rec["follow_up_escapes"], {"7d": 0, "30d": 0, "90d": 0})
        self.assertEqual(rec["windows"]["d90"]["status"], "mature_complete")

    def test_probable_and_uncertain_links_reported_separately_from_confirmed(self):
        base = _baseline_pr(
            linked_issues=[
                {"repo": "mv2sa/example", "number": 20, "relation": "refs", "source": "pr_body"},
            ]
        )
        snap = _complete_snapshot(
            pull_requests=[
                # Probable: merged fix PR referencing #42 + overlapping code file, no causal phrase
                {
                    "number": 81,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-03T12:00:00Z",
                    "base_ref": "main",
                    "title": "fix(auth): tighten validation",
                    "body": "Follow-up after #42.",
                    "labels": ["bug"],
                    "files": ["src/auth.py"],
                },
                # Uncertain: unreferenced PR labeled regression touching overlapping file
                {
                    "number": 82,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-04T12:00:00Z",
                    "base_ref": "main",
                    "title": "fix(auth): edge case",
                    "body": "Fixes edge case.",
                    "labels": ["regression"],
                    "files": ["src/auth.py"],
                },
            ],
            issue_timelines={
                "20": {
                    "available": True,
                    "events": [{"id": 2001, "event": "reopened", "created_at": "2026-01-05T12:00:00Z"}],
                }
            },
            deployments=[
                # Uncertain: multi-PR bundled deployment failure
                {
                    "id": 7020,
                    "sha": DEPLOY_SHA2,
                    "environment": "production",
                    "status": "failure",
                    "status_at": "2026-01-02T12:00:00Z",
                    "included_prs": [42, 43, 44],
                }
            ],
            incidents=[
                # Probable: single-PR candidate incident without explicit causal_pr
                {
                    "id": "inc-99",
                    "occurred_at": "2026-01-02T18:00:00Z",
                    "environment": "production",
                    "pr_numbers": [42],
                    "status": "confirmed",
                }
            ],
        )
        rec = rl.evaluate_pr_regressions(base, snap, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(len(rec["links"]["confirmed"]), 0)
        self.assertEqual(len(rec["links"]["probable"]), 2)  # PR #81 + incident inc-99
        self.assertEqual(len(rec["links"]["uncertain"]), 3)  # PR #82 + non-closing issue #20 + bundled deploy #7020
        for u in rec["links"]["uncertain"]:
            self.assertIsNotNone(u["uncertainty_reason"])
        # follow_up_escapes counts ONLY confirmed regressions on mature_complete windows (never conflating uncertain!)
        self.assertEqual(rec["follow_up_escapes"], {"7d": 0, "30d": 0, "90d": 0})
        self.assertEqual(rec["windows"]["d7"]["probable_count"], 2)
        self.assertEqual(rec["windows"]["d7"]["uncertain_count"], 3)

    def test_immature_incomplete_and_unmerged_windows_never_coerce_to_zero(self):
        base = _baseline_pr(
            linked_issues=[{"repo": "mv2sa/example", "number": 12, "relation": "fixes", "source": "pr_body"}]
        )
        # 1. Evaluated at +10d -> d7 mature_complete, d30 & d90 immature_open (None, never 0!)
        snap_ok = _complete_snapshot(
            issue_timelines={"12": {"available": True, "events": []}},
            deploy_check_runs=[
                {
                    "id": 8801,
                    "head_sha": MERGE_SHA,
                    "name": "Deploy Prod",
                    "conclusion": "failure",
                    "completed_at": "2026-01-10T00:00:00Z",  # +8.5d -> observed during immature d30/d90!
                }
            ],
        )
        rec_imm = rl.evaluate_pr_regressions(base, snap_ok, evaluated_at="2026-01-11T12:00:00Z")
        self.assertEqual(rec_imm["windows"]["d7"]["status"], "mature_complete")
        self.assertEqual(rec_imm["windows"]["d30"]["status"], "immature_open")
        self.assertEqual(rec_imm["windows"]["d90"]["status"], "immature_open")
        self.assertEqual(rec_imm["windows"]["d30"]["confirmed_count"], 1)  # observed so far stays visible
        self.assertEqual(rec_imm["follow_up_escapes"], {"7d": 0, "30d": None, "90d": None})
        self.assertEqual(rec_imm["immature_windows"], ["d30", "d90"])
        self.assertTrue(rec_imm["incomplete"])

        # 2. Truncated commits OR missing closing-issue timeline -> mature windows are incomplete (None, never 0!)
        snap_inc = _complete_snapshot(
            truncated={"commits": True, "pull_requests": False, "issue_timelines": False, "deployments": False},
            issue_timelines={"12": {"available": False, "events": []}},
        )
        rec_inc = rl.evaluate_pr_regressions(base, snap_inc, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_inc["incomplete_windows"], ["d7", "d30", "d90"])
        self.assertEqual(rec_inc["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})
        self.assertIn("commits:truncated", rec_inc["missing_sources"])
        self.assertIn("issue_timeline:12:unavailable", rec_inc["missing_sources"])

        # 3. Unmerged PR -> not_applicable_unmerged across all horizons.
        rec_open = rl.evaluate_pr_regressions(_baseline_pr(merged=False), snap_ok, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_open["windows"]["d7"]["status"], "not_applicable_unmerged")
        self.assertEqual(rec_open["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

    def test_cli_formats_and_fail_closed_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rec_path = root / "baseline.json"
            snap_path = root / "snapshot.json"
            rec_path.write_text(json.dumps(_baseline_pr()), encoding="utf-8")
            snap_path.write_text(json.dumps(_complete_snapshot()), encoding="utf-8")

            # JSON output
            out_j, err_j = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_j), contextlib.redirect_stderr(err_j):
                rc = rl.main(["--records", str(rec_path), "--snapshot", str(snap_path), "--evaluated-at", "2026-04-05T00:00:00Z"])
            self.assertEqual(rc, 0, err_j.getvalue())
            doc = json.loads(out_j.getvalue())
            self.assertEqual(doc["record_id"], "regression:v1:mv2sa/example#42")

            # Markdown output
            out_m = io.StringIO()
            with contextlib.redirect_stdout(out_m):
                rc_m = rl.main([
                    "--records", str(rec_path),
                    "--snapshot", str(snap_path),
                    "--evaluated-at", "2026-04-05T00:00:00Z",
                    "--format", "markdown",
                ])
            self.assertEqual(rc_m, 0)
            self.assertIn("`mv2sa/example#42`", out_m.getvalue())

            # evaluated_at before merged_at fails closed with exit 2 and empty stdout.
            out_bad, err_bad = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_bad), contextlib.redirect_stderr(err_bad):
                rc_bad = rl.main(["--records", str(rec_path), "--snapshot", str(snap_path), "--evaluated-at", "2025-12-01T00:00:00Z"])
            self.assertEqual(rc_bad, 2)
            self.assertEqual(out_bad.getvalue(), "")
            self.assertIn("evaluated_at_before_merge", err_bad.getvalue())

            # Symlink input rejected fail closed.
            sym = root / "sym.json"
            sym.symlink_to(rec_path)
            out_s, err_s = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_s), contextlib.redirect_stderr(err_s):
                rc_s = rl.main(["--records", str(sym), "--snapshot", str(snap_path), "--evaluated-at", "2026-04-05T00:00:00Z"])
            self.assertEqual(rc_s, 2)
            self.assertEqual(out_s.getvalue(), "")
            self.assertIn("input_file_unavailable", err_s.getvalue())

    def test_review_findings_regression_suite(self):
        # 1. Required source marked available=True with null/missing payload OR per-issue truncated=True -> incomplete (None escapes).
        base_iss = _baseline_pr(linked_issues=[{"repo": "mv2sa/example", "number": 12, "relation": "fixes", "source": "pr_body"}])
        snap_null_commits = _complete_snapshot(
            issue_timelines={"12": {"available": True, "truncated": True, "events": []}}
        )
        snap_null_commits["repositories"]["mv2sa/example"]["commits"] = None
        rec_nc = rl.evaluate_pr_regressions(base_iss, snap_null_commits, evaluated_at="2026-04-05T00:00:00Z")
        self.assertIn("commits:missing_payload", rec_nc["missing_sources"])
        self.assertIn("issue_timeline:12:truncated", rec_nc["missing_sources"])
        self.assertEqual(rec_nc["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 2. Revert PR referencing target revision SHA (H1, not merge SHA) AND standalone commit with `Reverts #42` both confirm!
        snap_rev = _complete_snapshot(
            commits=[
                {"sha": "a" * 40, "committed_at": "2026-01-03T12:00:00Z", "subject": "Revert feature", "body": "Reverts #42", "branch": "main"}
            ],
            pull_requests=[
                {
                    "number": 91,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-04T12:00:00Z",
                    "merge_commit_sha": "9" * 40,
                    "base_ref": "main",
                    "title": "Revert revision",
                    "body": f"This reverts commit {H1}.",
                }
            ],
        )
        rec_rev = rl.evaluate_pr_regressions(_baseline_pr(), snap_rev, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(len(rec_rev["links"]["confirmed"]), 2)

        # 3. Weak/probable revert PR must NOT suppress its stronger confirmed merge commit, AND weak revert PR must NOT suppress confirmed fix!
        weak_msha = "5" * 40
        snap_prio = _complete_snapshot(
            commits=[
                {
                    "sha": weak_msha,
                    "committed_at": "2026-01-03T12:00:00Z",
                    "subject": 'Revert "auth"',
                    "body": f"This reverts commit {MERGE_SHA}.",
                    "branch": "main",
                }
            ],
            pull_requests=[
                {
                    "number": 92,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-03T12:00:00Z",
                    "merge_commit_sha": weak_msha,
                    "base_ref": "main",
                    "title": "Revert auth changes (#42)",  # probable only on PR itself
                    "body": "Rolling back.",
                },
                {
                    "number": 93,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-05T12:00:00Z",
                    "merge_commit_sha": "6" * 40,
                    "base_ref": "main",
                    "title": "Revert part of config",  # uncertain file overlap revert title
                    "body": "Fixes regression from #42.",  # confirmed causal regression fix!
                    "files": ["src/auth.py", "tests/test_auth.py"],
                },
            ],
        )
        rec_prio = rl.evaluate_pr_regressions(_baseline_pr(), snap_prio, evaluated_at="2026-04-05T00:00:00Z")
        by_id = {x["link_id"]: x for x in rec_prio["links"]["confirmed"]}
        self.assertIn("revert:pr:mv2sa/example#92", by_id)
        self.assertIn("regression_fix:pr:mv2sa/example#93", by_id)
        # Combined refs preserved on #92!
        self.assertEqual(len(by_id["revert:pr:mv2sa/example#92"]["source_refs"]), 2)

        # 4. Mixed-reference negative controls & regression-label-only (without fix evidence) & neutral revert ref!
        snap_neg = _complete_snapshot(
            commits=[
                {
                    "sha": "4" * 40,
                    "committed_at": "2026-01-03T12:00:00Z",
                    "subject": "fix: regression from #99. See also #42",
                    "body": "Caused by #99; references #42 for context.",
                    "branch": "main",
                }
            ],
            pull_requests=[
                {
                    "number": 94,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-04T12:00:00Z",
                    "base_ref": "main",
                    "title": "fix(other): fix regression from #99",
                    "body": "Fixes regression from #99. See also #42.",
                    "labels": [],
                    "files": ["src/other.py"],
                },
                {
                    "number": 95,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-04T13:00:00Z",
                    "base_ref": "main",
                    "title": "docs: note behavior from #42",  # regression label ONLY, NO fix signal!
                    "body": "Documents #42.",
                    "labels": ["regression"],
                    "files": ["docs/notes.md"],
                },
                {
                    "number": 96,
                    "state": "merged",
                    "merged": True,
                    "merged_at": "2026-01-04T14:00:00Z",
                    "base_ref": "main",
                    "title": "Revert unrelated experiment",
                    "body": "Part of #42 milestone.",
                    "labels": [],
                    "files": ["src/unrelated.py"],
                },
            ],
        )
        rec_neg = rl.evaluate_pr_regressions(_baseline_pr(), snap_neg, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_neg["links"]["confirmed"], [])
        self.assertEqual(rec_neg["links"]["probable"], [])
        self.assertEqual(rec_neg["links"]["uncertain"], [])

        # 5. Chronological issue timeline: later closure by #42 MUST NOT confirm earlier reopen;
        #    closure attributed to another PR (#77) MUST be rejected!
        snap_tl = _complete_snapshot(
            issue_timelines={
                "12": {
                    "available": True,
                    "events": [
                        {"id": 1, "event": "closed", "created_at": "2026-01-01T12:00:05Z", "source_pr": 77},
                        {"id": 2, "event": "reopened", "created_at": "2026-01-02T12:00:00Z"},  # preceded by #77 close -> rejected!
                        {"id": 3, "event": "closed", "created_at": "2026-01-10T12:00:00Z", "commit_id": MERGE_SHA},
                    ],
                }
            }
        )
        rec_tl = rl.evaluate_pr_regressions(base_iss, snap_tl, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_tl["links"]["confirmed"], [])
        self.assertEqual(rec_tl["links"]["probable"], [])

        # 6. Cross-source deployment correlation (deployment + deploy check run + incident sharing rollout) = ONE link,
        #    order-independent; dismissed incident and incident with causal_pr=#99 skipped!
        dep_a = {"id": 7100, "sha": MERGE_SHA, "environment": "production", "status": "failure", "status_at": "2026-01-01T12:20:00Z", "included_prs": [42]}
        cr_a = {"id": 8100, "deployment_id": 7100, "head_sha": MERGE_SHA, "environment": "production", "conclusion": "failure", "completed_at": "2026-01-01T12:15:00Z"}
        inc_a = {"id": "inc-1", "deployment_id": 7100, "occurred_at": "2026-01-01T12:25:00Z", "environment": "production", "commit_sha": MERGE_SHA, "causal_pr": 42, "status": "confirmed"}
        inc_other = {"id": "inc-other", "occurred_at": "2026-01-02T12:00:00Z", "environment": "production", "commit_sha": MERGE_SHA, "causal_pr": 99, "status": "confirmed"}
        inc_dismissed = {"id": "inc-rej", "occurred_at": "2026-01-02T13:00:00Z", "environment": "production", "commit_sha": MERGE_SHA, "causal_pr": 42, "status": "dismissed"}

        snap_dep = _complete_snapshot(
            deployments=[dep_a, dict(dep_a, status_at="2026-01-01T12:10:00Z")],  # repeated record with earlier timestamp later in list
            deploy_check_runs=[cr_a],
            incidents=[inc_a, inc_other, inc_dismissed],
        )
        rec_dep = rl.evaluate_pr_regressions(_baseline_pr(), snap_dep, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(len(rec_dep["links"]["confirmed"]), 1)
        self.assertEqual(rec_dep["links"]["confirmed"][0]["occurred_at"], "2026-01-01T12:10:00Z")
        self.assertEqual(len(rec_dep["links"]["confirmed"][0]["source_refs"]), 3)

    def test_pass2_edge_cases_docs_introduced_contradictory_label_cross_repo_and_deploy_order(self):
        # 1. Docs/feature PRs saying `introduced in #42` without defect/fix signal MUST produce 0 links!
        snap_docs = _complete_snapshot(
            commits=[
                {"sha": "2" * 39 + "a", "committed_at": "2026-01-03T12:00:00Z", "subject": "docs: document API introduced in #42", "body": "", "branch": "main"}
            ],
            pull_requests=[
                {"number": 101, "state": "merged", "merged": True, "merged_at": "2026-01-04T12:00:00Z", "base_ref": "main",
                 "title": "docs: document the API introduced in #42", "body": "Covers endpoints introduced by #42.", "labels": ["docs"], "files": ["docs/api.md"]},
                {"number": 102, "state": "merged", "merged": True, "merged_at": "2026-01-05T12:00:00Z", "base_ref": "main",
                 "title": "feat: extend schema introduced in #42", "body": "Adds optional fields.", "labels": ["enhancement"], "files": ["src/schema.py"]},
            ],
        )
        rec_docs = rl.evaluate_pr_regressions(_baseline_pr(), snap_docs, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_docs["links"]["confirmed"], [])
        self.assertEqual(rec_docs["links"]["probable"], [])
        self.assertEqual(rec_docs["links"]["uncertain"], [])

        # 2. Regression-labeled PR blaming #99 while mentioning/cross-referencing #42 MUST NOT confirm against #42!
        snap_contra = _complete_snapshot(
            pull_requests=[
                {"number": 103, "state": "merged", "merged": True, "merged_at": "2026-01-04T12:00:00Z", "base_ref": "main",
                 "title": "fix: regression from #99", "body": "Compare #42 for prior behavior.", "labels": ["regression"],
                 "files": ["src/auth.py"], "cross_referenced_prs": [42]},
            ]
        )
        rec_contra = rl.evaluate_pr_regressions(_baseline_pr(), snap_contra, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_contra["links"]["confirmed"], [])
        self.assertEqual(rec_contra["links"]["probable"], [])
        self.assertEqual(rec_contra["links"]["uncertain"], [])

        # 3. Cross-repository closing issue (`mv2sa/other#12`): missing timeline -> incomplete (None); present timeline -> confirmed!
        base_xrepo = _baseline_pr(linked_issues=[{"repo": "mv2sa/other", "number": 12, "relation": "fixes", "source": "pr_body"}])
        rec_xmiss = rl.evaluate_pr_regressions(base_xrepo, _complete_snapshot(), evaluated_at="2026-04-05T00:00:00Z")
        self.assertIn("issue_timeline:mv2sa/other#12:unavailable", rec_xmiss["missing_sources"])
        self.assertEqual(rec_xmiss["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        snap_xok = _complete_snapshot(
            issue_timelines={
                "mv2sa/other#12": {
                    "available": True,
                    "events": [
                        {"id": 501, "event": "closed", "created_at": "2026-01-01T12:00:03Z", "commit_id": MERGE_SHA},
                        {"id": 502, "event": "reopened", "created_at": "2026-01-03T12:00:00Z"},
                    ],
                }
            }
        )
        rec_xok = rl.evaluate_pr_regressions(base_xrepo, snap_xok, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(len(rec_xok["links"]["confirmed"]), 1)
        self.assertEqual(rec_xok["links"]["confirmed"][0]["link_id"], "reopened_issue:mv2sa/other#12")

        # 4. Deployment correlation without deployment row (shared deployment_id), distinct deployment_ids on same (sha, env),
        #    reversed input order invariance, and absent incident status -> uncertain (never confirmed!).
        cr_nod = {"id": 8201, "deployment_id": 7201, "head_sha": MERGE_SHA, "environment": "staging", "conclusion": "failure", "completed_at": "2026-01-01T12:15:00Z"}
        inc_nod = {"id": "inc-nod", "deployment_id": 7201, "occurred_at": "2026-01-01T12:20:00Z", "causal_pr": 42, "status": "confirmed"}
        rec_nod = rl.evaluate_pr_regressions(
            _baseline_pr(),
            _complete_snapshot(deploy_check_runs=[cr_nod], incidents=[inc_nod]),
            evaluated_at="2026-04-05T00:00:00Z",
        )
        self.assertEqual(len(rec_nod["links"]["confirmed"]), 1)
        self.assertEqual(len(rec_nod["links"]["confirmed"][0]["source_refs"]), 2)

        dep_1 = {"id": 7301, "sha": MERGE_SHA, "environment": "production", "status": "failure", "status_at": "2026-01-01T12:10:00Z", "included_prs": [42]}
        dep_2 = {"id": 7302, "sha": MERGE_SHA, "environment": "production", "status": "failure", "status_at": "2026-01-01T12:30:00Z", "included_prs": [42]}
        inc_no_status = {"id": "inc-nostatus", "occurred_at": "2026-01-02T12:00:00Z", "causal_pr": 42}
        rec_fwd = rl.evaluate_pr_regressions(
            _baseline_pr(),
            _complete_snapshot(deployments=[dep_1, dep_2], incidents=[inc_no_status]),
            evaluated_at="2026-04-05T00:00:00Z",
        )
        rec_rev = rl.evaluate_pr_regressions(
            _baseline_pr(),
            _complete_snapshot(deployments=[dep_2, dep_1], incidents=[inc_no_status]),
            evaluated_at="2026-04-05T00:00:00Z",
        )
        # Distinct deployment IDs on same (sha, env) stay 2 separate links; output is identical in reversed order!
        self.assertEqual(len(rec_fwd["links"]["confirmed"]), 2)
        self.assertEqual(rec_fwd["record_digest"], rec_rev["record_digest"])
        # Absent incident status defaults to unknown -> uncertain (never confirmed!)
        self.assertEqual(len(rec_fwd["links"]["uncertain"]), 1)
        self.assertEqual(rec_fwd["links"]["uncertain"][0]["uncertainty_reason"], "incident_status_unknown")

    def test_copilot_round1_all_eight_findings(self):
        # 1. Two distinct confirmed incidents on same (merge_sha, env) with NO shared rollout ID stay 2 separate links!
        inc_d1 = {"id": "inc-day1", "occurred_at": "2026-01-02T12:00:00Z", "environment": "production", "commit_sha": MERGE_SHA, "causal_pr": 42, "status": "confirmed"}
        inc_d30 = {"id": "inc-day30", "occurred_at": "2026-01-30T12:00:00Z", "environment": "production", "commit_sha": MERGE_SHA, "causal_pr": 42, "status": "confirmed"}
        rec_2inc = rl.evaluate_pr_regressions(_baseline_pr(), _complete_snapshot(incidents=[inc_d1, inc_d30]), evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(len(rec_2inc["links"]["confirmed"]), 2)
        self.assertEqual(rec_2inc["follow_up_escapes"], {"7d": 1, "30d": 2, "90d": 2})

        # 2. Bridge cluster (production check + staging incident sharing check_run_id) between dep 101 (production) and dep 102 (staging):
        #    reversing deployments array MUST produce identical links and record_digest!
        d101 = {"id": 101, "sha": MERGE_SHA, "environment": "production", "status": "failure", "status_at": "2026-01-01T12:10:00Z", "included_prs": [42]}
        d102 = {"id": 102, "sha": MERGE_SHA, "environment": "staging", "status": "failure", "status_at": "2026-01-01T12:20:00Z", "included_prs": [42]}
        cr_br = {"id": 5001, "head_sha": MERGE_SHA, "environment": "production", "conclusion": "failure", "completed_at": "2026-01-01T12:12:00Z"}
        inc_br = {"id": "inc-br", "check_run_id": 5001, "occurred_at": "2026-01-01T12:22:00Z", "environment": "staging", "commit_sha": MERGE_SHA, "causal_pr": 42, "status": "confirmed"}
        rec_br_fwd = rl.evaluate_pr_regressions(_baseline_pr(), _complete_snapshot(deployments=[d101, d102], deploy_check_runs=[cr_br], incidents=[inc_br]), evaluated_at="2026-04-05T00:00:00Z")
        rec_br_rev = rl.evaluate_pr_regressions(_baseline_pr(), _complete_snapshot(deployments=[d102, d101], deploy_check_runs=[cr_br], incidents=[inc_br]), evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_br_fwd["record_digest"], rec_br_rev["record_digest"])
        self.assertEqual(len(rec_br_fwd["links"]["confirmed"]), 3)

        # 3. Dotted repo slug (`mv2sa/.github#42`) is preserved when splitting clauses!
        base_dot = _baseline_pr(repo="mv2sa/.github", number=42)
        snap_dot = _complete_snapshot(
            repo="mv2sa/.github",
            pull_requests=[
                {"number": 99, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "fix: resolve issue", "body": "Fixes a regression originating in mv2sa/.github#42.", "labels": [], "files": ["src/auth.py"]}
            ],
        )
        rec_dot = rl.evaluate_pr_regressions(base_dot, snap_dot, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(len(rec_dot["links"]["confirmed"]), 1)

        # 4. Neutral phrase in a PREVIOUS sentence (`See also #99. Follow-up after #42.`) must NOT suppress #42!
        snap_clause = _complete_snapshot(
            pull_requests=[
                {"number": 110, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "fix(auth): tighten validation", "body": "See also #99. Follow-up after #42.", "labels": ["bug"], "files": ["src/auth.py"]}
            ]
        )
        rec_cl = rl.evaluate_pr_regressions(_baseline_pr(), snap_clause, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(len(rec_cl["links"]["probable"]), 1)

        # 5. Full GitHub PR URL blaming #99 (`regression caused by https://github.com/mv2sa/example/pull/99`) vetoes label fallback for #42!
        snap_url = _complete_snapshot(
            pull_requests=[
                {"number": 111, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "fix: regression caused by https://github.com/mv2sa/example/pull/99",
                 "body": "Compare #42 for prior behavior.", "labels": ["regression"], "files": ["src/auth.py"]}
            ]
        )
        rec_url = rl.evaluate_pr_regressions(_baseline_pr(), snap_url, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_url["links"]["confirmed"], [])
        self.assertEqual(rec_url["links"]["probable"], [])
        self.assertEqual(rec_url["links"]["uncertain"], [])

        # 6. Non-object entry (`commits: [null]`) fails closed with LinkageError!
        snap_bad_entry = _complete_snapshot(commits=[None])  # type: ignore[list-item]
        with self.assertRaises(rl.LinkageError) as ctx_bad:
            rl.evaluate_pr_regressions(_baseline_pr(), snap_bad_entry, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(ctx_bad.exception.code, "invalid_snapshot")

        # 7. Docs PR titled `docs: document API introduced in #42` with ONLY `regression` label (no fix signal) MUST NOT confirm!
        snap_doc_reg = _complete_snapshot(
            pull_requests=[
                {"number": 112, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "docs: document API introduced in #42", "body": "Docs update.", "labels": ["regression"], "files": ["docs/api.md"]}
            ]
        )
        rec_dr = rl.evaluate_pr_regressions(_baseline_pr(), snap_doc_reg, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_dr["links"]["confirmed"], [])

        # 8. Merged baseline with missing/invalid merge_commit_sha marks mature windows incomplete (None escapes)!
        rec_no_msha = rl.evaluate_pr_regressions(_baseline_pr(merge_sha=None), _complete_snapshot(), evaluated_at="2026-04-05T00:00:00Z")
        self.assertIn("merge_commit_sha:missing", rec_no_msha["missing_sources"])
        self.assertEqual(rec_no_msha["incomplete_windows"], ["d7", "d30", "d90"])
        self.assertEqual(rec_no_msha["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

    def test_copilot_round2_all_ten_findings(self):
        # 1. Text beyond MAX_TEXT_SCAN_LEN records explicit text_truncated gap -> incomplete windows!
        long_body = ("x" * (rl.MAX_TEXT_SCAN_LEN + 50)) + "\nReverts #42"
        snap_tr = _complete_snapshot(
            pull_requests=[
                {"number": 201, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "Large PR", "body": long_body}
            ]
        )
        rec_tr = rl.evaluate_pr_regressions(_baseline_pr(), snap_tr, evaluated_at="2026-04-05T00:00:00Z")
        self.assertTrue(any(m.startswith("text_truncated:") for m in rec_tr["missing_sources"]))
        self.assertEqual(rec_tr["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 2. Negated causal assertions (`This is not a regression from #42`) produce 0 confirmed links!
        snap_neg = _complete_snapshot(
            pull_requests=[
                {"number": 202, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "fix: unrelated bug", "body": "This is not a regression from #42. Not caused by #42.", "files": ["src/other.py"]}
            ]
        )
        rec_neg = rl.evaluate_pr_regressions(_baseline_pr(), snap_neg, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_neg["links"]["confirmed"], [])

        # 3. Clause-bound corrective evidence: title `fix: regression from #99` + body `Documents API introduced in #42` -> 0 links for #42!
        snap_desc = _complete_snapshot(
            pull_requests=[
                {"number": 203, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "fix: regression from #99", "body": "Documents the API introduced in #42.", "files": ["src/other.py"]}
            ]
        )
        rec_desc = rl.evaluate_pr_regressions(_baseline_pr(), snap_desc, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_desc["links"]["confirmed"], [])
        self.assertEqual(rec_desc["links"]["probable"], [])
        self.assertEqual(rec_desc["links"]["uncertain"], [])

        # 4. Optional feeds (`incidents`, `deploy_check_runs`) explicitly marked truncated/unavailable -> incomplete!
        snap_opt = _complete_snapshot(
            sources_available={"commits": True, "pull_requests": True, "issue_timelines": True, "deployments": True, "incidents": True},
            truncated={"commits": False, "pull_requests": False, "issue_timelines": False, "deployments": False, "incidents": True},
        )
        rec_opt = rl.evaluate_pr_regressions(_baseline_pr(), snap_opt, evaluated_at="2026-04-05T00:00:00Z")
        self.assertIn("incidents:truncated", rec_opt["missing_sources"])
        self.assertEqual(rec_opt["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 5. Closed, unmerged PR with `Reverts #42` is excluded from open-PR signals!
        snap_ab = _complete_snapshot(
            pull_requests=[
                {"number": 204, "state": "closed", "merged": False, "created_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "Revert #42", "body": "Reverts #42"}
            ]
        )
        rec_ab = rl.evaluate_pr_regressions(_baseline_pr(), snap_ab, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_ab["links"]["confirmed"], [])
        self.assertEqual(rec_ab["links"]["probable"], [])

        # 6. Correlated commit created at +3d whose PR merged at +20d uses PR merged_at (+20d -> d30/d90, NOT d7)!
        corr_sha = "5" * 39 + "b"
        snap_corr = _complete_snapshot(
            commits=[{"sha": corr_sha, "committed_at": "2026-01-04T12:00:00Z", "subject": "fix: auth", "body": "Regression from #42.", "branch": "main"}],
            pull_requests=[
                {"number": 205, "state": "merged", "merged": True, "created_at": "2026-01-04T12:00:00Z",
                 "merged_at": "2026-01-21T12:00:00Z", "merge_commit_sha": corr_sha, "base_ref": "main",
                 "title": "fix: auth", "body": "Regression from #42."}
            ],
        )
        rec_corr = rl.evaluate_pr_regressions(_baseline_pr(), snap_corr, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_corr["windows"]["d7"]["confirmed_count"], 0)
        self.assertEqual(rec_corr["windows"]["d30"]["confirmed_count"], 1)
        self.assertEqual(rec_corr["links"]["confirmed"][0]["occurred_at"], "2026-01-21T12:00:00Z")

        # 7. Per-horizon reopen retention: +2d probable reopen stays in d7 while +10d confirmed reopen wins in d30/d90!
        base_iss = _baseline_pr(linked_issues=[{"repo": "mv2sa/example", "number": 12, "relation": "fixes", "source": "pr_body"}])
        snap_h = _complete_snapshot(
            issue_timelines={
                "12": {
                    "available": True,
                    "events": [
                        {"id": 10, "event": "reopened", "created_at": "2026-01-03T12:00:00Z"},  # +2d -> probable (no prior close)
                        {"id": 11, "event": "closed", "created_at": "2026-01-09T12:00:00Z", "commit_id": MERGE_SHA},
                        {"id": 12, "event": "reopened", "created_at": "2026-01-11T12:00:00Z"},  # +10d -> confirmed
                    ],
                }
            }
        )
        rec_h = rl.evaluate_pr_regressions(base_iss, snap_h, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_h["windows"]["d7"]["probable_count"], 1)
        self.assertEqual(rec_h["windows"]["d7"]["confirmed_count"], 0)
        self.assertEqual(rec_h["windows"]["d30"]["confirmed_count"], 1)
        self.assertEqual(rec_h["windows"]["d30"]["probable_count"], 0)

        # 8. Multi-PR bundled deployment stays uncertain even when a failed check run shares its deployment_id!
        dep_b = {"id": 7400, "sha": MERGE_SHA, "environment": "production", "status": "failure", "status_at": "2026-01-01T12:15:00Z", "included_prs": [42, 43]}
        cr_b = {"id": 8400, "deployment_id": 7400, "head_sha": MERGE_SHA, "environment": "production", "conclusion": "failure", "completed_at": "2026-01-01T12:16:00Z"}
        rec_b = rl.evaluate_pr_regressions(_baseline_pr(), _complete_snapshot(deployments=[dep_b], deploy_check_runs=[cr_b]), evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_b["links"]["confirmed"], [])
        self.assertEqual(len(rec_b["links"]["uncertain"]), 1)
        self.assertEqual(rec_b["links"]["uncertain"][0]["uncertainty_reason"], "bundled_with_2_prs")

        # 9 & 10. Unknown base_ref sentinel (`"unknown"`) does NOT discard `main` reverts and marks windows incomplete!
        base_unk = _baseline_pr(base_ref="unknown")
        snap_unk = _complete_snapshot(
            pull_requests=[
                {"number": 206, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "Revert #42", "body": "Reverts #42"}
            ]
        )
        rec_unk = rl.evaluate_pr_regressions(base_unk, snap_unk, evaluated_at="2026-04-05T00:00:00Z")
        self.assertIn("base_ref:missing_or_unknown", rec_unk["missing_sources"])
        self.assertEqual(len(rec_unk["links"]["confirmed"]), 1)
        self.assertEqual(rec_unk["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

    def test_copilot_round3_all_six_findings(self):
        # 1. Negated revert (`This PR never reverts #42`) must produce 0 links!
        snap_nr = _complete_snapshot(
            pull_requests=[
                {"number": 301, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "docs: clarify behavior", "body": "This PR never reverts #42; it updates documentation only."}
            ]
        )
        rec_nr = rl.evaluate_pr_regressions(_baseline_pr(), snap_nr, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_nr["links"]["confirmed"], [])

        # 2. Negated attribution with generic phrase AND regression label (`This is not a regression introduced in #42.` / `not a regression from #42.`) -> 0 links!
        snap_na = _complete_snapshot(
            pull_requests=[
                {"number": 302, "state": "merged", "merged": True, "merged_at": "2026-01-03T12:00:00Z", "base_ref": "main",
                 "title": "fix: unrelated bug", "body": "This is not a regression introduced in #42.", "labels": ["regression"], "files": ["src/auth.py"]},
                {"number": 303, "state": "merged", "merged": True, "merged_at": "2026-01-04T12:00:00Z", "base_ref": "main",
                 "title": "fix: other bug", "body": "This is not a regression from #42.", "labels": ["regression"], "files": ["src/auth.py"]},
            ]
        )
        rec_na = rl.evaluate_pr_regressions(_baseline_pr(), snap_na, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_na["links"]["confirmed"], [])
        self.assertEqual(rec_na["links"]["probable"], [])
        self.assertEqual(rec_na["links"]["uncertain"], [])

        # 3. Literal `./` prefix stripping preserves `.github/...` and rejects `/abs` and `../trav`!
        norm = rl._normalize_code_files(["./.github/workflows/ci.yml", "github/workflows/ci.yml", "/etc/passwd", "../secret.py", "././src/a.py"])
        self.assertEqual(norm, {".github/workflows/ci.yml", "github/workflows/ci.yml", "src/a.py"})

        # 4. Undated commit / PR / issue event marks windows incomplete (None escapes, never mature 0)!
        snap_ud = _complete_snapshot(
            commits=[{"sha": "a" * 39 + "1", "subject": "Revert #42", "body": "Reverts #42", "branch": "main"}]
        )
        rec_ud = rl.evaluate_pr_regressions(_baseline_pr(), snap_ud, evaluated_at="2026-04-05T00:00:00Z")
        self.assertIn("commits:undated_entry", rec_ud["missing_sources"])
        self.assertEqual(rec_ud["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 5. Merge-SHA index filters by base_ref: release/v1 PR sharing SHA with main commit does NOT hijack main commit's horizon!
        shared_sha = "b" * 39 + "2"
        snap_br = _complete_snapshot(
            commits=[{"sha": shared_sha, "committed_at": "2026-01-03T12:00:00Z", "subject": "Revert", "body": "Reverts #42", "branch": "main"}],
            pull_requests=[
                {"number": 304, "state": "merged", "merged": True, "merged_at": "2026-01-25T12:00:00Z",
                 "merge_commit_sha": shared_sha, "base_ref": "release/v1", "title": "Backport", "body": ""}
            ],
        )
        rec_br = rl.evaluate_pr_regressions(_baseline_pr(), snap_br, evaluated_at="2026-04-05T00:00:00Z")
        self.assertEqual(rec_br["windows"]["d7"]["confirmed_count"], 1)
        self.assertEqual(rec_br["links"]["confirmed"][0]["occurred_at"], "2026-01-03T12:00:00Z")

        # 6. Baseline missing_data timeline_events gap propagates into missing_sources (unrelated policy gap ignored)!
        base_tl_gap = _baseline_pr()
        base_tl_gap["missing_data"] = [
            {"section": "timing", "field": "timeline_events", "reason": "unavailable"},
            {"section": "policy", "field": "repository_inventory", "reason": "not_supplied"},
        ]
        rec_tl_gap = rl.evaluate_pr_regressions(base_tl_gap, _complete_snapshot(), evaluated_at="2026-04-05T00:00:00Z")
        self.assertIn("baseline_timeline_events:unavailable", rec_tl_gap["missing_sources"])
        self.assertFalse(any("inventory" in m for m in rec_tl_gap["missing_sources"]))
        self.assertEqual(rec_tl_gap["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

    def test_live_collector_happy_path_truncation_security_and_observation_export(self):
        # 1. API path allowlist rejects traversal, control chars, and arbitrary write/non-allowlisted endpoints!
        for bad_path in (
            "repos/mv2sa/example/../other/commits",
            "repos/mv2sa/example/pulls\nGET /user",
            "repos/mv2sa/example/settings",
            "user",
            "orgs/mv2sa/repos",
            "",
        ):
            with self.assertRaises(rl.LinkageError):
                rl._validate_api_path(bad_path)
        self.assertEqual(
            rl._validate_api_path("repos/mv2sa/example/commits?sha=release%2Fv1&since=2026-01-01T12:00:00Z&per_page=100&page=1"),
            "repos/mv2sa/example/commits?sha=release%2Fv1&since=2026-01-01T12:00:00Z&per_page=100&page=1",
        )

        # 2. Happy path read-only live GitHub collection with same-repo & cross-repo issues, revert PR, deploy failure, check run, and incidents!
        base = _baseline_pr(
            linked_issues=[
                {"repo": "mv2sa/example", "number": 100, "keyword": "fixes"},
                {"repo": "mv2sa/tracker", "number": 55, "keyword": "closes"},
            ]
        )
        seen_paths: list[str] = []

        def fake_api_get(path: str):
            rl._validate_api_path(path)
            seen_paths.append(path)
            if path.startswith("repos/mv2sa/example/commits?"):
                return ([], None)
            if path.startswith("repos/mv2sa/example/pulls?"):
                return ([
                    {
                        "number": 99,
                        "state": "closed",
                        "merged_at": "2026-01-04T12:00:00Z",
                        "created_at": "2026-01-04T10:00:00Z",
                        "updated_at": "2026-01-04T12:00:00Z",
                        "merge_commit_sha": "c" * 40,
                        "base": {"ref": "main"},
                        "title": "Revert \"feature #42\"",
                        "body": f"Reverts mv2sa/example#42\nThis reverts commit {MERGE_SHA}.",
                        "labels": [],
                    },
                    {
                        "number": 105,
                        "state": "closed",
                        "merged_at": "2026-01-12T12:00:00Z",
                        "created_at": "2026-01-12T09:00:00Z",
                        "updated_at": "2026-01-12T12:00:00Z",
                        "merge_commit_sha": "d" * 40,
                        "base": {"ref": "main"},
                        "title": "fix(auth): handle null session",
                        "body": "Follow-up fix for #42",
                        "labels": [{"name": "bug"}],
                    },
                ], None)
            if path.startswith("repos/mv2sa/example/pulls/42/files?"):
                return ([{"filename": "src/auth.py"}], None)
            if path.startswith("repos/mv2sa/example/pulls/99/files?"):
                return ([{"filename": "src/auth.py"}], None)
            if path.startswith("repos/mv2sa/example/pulls/105/files?"):
                return ([{"filename": "src/auth.py"}], None)
            if path.startswith("repos/mv2sa/example/issues/100/events?"):
                return ([
                    {"id": 1, "event": "closed", "created_at": "2026-01-01T12:00:00Z", "commit_id": MERGE_SHA},
                ], None)
            if path.startswith("repos/mv2sa/tracker/issues/55/events?"):
                return ([
                    {"id": 2, "event": "closed", "created_at": "2026-01-01T12:00:00Z", "commit_id": MERGE_SHA},
                    {"id": 3, "event": "reopened", "created_at": "2026-01-05T12:00:00Z"},
                ], None)
            if path.startswith(f"repos/mv2sa/example/deployments?sha={MERGE_SHA}"):
                return ([
                    {"id": 8801, "sha": MERGE_SHA, "environment": "production", "created_at": "2026-01-01T12:15:00Z"},
                ], None)
            if path.startswith("repos/mv2sa/example/deployments/8801/statuses?"):
                return ([
                    {"id": 9001, "state": "failure", "environment": "production", "created_at": "2026-01-01T12:20:00Z"},
                ], None)
            if path.startswith(f"repos/mv2sa/example/commits/{MERGE_SHA}/check-runs?"):
                self.assertIn("filter=all", path)
                return ({"total_count": 2, "check_runs": [
                    {"id": 7701, "name": "Deployment to Production", "conclusion": "failure",
                     "started_at": "2026-01-01T12:15:00Z", "completed_at": "2026-01-01T12:22:00Z"},
                    {"id": 7702, "name": "Publish Test Results", "conclusion": "failure",
                     "started_at": "2026-01-01T12:15:00Z", "completed_at": "2026-01-01T12:22:00Z"},
                ]}, None)
            raise AssertionError(f"Unexpected API path: {path}")

        live_now = rl.parse_ts("2026-01-20T00:00:00Z")
        live_snap = rl.collect_repo_followup_live(
            "mv2sa/example",
            [base],
            evaluated_at="2026-01-20T00:00:00Z",
            api_get=fake_api_get,
            now_utc=live_now,
        )
        rec = rl.evaluate_pr_regressions(base, live_snap, evaluated_at="2026-01-20T00:00:00Z")
        # d7 is mature & complete: confirmed revert (#99) + cross-repo reopened issue (#55) + failed deployment (8801) = 3!
        # Name-heuristic check run ("Deployment to Production") lands in uncertain (never fabricates confirmed!),
        # while "Publish Test Results" is ignored completely (0 links).
        # d30 and d90 stay immature_open -> None escapes; PR #105 is probable regression_fix (kept separate!).
        self.assertEqual(rec["windows"]["d7"]["status"], "mature_complete")
        self.assertEqual(rec["windows"]["d7"]["confirmed_count"], 3)
        self.assertEqual(rec["windows"]["d30"]["status"], "immature_open")
        self.assertEqual(rec["follow_up_escapes"], {"7d": 3, "30d": None, "90d": None})
        self.assertEqual(len(rec["links"]["probable"]), 1)
        self.assertEqual(len(rec["links"]["uncertain"]), 1)
        self.assertEqual(rec["links"]["uncertain"][0]["uncertainty_reason"], "check_run_name_heuristic_only")
        self.assertTrue(any("mv2sa/tracker/issues/55/events" in p for p in seen_paths))

        # 3. observation-escapes export envelope separates probable/uncertain from confirmed follow_up_escapes!
        env = rl.export_observation_escapes([rec])
        self.assertEqual(env["record_kind"], "observation_follow_up_escapes")
        self.assertEqual(env["evaluated_at"], "2026-01-20T00:00:00Z")
        entry = env["by_pr"]["mv2sa/example#42"]
        self.assertEqual(entry["follow_up_escapes"], {"7d": 3, "30d": None, "90d": None})
        self.assertEqual(entry["probable_counts"]["30d"], 1)
        self.assertEqual(entry["immature_windows"], ["d30", "d90"])

        # 4. API failure and max_pages truncation both fail closed -> incomplete windows with None escapes!
        def failing_commits_api(path: str):
            if path.startswith("repos/mv2sa/example/commits?"):
                return (None, "forbidden")
            return fake_api_get(path)

        apr_now = rl.parse_ts("2026-04-15T00:00:00Z")
        snap_err = rl.collect_repo_followup_live(
            "mv2sa/example", [base], evaluated_at="2026-04-15T00:00:00Z", api_get=failing_commits_api, now_utc=apr_now
        )
        rec_err = rl.evaluate_pr_regressions(base, snap_err, evaluated_at="2026-04-15T00:00:00Z")
        self.assertIn("commits:unavailable", rec_err["missing_sources"])
        self.assertEqual(rec_err["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        def truncated_commits_api(path: str):
            if path.startswith("repos/mv2sa/example/commits?"):
                full_page = [
                    {"sha": f"{i:040x}", "commit": {"committer": {"date": "2026-01-03T00:00:00Z"}, "message": "chore: noise"}}
                    for i in range(1, 101)
                ]
                return (full_page, None)
            return fake_api_get(path)

        snap_tr = rl.collect_repo_followup_live(
            "mv2sa/example", [base], evaluated_at="2026-04-15T00:00:00Z", max_pages=1, api_get=truncated_commits_api, now_utc=apr_now
        )
        rec_tr = rl.evaluate_pr_regressions(base, snap_tr, evaluated_at="2026-04-15T00:00:00Z")
        self.assertIn("commits:truncated", rec_tr["missing_sources"])
        self.assertEqual(rec_tr["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 5. evaluated_at before merged_at OR in the future both fail closed in live collector!
        with self.assertRaises(rl.LinkageError) as ctx_early:
            rl.collect_repo_followup_live(
                "mv2sa/example", [base], evaluated_at="2025-12-31T00:00:00Z", api_get=fake_api_get
            )
        self.assertEqual(ctx_early.exception.code, "evaluated_at_before_merge")
        with self.assertRaises(rl.LinkageError) as ctx_fut:
            rl.collect_repo_followup_live(
                "mv2sa/example", [base], evaluated_at="2099-01-01T00:00:00Z", api_get=fake_api_get
            )
        self.assertEqual(ctx_fut.exception.code, "evaluated_at_in_future")

        # 6. CLI --live --incidents --format observation-escapes works end-to-end with patched _gh_api_get,
        #    and rejects future --evaluated-at AND --incidents with --snapshot!
        with tempfile.TemporaryDirectory() as tmp:
            rec_path = Path(tmp) / "baseline.json"
            inc_path = Path(tmp) / "incidents.json"
            snap_path = Path(tmp) / "snap.json"
            rec_path.write_text(json.dumps(base), encoding="utf-8")
            snap_path.write_text(json.dumps(_complete_snapshot()), encoding="utf-8")
            inc_path.write_text(
                json.dumps([
                    {
                        "repo": "mv2sa/example",
                        "id": "INC-900",
                        "occurred_at": "2026-01-02T06:00:00Z",
                        "status": "confirmed",
                        "causal_pr": 42,
                        "environment": "staging",
                    }
                ]),
                encoding="utf-8",
            )
            orig_get = rl._gh_api_get
            try:
                rl._gh_api_get = fake_api_get  # type: ignore[assignment]
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                    rc = rl.main([
                        "--records", str(rec_path),
                        "--live",
                        "--incidents", str(inc_path),
                        "--format", "observation-escapes",
                    ])
                self.assertEqual(rc, 0, err_buf.getvalue())
                cli_env = json.loads(out_buf.getvalue())
                # Evaluated at current live UTC (all 7d/30d/90d mature): 3 original + 1 staging incident = 4 confirmed escapes!
                self.assertEqual(cli_env["by_pr"]["mv2sa/example#42"]["follow_up_escapes"], {"7d": 4, "30d": 4, "90d": 4})

                # Future --evaluated-at in --live mode MUST fail closed with exit 2 (never certify future maturity!)
                out_f, err_f = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_f), contextlib.redirect_stderr(err_f):
                    rc_f = rl.main([
                        "--records", str(rec_path),
                        "--live",
                        "--evaluated-at", "2099-01-01T00:00:00Z",
                    ])
                self.assertEqual(rc_f, 2)
                self.assertIn("evaluated_at_in_future", err_f.getvalue())

                # --incidents with --snapshot MUST fail closed with exit 2
                out_s, err_s = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out_s), contextlib.redirect_stderr(err_s):
                    rc_s = rl.main([
                        "--records", str(rec_path),
                        "--snapshot", str(snap_path),
                        "--incidents", str(inc_path),
                        "--evaluated-at", "2026-01-20T00:00:00Z",
                    ])
                self.assertEqual(rc_s, 2)
                self.assertIn("incidents_requires_live", err_s.getvalue())

                # Single-record JSONL incident file (parses as a single JSON object) normalizes cleanly!
                one_jsonl = Path(tmp) / "one-incident.jsonl"
                one_jsonl.write_text(
                    json.dumps({
                        "repo": "mv2sa/example",
                        "id": "INC-901",
                        "occurred_at": "2026-01-02T08:00:00Z",
                        "status": "confirmed",
                        "causal_pr": 42,
                        "environment": "staging",
                    }) + "\n",
                    encoding="utf-8",
                )
                inc_map = rl._load_incidents_by_repo(one_jsonl)
                self.assertEqual(len(inc_map["mv2sa/example"]), 1)
                self.assertEqual(inc_map["mv2sa/example"][0]["id"], "INC-901")
            finally:
                rl._gh_api_get = orig_get  # type: ignore[assignment]

        # 7. Failed or truncated PR file reads (target OR candidate PR) MUST mark pull_requests incomplete!
        def fail_target_files_api(path: str):
            if path.startswith("repos/mv2sa/example/pulls/42/files?"):
                return (None, "api_error")
            return fake_api_get(path)

        snap_ftf = rl.collect_repo_followup_live(
            "mv2sa/example", [base], evaluated_at="2026-04-15T00:00:00Z", api_get=fail_target_files_api
        )
        rec_ftf = rl.evaluate_pr_regressions(base, snap_ftf, evaluated_at="2026-04-15T00:00:00Z")
        self.assertIn("pull_requests:unavailable", rec_ftf["missing_sources"])
        self.assertEqual(rec_ftf["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        def trunc_cand_files_api(path: str):
            if path.startswith("repos/mv2sa/example/pulls/105/files?"):
                return ([{"filename": f"src/f{i}.py"} for i in range(100)], None)
            return fake_api_get(path)

        snap_tcf = rl.collect_repo_followup_live(
            "mv2sa/example", [base], evaluated_at="2026-04-15T00:00:00Z", max_pages=1, api_get=trunc_cand_files_api
        )
        rec_tcf = rl.evaluate_pr_regressions(base, snap_tcf, evaluated_at="2026-04-15T00:00:00Z")
        self.assertIn("pull_requests:truncated", rec_tcf["missing_sources"])
        self.assertEqual(rec_tcf["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

    def test_copilot_round2_all_seven_live_collector_and_export_findings(self):
        # 1. Multi-branch revert commit (same SHA reachable from main & release/v1) preserves BOTH branches!
        # 2. Direct fix commit fetches files so direct_fix_commit_with_ref_and_file_overlap works in live mode!
        # 3. PR with FIX_BODY_RE + GitHub PR URL (no #N or fix: title) still triggers file fetch!
        base_main = _baseline_pr(number=42, base_ref="main")
        base_rel = _baseline_pr(number=43, base_ref="release/v1", merge_sha="e" * 40)
        revert_sha = "9" * 40
        direct_fix_sha = "8" * 40

        def api_r2(path: str):
            rl._validate_api_path(path)
            if path.startswith("repos/mv2sa/example/commits?sha=main"):
                return ([
                    {"sha": revert_sha, "commit": {"committer": {"date": "2026-01-03T10:00:00Z"}, "message": "Revert #42\n\nReverts #42"}},
                    {"sha": direct_fix_sha, "commit": {"committer": {"date": "2026-01-04T10:00:00Z"}, "message": "fix: patch auth (#42)"}},
                ], None)
            if path.startswith("repos/mv2sa/example/commits?sha=release%2Fv1"):
                return ([
                    {"sha": revert_sha, "commit": {"committer": {"date": "2026-01-03T10:00:00Z"}, "message": "Revert #43\n\nReverts #43"}},
                ], None)
            if path.startswith(f"repos/mv2sa/example/commits/{revert_sha}/pulls") or path.startswith(f"repos/mv2sa/example/commits/{direct_fix_sha}/pulls"):
                return ([], None)
            if path.startswith(f"repos/mv2sa/example/commits/{revert_sha}?"):
                return ({"sha": revert_sha, "files": [{"filename": "src/auth.py"}]}, None)
            if path.startswith(f"repos/mv2sa/example/commits/{direct_fix_sha}?"):
                return ({"sha": direct_fix_sha, "files": [{"filename": "src/auth.py"}]}, None)
            if path.startswith("repos/mv2sa/example/pulls?"):
                return ([{
                    "number": 200, "state": "closed", "merged_at": "2026-01-05T10:00:00Z", "created_at": "2026-01-05T09:00:00Z",
                    "updated_at": "2026-01-05T10:00:00Z", "merge_commit_sha": "7" * 40, "base": {"ref": "main"},
                    "title": "Handle session crash", "body": "Bug fix for https://github.com/mv2sa/example/pull/42", "labels": [],
                }], None)
            if path.startswith("repos/mv2sa/example/pulls/42/files?") or path.startswith("repos/mv2sa/example/pulls/43/files?") or path.startswith("repos/mv2sa/example/pulls/200/files?"):
                return ([{"filename": "src/auth.py"}], None)
            if path.startswith("repos/mv2sa/example/deployments?"):
                return ([], None)
            if path.startswith("repos/mv2sa/example/commits/") and "/check-runs?" in path:
                return ({"total_count": 0, "check_runs": []}, None)
            raise AssertionError(f"Unexpected path: {path}")

        apr_now = rl.parse_ts("2026-04-15T00:00:00Z")
        snap_r2 = rl.collect_repo_followup_live("mv2sa/example", [base_main, base_rel], evaluated_at="2026-04-15T00:00:00Z", api_get=api_r2, now_utc=apr_now)
        rec_main = rl.evaluate_pr_regressions(base_main, snap_r2, evaluated_at="2026-04-15T00:00:00Z")
        rec_rel = rl.evaluate_pr_regressions(base_rel, snap_r2, evaluated_at="2026-04-15T00:00:00Z")
        self.assertEqual(rec_main["windows"]["d7"]["confirmed_count"], 1)
        self.assertEqual(rec_rel["windows"]["d7"]["confirmed_count"], 1)
        # Direct fix commit + FIX_BODY_RE PR both got files -> 2 probable links exported with explicit probable_total=2!
        self.assertEqual(len(rec_main["links"]["probable"]), 2)
        env_r2 = rl.export_observation_escapes([rec_main])
        self.assertEqual(env_r2["by_pr"]["mv2sa/example#42"]["probable_total"], 2)
        self.assertEqual(env_r2["by_pr"]["mv2sa/example#42"]["uncertain_total"], 0)

        # 4. Short/empty check-runs page below total_count marks deploy_check_runs truncated!
        def short_check_runs_api(path: str):
            if "/check-runs?" in path:
                return ({"total_count": 101, "check_runs": []}, None)
            return api_r2(path)

        snap_scr = rl.collect_repo_followup_live("mv2sa/example", [base_main], evaluated_at="2026-04-15T00:00:00Z", api_get=short_check_runs_api, now_utc=apr_now)
        rec_scr = rl.evaluate_pr_regressions(base_main, snap_scr, evaluated_at="2026-04-15T00:00:00Z")
        self.assertIn("deploy_check_runs:truncated", rec_scr["missing_sources"])
        self.assertEqual(rec_scr["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 5. Failed non-closing (refs) issue timeline marks issue_timelines unavailable -> incomplete window!
        base_ref_iss = _baseline_pr(linked_issues=[{"repo": "mv2sa/example", "number": 77, "keyword": "refs"}])

        def fail_ref_issue_api(path: str):
            if path.startswith("repos/mv2sa/example/issues/77/events?"):
                return (None, "forbidden")
            return api_r2(path)

        snap_fri = rl.collect_repo_followup_live("mv2sa/example", [base_ref_iss], evaluated_at="2026-04-15T00:00:00Z", api_get=fail_ref_issue_api, now_utc=apr_now)
        rec_fri = rl.evaluate_pr_regressions(base_ref_iss, snap_fri, evaluated_at="2026-04-15T00:00:00Z")
        self.assertIn("issue_timelines:unavailable", rec_fri["missing_sources"])
        self.assertEqual(rec_fri["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 6. Round-3 fix: later baseline PR's merge commit (in target_merge_shas) AND later target PR itself
        #    fixing an earlier target PR BOTH receive files so probable overlap links are never lost!
        later_fix_sha = "6" * 40
        base_earlier = _baseline_pr(number=42, base_ref="main", merged_at="2026-01-01T12:00:00Z")
        base_later = _baseline_pr(number=44, base_ref="main", merged_at="2026-01-04T12:00:00Z", merge_sha=later_fix_sha)

        def api_r3(path: str):
            rl._validate_api_path(path)
            if path.startswith("repos/mv2sa/example/commits?sha=main"):
                return ([
                    {"sha": later_fix_sha, "commit": {"committer": {"date": "2026-01-04T12:00:00Z"}, "message": "fix: patch auth (#42)"}},
                ], None)
            if path.startswith(f"repos/mv2sa/example/commits/{later_fix_sha}?"):
                return ({"sha": later_fix_sha, "files": [{"filename": "src/auth.py"}]}, None)
            if path.startswith("repos/mv2sa/example/pulls?"):
                return ([{
                    "number": 44, "state": "closed", "merged_at": "2026-01-04T12:00:00Z", "created_at": "2026-01-04T10:00:00Z",
                    "updated_at": "2026-01-04T12:00:00Z", "merge_commit_sha": later_fix_sha, "base": {"ref": "main"},
                    "title": "Follow-up cleanup", "body": "follow-up for #42", "labels": [],
                }], None)
            if path.startswith("repos/mv2sa/example/pulls/42/files?") or path.startswith("repos/mv2sa/example/pulls/44/files?"):
                return ([{"filename": "src/auth.py"}], None)
            if path.startswith("repos/mv2sa/example/deployments?"):
                return ([], None)
            if path.startswith("repos/mv2sa/example/commits/") and "/check-runs?" in path:
                return ({"total_count": 0, "check_runs": []}, None)
            raise AssertionError(f"Unexpected path: {path}")

        snap_r3 = rl.collect_repo_followup_live("mv2sa/example", [base_earlier, base_later], evaluated_at="2026-04-15T00:00:00Z", api_get=api_r3, now_utc=apr_now)
        rec_earlier = rl.evaluate_pr_regressions(base_earlier, snap_r3, evaluated_at="2026-04-15T00:00:00Z")
        self.assertEqual(len(rec_earlier["links"]["probable"]), 1)
        self.assertEqual(snap_r3["repositories"]["mv2sa/example"]["commits"][0]["files"], ["src/auth.py"])
        self.assertEqual(snap_r3["repositories"]["mv2sa/example"]["pull_requests"][0]["files"], ["src/auth.py"])

        # 7. Round-4 fix: backdated historical --live run (evaluated_at=Jan 10, now_utc=Jan 25) MUST NOT count
        #    a side-branch revert commit authored Jan 5 but merged Jan 20, and MUST mark commits incomplete!
        pre_delivery_sha = "5" * 40

        def api_hist(path: str):
            rl._validate_api_path(path)
            if path.startswith("repos/mv2sa/example/commits?sha=main"):
                return ([
                    {"sha": pre_delivery_sha, "commit": {"committer": {"date": "2026-01-05T10:00:00Z"}, "message": "Revert #42\n\nReverts #42"}},
                ], None)
            if path.startswith("repos/mv2sa/example/pulls?"):
                return ([{
                    "number": 300, "state": "closed", "merged_at": "2026-01-20T10:00:00Z", "created_at": "2026-01-05T09:00:00Z",
                    "updated_at": "2026-01-20T10:00:00Z", "merge_commit_sha": "4" * 40, "base": {"ref": "main"},
                    "title": "Revert #42", "body": "Reverts #42", "labels": [],
                }], None)
            if path.startswith("repos/mv2sa/example/pulls/42/files?"):
                return ([{"filename": "src/auth.py"}], None)
            if path.startswith("repos/mv2sa/example/deployments?"):
                return ([], None)
            if path.startswith("repos/mv2sa/example/commits/") and "/check-runs?" in path:
                return ({"total_count": 0, "check_runs": []}, None)
            raise AssertionError(f"Unexpected path: {path}")

        snap_hist = rl.collect_repo_followup_live(
            "mv2sa/example",
            [base_earlier],
            evaluated_at="2026-01-10T00:00:00Z",
            api_get=api_hist,
            now_utc=rl.parse_ts("2026-01-25T00:00:00Z"),
        )
        rec_hist = rl.evaluate_pr_regressions(base_earlier, snap_hist, evaluated_at="2026-01-10T00:00:00Z")
        self.assertEqual(rec_hist["links"]["confirmed"], [])
        self.assertIn("commits:unavailable", rec_hist["missing_sources"])
        self.assertEqual(rec_hist["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})

        # 8. Round-5 fix: normal live run correlates side-branch constituent revert commit (authored Jan 5,
        #    merged via PR #300 on Jan 20) to PR #300's delivery timestamp (d7=0, d30=1 deduplicated, never 2!),
        #    and fails closed when a constituent commit's owning PR cannot be verified!
        merge_m_sha = "3" * 40
        const_c_sha = "2" * 40

        def api_constituent(path: str):
            rl._validate_api_path(path)
            if path.startswith("repos/mv2sa/example/commits?sha=main"):
                return ([
                    {"sha": merge_m_sha, "parents": [{"sha": MERGE_SHA}, {"sha": const_c_sha}],
                     "commit": {"committer": {"date": "2026-01-20T10:00:00Z"}, "message": "Merge pull request #300"}},
                    {"sha": const_c_sha, "parents": [{"sha": MERGE_SHA}],
                     "commit": {"committer": {"date": "2026-01-05T10:00:00Z"}, "message": "Revert #42\n\nReverts #42"}},
                ], None)
            if path.startswith(f"repos/mv2sa/example/commits/{const_c_sha}/pulls"):
                return ([{"number": 300, "merged_at": "2026-01-20T10:00:00Z", "base": {"ref": "main"}}], None)
            if path.startswith(f"repos/mv2sa/example/commits/{const_c_sha}?"):
                return ({"sha": const_c_sha, "files": [{"filename": "src/auth.py"}]}, None)
            if path.startswith("repos/mv2sa/example/pulls?"):
                return ([{
                    "number": 300, "state": "closed", "merged_at": "2026-01-20T10:00:00Z", "created_at": "2026-01-05T09:00:00Z",
                    "updated_at": "2026-01-20T10:00:00Z", "merge_commit_sha": merge_m_sha, "base": {"ref": "main"},
                    "title": "Revert #42", "body": "Reverts #42", "labels": [],
                }], None)
            if path.startswith("repos/mv2sa/example/pulls/42/files?") or path.startswith("repos/mv2sa/example/pulls/300/files?"):
                return ([{"filename": "src/auth.py"}], None)
            if path.startswith("repos/mv2sa/example/deployments?"):
                return ([], None)
            if path.startswith("repos/mv2sa/example/commits/") and "/check-runs?" in path:
                return ({"total_count": 0, "check_runs": []}, None)
            raise AssertionError(f"Unexpected path: {path}")

        snap_const = rl.collect_repo_followup_live(
            "mv2sa/example",
            [base_earlier],
            evaluated_at="2026-02-05T00:00:00Z",
            api_get=api_constituent,
            now_utc=rl.parse_ts("2026-02-05T00:00:00Z"),
        )
        rec_const = rl.evaluate_pr_regressions(base_earlier, snap_const, evaluated_at="2026-02-05T00:00:00Z")
        self.assertEqual(rec_const["follow_up_escapes"], {"7d": 0, "30d": 1, "90d": None})
        self.assertEqual(len(rec_const["links"]["confirmed"]), 1)
        self.assertEqual(rec_const["links"]["confirmed"][0]["occurred_at"], "2026-01-20T10:00:00Z")

        def api_constituent_unverified(path: str):
            if path.startswith(f"repos/mv2sa/example/commits/{const_c_sha}/pulls"):
                return ([], None)
            return api_constituent(path)

        snap_unv = rl.collect_repo_followup_live(
            "mv2sa/example",
            [base_earlier],
            evaluated_at="2026-02-05T00:00:00Z",
            api_get=api_constituent_unverified,
            now_utc=rl.parse_ts("2026-02-05T00:00:00Z"),
        )
        rec_unv = rl.evaluate_pr_regressions(base_earlier, snap_unv, evaluated_at="2026-02-05T00:00:00Z")
        self.assertIn("commits:unavailable", rec_unv["missing_sources"])
        self.assertEqual(rec_unv["follow_up_escapes"], {"7d": None, "30d": None, "90d": None})


if __name__ == "__main__":
    unittest.main()
