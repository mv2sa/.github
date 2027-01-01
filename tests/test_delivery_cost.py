"""Focused offline regression and security tests for scripts/delivery-cost.py (item 4.3 Scope A)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "delivery-cost.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("delivery_cost", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


dc = _load_module()

H1 = "1" * 40
H2 = "2" * 40
BASE = "b" * 40

PUBLIC_PRICING_RAW = {
    "unit": "USD per 1,000,000 tokens",
    "models": {
        "gpt-6.3-astra": {"input": 8.0, "cache_read": 0.4, "cache_write": 8.0, "output": 40.0},
        "gpt-6.2-sol": {"input": 2.0, "cache_read": 0.1, "cache_write": 2.0, "output": 10.0},
        "gpt-6-luna": {"input": 0.1, "cache_read": 0.01, "cache_write": 0.1, "output": 0.5},
        "openrouter/z-ai-free": {"input": 0.0, "cache_read": 0.0, "cache_write": 0.0, "output": 0.0},
    },
}


def _baseline_fixture(
    *,
    repo: str = "mv2sa/example",
    number: int = 42,
    private: bool = False,
    merged: bool = True,
    authorship_mode: str = "ai_assisted",
    dev_entries: list[dict] | None = None,
    internal_review: dict | None = None,
    review_entries: list[dict] | None = None,
    review_failures: list[dict] | None = None,
    check_refs: list[dict] | None = None,
    missing_data: list[dict] | None = None,
    witness_status: str = "verified",
    telemetry_status: str = "auto_collected",
) -> dict:
    return {
        "schema_version": 1,
        "record_kind": "delivery_baseline",
        "record_id": f"delivery:v1:{repo.lower()}#{number}",
        "record_digest": "abcdef123456",
        "repository": {"repo": repo, "default_branch": "main", "private": private},
        "pr": {
            "number": number,
            "state": "merged" if merged else "open",
            "head_sha": H2,
            "base_ref": "main",
            "base_sha": BASE,
            "merged": merged,
            "merged_at": "2026-01-01T11:00:00Z" if merged else None,
        },
        "authorship": {
            "status": "present",
            "witness_status": witness_status,
            "authorship_mode": authorship_mode,
            "telemetry_status": telemetry_status,
            "development": dev_entries
            if dev_entries is not None
            else [
                {
                    "role": "primary_author",
                    "actor_type": "ai",
                    "succeeded_models": ["openai/gpt-6.3-astra#high"],
                    "attempts_count": 1,
                    "failed_attempts": 0,
                }
            ],
            "internal_review": internal_review
            if internal_review is not None
            else {
                "mode": "none",
                "strategy": "none",
                "pass_count": 0,
                "succeeded_models": [],
            },
            "coarse_tokens_present": True,
        },
        "review_evidence": {
            "entries": review_entries if review_entries is not None else [],
            "failures": review_failures if review_failures is not None else [],
        },
        "verification": {
            "refs": check_refs if check_refs is not None else [],
        },
        "missing_data": missing_data if missing_data is not None else [],
    }


def _write_file(path: Path, data: object, *, mode: int = 0o600, jsonl: bool = False) -> Path:
    if jsonl and isinstance(data, list):
        text = "\n".join(json.dumps(x) for x in data) + "\n"
    else:
        text = json.dumps(data, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)
    return path


class DeliveryCostAccountingTests(unittest.TestCase):
    def test_granular_role_metrics_separates_all_four_planes_without_double_counting(self):
        base = _baseline_fixture(
            dev_entries=[
                {
                    "role": "primary_author",
                    "actor_type": "ai",
                    "succeeded_models": ["openai/gpt-6.3-astra#high"],
                    "attempts_count": 2,
                    "failed_attempts": 1,
                },
                {
                    "role": "architect_escalation",
                    "actor_type": "ai",
                    "succeeded_models": ["github-copilot/gpt-6.2-sol#high"],
                    "attempts_count": 1,
                    "failed_attempts": 0,
                },
            ],
            internal_review={
                "mode": "independent_subagent",
                "strategy": "single_pass_code",
                "pass_count": 1,
                "succeeded_models": ["github-copilot/gpt-6-luna#medium"],
            },
        )
        billing = dc.normalize_billing_config({
            "providers": {
                "openai": {"billing_mode": "api_payg"},
                "github-copilot": {
                    "billing_mode": "subscription",
                    "subscription_included_zero_marginal": True,
                    "plan_label": "Copilot Pro Private $19",
                },
            },
        })
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        ledger_rows = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "payload": {
                    "current": {
                        "head_sha": H2,
                        "development": [
                            {
                                "role": "primary_author",
                                "actor_type": "ai",
                                "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                                "attempts": [
                                    {"provider": "openai", "model": "gpt-6.3-astra", "outcome": "failed"},
                                    {"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"},
                                ],
                            },
                            {
                                "role": "architect_escalation",
                                "actor_type": "ai",
                                "succeeded": [{"provider": "github-copilot", "model": "gpt-6.2-sol"}],
                                "attempts": [{"provider": "github-copilot", "model": "gpt-6.2-sol", "outcome": "succeeded"}],
                            },
                        ],
                        "internal_review": {
                            "mode": "independent_subagent",
                            "passes": [
                                {
                                    "independence": "independent_subagent",
                                    "succeeded": {"provider": "github-copilot", "model": "gpt-6-luna"},
                                    "attempts": [{"provider": "github-copilot", "model": "gpt-6-luna", "outcome": "succeeded"}],
                                }
                            ],
                        },
                    }
                },
                "local_metrics": {
                    "role_metrics": [
                        {
                            "role": "primary_author",
                            "provider": "openai",
                            "model": "gpt-6.3-astra",
                            "outcome": "succeeded",
                            "tokens": {"input": 100000, "cache_read": 0, "cache_write": 0, "output": 10000, "reasoning": 0},
                            "actual_cost_usd": 1.2,
                            "requests": 3,
                        },
                        {
                            "role": "primary_author",
                            "provider": "openai",
                            "model": "gpt-6.3-astra",
                            "outcome": "failed",
                            "tokens": {"input": 10000, "cache_read": 0, "cache_write": 0, "output": 0, "reasoning": 0},
                            "actual_cost_usd": 0.08,
                            "requests": 1,
                        },
                        {
                            "role": "architect_escalation",
                            "provider": "github-copilot",
                            "model": "gpt-6.2-sol",
                            "outcome": "succeeded",
                            "tokens": {"input": 50000, "cache_read": 0, "cache_write": 0, "output": 5000, "reasoning": 0},
                            "actual_cost_usd": 0.0,
                            "requests": 1,
                        },
                        {
                            "role": "code_reviewer",
                            "provider": "github-copilot",
                            "model": "gpt-6-luna",
                            "outcome": "succeeded",
                            "tokens": {"input": 20000, "cache_read": 0, "cache_write": 0, "output": 2000, "reasoning": 0},
                            "actual_cost_usd": 0.0,
                            "requests": 1,
                        },
                    ]
                },
            }
        ]
        rec = dc.build_cost_record(
            base,
            public_pricing=pricing,
            billing_config=billing,
            ledger_rows=ledger_rows,
            computed_at="2026-01-01T12:00:00Z",
        )
        # Author: 100k*8/1M + 10k*40/1M = 0.8 + 0.4 = 1.20 USD
        self.assertEqual(rec["categories"]["author"]["actual_incremental_spend"]["usd"], 1.2)
        self.assertEqual(rec["categories"]["author"]["equivalent_api_estimate"]["usd"], 1.2)
        self.assertEqual(rec["categories"]["author"]["equivalent_api_estimate"]["basis"], "exact_tokens")
        # Retries: 10k*8/1M = 0.08 USD (disjoint from author!)
        self.assertEqual(rec["categories"]["retries"]["actual_incremental_spend"]["usd"], 0.08)
        self.assertEqual(rec["categories"]["retries"]["equivalent_api_estimate"]["usd"], 0.08)
        # Specialist: subscription ($0.0 marginal, 2 requests) + equiv API estimate:
        # sol: 50k*2/1M + 5k*10/1M = 0.15; luna: 20k*0.1/1M + 2k*0.5/1M = 0.003 => 0.153
        spec = rec["categories"]["specialist"]
        self.assertEqual(spec["actual_incremental_spend"]["usd"], 0.0)
        self.assertTrue(spec["actual_incremental_spend"]["verified_zero"])
        self.assertEqual(spec["equivalent_api_estimate"]["usd"], 0.153)
        self.assertEqual(spec["subscription_usage"]["status"], "observed")
        self.assertEqual(spec["subscription_usage"]["requests"], 2)
        self.assertEqual(spec["subscription_usage"]["plan_labels"], ["Copilot Pro Private $19"])
        # Totals sum disjoint categories cleanly: actual = 1.2 + 0.08 + 0.0 = 1.28; est = 1.2 + 0.08 + 0.153 = 1.433
        self.assertEqual(rec["totals"]["actual_incremental_spend"]["usd"], 1.28)
        self.assertEqual(rec["totals"]["equivalent_api_estimate"]["usd"], 1.433)
        self.assertTrue(rec["totals"]["scope_a_categories_complete"])
        self.assertFalse(rec["totals"]["all_categories_complete"])
        self.assertEqual(rec["totals"]["deferred_categories"], [])
        self.assertTrue(rec["incomplete"])  # amortized_benchmark not supplied remains explicitly unknown

    def test_pr_aggregate_ledger_dedupes_same_head_and_avoids_double_counting_specialist(self):
        base = _baseline_fixture(
            dev_entries=[
                {
                    "role": "primary_author",
                    "actor_type": "ai",
                    "succeeded_models": ["openai/gpt-6.2-sol#high"],
                    "attempts_count": 1,
                    "failed_attempts": 0,
                }
            ],
            internal_review={
                "mode": "independent_subagent",
                "strategy": "single_pass_code",
                "pass_count": 1,
                "succeeded_models": ["openai/gpt-6-luna#medium"],
            },
        )
        raw_ledger = [
            # H1 initial write
            {
                "pr_ref": "mv2sa/example#42",
                "payload": {"current": {"head_sha": H1, "development": []}},
                "local_metrics": {
                    "exact_tokens": {"input": 100000, "cache_read": 0, "cache_write": 0, "output": 10000, "reasoning": 0},
                    "exact_cost_usd": 0.3,
                },
            },
            # H2 stale write (should be superseded by refreshed H2 write below, never double-counted)
            {
                "pr_ref": "mv2sa/example#42",
                "payload": {"current": {"head_sha": H2, "development": []}},
                "local_metrics": {
                    "exact_tokens": {"input": 50000, "cache_read": 0, "cache_write": 0, "output": 5000, "reasoning": 0},
                    "exact_cost_usd": 0.15,
                },
            },
            # H2 refreshed write
            {
                "pr_ref": "mv2sa/example#42",
                "payload": {"current": {"head_sha": H2, "development": []}},
                "local_metrics": {
                    "exact_tokens": {"input": 100000, "cache_read": 0, "cache_write": 0, "output": 10000, "reasoning": 0},
                    "exact_cost_usd": 0.3,
                },
            },
        ]
        idx = dc.index_local_ledger(raw_ledger)
        self.assertEqual(len(idx["mv2sa/example#42"]), 2)
        billing = dc.normalize_billing_config({"providers": {"openai": {"billing_mode": "api_payg"}}})
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        rec = dc.build_cost_record(base, public_pricing=pricing, billing_config=billing, ledger_rows=idx["mv2sa/example#42"])
        # Exact total across H1 + refreshed H2 = 0.60 USD (NOT 0.75 from stale H2, NOT 1.20 from specialist double-count)
        self.assertEqual(rec["categories"]["author"]["actual_incremental_spend"]["usd"], 0.6)
        self.assertIsNone(rec["categories"]["specialist"]["actual_incremental_spend"]["usd"])
        self.assertEqual(rec["categories"]["specialist"]["status"], "unknown")
        self.assertTrue(
            any(u["reason"] == "unseparated_from_pr_aggregate" for u in rec["categories"]["specialist"]["unknown_components"])
        )
        self.assertEqual(rec["totals"]["actual_incremental_spend"]["usd"], 0.6)
        self.assertEqual(rec["totals"]["actual_incremental_spend"]["status"], "partial")

    def test_public_coarse_1k_tokens_compute_uncertainty_bounds_and_remain_public_safe(self):
        base = _baseline_fixture(
            dev_entries=[
                {
                    "role": "primary_author",
                    "actor_type": "ai",
                    "succeeded_models": ["openai/gpt-6.3-astra#high"],
                    "attempts_count": 1,
                    "failed_attempts": 0,
                }
            ]
        )
        prov_payload = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [
                    {
                        "role": "primary_author",
                        "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra", "effort": "high"}],
                        "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "effort": "high", "outcome": "succeeded"}],
                    }
                ],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": {
                    "granularity": "1k",
                    "input": 10000,
                    "cache_read": 0,
                    "cache_write": 0,
                    "output": 2000,
                    "reasoning": 1000,
                },
            },
            "revisions": [],
        }
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        rec = dc.build_cost_record(base, public_pricing=pricing, provenance_payload=prov_payload)
        est = rec["categories"]["author"]["equivalent_api_estimate"]
        # Point: 10k*8/1M + 2k*40/1M + 1k*40/1M = 0.08 + 0.08 + 0.04 = 0.20
        self.assertEqual(est["basis"], "coarse_1k_tokens")
        self.assertEqual(est["usd"], 0.2)
        self.assertLess(est["usd_low"], est["usd"])
        self.assertGreater(est["usd_high"], est["usd"])
        # Actual spend stays unknown because no invoice was provided.
        self.assertIsNone(rec["categories"]["author"]["actual_incremental_spend"]["usd"])
        # Public-safe projection preserves purely public coarse estimate!
        pub = dc.to_public_safe(rec)
        self.assertFalse(pub["categories"]["author"]["equivalent_api_estimate"]["redacted_private_billing"])
        self.assertEqual(pub["categories"]["author"]["equivalent_api_estimate"]["usd"], 0.2)

        # Invalid non-1k-multiple coarse tokens fail closed.
        bad_prov = json.loads(json.dumps(prov_payload))
        bad_prov["current"]["coarse_tokens"]["input"] = 1234
        with self.assertRaises(dc.CostError) as ctx:
            dc.build_cost_record(base, public_pricing=pricing, provenance_payload=bad_prov)
        self.assertEqual(ctx.exception.code, "invalid_tokens")

    def test_unconfigured_zero_cost_is_not_verified_zero_and_subscription_overage_wins(self):
        # 1. Unknown billing mode + exact_cost_usd == 0.0 must stay unknown, NOT verified $0!
        base = _baseline_fixture()
        ledger = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "local_metrics": {
                    "exact_tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0},
                    "exact_cost_usd": 0.0,
                },
            }
        ]
        rec_unk = dc.build_cost_record(base, ledger_rows=ledger)
        self.assertIsNone(rec_unk["categories"]["author"]["actual_incremental_spend"]["usd"])
        self.assertFalse(rec_unk["categories"]["author"]["actual_incremental_spend"]["verified_zero"])
        self.assertTrue(
            any(
                u["reason"] == "provider_billing_mode_unknown_zero_unverified"
                for u in rec_unk["categories"]["author"]["unknown_components"]
            )
        )

        # 2. Subscription with subscription_included_zero_marginal=True BUT positive overage (>0) keeps overage!
        billing = dc.normalize_billing_config({
            "providers": {
                "openai": {
                    "billing_mode": "subscription",
                    "subscription_included_zero_marginal": True,
                    "plan_label": "Pro Plan",
                }
            }
        })
        ledger_over = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "local_metrics": {
                    "exact_tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0},
                    "exact_cost_usd": 0.42,
                },
            }
        ]
        rec_over = dc.build_cost_record(base, billing_config=billing, ledger_rows=ledger_over)
        self.assertEqual(rec_over["categories"]["author"]["actual_incremental_spend"]["usd"], 0.42)
        self.assertFalse(rec_over["categories"]["author"]["actual_incremental_spend"]["verified_zero"])

    def test_hosted_reviews_separate_succeeded_failed_skipped_and_vendors(self):
        base = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            review_entries=[
                {
                    "source": "review",
                    "id": 9001,
                    "actor": "copilot-pull-request-reviewer[bot]",
                    "head": H2,
                    "state": "APPROVED",
                    "benchmark": False,
                },
                {
                    "source": "comment",
                    "id": 5001,
                    "actor": "custom",
                    "head": H2,
                    "state": "approved",
                    "benchmark": False,
                    "provenance_status": "present",
                    "succeeded_model": "openrouter/z-ai-free#medium",
                    "failed_attempts": 1,
                },
                {
                    "source": "comment",
                    "id": 5002,
                    "actor": "custom",
                    "head": H2,
                    "state": "approved",
                    "benchmark": True,
                    "provenance_status": "present",
                    "succeeded_model": "azure/gpt-6.2-sol#xhigh",
                    "failed_attempts": 0,
                },
            ],
            review_failures=[
                {
                    "actor": "copilot-pull-request-reviewer[bot]",
                    "head": H1,
                    "id": 9000,
                    "kind": "unable_to_review",
                }
            ],
        )
        review_ev = {
            "repo": "mv2sa/example",
            "number": 42,
            "evidence": [
                {
                    "source": "comment",
                    "id": 5001,
                    "head": H2,
                    "route": {
                        "status": "present",
                        "attempts": [
                            {"provider": "openai", "model": "gpt-6.3-astra", "effort": "medium", "outcome": "skipped"},
                            {"provider": "azure", "model": "gpt-6.2-sol", "effort": "xhigh", "outcome": "failed"},
                            {"provider": "openrouter", "model": "z-ai-free", "effort": "medium", "outcome": "succeeded"},
                        ],
                    },
                }
            ],
        }
        billing = dc.normalize_billing_config({
            "providers": {
                "azure": {"billing_mode": "api_payg"},
            },
            "models": {
                "openrouter/z-ai-free": {"billing_mode": "zero_cost"},
            },
            "vendors": {
                "copilot-pull-request-reviewer[bot]": {
                    "billing_mode": "subscription",
                    "subscription_included_zero_marginal": True,
                    "plan_label": "GitHub Copilot",
                }
            },
            "hosted_usage": {
                "mv2sa/example#42": [
                    {
                        "source": "comment",
                        "id": 5001,
                        "outcome": "failed",
                        "attempt_index": 1,
                        "tokens": {"input": 5000, "cache_read": 0, "cache_write": 0, "output": 500, "reasoning": 0},
                        "actual_cost_usd": 0.015,
                    },
                    {
                        "source": "comment",
                        "id": 5002,
                        "outcome": "succeeded",
                        "tokens": {"input": 10000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
                        "actual_cost_usd": 0.03,
                    },
                ]
            },
        })
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        rec = dc.build_cost_record(base, public_pricing=pricing, billing_config=billing, review_evidence=review_ev)

        hosted = rec["categories"]["hosted_review"]
        retries = rec["categories"]["retries"]
        self.assertEqual(hosted["counts"]["total_reviews"], 3)
        self.assertEqual(hosted["counts"]["standard_reviews"], 2)
        self.assertEqual(hosted["counts"]["benchmark_reviews"], 1)
        # Succeeded actual spend: Copilot ($0) + OpenRouter free ($0) + Azure benchmark ($0.03) = $0.03
        self.assertEqual(hosted["actual_incremental_spend"]["usd"], 0.03)
        # Retries: 1 failed Azure fallback ($0.015) + 1 Copilot stub ($0) = $0.015; skipped attempt NOT counted as retry!
        self.assertEqual(retries["counts"]["hosted_failed_attempts"], 2)
        self.assertEqual(retries["counts"]["hosted_skipped_attempts"], 1)
        self.assertEqual(retries["actual_incremental_spend"]["usd"], 0.015)
        self.assertEqual(retries["equivalent_api_estimate"]["usd"], 0.015)
        # Copilot tokens remain unknown (never invented).
        self.assertTrue(any(u["reason"] == "vendor_tokens_not_exposed" for u in hosted["unknown_components"]))

    def test_ci_separates_reruns_post_merge_clock_skew_and_missing_baseline_sources(self):
        # 1. Public repo with rerun, skipped run, post-merge run, and clock-skew run.
        base = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            private=False,
            check_refs=[
                # Earlier failed attempt on (H2, Validate) -> retries! (70s -> 2 billable min)
                {
                    "source": "check_run",
                    "id": 101,
                    "head_sha": H2,
                    "name": "Validate",
                    "app": "github-actions",
                    "category": "ci",
                    "conclusion": "failure",
                    "started_at": "2026-01-01T10:00:00Z",
                    "completed_at": "2026-01-01T10:01:10Z",
                    "at_merge": True,
                },
                # Final passing attempt on (H2, Validate) -> ci! (65s -> 2 billable min)
                {
                    "source": "check_run",
                    "id": 102,
                    "head_sha": H2,
                    "name": "Validate",
                    "app": "github-actions",
                    "category": "ci",
                    "conclusion": "success",
                    "started_at": "2026-01-01T10:05:00Z",
                    "completed_at": "2026-01-01T10:06:05Z",
                    "at_merge": True,
                },
                # Post-merge run -> excluded completely!
                {
                    "source": "check_run",
                    "id": 103,
                    "head_sha": H2,
                    "name": "Deploy",
                    "app": "github-actions",
                    "category": "ci",
                    "conclusion": "success",
                    "started_at": "2026-01-01T11:05:00Z",
                    "completed_at": "2026-01-01T11:15:00Z",
                    "at_merge": False,
                },
                # Skipped run -> $0
                {
                    "source": "check_run",
                    "id": 104,
                    "head_sha": H2,
                    "name": "Optional",
                    "app": "github-actions",
                    "category": "ci",
                    "conclusion": "skipped",
                    "started_at": "2026-01-01T10:05:00Z",
                    "completed_at": "2026-01-01T10:05:00Z",
                    "at_merge": True,
                },
                # Clock skew run -> unknown (never negative!)
                {
                    "source": "check_run",
                    "id": 105,
                    "head_sha": H2,
                    "name": "Skewed",
                    "app": "github-actions",
                    "category": "ci",
                    "conclusion": "success",
                    "started_at": "2026-01-01T10:10:00Z",
                    "completed_at": "2026-01-01T10:09:00Z",
                    "at_merge": True,
                },
            ],
        )
        billing = dc.normalize_billing_config({
            "ci": {
                "default_runner_os": "linux",
                "default_runner_tier": "standard",
                "public_standard_runners_free": True,
                "rates_per_minute": {"linux": 0.008},
            }
        })
        rec = dc.build_cost_record(base, billing_config=billing)
        ci = rec["categories"]["ci"]
        retries = rec["categories"]["retries"]
        self.assertEqual(ci["counts"]["effective_ci_runs"], 3)
        self.assertEqual(ci["counts"]["post_merge_excluded_runs"], 1)
        self.assertEqual(ci["counts"]["clock_skew_runs"], 1)
        self.assertEqual(retries["counts"]["ci_rerun_attempts"], 1)
        # Retries: 2 billable min * 0.008 = 0.016 equiv API estimate, $0.0 public actual
        self.assertEqual(retries["actual_incremental_spend"]["usd"], 0.0)
        self.assertEqual(retries["equivalent_api_estimate"]["usd"], 0.016)
        # CI: 2 billable min * 0.008 = 0.016 (partial because of skewed run!)
        self.assertEqual(ci["equivalent_api_estimate"]["usd"], 0.016)
        self.assertEqual(ci["equivalent_api_estimate"]["status"], "partial")
        self.assertTrue(any(u["reason"] == "ci_clock_skew_negative_duration" for u in ci["unknown_components"]))

        # 2. Missing baseline check_runs / reviews must NEVER report $0 / not_applicable!
        base_missing = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            check_refs=[],
            review_entries=[],
            missing_data=[
                {"section": "verification", "field": "check_runs", "reason": "api_error"},
                {"section": "review_evidence", "field": "reviews", "reason": "unavailable"},
            ],
        )
        rec_miss = dc.build_cost_record(base_missing)
        self.assertEqual(rec_miss["categories"]["ci"]["status"], "unknown")
        self.assertIsNone(rec_miss["categories"]["ci"]["actual_incremental_spend"]["usd"])
        self.assertEqual(rec_miss["categories"]["hosted_review"]["status"], "unknown")
        self.assertIsNone(rec_miss["categories"]["hosted_review"]["actual_incremental_spend"]["usd"])

    def test_invoice_overrides_resolve_actual_spend_while_preserving_estimate_separation(self):
        base = _baseline_fixture()
        billing = dc.normalize_billing_config({
            "invoice_overrides": {
                "mv2sa/example#42": {"author": 2.75},
            }
        })
        rec = dc.build_cost_record(base, billing_config=billing)
        self.assertEqual(rec["categories"]["author"]["actual_incremental_spend"]["usd"], 2.75)
        self.assertEqual(rec["categories"]["author"]["actual_incremental_spend"]["status"], "known")
        self.assertEqual(rec["categories"]["author"]["equivalent_api_estimate"]["status"], "unknown")
        # Public-safe mode MUST redact invoice overrides!
        pub = dc.to_public_safe(rec)
        self.assertIsNone(pub["categories"]["author"]["actual_incremental_spend"]["usd"])
        self.assertTrue(pub["categories"]["author"]["actual_incremental_spend"]["redacted_private_billing"])
        self.assertTrue(pub["categories"]["author"]["actual_incremental_spend"]["spend_observed"])


class DeliveryCostPrivacyAndCLITests(unittest.TestCase):
    def test_cli_enforces_0600_inputs_0700_private_output_and_public_safe_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            priv_dir = root / "private"
            priv_dir.mkdir(mode=0o700)
            os.chmod(priv_dir, 0o700)

            open_dir = root / "open_dir"
            open_dir.mkdir(mode=0o755)
            os.chmod(open_dir, 0o755)

            base_path = _write_file(root / "baseline.json", _baseline_fixture(), mode=0o644)
            pricing_path = _write_file(root / "pricing.json", PUBLIC_PRICING_RAW, mode=0o644)
            billing_path = _write_file(
                priv_dir / "billing.json",
                {
                    "providers": {
                        "openai": {
                            "billing_mode": "api_payg",
                            "plan_label": "Private Billing Tier X",
                        }
                    }
                },
                mode=0o600,
            )
            ledger_path = _write_file(
                priv_dir / "pr-provenance.jsonl",
                [
                    {
                        "pr_ref": "mv2sa/example#42",
                        "head_sha": H2,
                        "local_metrics": {
                            "exact_tokens": {
                                "input": 50000,
                                "cache_read": 0,
                                "cache_write": 0,
                                "output": 5000,
                                "reasoning": 0,
                            },
                            "exact_cost_usd": 0.6,
                        },
                    }
                ],
                mode=0o600,
                jsonl=True,
            )

            # 1. Non-0600 billing config must fail closed with exit 2 and empty stdout.
            bad_billing = _write_file(root / "world-readable-billing.json", {"providers": {}}, mode=0o644)
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = dc.main(["--records", str(base_path), "--billing-config", str(bad_billing)])
            self.assertEqual(rc, 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("private_file_permissions_unsafe", err_buf.getvalue())

            # 2. Symlink private input must fail closed.
            sym_ledger = priv_dir / "sym-ledger.jsonl"
            sym_ledger.symlink_to(ledger_path)
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = dc.main(["--records", str(base_path), "--local-ledger", str(sym_ledger)])
            self.assertEqual(rc, 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("input_file_unavailable", err_buf.getvalue())

            # 3. --private-output inside 0755 directory must fail closed.
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = dc.main([
                    "--records", str(base_path),
                    "--private-output", str(open_dir / "cost.json"),
                ])
            self.assertEqual(rc, 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("directory_not_private", err_buf.getvalue())

            # 4. Valid run writes 0600 private JSON and emits ONLY public-safe redacted JSON to stdout!
            priv_out = priv_dir / "cost-private.json"
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = dc.main([
                    "--records", str(base_path),
                    "--pricing", str(pricing_path),
                    "--billing-config", str(billing_path),
                    "--local-ledger", str(ledger_path),
                    "--private-output", str(priv_out),
                    "--computed-at", "2026-01-01T12:00:00Z",
                    "--format", "json",
                ])
            self.assertEqual(rc, 0, err_buf.getvalue())
            # Verify 0600 permissions on private output file and full numeric values inside it.
            self.assertEqual(stat.S_IMODE(os.stat(priv_out).st_mode), 0o600)
            priv_doc = json.loads(priv_out.read_text(encoding="utf-8"))
            self.assertEqual(priv_doc["privacy_mode"], "private")
            self.assertEqual(priv_doc["categories"]["author"]["actual_incremental_spend"]["usd"], 0.6)
            self.assertEqual(priv_doc["categories"]["author"]["equivalent_api_estimate"]["usd"], 0.6)

            # Verify stdout is strictly public_safe and contains NO private USD!
            pub_text = out_buf.getvalue()
            pub_doc = json.loads(pub_text)
            self.assertEqual(pub_doc["privacy_mode"], "public_safe")
            self.assertIsNone(pub_doc["categories"]["author"]["actual_incremental_spend"]["usd"])
            self.assertTrue(pub_doc["categories"]["author"]["actual_incremental_spend"]["redacted_private_billing"])
            self.assertIsNone(pub_doc["categories"]["author"]["equivalent_api_estimate"]["usd"])
            self.assertTrue(pub_doc["categories"]["author"]["equivalent_api_estimate"]["redacted_private_billing"])
            self.assertIsNone(pub_doc["totals"]["actual_incremental_spend"]["usd"])
            self.assertNotIn("Private Billing Tier X", pub_text)
            self.assertNotIn("0.6", pub_text)

            # 5. Markdown and JSONL stdout formats work cleanly in public-safe mode.
            out_md = io.StringIO()
            with contextlib.redirect_stdout(out_md):
                rc_md = dc.main([
                    "--records", str(base_path),
                    "--billing-config", str(billing_path),
                    "--local-ledger", str(ledger_path),
                    "--format", "markdown",
                ])
            self.assertEqual(rc_md, 0)
            self.assertIn("`redacted (private)`", out_md.getvalue())
            self.assertIn("`mv2sa/example#42`", out_md.getvalue())

    def test_malformed_numbers_secrets_and_duplicates_fail_closed(self):
        # 1. Boolean in numeric rate field fails closed.
        with self.assertRaises(dc.CostError) as ctx_bool:
            dc.normalize_pricing_table({
                "unit": "USD per 1,000,000 tokens",
                "models": {"m": {"input": True, "cache_read": 0, "cache_write": 0, "output": 1}},
            })
        self.assertEqual(ctx_bool.exception.code, "invalid_numeric_field")

        # 2. NaN / Inf / negative / overflow fail closed.
        for bad_val in (float("nan"), float("inf"), -1.0, 1e15):
            with self.assertRaises(dc.CostError):
                dc._to_nonneg_decimal(bad_val, "test")

        # 3. Secret or local path leak inside record triggers privacy_leak_blocked.
        base = _baseline_fixture()
        rec = dc.build_cost_record(base)
        rec["categories"]["author"]["notes"].append("leaked /home/alice/secret.key")
        with self.assertRaises(dc.CostError) as ctx_leak:
            dc.to_public_safe(rec)
        self.assertEqual(ctx_leak.exception.code, "privacy_leak_blocked")

        # 4. Duplicate PR records in --records fail closed with exit 2.
        with tempfile.TemporaryDirectory() as tmp:
            dup_path = _write_file(
                Path(tmp) / "dup.jsonl",
                [_baseline_fixture(number=7), _baseline_fixture(number=7)],
                mode=0o644,
                jsonl=True,
            )
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = dc.main(["--records", str(dup_path)])
            self.assertEqual(rc, 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("duplicate_baseline_record", err_buf.getvalue())

    def test_review_findings_regression_suite(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)

        # 1. Missing/null token field must NEVER become 0; coarse 0 bucket carries [0, 499] upper bound.
        tok_miss, reason = dc._validate_tokens(
            {"input": 1000, "cache_read": 0, "cache_write": 0, "output": None, "reasoning": 0},
            coarse_1k=False,
            field="t",
        )
        self.assertIsNone(tok_miss)
        self.assertEqual(reason, "token_field_missing_or_null:output")
        pt, lo, hi = dc._price_tokens(
            {"input": 0, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
            pricing["models"]["gpt-6.3-astra"],
            coarse_1k=True,
        )
        self.assertGreater(hi, pt)
        # 1000 output tokens under round_coarse_1k can come from 1 actual token -> lo < 500-token cost!
        self.assertLess(lo, dc.Decimal("0.001"))

        # 2. Per-head reconciliation: granular H2 does NOT suppress aggregate H1 or uncovered H3!
        H3 = "3" * 40
        base_multi = _baseline_fixture()
        base_multi["pr"]["head_sha"] = H2
        base_multi["revisions"] = [{"head_sha": H1}, {"head_sha": H2}, {"head_sha": H3}]
        billing = dc.normalize_billing_config({"providers": {"openai": {"billing_mode": "api_payg"}}})
        ledger_mixed = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H1,
                "payload": {
                    "current": {
                        "head_sha": H1,
                        "development": [
                            {
                                "role": "primary_author",
                                "succeeded": [{"provider": "openai", "model": "gpt-6.2-sol", "effort": "high"}],
                                "attempts": [{"provider": "openai", "model": "gpt-6.2-sol", "outcome": "succeeded"}],
                            }
                        ],
                    }
                },
                "local_metrics": {
                    "exact_tokens": {"input": 50000, "cache_read": 0, "cache_write": 0, "output": 5000, "reasoning": 0},
                    "exact_cost_usd": 0.15,
                },
            },
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "local_metrics": {
                    "role_metrics": [
                        {
                            "role": "primary_author",
                            "provider": "openai",
                            "model": "gpt-6.3-astra",
                            "outcome": "skipped",
                            "tokens": {"input": 999999, "cache_read": 0, "cache_write": 0, "output": 0, "reasoning": 0},
                            "actual_cost_usd": 99.0,
                            "requests": 1,
                        },
                        {
                            "role": "primary_author",
                            "provider": "openai",
                            "model": "gpt-6.3-astra",
                            "outcome": "succeeded",
                            "tokens": {"input": 10000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
                            "actual_cost_usd": 0.12,
                            "requests": 1,
                        },
                        {
                            "role": "primary_author",
                            "provider": "openai",
                            "model": "gpt-6.3-astra",
                            "outcome": "failed",
                            "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 0, "reasoning": 0},
                            "actual_cost_usd": 0.01,
                            "invocations_covered": 2,
                            "requests": 2,
                        },
                    ]
                },
            },
        ]
        rec_m = dc.build_cost_record(base_multi, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_mixed)
        # H1 (0.15) + H2 (0.12) = 0.27; skipped row ($99) excluded; H3 uncovered -> partial!
        self.assertEqual(rec_m["categories"]["author"]["actual_incremental_spend"]["usd"], 0.27)
        self.assertEqual(rec_m["categories"]["author"]["actual_incremental_spend"]["status"], "partial")
        self.assertEqual(rec_m["categories"]["retries"]["counts"]["local_failed_attempts"], 2)
        self.assertEqual(rec_m["categories"]["retries"]["counts"]["local_skipped_attempts"], 1)

        # 3. Mixed-model aggregate (author free + specialist paid) must NOT be priced as free or author-only;
        #    prior-revision specialist roles must propagate!
        base_mm = _baseline_fixture(
            dev_entries=[
                {
                    "role": "primary_author",
                    "actor_type": "ai",
                    "succeeded_models": ["openrouter/z-ai-free#medium"],
                    "attempts_count": 1,
                    "failed_attempts": 0,
                }
            ],
            internal_review={"mode": "none", "strategy": "none", "pass_count": 0, "succeeded_models": []},
        )
        prov_mm = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [
                    {
                        "role": "primary_author",
                        "succeeded": [{"provider": "openrouter", "model": "z-ai-free", "effort": "medium"}],
                        "attempts": [
                            {"provider": "openai", "model": "gpt-6.3-astra", "outcome": "failed"},
                            {"provider": "openrouter", "model": "z-ai-free", "outcome": "succeeded"},
                        ],
                    }
                ],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": {"granularity": "1k", "input": 10000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
            },
            "revisions": [
                {
                    "head_sha": H1,
                    "dev_succeeded": [{"role": "primary_author", "provider": "openrouter", "model": "z-ai-free"}],
                    "internal_review_mode": "independent_subagent",
                    "internal_review_succeeded": [
                        {"independence": "independent_subagent", "provider": "openai", "model": "gpt-6.2-sol"}
                    ],
                    "coarse_tokens": {"granularity": "1k", "input": 5000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
                }
            ],
        }
        billing_mm = dc.normalize_billing_config({
            "models": {"openrouter/z-ai-free": {"billing_mode": "zero_cost"}},
            "providers": {"openai": {"billing_mode": "api_payg"}},
        })
        rec_mm = dc.build_cost_record(base_mm, public_pricing=pricing, billing_config=billing_mm, provenance_payload=prov_mm)
        self.assertIsNone(rec_mm["categories"]["author"]["actual_incremental_spend"]["usd"])
        self.assertIsNone(rec_mm["categories"]["author"]["equivalent_api_estimate"]["usd"])
        # Historical specialist from H1 propagated even though H2 baseline has internal_review.mode == "none"!
        self.assertIn("internal_review", rec_mm["categories"]["specialist"]["counts"]["roles"])
        self.assertEqual(rec_mm["categories"]["specialist"]["status"], "unknown")

        # 4. Provenance head mismatch must NOT price mismatched payload; duplicate heads fail closed.
        prov_mismatch = json.loads(json.dumps(prov_mm))
        prov_mismatch["current"]["head_sha"] = H3
        rec_mis = dc.build_cost_record(base_mm, public_pricing=pricing, billing_config=billing_mm, provenance_payload=prov_mismatch)
        self.assertTrue(any(u["reason"] == "provenance_head_mismatch" for u in rec_mis["categories"]["author"]["unknown_components"]))
        self.assertIsNone(rec_mis["categories"]["author"]["equivalent_api_estimate"]["usd"])

        prov_dup = json.loads(json.dumps(prov_mm))
        prov_dup["revisions"][0]["head_sha"] = H2
        with self.assertRaises(dc.CostError) as ctx_dup:
            dc.build_cost_record(base_mm, provenance_payload=prov_dup)
        self.assertEqual(ctx_dup.exception.code, "duplicate_provenance_revision_head")

        # 5. Hosted: positive charge on zero_cost kept; disputed conflict provenance ignores declared_model;
        #    post-merge review excluded; pre-merge dismissed_refs accounted; failed hosted_usage reconciled without full routes.
        base_host = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            review_entries=[
                {
                    "source": "comment",
                    "id": 7001,
                    "actor": "custom",
                    "head": H2,
                    "submitted": "2026-01-01T10:30:00Z",
                    "state": "approved",
                    "provenance_status": "conflict",
                    "succeeded_model": None,
                    "declared_model": "openrouter/z-ai-free#medium",
                    "failed_attempts": 1,
                },
                {
                    "source": "comment",
                    "id": 7002,
                    "actor": "custom",
                    "head": H2,
                    "submitted": "2026-01-01T12:00:00Z",  # post-merge (> 11:00) -> excluded!
                    "state": "approved",
                    "provenance_status": "present",
                    "succeeded_model": "openai/gpt-6.3-astra#high",
                    "failed_attempts": 0,
                },
            ],
            review_failures=[
                {"actor": "copilot-pull-request-reviewer[bot]", "head": H2, "id": 8001, "submitted": "2026-01-01T10:20:00Z", "kind": "unable_to_review"}
            ],
        )
        base_host["review_evidence"]["dismissed_refs"] = [
            {"id": 8002, "actor": "copilot-pull-request-reviewer[bot]", "head": H1, "submitted": "2026-01-01T10:10:00Z"}
        ]
        billing_host = dc.normalize_billing_config({
            "models": {"openrouter/z-ai-free": {"billing_mode": "zero_cost"}},
            "hosted_usage": {
                "mv2sa/example#42": [
                    {"source": "comment", "id": 7001, "outcome": "skipped", "actual_cost_usd": 50.0},
                    {"source": "comment", "id": 7001, "outcome": "failed", "attempt_index": 0, "actual_cost_usd": 0.05},
                    {"source": "review", "id": 8001, "outcome": "failed", "actual_cost_usd": 0.02},
                ]
            },
        })
        rec_h = dc.build_cost_record(base_host, public_pricing=pricing, billing_config=billing_host)
        self.assertEqual(rec_h["categories"]["hosted_review"]["counts"]["post_cutoff_excluded_reviews"], 1)
        self.assertEqual(rec_h["categories"]["hosted_review"]["counts"]["dismissed_reviews"], 1)
        # Disputed conflict review must NOT inherit zero_cost from declared_model!
        self.assertIsNone(rec_h["categories"]["hosted_review"]["actual_incremental_spend"]["usd"])
        self.assertTrue(
            any(u["reason"] == "hosted_provenance_conflict" for u in rec_h["categories"]["hosted_review"]["unknown_components"])
        )
        # Retries consumed BOTH failed hosted_usage rows (0.05 + 0.02 = 0.07) even without full review_evidence routes!
        self.assertEqual(rec_h["categories"]["retries"]["actual_incremental_spend"]["usd"], 0.07)

        # 6. External CI app must NOT inherit GitHub Actions public_free; api_payg wall-clock stays estimate-only.
        base_ci = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            private=False,
            check_refs=[
                {
                    "source": "check_run",
                    "id": 901,
                    "head_sha": H2,
                    "name": "SonarCloud Code Analysis",
                    "app": "sonarqubecloud",
                    "category": "ci",
                    "conclusion": "success",
                    "started_at": "2026-01-01T10:00:00Z",
                    "completed_at": "2026-01-01T10:02:00Z",
                    "at_merge": True,
                }
            ],
        )
        billing_ci = dc.normalize_billing_config({
            "ci": {
                "default_runner_os": "linux",
                "default_runner_tier": "standard",
                "public_standard_runners_free": True,
                "private_repo_plan_mode": "api_payg",
                "rates_per_minute": {"linux": 0.008},
            }
        })
        rec_ext = dc.build_cost_record(base_ci, billing_config=billing_ci)
        self.assertIsNone(rec_ext["categories"]["ci"]["actual_incremental_spend"]["usd"])
        self.assertTrue(any(u["reason"] == "external_ci_app_billing_unknown" for u in rec_ext["categories"]["ci"]["unknown_components"]))

        base_priv_ci = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            private=True,
            check_refs=[
                {
                    "source": "check_run",
                    "id": 902,
                    "head_sha": H2,
                    "name": "Validate",
                    "app": "github-actions",
                    "category": "ci",
                    "conclusion": "success",
                    "started_at": "2026-01-01T10:00:00Z",
                    "completed_at": "2026-01-01T10:02:00Z",
                    "at_merge": True,
                }
            ],
        )
        rec_priv_ci = dc.build_cost_record(base_priv_ci, billing_config=billing_ci)
        # Estimate is 2 * 0.008 = 0.016, while actual spend remains unknown without billed actual_usd!
        self.assertEqual(rec_priv_ci["categories"]["ci"]["equivalent_api_estimate"]["usd"], 0.016)
        self.assertIsNone(rec_priv_ci["categories"]["ci"]["actual_incremental_spend"]["usd"])

        # 7. Real baseline missing_data fields (prior_check_runs, client:*, comment:*) propagate cleanly.
        base_real_gaps = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            missing_data=[
                {"section": "verification", "field": "prior_check_runs", "reason": "truncated"},
                {"section": "review_evidence", "field": "client:custom", "reason": "telemetry_unavailable"},
                {"section": "review_evidence", "field": "comment:999", "reason": "malformed_review_meta"},
            ],
        )
        rec_gaps = dc.build_cost_record(base_real_gaps)
        self.assertEqual(rec_gaps["categories"]["ci"]["status"], "unknown")
        self.assertEqual(rec_gaps["categories"]["hosted_review"]["status"], "unknown")
        self.assertTrue(any(u["component"] == "ci_source:prior_check_runs" for u in rec_gaps["categories"]["ci"]["unknown_components"]))
        self.assertTrue(any(u["component"] == "review_source:client:custom" for u in rec_gaps["categories"]["hosted_review"]["unknown_components"]))

        # 8. Overlapping invoice override on unseparated PR aggregate fails closed rather than double-counting.
        base_ov = _baseline_fixture(
            internal_review={"mode": "independent_subagent", "strategy": "single_pass_code", "pass_count": 1, "succeeded_models": ["openai/gpt-6-luna"]}
        )
        ledger_ov = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "local_metrics": {
                    "exact_tokens": {"input": 10000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
                    "exact_cost_usd": 1.0,
                },
            }
        ]
        billing_ov_bad = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "invoice_overrides": {"mv2sa/example#42": {"specialist": 0.25}},
        })
        with self.assertRaises(dc.CostError) as ctx_ov:
            dc.build_cost_record(base_ov, billing_config=billing_ov_bad, ledger_rows=ledger_ov)
        self.assertEqual(ctx_ov.exception.code, "overlapping_invoice_override")

        # Disjoint overrides for BOTH author and specialist succeed cleanly.
        billing_ov_ok = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "invoice_overrides": {"mv2sa/example#42": {"author": 0.75, "specialist": 0.25}},
        })
        rec_ov_ok = dc.build_cost_record(base_ov, billing_config=billing_ov_ok, ledger_rows=ledger_ov)
        self.assertEqual(rec_ov_ok["totals"]["actual_incremental_spend"]["usd"], 1.0)

        # 9. Real delivery-baseline.py producer integration: missing prior_check_runs & private ci_billing redaction.
        db_spec = importlib.util.spec_from_file_location("delivery_baseline_int", ROOT / "scripts" / "delivery-baseline.py")
        assert db_spec is not None and db_spec.loader is not None
        db_mod = importlib.util.module_from_spec(db_spec)
        sys.modules[db_spec.name] = db_mod
        db_spec.loader.exec_module(db_mod)
        real_base = db_mod.build_delivery_record(
            "mv2sa/example",
            42,
            pr={
                "number": 42,
                "state": "closed",
                "draft": False,
                "created_at": "2026-01-01T10:00:00Z",
                "updated_at": "2026-01-01T11:00:00Z",
                "merged_at": "2026-01-01T11:00:00Z",
                "closed_at": "2026-01-01T11:00:00Z",
                "merge_commit_sha": "c" * 40,
                "head": {"sha": H2},
                "base": {"ref": "main", "sha": BASE},
                "user": {"login": "mv2sa", "type": "User"},
                "body": "Simple PR.",
                "labels": [],
            },
            repo_meta={"full_name": "mv2sa/example", "default_branch": "main", "private": True, "visibility": "private"},
            reviews=[],
            comments=[],
            statuses=[],
            commits=[{"sha": H1, "commit": {"committer": {"date": "2026-01-01T10:05:00Z"}}}, {"sha": H2, "commit": {"committer": {"date": "2026-01-01T10:30:00Z"}}}],
            check_runs=[
                {
                    "id": 3001,
                    "head_sha": H2,
                    "name": "Validate",
                    "status": "completed",
                    "conclusion": "success",
                    "started_at": "2026-01-01T10:31:00Z",
                    "completed_at": "2026-01-01T10:33:00Z",
                    "app": {"slug": "github-actions"},
                }
            ],
            checked_revisions={H2},  # H1 omitted -> delivery-baseline emits verification.prior_check_runs gap!
        )
        self.assertTrue(any(m["field"] == "prior_check_runs" for m in real_base["missing_data"]))
        rec_real = dc.build_cost_record(
            real_base,
            billing_config=billing_ci,
            ci_billing_map={3001: {"check_run_id": 3001, "runner_os": "linux", "billable_minutes": 4, "billing_mode": "subscription", "actual_usd": 0.0}},
        )
        self.assertEqual(rec_real["categories"]["ci"]["counts"]["total_billable_minutes"], 4)
        self.assertEqual(rec_real["categories"]["ci"]["status"], "partial")
        self.assertTrue(any(u["component"] == "ci_source:prior_check_runs" for u in rec_real["categories"]["ci"]["unknown_components"]))
        # Private ci_billing billable minutes MUST be redacted in public_safe output!
        pub_real = dc.to_public_safe(rec_real)
        self.assertIsNone(pub_real["categories"]["ci"]["counts"]["total_billable_minutes"])
        self.assertTrue(pub_real["categories"]["ci"]["counts"]["billable_minutes_redacted"])
        self.assertIsNone(pub_real["categories"]["ci"]["subscription_usage"]["runner_minutes"])
        self.assertTrue(pub_real["categories"]["ci"]["subscription_usage"]["minutes_redacted"])

    def test_pass2_edge_cases_mismatch_granular_omission_fallback_and_closed_ci(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "models": {"openrouter/z-ai-free": {"billing_mode": "zero_cost"}},
            "ci": {"default_runner_os": "linux", "default_runner_tier": "standard", "public_standard_runners_free": True, "rates_per_minute": {"linux": 0.008}},
        })
        H3 = "3" * 40

        # 1. Head-mismatched provenance with a priceable single-model prior revision must reject the ENTIRE payload!
        base = _baseline_fixture()
        prov_bad = {
            "schema_version": 1,
            "current": {"head_sha": H3, "development": [], "internal_review": {"mode": "none", "passes": []}, "coarse_tokens": None},
            "revisions": [
                {
                    "head_sha": H1,
                    "dev_succeeded": [{"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra"}],
                    "internal_review_mode": "none",
                    "internal_review_succeeded": [],
                    "coarse_tokens": {"granularity": "1k", "input": 10000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
                }
            ],
        }
        rec_mis = dc.build_cost_record(base, public_pricing=pricing, billing_config=billing, provenance_payload=prov_bad)
        self.assertIsNone(rec_mis["categories"]["author"]["equivalent_api_estimate"]["usd"])
        self.assertTrue(any(u["reason"] == "provenance_head_mismatch" for u in rec_mis["categories"]["author"]["unknown_components"]))

        # 2. Granular ledger containing ONLY skipped/specialist rows must mark omitted author role unknown, NEVER $0/complete!
        base_g = _baseline_fixture(
            dev_entries=[
                {"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openai/gpt-6.3-astra"], "attempts_count": 1, "failed_attempts": 0},
                {"role": "architect_escalation", "actor_type": "ai", "succeeded_models": ["openai/gpt-6.2-sol"], "attempts_count": 1, "failed_attempts": 0},
                {"role": "recon_explorer", "actor_type": "ai", "succeeded_models": ["openai/gpt-6-luna"], "attempts_count": 1, "failed_attempts": 0},
            ]
        )
        ledger_g = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {
                "role_metrics": [
                    {"role": "architect_escalation", "provider": "openai", "model": "gpt-6.2-sol", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.003}
                ]
            },
        }]
        rec_g = dc.build_cost_record(base_g, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_g)
        self.assertEqual(rec_g["categories"]["author"]["status"], "unknown")
        self.assertTrue(any(u["reason"] == "granular_ledger_omits_author_role" for u in rec_g["categories"]["author"]["unknown_components"]))
        # recon_explorer omitted even though architect_escalation was covered!
        self.assertTrue(any("recon_explorer" in u["component"] for u in rec_g["categories"]["specialist"]["unknown_components"]))
        self.assertFalse(rec_g["totals"]["scope_a_categories_complete"])

        # 3. Author-only ledger payload MUST still merge baseline paid specialist & fall back to same-head coarse_tokens when exact_tokens is null!
        base_fb = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openrouter/z-ai-free"], "attempts_count": 1, "failed_attempts": 0}],
            internal_review={"mode": "independent_subagent", "strategy": "single_pass_code", "pass_count": 1, "succeeded_models": ["openai/gpt-6.3-astra"]},
        )
        ledger_author_only = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "payload": {"current": {"head_sha": H2, "development": [{"role": "primary_author", "succeeded": [{"provider": "openrouter", "model": "z-ai-free"}]}]}},
            "local_metrics": {"exact_tokens": None, "exact_cost_usd": 0.0},
        }]
        rec_ao = dc.build_cost_record(base_fb, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_author_only)
        # Because baseline recorded paid specialist openai/gpt-6.3-astra, mixed aggregate must NOT certify verified $0!
        self.assertIsNone(rec_ao["categories"]["author"]["actual_incremental_spend"]["usd"])

        # Single-model ledger with exact_cost_usd only + same-head public coarse_tokens -> BOTH actual & coarse estimate!
        base_solo = _baseline_fixture()
        ledger_cost_only = [{"pr_ref": "mv2sa/example#42", "head_sha": H2, "local_metrics": {"exact_tokens": None, "exact_cost_usd": 0.25}}]
        prov_solo = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}], "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]}],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": {"granularity": "1k", "input": 10000, "cache_read": 0, "cache_write": 0, "output": 2000, "reasoning": 0},
            },
            "revisions": [],
        }
        rec_fb = dc.build_cost_record(base_solo, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_cost_only, provenance_payload=prov_solo)
        self.assertEqual(rec_fb["categories"]["author"]["actual_incremental_spend"]["usd"], 0.25)
        self.assertEqual(rec_fb["categories"]["author"]["equivalent_api_estimate"]["usd"], 0.16)
        self.assertEqual(rec_fb["categories"]["author"]["equivalent_api_estimate"]["basis"], "coarse_1k_tokens")

        # 4. Conflicting baseline provenance blocks route.attempts zero_cost; unmatched failed hosted_usage preserved!
        base_conf = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            review_entries=[{
                "source": "comment", "id": 6001, "actor": "custom", "head": H2, "submitted": "2026-01-01T10:30:00Z",
                "state": "approved", "provenance_status": "conflict", "succeeded_model": None, "failed_attempts": 1,
            }],
        )
        rev_ev_present = {"repo": "mv2sa/example", "number": 42, "evidence": [{"source": "comment", "id": 6001, "route": {"status": "present", "attempts": [{"provider": "openrouter", "model": "z-ai-free", "outcome": "failed"}]}}]}
        rec_cf = dc.build_cost_record(base_conf, billing_config=billing, review_evidence=rev_ev_present)
        self.assertIsNone(rec_cf["categories"]["retries"]["actual_incremental_spend"]["usd"])

        # 5. Closed-unmerged PR excludes post-close CI runs AND preserves explicit actual_usd on skipped/clock-skew runs!
        base_closed = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            merged=False,
            check_refs=[
                {"source": "check_run", "id": 401, "head_sha": H2, "name": "Validate", "app": "github-actions", "category": "ci",
                 "conclusion": "skipped", "started_at": "2026-01-01T10:00:00Z", "completed_at": "2026-01-01T10:00:00Z", "at_merge": True},
                {"source": "check_run", "id": 402, "head_sha": H2, "name": "Skew", "app": "github-actions", "category": "ci",
                 "conclusion": "success", "started_at": "2026-01-01T10:10:00Z", "completed_at": "2026-01-01T10:09:00Z", "at_merge": True},
                {"source": "check_run", "id": 403, "head_sha": H2, "name": "Validate", "app": "github-actions", "category": "ci",
                 "conclusion": "success", "started_at": "2026-01-01T12:00:00Z", "completed_at": "2026-01-01T12:05:00Z", "at_merge": False},
            ],
        )
        base_closed["pr"]["state"] = "closed"
        base_closed["pr"]["closed_at"] = "2026-01-01T11:00:00Z"
        rec_cl = dc.build_cost_record(
            base_closed,
            billing_config=billing,
            ci_billing_map={
                401: {"check_run_id": 401, "actual_usd": 0.05},
                402: {"check_run_id": 402, "actual_usd": 0.07},
            },
        )
        self.assertEqual(rec_cl["categories"]["ci"]["counts"]["post_merge_excluded_runs"], 1)
        self.assertEqual(rec_cl["categories"]["retries"]["counts"]["ci_rerun_attempts"], 0)
        self.assertEqual(rec_cl["categories"]["ci"]["actual_incremental_spend"]["usd"], 0.12)

    def test_copilot_round1_all_eight_findings(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {
                "openai": {"billing_mode": "api_payg"},
                "github-copilot": {"billing_mode": "subscription", "subscription_included_zero_marginal": True},
            },
        })

        # 1. Unconfigured provider with positive charge + known subscription call -> subscription status "partial" & explicit gap!
        base_sub = _baseline_fixture(
            dev_entries=[
                {"role": "primary_author", "actor_type": "ai", "succeeded_models": ["github-copilot/gpt-6.2-sol", "anthropic/claude-opus-5.5"], "attempts_count": 2, "failed_attempts": 0}
            ]
        )
        ledger_sub = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {
                "role_metrics": [
                    {"role": "primary_author", "provider": "github-copilot", "model": "gpt-6.2-sol", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.0},
                    {"role": "primary_author", "provider": "anthropic", "model": "gpt-6.3-astra", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.5},
                ]
            },
        }]
        rec_sub = dc.build_cost_record(base_sub, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_sub)
        self.assertEqual(rec_sub["categories"]["author"]["subscription_usage"]["status"], "partial")
        self.assertEqual(rec_sub["totals"]["subscription_usage"]["status"], "partial")
        self.assertFalse(rec_sub["totals"]["scope_a_categories_complete"])
        self.assertTrue(any(u["reason"] == "provider_subscription_usage_unknown" for u in rec_sub["categories"]["author"]["unknown_components"]))

        # 2. Local-ledger 0.0 on api_payg stays unknown (Toolkit COALESCE(..., 0.0) trap) unless authoritative_zero=True!
        base_z = _baseline_fixture()
        ledger_z = [{"pr_ref": "mv2sa/example#42", "head_sha": H2, "local_metrics": {"exact_tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "exact_cost_usd": 0.0}}]
        rec_z = dc.build_cost_record(base_z, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_z)
        self.assertIsNone(rec_z["categories"]["author"]["actual_incremental_spend"]["usd"])
        self.assertTrue(any(u["reason"] == "local_ledger_zero_unverified" for u in rec_z["categories"]["author"]["unknown_components"]))
        ledger_z[0]["local_metrics"]["authoritative_zero"] = True
        rec_z_ok = dc.build_cost_record(base_z, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_z)
        self.assertEqual(rec_z_ok["categories"]["author"]["actual_incremental_spend"]["usd"], 0.0)
        self.assertTrue(rec_z_ok["categories"]["author"]["actual_incremental_spend"]["verified_zero"])

        # 3 & 8. Per-head coverage + immutable current-head baseline sets:
        # (a) Missing specialist/retry on H1 MUST stay unknown even when H2 has granular specialist/retry rows!
        base_h12 = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openai/gpt-6.3-astra"], "attempts_count": 1, "failed_attempts": 0}],
        )
        base_h12["revisions"] = [{"head_sha": H1}, {"head_sha": H2}]
        ledger_h12 = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H1,
                "payload": {
                    "current": {
                        "head_sha": H1,
                        "development": [
                            {"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}], "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "failed"}]},
                            {"role": "architect_escalation", "succeeded": [{"provider": "openai", "model": "gpt-6.2-sol"}], "attempts": [{"provider": "openai", "model": "gpt-6.2-sol", "outcome": "succeeded"}]},
                        ],
                    }
                },
                "local_metrics": {"exact_tokens": None, "exact_cost_usd": None},
            },
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "local_metrics": {
                    "role_metrics": [
                        {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                         "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012},
                        {"role": "code_reviewer", "provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded",
                         "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.001},
                        {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "failed",
                         "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 0, "reasoning": 0}, "actual_cost_usd": 0.008},
                    ]
                },
            },
        ]
        rec_h12 = dc.build_cost_record(base_h12, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_h12)
        self.assertEqual(rec_h12["categories"]["specialist"]["actual_incremental_spend"]["status"], "partial")
        self.assertEqual(rec_h12["categories"]["retries"]["actual_incremental_spend"]["status"], "partial")
        # Immutable current-head check (#8): H1's architect_escalation must NOT be required on H2!
        self.assertFalse(any("architect_escalation" in u["component"] and H2[:7] in u["component"] for u in rec_h12["categories"]["specialist"]["unknown_components"]))

        # 4. Granular coverage validates author models, specialist models, AND specialist review pass count!
        base_mod = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openai/gpt-6.3-astra", "openai/gpt-6.2-sol"], "attempts_count": 2, "failed_attempts": 0}],
            internal_review={"mode": "independent_subagent", "strategy": "dual_code_and_security", "pass_count": 2, "succeeded_models": ["openai/gpt-6-luna"]},
        )
        ledger_mod = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {
                "role_metrics": [
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012},
                    {"role": "code_reviewer", "provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.001},
                ]
            },
        }]
        rec_mod = dc.build_cost_record(base_mod, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_mod)
        self.assertTrue(any(u["reason"] == "granular_ledger_omits_author_model" for u in rec_mod["categories"]["author"]["unknown_components"]))
        self.assertTrue(any(u["reason"] == "granular_ledger_omits_review_pass" for u in rec_mod["categories"]["specialist"]["unknown_components"]))
        self.assertFalse(rec_mod["totals"]["scope_a_categories_complete"])

        # 5. Unmatched private hosted_usage rows (within cutoff vs post-cutoff) are reconciled, never dropped!
        base_uh = _baseline_fixture(authorship_mode="manual_only", dev_entries=[])
        billing_uh = dc.normalize_billing_config({
            "hosted_usage": {
                "mv2sa/example#42": [
                    {"source": "comment", "id": 9991, "outcome": "succeeded", "submitted": "2026-01-01T10:30:00Z", "actual_cost_usd": 0.11},
                    {"source": "comment", "id": 9992, "outcome": "failed", "attempt_index": 0, "submitted": "2026-01-01T10:31:00Z", "actual_cost_usd": 0.04},
                    {"source": "comment", "id": 9993, "outcome": "succeeded", "submitted": "2026-01-01T12:30:00Z", "actual_cost_usd": 9.99},  # post-merge -> excluded
                ]
            }
        })
        rec_uh = dc.build_cost_record(base_uh, billing_config=billing_uh)
        self.assertEqual(rec_uh["categories"]["hosted_review"]["actual_incremental_spend"]["usd"], 0.11)
        self.assertEqual(rec_uh["categories"]["retries"]["actual_incremental_spend"]["usd"], 0.04)
        self.assertTrue(any(u["reason"] == "unmatched_hosted_usage_row" for u in rec_uh["categories"]["hosted_review"]["unknown_components"]))

        # 6. Status-only CI references (`source: commit_status`, `category: ci`) stay unknown rather than $0/not_applicable!
        base_st = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            check_refs=[
                {"source": "commit_status", "id": 501, "head_sha": H2, "context": "ci/circleci: test", "category": "ci", "state": "success", "at_merge": True}
            ],
        )
        rec_st = dc.build_cost_record(base_st)
        self.assertEqual(rec_st["categories"]["ci"]["counts"]["status_only_ci_refs"], 1)
        self.assertEqual(rec_st["categories"]["ci"]["status"], "unknown")
        self.assertIsNone(rec_st["categories"]["ci"]["actual_incremental_spend"]["usd"])

        # 7. Authorship missing_data (e.g., malformed current.development[].attempts) propagates to retries/author!
        base_ag = _baseline_fixture(
            missing_data=[{"section": "authorship", "field": "current.development[].attempts", "reason": "malformed_provenance_field"}]
        )
        rec_ag = dc.build_cost_record(base_ag)
        self.assertEqual(rec_ag["categories"]["retries"]["status"], "unknown")
        self.assertTrue(any("attempts" in u["component"] for u in rec_ag["categories"]["retries"]["unknown_components"]))

    def test_copilot_round2_all_nine_findings(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "models": {"openrouter/z-ai-free": {"billing_mode": "zero_cost"}},
            "ci": {"default_runner_os": "linux", "default_runner_tier": "standard", "public_standard_runners_free": True, "rates_per_minute": {"linux": 0.008}},
        })

        # 1. Compact v1 prior revision omits failed-attempt history -> must NOT certify verified $0 or 0 retries!
        base_cp = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openrouter/z-ai-free"], "attempts_count": 1, "failed_attempts": 0}]
        )
        prov_cp = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{"role": "primary_author", "succeeded": [{"provider": "openrouter", "model": "z-ai-free"}],
                                 "attempts": [{"provider": "openrouter", "model": "z-ai-free", "outcome": "succeeded"}]}],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": {"granularity": "1k", "input": 1000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
            },
            "revisions": [
                {
                    "head_sha": H1,
                    "dev_succeeded": [{"role": "primary_author", "provider": "openrouter", "model": "z-ai-free"}],
                    "internal_review_mode": "none",
                    "internal_review_succeeded": [],
                    "coarse_tokens": {"granularity": "1k", "input": 2000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
                }
            ],
        }
        rec_cp = dc.build_cost_record(base_cp, public_pricing=pricing, billing_config=billing, provenance_payload=prov_cp)
        self.assertEqual(rec_cp["categories"]["author"]["actual_incremental_spend"]["status"], "partial")  # H1 not verified $0!
        self.assertTrue(any(u["reason"] == "prior_revision_attempt_history_unavailable" for u in rec_cp["categories"]["retries"]["unknown_components"]))

        # 2. Baseline head_matches_pr == False excludes stale current-head baseline summary!
        base_hm = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openrouter/z-ai-free"], "attempts_count": 1, "failed_attempts": 0}]
        )
        base_hm["authorship"]["head_matches_pr"] = False
        ledger_hm = [{"pr_ref": "mv2sa/example#42", "head_sha": H2, "local_metrics": {"exact_tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "exact_cost_usd": 0.0}}]
        rec_hm = dc.build_cost_record(base_hm, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_hm)
        self.assertIsNone(rec_hm["categories"]["author"]["actual_incremental_spend"]["usd"])
        self.assertTrue(any(u["reason"] == "baseline_provenance_head_mismatch" for u in rec_hm["categories"]["author"]["unknown_components"]))

        # 3. Mixed internal_review (1 self-review + 1 independent AI pass): filtered passes expect 1 specialist pass, NOT 2!
        base_mix = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openai/gpt-6.3-astra"], "attempts_count": 1, "failed_attempts": 0}],
            internal_review={"mode": "mixed", "strategy": "custom", "pass_count": 2, "succeeded_models": ["openai/gpt-6-luna"]},
        )
        ledger_mix = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "payload": {
                "current": {
                    "head_sha": H2,
                    "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}], "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]}],
                    "internal_review": {
                        "mode": "mixed",
                        "passes": [
                            {"independence": "self_same_session", "succeeded": None, "attempts": []},
                            {"independence": "independent_subagent", "succeeded": {"provider": "openai", "model": "gpt-6-luna"}, "attempts": [{"provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded"}]},
                        ],
                    },
                }
            },
            "local_metrics": {
                "role_metrics": [
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012},
                    {"role": "code_reviewer", "provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.001},
                ]
            },
        }]
        rec_mix = dc.build_cost_record(base_mix, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_mix)
        self.assertFalse(any(u["reason"] == "granular_ledger_omits_review_pass" for u in rec_mix["categories"]["specialist"]["unknown_components"]))
        self.assertTrue(rec_mix["totals"]["scope_a_categories_complete"])

        # 4 & 5. Supplemental review route with mismatched head is rejected; failed billing row with pre-merge timestamp
        #        on a post-merge review is still reconciled into retries!
        base_hr = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            review_entries=[
                {"source": "comment", "id": 7701, "actor": "custom", "head": H1, "submitted": "2026-01-01T10:30:00Z",
                 "state": "approved", "provenance_status": "present", "succeeded_model": "openai/gpt-6.3-astra", "failed_attempts": 1},
                {"source": "comment", "id": 7702, "actor": "custom", "head": H2, "submitted": "2026-01-01T12:00:00Z",  # post-merge!
                 "state": "approved", "provenance_status": "present", "succeeded_model": "openai/gpt-6.3-astra", "failed_attempts": 1},
            ],
        )
        rev_ev_mis = {"repo": "mv2sa/example", "number": 42, "evidence": [
            {"source": "comment", "id": 7701, "head": H2, "route": {"status": "present", "attempts": [{"provider": "openrouter", "model": "z-ai-free", "outcome": "failed"}]}}
        ]}
        billing_hr = dc.normalize_billing_config({
            "models": {"openrouter/z-ai-free": {"billing_mode": "zero_cost"}},
            "hosted_usage": {
                "mv2sa/example#42": [
                    {"source": "comment", "id": 7702, "outcome": "failed", "attempt_index": 0, "occurred_at": "2026-01-01T10:55:00Z", "actual_cost_usd": 0.09}
                ]
            },
        })
        rec_hr = dc.build_cost_record(base_hr, billing_config=billing_hr, review_evidence=rev_ev_mis)
        self.assertTrue(any(u["reason"] == "hosted_route_revision_mismatch" for u in rec_hr["categories"]["retries"]["unknown_components"]))
        # Pre-merge retry ($0.09) for post-merge review #7702 is preserved!
        self.assertEqual(rec_hr["categories"]["retries"]["actual_incremental_spend"]["usd"], 0.09)

        # 6, 7 & 8. Skipped check run excluded from ci_rerun_attempts; check_run_id 501 NOT applied to commit_status 501;
        #           unmatched ci_billing_map entry ($5.00) reconciled into ci instead of dropped!
        base_ci2 = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            check_refs=[
                {"source": "check_run", "id": 601, "head_sha": H2, "name": "Validate", "app": "github-actions", "category": "ci",
                 "conclusion": "skipped", "started_at": "2026-01-01T10:00:00Z", "completed_at": "2026-01-01T10:00:00Z", "at_merge": True},
                {"source": "check_run", "id": 602, "head_sha": H2, "name": "Validate", "app": "github-actions", "category": "ci",
                 "conclusion": "success", "started_at": "2026-01-01T10:01:00Z", "completed_at": "2026-01-01T10:02:00Z", "at_merge": True},
                {"source": "commit_status", "id": 501, "head_sha": H2, "context": "ci/external", "category": "ci", "state": "success", "at_merge": True},
            ],
        )
        rec_ci2 = dc.build_cost_record(
            base_ci2,
            billing_config=billing,
            ci_billing_map={
                501: {"check_run_id": 501, "started_at": "2026-01-01T10:03:00Z", "actual_usd": 5.0},
            },
        )
        self.assertEqual(rec_ci2["categories"]["retries"]["counts"]["ci_rerun_attempts"], 0)
        self.assertEqual(rec_ci2["categories"]["ci"]["counts"]["unmatched_ci_billing_rows"], 1)
        # Unmatched check_run 501 ($5.00) is preserved once (not falsely matched to commit_status 501 AND not dropped!)
        self.assertEqual(rec_ci2["categories"]["ci"]["actual_incremental_spend"]["usd"], 5.0)
        self.assertTrue(any(u["reason"] == "status_only_ci_billing_unknown" for u in rec_ci2["categories"]["ci"]["unknown_components"]))

    def test_copilot_round3_all_seven_findings(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "ci": {"default_runner_os": "linux", "default_runner_tier": "standard", "public_standard_runners_free": True, "rates_per_minute": {"linux": 0.008}},
        })

        # 1. Zero-AI provenance on a manual_only PR keeps author not_applicable and Scope A complete!
        base_man = _baseline_fixture(authorship_mode="manual_only", dev_entries=[])
        prov_man = {
            "schema_version": 1,
            "current": {"head_sha": H2, "development": [], "internal_review": {"mode": "none", "passes": []}, "coarse_tokens": None},
            "revisions": [],
        }
        rec_man = dc.build_cost_record(base_man, public_pricing=pricing, billing_config=billing, provenance_payload=prov_man)
        self.assertEqual(rec_man["categories"]["author"]["status"], "not_applicable")
        self.assertTrue(rec_man["totals"]["scope_a_categories_complete"])

        # 2. Compact prior revision + success-only granular rows still preserves unknown retries!
        base_pr_gr = _baseline_fixture()
        base_pr_gr["revisions"] = [{"head_sha": H1}, {"head_sha": H2}]
        prov_pr_gr = {
            "schema_version": 1,
            "current": {"head_sha": H2, "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                                                         "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]}],
                        "internal_review": {"mode": "none", "passes": []}, "coarse_tokens": None},
            "revisions": [{"head_sha": H1, "dev_succeeded": [{"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra"}],
                           "internal_review_mode": "none", "internal_review_succeeded": [], "coarse_tokens": None}],
        }
        ledger_pr_gr = [
            {"pr_ref": "mv2sa/example#42", "head_sha": H1, "local_metrics": {"role_metrics": [
                {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                 "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012}
            ]}},
            {"pr_ref": "mv2sa/example#42", "head_sha": H2, "local_metrics": {"role_metrics": [
                {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                 "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012}
            ]}},
        ]
        rec_pr_gr = dc.build_cost_record(base_pr_gr, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_pr_gr, provenance_payload=prov_pr_gr)
        self.assertTrue(any(u["reason"] == "prior_revision_attempt_history_unavailable" for u in rec_pr_gr["categories"]["retries"]["unknown_components"]))
        self.assertFalse(rec_pr_gr["totals"]["scope_a_categories_complete"])

        # 3. Specialist-only aggregate (manual author + 1 independent AI review) routes directly to specialist!
        base_so = _baseline_fixture(
            authorship_mode="ai_assisted",
            dev_entries=[{"role": "human_manual", "actor_type": "human", "succeeded_models": [], "attempts_count": 0, "failed_attempts": 0}],
            internal_review={"mode": "independent_subagent", "strategy": "single_pass_code", "pass_count": 1, "succeeded_models": ["openai/gpt-6-luna"]},
        )
        ledger_so = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "payload": {
                "current": {
                    "head_sha": H2,
                    "development": [{"role": "human_manual", "actor_type": "human", "succeeded": [], "attempts": []}],
                    "internal_review": {
                        "mode": "independent_subagent",
                        "passes": [{
                            "independence": "independent_subagent",
                            "succeeded": {"provider": "openai", "model": "gpt-6-luna"},
                            "attempts": [{"provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded"}],
                        }],
                    },
                }
            },
            "local_metrics": {
                "exact_tokens": {"input": 10000, "cache_read": 0, "cache_write": 0, "output": 2000, "reasoning": 0},
                "exact_cost_usd": 0.002,
            },
        }]
        rec_so = dc.build_cost_record(base_so, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_so)
        self.assertEqual(rec_so["categories"]["author"]["status"], "not_applicable")
        self.assertEqual(rec_so["categories"]["specialist"]["actual_incremental_spend"]["usd"], 0.002)
        self.assertEqual(rec_so["categories"]["specialist"]["equivalent_api_estimate"]["usd"], 0.002)

        # 4. Matched private hosted_usage row with post-cutoff timestamp is excluded BEFORE consuming!
        base_mc = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            review_entries=[{"source": "comment", "id": 8801, "actor": "custom", "head": H2, "submitted": "2026-01-01T10:30:00Z",
                             "state": "approved", "provenance_status": "present", "succeeded_model": "openai/gpt-6.3-astra", "failed_attempts": 0}],
        )
        billing_mc = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "hosted_usage": {"mv2sa/example#42": [{"source": "comment", "id": 8801, "outcome": "succeeded", "occurred_at": "2026-01-01T12:30:00Z", "actual_cost_usd": 9.99}]},
        })
        rec_mc = dc.build_cost_record(base_mc, billing_config=billing_mc)
        self.assertIsNone(rec_mc["categories"]["hosted_review"]["actual_incremental_spend"]["usd"])
        self.assertEqual(rec_mc["categories"]["hosted_review"]["counts"]["post_cutoff_excluded_reviews"], 1)

        # 5 & 6. Positive CI invoice with unknown mode marks subscription unknown; external status named `Validate` does NOT collapse with GitHub Actions `Validate`!
        base_c3 = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            check_refs=[
                {"source": "check_run", "id": 701, "head_sha": H2, "name": "Validate", "app": "github-actions", "category": "ci",
                 "conclusion": "success", "started_at": "2026-01-01T10:00:00Z", "completed_at": "2026-01-01T10:01:00Z", "at_merge": True},
                {"source": "commit_status", "id": 702, "head_sha": H2, "context": "Validate", "category": "ci", "state": "success", "at_merge": True},
                {"source": "check_run", "id": 703, "head_sha": H2, "name": "ExtCI", "app": "circleci", "category": "ci",
                 "conclusion": "success", "started_at": "2026-01-01T10:00:00Z", "completed_at": "2026-01-01T10:01:00Z", "at_merge": True},
            ],
        )
        rec_c3 = dc.build_cost_record(
            base_c3,
            billing_config=billing,
            ci_billing_map={703: {"check_run_id": 703, "actual_usd": 0.45}},
        )
        self.assertEqual(rec_c3["categories"]["ci"]["counts"]["status_only_ci_refs"], 1)
        self.assertEqual(rec_c3["categories"]["ci"]["subscription_usage"]["status"], "unknown")

        # 7. Missing review/CI baseline evidence marks subscription_usage unknown/partial!
        base_mg = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            review_entries=[{"source": "review", "id": 9101, "actor": "copilot-pull-request-reviewer[bot]", "head": H2, "submitted": "2026-01-01T10:15:00Z", "state": "APPROVED"}],
            missing_data=[{"section": "review_evidence", "field": "comments", "reason": "unavailable"}],
        )
        billing_mg = dc.normalize_billing_config({"vendors": {"copilot-pull-request-reviewer[bot]": {"billing_mode": "subscription", "subscription_included_zero_marginal": True}}})
        rec_mg = dc.build_cost_record(base_mg, billing_config=billing_mg)
        self.assertEqual(rec_mg["categories"]["hosted_review"]["subscription_usage"]["status"], "partial")

    def test_copilot_round4_all_six_findings(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "ci": {"default_runner_os": "linux", "default_runner_tier": "standard", "public_standard_runners_free": True, "rates_per_minute": {"linux": 0.008}},
        })

        # 1 & 3. Local ledger payload with current={head_sha} lacking validated attempt lists MUST NOT clear
        #        prior-revision attempt_history_unavailable, AND observing 1 failed row on a compact prior
        #        revision MUST STILL preserve prior_revision_attempt_history_unavailable!
        base_r4 = _baseline_fixture()
        base_r4["revisions"] = [{"head_sha": H1}, {"head_sha": H2}]
        prov_r4 = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                                 "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]}],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": None,
            },
            "revisions": [{
                "head_sha": H1,
                "dev_succeeded": [{"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra"}],
                "internal_review_mode": "none",
                "internal_review_succeeded": [],
                "coarse_tokens": None,
            }],
        }
        ledger_r4 = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H1,
                "payload": {"current": {"head_sha": H1}},  # omits development/attempts lists!
                "local_metrics": {"role_metrics": [
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012},
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "failed",
                     "tokens": {"input": 500, "cache_read": 0, "cache_write": 0, "output": 50, "reasoning": 0}, "actual_cost_usd": 0.006},
                ]},
            },
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "local_metrics": {"role_metrics": [
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012},
                ]},
            },
        ]
        rec_r4 = dc.build_cost_record(base_r4, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_r4, provenance_payload=prov_r4)
        self.assertTrue(any(u["reason"] == "prior_revision_attempt_history_unavailable" for u in rec_r4["categories"]["retries"]["unknown_components"]))
        self.assertFalse(rec_r4["totals"]["scope_a_categories_complete"])

        # 2. Two same-head author invocations sharing (primary_author, openai/gpt-6.3-astra) with only 1 granular row
        #    MUST mark uncovered invocation unknown (NOT complete Scope A); explicit invocations_covered=2 clears it!
        prov_dup_inv = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [
                    {"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                     "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]},
                    {"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                     "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]},
                ],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": None,
            },
            "revisions": [],
        }
        ledger_one_inv = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [
                {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded", "requests": 5,
                 "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012}
            ]},
        }]
        rec_one_inv = dc.build_cost_record(_baseline_fixture(), public_pricing=pricing, billing_config=billing, ledger_rows=ledger_one_inv, provenance_payload=prov_dup_inv)
        self.assertTrue(any(u["reason"] == "granular_ledger_omits_author_invocation" for u in rec_one_inv["categories"]["author"]["unknown_components"]))
        self.assertFalse(rec_one_inv["totals"]["scope_a_categories_complete"])

        ledger_two_inv = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [
                {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded", "invocations_covered": 2,
                 "tokens": {"input": 2000, "cache_read": 0, "cache_write": 0, "output": 200, "reasoning": 0}, "actual_cost_usd": 0.024}
            ]},
        }]
        rec_two_inv = dc.build_cost_record(_baseline_fixture(), public_pricing=pricing, billing_config=billing, ledger_rows=ledger_two_inv, provenance_payload=prov_dup_inv)
        self.assertTrue(rec_two_inv["totals"]["scope_a_categories_complete"])

        # 4, 5 & 6. External CI app does NOT receive GitHub Actions Linux rate without explicit rate_per_minute;
        #           charged skipped/clock-skew checks reconcile subscription billing & minutes;
        #           wall-clock seconds accumulate independently of supplied private billable_minutes!
        base_ci4 = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            check_refs=[
                {"source": "check_run", "id": 801, "head_sha": H2, "name": "ExtBuild", "app": "circleci", "category": "ci",
                 "conclusion": "success", "started_at": "2026-01-01T10:00:00Z", "completed_at": "2026-01-01T10:02:00Z", "at_merge": True},
                {"source": "check_run", "id": 802, "head_sha": H2, "name": "SkippedSub", "app": "github-actions", "category": "ci",
                 "conclusion": "skipped", "started_at": "2026-01-01T10:03:00Z", "completed_at": "2026-01-01T10:03:00Z", "at_merge": True},
                {"source": "check_run", "id": 803, "head_sha": H2, "name": "SkewSub", "app": "github-actions", "category": "ci",
                 "conclusion": "success", "started_at": "2026-01-01T10:10:00Z", "completed_at": "2026-01-01T10:09:00Z", "at_merge": True},
            ],
        )
        rec_ci4 = dc.build_cost_record(
            base_ci4,
            billing_config=billing,
            ci_billing_map={
                801: {"check_run_id": 801, "runner_os": "linux", "billable_minutes": 4, "billing_mode": "api_payg", "actual_usd": 0.10},
                802: {"check_run_id": 802, "billing_mode": "subscription", "billable_minutes": 4, "actual_usd": 0.05},
                803: {"check_run_id": 803, "billing_mode": "subscription", "actual_usd": 0.07},
            },
        )
        # Finding 4: CircleCI 801 has NO explicit rate_per_minute -> Actions Linux rate NOT applied!
        self.assertTrue(any(u["reason"] == "external_ci_app_rate_unknown" for u in rec_ci4["categories"]["ci"]["unknown_components"]))
        # Finding 6: 801 ran 120s wall clock despite private billable_minutes=4 -> total_wall_seconds == 120!
        self.assertEqual(rec_ci4["categories"]["ci"]["counts"]["total_wall_seconds"], 120.0)
        # Finding 5: 802 contributes 4 subscription minutes & 802+801 total 8 billable minutes; 803 marks subscription partial!
        self.assertEqual(rec_ci4["categories"]["ci"]["counts"]["total_billable_minutes"], 8)
        self.assertEqual(rec_ci4["categories"]["ci"]["subscription_usage"]["runner_minutes"], 4.0)
        self.assertEqual(rec_ci4["categories"]["ci"]["subscription_usage"]["status"], "partial")

    def test_copilot_round5_all_six_findings(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "models": {"openrouter/z-ai-free": {"billing_mode": "zero_cost"}},
        })

        # 1. Single-model granular row supplying covers_models fails closed (cannot cover paid model with free row)!
        base_cm = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openrouter/z-ai-free", "openai/gpt-6.3-astra"], "attempts_count": 2, "failed_attempts": 0}]
        )
        ledger_cm = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [{
                "role": "primary_author", "provider": "openrouter", "model": "z-ai-free", "outcome": "succeeded",
                "covers_models": ["openai/gpt-6.3-astra"],
                "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.0,
            }]},
        }]
        with self.assertRaises(dc.CostError) as ctx_cm:
            dc.build_cost_record(base_cm, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_cm)
        self.assertEqual(ctx_cm.exception.code, "unsupported_cross_model_coverage")

        # 2. Supplemental review route missing `head` SHA fails closed with hosted_route_revision_mismatch!
        base_nh = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            review_entries=[{
                "source": "comment", "id": 9201, "actor": "custom", "head": H2, "submitted": "2026-01-01T10:30:00Z",
                "state": "approved", "provenance_status": "present", "succeeded_model": "openrouter/z-ai-free", "failed_attempts": 1,
            }],
        )
        rev_ev_no_head = {"repo": "mv2sa/example", "number": 42, "evidence": [
            {"source": "comment", "id": 9201, "route": {"status": "present", "attempts": [{"provider": "openrouter", "model": "z-ai-free", "outcome": "failed"}]}}
        ]}
        rec_nh = dc.build_cost_record(base_nh, public_pricing=pricing, billing_config=billing, review_evidence=rev_ev_no_head)
        self.assertTrue(any(u["reason"] == "hosted_route_revision_mismatch" for u in rec_nh["categories"]["retries"]["unknown_components"]))
        self.assertIsNone(rec_nh["categories"]["retries"]["actual_incremental_spend"]["usd"])

        # 3. Baseline dev summary collapsing 2 non-failed attempts into 1 succeeded_model flags collapsed coverage gap without full provenance!
        base_col = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openai/gpt-6.3-astra"], "attempts_count": 2, "failed_attempts": 0}]
        )
        ledger_col = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [{
                "role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012,
            }]},
        }]
        rec_col = dc.build_cost_record(base_col, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_col)
        self.assertTrue(any(u["reason"] == "baseline_summary_collapsed_same_model_attempts" for u in rec_col["categories"]["author"]["unknown_components"]))
        self.assertFalse(rec_col["totals"]["scope_a_categories_complete"])

        # 4. Baseline internal_review summary without full pass attempts keeps retry history explicitly unknown!
        base_ir_sum = _baseline_fixture(
            internal_review={"mode": "independent_subagent", "strategy": "single_pass_code", "pass_count": 1, "succeeded_models": ["openai/gpt-6-luna"]}
        )
        ledger_ir_sum = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [
                {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                 "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012},
                {"role": "code_reviewer", "provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded",
                 "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.001},
            ]},
        }]
        rec_ir_sum = dc.build_cost_record(base_ir_sum, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_ir_sum)
        self.assertTrue(any(u["reason"] == "internal_review_attempt_history_unavailable" for u in rec_ir_sum["categories"]["retries"]["unknown_components"]))
        self.assertFalse(rec_ir_sum["totals"]["scope_a_categories_complete"])

        # 5. Failed internal-review attempt documented in same-head provenance but omitted from granular rows counts in retry counters (without double-counting)!
        prov_ir_fail = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                                 "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]}],
                "internal_review": {
                    "mode": "independent_subagent",
                    "passes": [{
                        "independence": "independent_subagent",
                        "succeeded": {"provider": "openai", "model": "gpt-6-luna"},
                        "attempts": [
                            {"provider": "openai", "model": "gpt-6-luna", "outcome": "failed"},
                            {"provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded"},
                        ],
                    }],
                },
                "coarse_tokens": None,
            },
            "revisions": [],
        }
        rec_ir_fail = dc.build_cost_record(base_ir_sum, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_ir_sum, provenance_payload=prov_ir_fail)
        self.assertEqual(rec_ir_fail["categories"]["retries"]["counts"]["local_failed_attempts"], 1)
        self.assertEqual(rec_ir_fail["categories"]["retries"]["counts"]["total_retry_events"], 1)
        self.assertTrue(any(u["reason"] == "granular_ledger_omits_failed_attempts" for u in rec_ir_fail["categories"]["retries"]["unknown_components"]))

        # 6. Unknown-model invocation alongside known model marks author partial/unknown when granular rows cover only the known model!
        prov_unk_inv = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [
                    {"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                     "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]},
                    {"role": "primary_author", "succeeded": [{"provider": "unknown", "model": "unknown"}],
                     "attempts": [{"provider": "unknown", "model": "unknown", "outcome": "succeeded"}]},
                ],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": None,
            },
            "revisions": [],
        }
        rec_unk_inv = dc.build_cost_record(_baseline_fixture(), public_pricing=pricing, billing_config=billing, ledger_rows=ledger_col, provenance_payload=prov_unk_inv)
        self.assertTrue(any(u["reason"] == "granular_ledger_omits_unknown_model_invocation" for u in rec_unk_inv["categories"]["author"]["unknown_components"]))
        self.assertEqual(rec_unk_inv["categories"]["author"]["status"], "partial")
        self.assertFalse(rec_unk_inv["totals"]["scope_a_categories_complete"])

    def test_copilot_round6_all_six_findings(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "models": {"openrouter/z-ai-free": {"billing_mode": "zero_cost"}},
            "ci": {"default_runner_os": "linux", "default_runner_tier": "standard", "public_standard_runners_free": True, "rates_per_minute": {"linux": 0.008}},
        })

        # 1. Empty ledger payload (development=[], internal_review={mode:"none", passes:[]}) MUST NOT clear
        #    prior_revision_attempt_history_unavailable when compact prior revision documents AI invocations!
        base_emp = _baseline_fixture()
        base_emp["revisions"] = [{"head_sha": H1}, {"head_sha": H2}]
        prov_emp = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                                 "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]}],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": None,
            },
            "revisions": [{
                "head_sha": H1,
                "dev_succeeded": [{"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra"}],
                "internal_review_mode": "none",
                "internal_review_succeeded": [],
                "coarse_tokens": None,
            }],
        }
        ledger_emp = [
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H1,
                "payload": {"current": {"head_sha": H1, "development": [], "internal_review": {"mode": "none", "passes": []}}},
                "local_metrics": {"role_metrics": [
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012}
                ]},
            },
            {
                "pr_ref": "mv2sa/example#42",
                "head_sha": H2,
                "local_metrics": {"role_metrics": [
                    {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                     "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012}
                ]},
            },
        ]
        rec_emp = dc.build_cost_record(base_emp, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_emp, provenance_payload=prov_emp)
        self.assertTrue(any(u["reason"] == "prior_revision_attempt_history_unavailable" for u in rec_emp["categories"]["retries"]["unknown_components"]))
        self.assertFalse(rec_emp["totals"]["scope_a_categories_complete"])

        # 2. Failed-attempt reconciliation checks (role, provider, model) + invocation count (NOT requests)!
        #    1 free failed row with requests=2 MUST NOT cover an omitted paid failure!
        prov_ff = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{
                    "role": "primary_author",
                    "succeeded": [{"provider": "openrouter", "model": "z-ai-free"}],
                    "attempts": [
                        {"provider": "openrouter", "model": "z-ai-free", "outcome": "failed"},
                        {"provider": "openai", "model": "gpt-6.3-astra", "outcome": "failed"},
                        {"provider": "openrouter", "model": "z-ai-free", "outcome": "succeeded"},
                    ],
                }],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": None,
            },
            "revisions": [],
        }
        base_ff = _baseline_fixture(
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openrouter/z-ai-free"], "attempts_count": 3, "failed_attempts": 2}]
        )
        ledger_ff = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [
                {"role": "primary_author", "provider": "openrouter", "model": "z-ai-free", "outcome": "succeeded",
                 "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.0},
                {"role": "primary_author", "provider": "openrouter", "model": "z-ai-free", "outcome": "failed", "requests": 2,
                 "tokens": {"input": 500, "cache_read": 0, "cache_write": 0, "output": 50, "reasoning": 0}, "actual_cost_usd": 0.0},
            ]},
        }]
        rec_ff = dc.build_cost_record(base_ff, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_ff, provenance_payload=prov_ff)
        self.assertTrue(any(u["reason"] == "granular_ledger_omits_failed_attempt_invocation" for u in rec_ff["categories"]["retries"]["unknown_components"]))
        self.assertFalse(rec_ff["totals"]["scope_a_categories_complete"])

        # 3. No-ledger/no-provenance branch propagates internal_review_attempt_history_unavailable into retries!
        base_nl = _baseline_fixture(
            internal_review={"mode": "independent_subagent", "strategy": "single_pass_code", "pass_count": 1, "succeeded_models": ["openai/gpt-6-luna"]}
        )
        rec_nl = dc.build_cost_record(base_nl, public_pricing=pricing, billing_config=billing)
        self.assertEqual(rec_nl["categories"]["retries"]["status"], "unknown")
        self.assertTrue(any(u["reason"] == "internal_review_attempt_history_unavailable" for u in rec_nl["categories"]["retries"]["unknown_components"]))

        # 4. Governance Actions check_run IS counted in runner accounting while governance commit_status stays excluded!
        base_gov = _baseline_fixture(
            authorship_mode="manual_only",
            dev_entries=[],
            check_refs=[
                {"source": "check_run", "id": 9501, "head_sha": H2, "name": "provenance / PR provenance", "app": "github-actions",
                 "category": "governance", "conclusion": "success", "started_at": "2026-01-01T10:00:00Z", "completed_at": "2026-01-01T10:01:00Z", "at_merge": True},
                {"source": "commit_status", "id": 9502, "head_sha": H2, "context": "mv2sa/pr-provenance",
                 "category": "governance", "state": "success", "at_merge": True},
            ],
        )
        rec_gov = dc.build_cost_record(base_gov, billing_config=billing)
        self.assertEqual(rec_gov["categories"]["ci"]["counts"]["effective_ci_runs"], 1)
        self.assertEqual(rec_gov["categories"]["ci"]["counts"]["status_only_ci_refs"], 0)
        self.assertEqual(rec_gov["categories"]["ci"]["equivalent_api_estimate"]["usd"], 0.008)

        # 5. Uncertainty bounds round outward (FLOOR on usd_low, CEILING on usd_high)!
        #    1k output on gpt-6-luna ($0.50/M): lo = 1*0.5/1M = 0.0000005 -> FLOOR 0.0; hi = 1499*0.5/1M = 0.0007495 -> CEIL 0.00075!
        prov_bnd = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6-luna"}],
                                 "attempts": [{"provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded"}]}],
                "internal_review": {"mode": "none", "passes": []},
                "coarse_tokens": {"granularity": "1k", "input": 0, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0},
            },
            "revisions": [],
        }
        base_bnd = _baseline_fixture(dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["openai/gpt-6-luna"], "attempts_count": 1, "failed_attempts": 0}])
        rec_bnd = dc.build_cost_record(base_bnd, public_pricing=pricing, billing_config=billing, provenance_payload=prov_bnd)
        # Midpoint is 1000*0.5/1M = 0.0005; exact lo = 500*0.5/1M = 0.00025 (or test tiny rate with sub-microdollar lo)!
        tiny_pricing = dc.normalize_pricing_table({"unit": "USD per 1,000,000 tokens", "models": {"tiny-m": {"input": 0.001, "cache_read": 0.0, "cache_write": 0.0, "output": 0.001}}})
        prov_bnd["current"]["development"][0]["succeeded"] = [{"provider": "openai", "model": "tiny-m"}]
        prov_bnd["current"]["development"][0]["attempts"][0]["model"] = "tiny-m"
        base_bnd["authorship"]["development"][0]["succeeded_models"] = ["openai/tiny-m"]
        rec_tiny = dc.build_cost_record(base_bnd, public_pricing=tiny_pricing, billing_config=billing, provenance_payload=prov_bnd)
        # exact lo = 500 * 0.001 / 1M = 0.0000005 -> FLOOR rounds down to 0.0 (never 0.000001!);
        # exact hi = (499 + 1499 + 499) * 0.001 / 1M = 0.000002497 -> CEILING rounds up to 0.000003 (never down to 0.000002!)
        self.assertEqual(rec_tiny["categories"]["author"]["equivalent_api_estimate"]["usd_low"], 0.0)
        self.assertEqual(rec_tiny["categories"]["author"]["equivalent_api_estimate"]["usd_high"], 0.000003)

        # 6. Granular row with role="internal_review" and no explicit category routes to specialist!
        prov_ir_role = {
            "schema_version": 1,
            "current": {
                "head_sha": H2,
                "development": [{"role": "primary_author", "succeeded": [{"provider": "openai", "model": "gpt-6.3-astra"}],
                                 "attempts": [{"provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded"}]}],
                "internal_review": {
                    "mode": "independent_subagent",
                    "passes": [{"independence": "independent_subagent", "succeeded": {"provider": "openai", "model": "gpt-6-luna"},
                                "attempts": [{"provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded"}]}],
                },
                "coarse_tokens": None,
            },
            "revisions": [],
        }
        ledger_ir_role = [{
            "pr_ref": "mv2sa/example#42",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [
                {"role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                 "tokens": {"input": 1000, "cache_read": 0, "cache_write": 0, "output": 100, "reasoning": 0}, "actual_cost_usd": 0.012},
                {"role": "internal_review", "provider": "openai", "model": "gpt-6-luna", "outcome": "succeeded",
                 "tokens": {"input": 10000, "cache_read": 0, "cache_write": 0, "output": 2000, "reasoning": 0}, "actual_cost_usd": 0.002},
            ]},
        }]
        rec_ir_role = dc.build_cost_record(base_nl, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_ir_role, provenance_payload=prov_ir_role)
        self.assertEqual(rec_ir_role["categories"]["specialist"]["actual_incremental_spend"]["usd"], 0.002)
        self.assertEqual(rec_ir_role["categories"]["author"]["actual_incremental_spend"]["usd"], 0.012)
        self.assertTrue(rec_ir_role["totals"]["scope_a_categories_complete"])

    def test_amortized_benchmark_upkeep_and_privacy_isolation(self):
        upkeep_raw = {
            "schema_version": 1,
            "read_only": True,
            "scope": {"revision": "a" * 40, "revision_ref": "HEAD"},
            "totals": {
                "reports": 3,
                "families": 2,
                "inference": {
                    "reports_with_known_total": 1,
                    "reports_with_partial_total": 1,
                    "reports_with_unknown_total": 1,
                    "known_estimated_usd": 4.0,
                    "partial_recorded_usd": 1.0,
                },
                "development_upkeep": {
                    "active_agent_effort_recorded": False,
                    "git_history_status": "complete",
                },
            },
        }
        upkeep = dc.normalize_benchmark_upkeep(upkeep_raw)
        assert upkeep is not None

        # 1. Supplying upkeep WITHOUT --amortization-prs fails closed to unknown (never guesses N=1!)
        base = _baseline_fixture(authorship_mode="manual_only", dev_entries=[])
        rec_no_den = dc.build_cost_record(base, benchmark_upkeep=upkeep)
        ab_nd = rec_no_den["categories"]["amortized_benchmark"]
        self.assertEqual(ab_nd["status"], "unknown")
        self.assertTrue(any(u["reason"] == "amortization_denominator_not_supplied" for u in ab_nd["unknown_components"]))

        # 2. Public upkeep + explicit amortization_prs=50: (4.0 + 1.0) / 50 = $0.10 estimate (partial due to partial/unknown reports & unrecorded effort!),
        #    actual_incremental_spend stays unknown (estimates are NOT invoices!), public_safe keeps public estimate visible!
        rec_pub_up = dc.build_cost_record(base, benchmark_upkeep=upkeep, amortization_prs=50)
        ab = rec_pub_up["categories"]["amortized_benchmark"]
        self.assertEqual(ab["equivalent_api_estimate"]["usd"], 0.1)
        self.assertEqual(ab["equivalent_api_estimate"]["status"], "partial")
        self.assertIsNone(ab["actual_incremental_spend"]["usd"])
        reasons = {u["reason"] for u in ab["unknown_components"]}
        self.assertTrue({
            "benchmark_upkeep_invoice_not_provided",
            "benchmark_upkeep_partial_reports",
            "benchmark_upkeep_unknown_reports",
            "active_agent_effort_unrecorded",
        }.issubset(reasons))
        pub_view = dc.to_public_safe(rec_pub_up)
        self.assertEqual(pub_view["categories"]["amortized_benchmark"]["equivalent_api_estimate"]["usd"], 0.1)
        self.assertFalse(pub_view["categories"]["amortized_benchmark"]["equivalent_api_estimate"]["redacted_private_billing"])

        # 3. Complete upkeep (active_agent_effort_recorded=True, 0 partial/unknown) + private actual_usd + private denominator ->
        #    private record achieves all_categories_complete=True & incomplete=False, while public_safe redacts BOTH USD AND private denominator!
        upkeep_complete = dc.normalize_benchmark_upkeep({
            "schema_version": 1,
            "scope": {"revision": "b" * 40},
            "totals": {
                "reports": 1,
                "inference": {
                    "reports_with_known_total": 1,
                    "reports_with_partial_total": 0,
                    "reports_with_unknown_total": 0,
                    "known_estimated_usd": 10.0,
                    "partial_recorded_usd": None,
                },
                "development_upkeep": {"active_agent_effort_recorded": True, "git_history_status": "complete"},
            },
        })
        billing_priv_bu = dc.normalize_billing_config({
            "benchmark_upkeep": {"actual_usd": 9.0, "amortization_prs": 3, "includes_active_effort": True}
        })
        rec_full = dc.build_cost_record(base, billing_config=billing_priv_bu, benchmark_upkeep=upkeep_complete)
        ab_f = rec_full["categories"]["amortized_benchmark"]
        self.assertEqual(ab_f["actual_incremental_spend"]["usd"], 3.0)
        # 10 / 3 = 3.333333... -> outward bounds [3.333333, 3.333334]!
        self.assertEqual(ab_f["equivalent_api_estimate"]["usd_low"], 3.333333)
        self.assertEqual(ab_f["equivalent_api_estimate"]["usd_high"], 3.333334)
        self.assertTrue(rec_full["totals"]["all_categories_complete"])
        self.assertFalse(rec_full["incomplete"])

        pub_full = dc.to_public_safe(rec_full)
        self.assertIsNone(pub_full["categories"]["amortized_benchmark"]["actual_incremental_spend"]["usd"])
        self.assertTrue(pub_full["categories"]["amortized_benchmark"]["actual_incremental_spend"]["redacted_private_billing"])
        self.assertIsNone(pub_full["categories"]["amortized_benchmark"]["equivalent_api_estimate"]["usd"])
        self.assertTrue(pub_full["categories"]["amortized_benchmark"]["counts"]["amortization_prs_redacted"])
        self.assertIsNone(pub_full["categories"]["amortized_benchmark"]["counts"]["amortization_prs"])

        # 4. Fail-closed validation: conflicting amortization_prs, invalid_amortization_prs, inconsistent report counts!
        with self.assertRaises(dc.CostError) as ctx_conf:
            dc.build_cost_record(base, billing_config=billing_priv_bu, benchmark_upkeep=upkeep_complete, amortization_prs=5)
        self.assertEqual(ctx_conf.exception.code, "conflicting_amortization_prs")
        with self.assertRaises(dc.CostError):
            dc.build_cost_record(base, benchmark_upkeep=upkeep_complete, amortization_prs=0)
        for bad_up in (
            {"schema_version": 2, "totals": {"inference": {}}},
            {"schema_version": 1, "totals": {"reports": 5, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 1.0, "partial_recorded_usd": None}}},
            {"schema_version": 1, "totals": {"reports": 1, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": None, "partial_recorded_usd": None}}},
            {"schema_version": 1, "totals": {"reports": 0, "inference": {"reports_with_known_total": 0, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 1.0, "partial_recorded_usd": None}}},
        ):
            with self.assertRaises(dc.CostError):
                dc.normalize_benchmark_upkeep(bad_up)

    def test_cohort_rollups_stratification_redaction_and_cli_modes(self):
        pricing = dc.normalize_pricing_table(PUBLIC_PRICING_RAW)
        billing = dc.normalize_billing_config({
            "providers": {"openai": {"billing_mode": "api_payg"}},
            "ci": {"default_runner_os": "linux", "default_runner_tier": "standard", "public_standard_runners_free": True, "rates_per_minute": {"linux": 0.008}},
        })
        upkeep = dc.normalize_benchmark_upkeep({
            "schema_version": 1,
            "scope": {"revision": "c" * 40},
            "totals": {
                "reports": 1,
                "inference": {
                    "reports_with_known_total": 1,
                    "reports_with_partial_total": 0,
                    "reports_with_unknown_total": 0,
                    "known_estimated_usd": 2.0,
                    "partial_recorded_usd": None,
                },
                "development_upkeep": {"active_agent_effort_recorded": True, "git_history_status": "complete"},
            },
        })
        base_1 = _baseline_fixture(repo="mv2sa/Alpha", number=1, authorship_mode="ai_assisted", merged=True)
        base_2 = _baseline_fixture(repo="mv2sa/alpha", number=2, authorship_mode="manual_only", dev_entries=[], merged=False)
        ledger_1 = [{
            "pr_ref": "mv2sa/alpha#1",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [{
                "role": "primary_author", "provider": "openai", "model": "gpt-6.3-astra", "outcome": "succeeded",
                "tokens": {"input": 10000, "cache_read": 0, "cache_write": 0, "output": 1000, "reasoning": 0}, "actual_cost_usd": 0.12,
            }]},
        }]
        priv_1 = dc.build_cost_record(base_1, public_pricing=pricing, billing_config=billing, ledger_rows=ledger_1, benchmark_upkeep=upkeep, amortization_prs=1, computed_at="2026-01-01T12:00:00Z")
        priv_2 = dc.build_cost_record(base_2, public_pricing=pricing, billing_config=billing, benchmark_upkeep=upkeep, amortization_prs=1, computed_at="2026-01-01T12:00:00Z")

        # 1. Private rollup sums exact spend & detects amortized over-allocation (2 PRs > denominator 1)!
        priv_rollup = dc.build_cohort_rollup([priv_1, priv_2], computed_at="2026-01-01T12:00:00Z")
        self.assertEqual(priv_rollup["record_kind"], "delivery_cost_rollup")
        self.assertEqual(priv_rollup["overall"]["pr_count"], 2)
        self.assertEqual(priv_rollup["overall"]["complete_direct_pr_count"], 2)
        self.assertEqual(priv_rollup["overall"]["actual_incremental_spend"]["sum_known_and_partial_usd"], 0.12)
        # Estimate: PR1 (0.12 author + 2.0 bench) + PR2 (2.0 bench) = 4.12
        self.assertEqual(priv_rollup["overall"]["equivalent_api_estimate"]["sum_known_and_partial_usd"], 4.12)
        self.assertTrue(priv_rollup["overall"]["amortized_benchmark_summary"]["amortized_share_exceeds_denominator"])
        # Case-insensitive repo grouping merges mv2sa/Alpha and mv2sa/alpha into one cohort!
        self.assertEqual(list(priv_rollup["by_repository"].keys()), ["mv2sa/alpha"])
        self.assertEqual(set(priv_rollup["by_authorship_mode"].keys()), {"ai_assisted", "manual_only"})
        self.assertEqual(set(priv_rollup["by_merge_state"].keys()), {"merged", "open"})

        # 2. Public-safe rollup redacts overall/author sums when ANY PR has redacted private billing,
        #    while keeping purely public amortized_benchmark category estimate visible!
        pub_1 = dc.to_public_safe(priv_1)
        pub_2 = dc.to_public_safe(priv_2)
        pub_rollup = dc.build_cohort_rollup([pub_1, pub_2], computed_at="2026-01-01T12:00:00Z")
        self.assertEqual(pub_rollup["overall"]["actual_incremental_spend"]["status"], "redacted")
        self.assertIsNone(pub_rollup["overall"]["actual_incremental_spend"]["sum_known_and_partial_usd"])
        self.assertIsNone(pub_rollup["overall"]["equivalent_api_estimate"]["sum_known_and_partial_usd"])
        self.assertEqual(pub_rollup["overall"]["by_category"]["amortized_benchmark"]["equivalent_api_estimate"]["sum_known_and_partial_usd"], 4.0)

        # 3. Reject mixed privacy modes and duplicate PRs fail-closed!
        with self.assertRaises(dc.CostError) as ctx_mix:
            dc.build_cohort_rollup([priv_1, pub_2])
        self.assertEqual(ctx_mix.exception.code, "mixed_privacy_modes")
        with self.assertRaises(dc.CostError) as ctx_dup:
            dc.build_cohort_rollup([priv_1, priv_1])
        self.assertEqual(ctx_dup.exception.code, "duplicate_cost_record")

        # 4. CLI --format rollup & --format rollup-markdown write private rollup to 0600 file and public-safe rollup to stdout!
        with tempfile.TemporaryDirectory() as tmp:
            priv_dir = Path(tmp) / "priv"
            priv_dir.mkdir(mode=0o700)
            os.chmod(priv_dir, 0o700)
            rec_file = _write_file(Path(tmp) / "baselines.jsonl", [base_1, base_2], mode=0o644, jsonl=True)
            up_file = _write_file(Path(tmp) / "upkeep.json", {
                "schema_version": 1, "scope": {"revision": "c" * 40},
                "totals": {"reports": 1, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 2.0, "partial_recorded_usd": None},
                           "development_upkeep": {"active_agent_effort_recorded": True, "git_history_status": "complete"}},
            }, mode=0o644)
            pricing_file = _write_file(Path(tmp) / "pricing.json", PUBLIC_PRICING_RAW, mode=0o644)
            bcfg_file = _write_file(priv_dir / "billing.json", {"providers": {"openai": {"billing_mode": "api_payg"}}}, mode=0o600)
            led_file = _write_file(priv_dir / "ledger.jsonl", ledger_1, mode=0o600, jsonl=True)
            priv_out = priv_dir / "rollup-private.json"

            out_j, err_j = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_j), contextlib.redirect_stderr(err_j):
                rc = dc.main([
                    "--records", str(rec_file),
                    "--pricing", str(pricing_file),
                    "--benchmark-upkeep", str(up_file),
                    "--amortization-prs", "10",
                    "--billing-config", str(bcfg_file),
                    "--local-ledger", str(led_file),
                    "--private-output", str(priv_out),
                    "--format", "rollup",
                ])
            self.assertEqual(rc, 0, err_j.getvalue())
            stdout_roll = json.loads(out_j.getvalue())
            priv_roll = json.loads(priv_out.read_text(encoding="utf-8"))
            self.assertEqual(stdout_roll["privacy_mode"], "public_safe")
            self.assertIsNone(stdout_roll["overall"]["actual_incremental_spend"]["sum_known_and_partial_usd"])
            self.assertEqual(priv_roll["privacy_mode"], "private")
            self.assertEqual(priv_roll["overall"]["actual_incremental_spend"]["sum_known_and_partial_usd"], 0.12)
            self.assertEqual(stat.S_IMODE(priv_out.stat().st_mode), 0o600)

            out_m, err_m = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_m), contextlib.redirect_stderr(err_m):
                rc_m = dc.main([
                    "--records", str(rec_file),
                    "--benchmark-upkeep", str(up_file),
                    "--amortization-prs", "10",
                    "--format", "rollup-markdown",
                ])
            self.assertEqual(rc_m, 0, err_m.getvalue())
            self.assertIn("Delivery Cost Cohort Rollup", out_m.getvalue())
            self.assertIn("amortized_benchmark", out_m.getvalue())
            self.assertIn("status=", out_m.getvalue())

        # 5. Round-1 Copilot fixes:
        #    (a) Legacy deferred_4_3_b placeholder records preserve unknown benchmark contribution (never not_applicable/known)!
        legacy_rec = json.loads(json.dumps(priv_2))
        legacy_rec["pr"]["number"] = 99
        legacy_rec["pr"]["state"] = "unknown"
        legacy_rec["pr"]["merged"] = False
        legacy_rec["categories"]["amortized_benchmark"] = {"status": "deferred_4_3_b", "deferred_item": "4.3_scope_b"}
        legacy_rec["totals"]["deferred_categories"] = ["amortized_benchmark"]
        legacy_rec["totals"]["unknown_costs"] = []
        roll_leg = dc.build_cohort_rollup([legacy_rec, priv_2])
        self.assertEqual(roll_leg["overall"]["by_category"]["amortized_benchmark"]["equivalent_api_estimate"]["status"], "partial")
        self.assertEqual(roll_leg["overall"]["by_category"]["amortized_benchmark"]["equivalent_api_estimate"]["unknown_pr_count"], 1)
        self.assertEqual(roll_leg["overall"]["unknown_cost_pr_count"], 2)
        self.assertEqual(roll_leg["overall"]["unknown_reason_counts"].get("deferred_category"), 1)
        self.assertEqual(roll_leg["overall"]["subscription_usage"]["status"], "unknown")
        self.assertEqual(roll_leg["overall"]["subscription_usage"]["unknown_pr_count"], 1)
        #    (b) Unknown PR state stays in `unknown` cohort, NOT `closed_unmerged`!
        self.assertIn("unknown", roll_leg["by_merge_state"])
        self.assertNotIn("closed_unmerged", roll_leg["by_merge_state"])
        #    (c) Cost-pool-scoped over-allocation: two PRs on DIFFERENT pools with N=1 -> False;
        #        three PRs on SAME pool with N=2, 2, 3 (sum=4/3 > 1) -> True!
        upkeep_other = dc.normalize_benchmark_upkeep({
            "schema_version": 1, "scope": {"revision": "d" * 40},
            "totals": {"reports": 1, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 5.0, "partial_recorded_usd": None},
                       "development_upkeep": {"active_agent_effort_recorded": True, "git_history_status": "complete"}},
        })
        rec_pA = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=10, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=upkeep, amortization_prs=1)
        rec_pB = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=11, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=upkeep_other, amortization_prs=1)
        roll_disjoint = dc.build_cohort_rollup([rec_pA, rec_pB])
        self.assertFalse(roll_disjoint["overall"]["amortized_benchmark_summary"]["amortized_share_exceeds_denominator"])

        rec_m1 = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=21, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=upkeep, amortization_prs=2)
        rec_m2 = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=22, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=upkeep, amortization_prs=2)
        rec_m3 = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=23, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=upkeep, amortization_prs=3)
        roll_mixed = dc.build_cohort_rollup([rec_m1, rec_m2, rec_m3])
        self.assertTrue(roll_mixed["overall"]["amortized_benchmark_summary"]["amortized_share_exceeds_denominator"])

        #    (d) Markdown subscription summary explicitly includes status and unknown PR counts!
        md_leg = dc.format_rollup_markdown(roll_leg)
        self.assertIn("Subscription usage:", md_leg)
        self.assertIn("unknown=1", md_leg)

        #    (e) Round-2 Copilot fix: same resolved revision with different revision_ref alias (`HEAD` vs `main`)
        #        shares ONE cost pool digest and detects over-allocation across N=1 PRs!
        up_head = dc.normalize_benchmark_upkeep({
            "schema_version": 1, "scope": {"revision": "e" * 40, "revision_ref": "HEAD"},
            "totals": {"reports": 1, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 3.0, "partial_recorded_usd": None},
                       "development_upkeep": {"active_agent_effort_recorded": True, "git_history_status": "complete"}},
        })
        up_main = dc.normalize_benchmark_upkeep({
            "schema_version": 1, "scope": {"revision": "e" * 40, "revision_ref": "main"},
            "totals": {"reports": 1, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 3.0, "partial_recorded_usd": None},
                       "development_upkeep": {"active_agent_effort_recorded": True, "git_history_status": "complete"}},
        })
        assert up_head is not None and up_main is not None
        self.assertEqual(up_head["upkeep_digest"], up_main["upkeep_digest"])
        rec_alias1 = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=31, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=up_head, amortization_prs=1)
        rec_alias2 = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=32, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=up_main, amortization_prs=1)
        roll_alias = dc.build_cohort_rollup([rec_alias1, rec_alias2])
        self.assertEqual(len(roll_alias["overall"]["amortized_benchmark_summary"]["cost_pools_observed"]), 1)
        self.assertTrue(roll_alias["overall"]["amortized_benchmark_summary"]["amortized_share_exceeds_denominator"])

        #    (f) Round-3 Copilot fixes:
        #        - Clone-local git_history_status (`complete` vs `incomplete` shallow clone) MUST share ONE cost pool!
        #        - Missing upkeep OR denominator-free upkeep with unrecorded effort MUST mark subscription_usage unknown!
        #        - Subscription rollups MUST aggregate tokens in private mode and redact tokens + set status=`redacted` in public_safe!
        up_shallow = dc.normalize_benchmark_upkeep({
            "schema_version": 1, "scope": {"revision": "e" * 40},
            "totals": {"reports": 1, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 3.0, "partial_recorded_usd": None},
                       "development_upkeep": {"active_agent_effort_recorded": True, "git_history_status": "incomplete", "git_history_reason": "shallow clone"}},
        })
        assert up_shallow is not None
        self.assertEqual(up_head["upkeep_digest"], up_shallow["upkeep_digest"])

        rec_no_up = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=41, authorship_mode="manual_only", dev_entries=[]))
        self.assertEqual(rec_no_up["categories"]["amortized_benchmark"]["subscription_usage"]["status"], "unknown")
        up_unrec = dc.normalize_benchmark_upkeep({
            "schema_version": 1, "scope": {"revision": "f" * 40},
            "totals": {"reports": 1, "inference": {"reports_with_known_total": 1, "reports_with_partial_total": 0, "reports_with_unknown_total": 0, "known_estimated_usd": 1.0, "partial_recorded_usd": None},
                       "development_upkeep": {"active_agent_effort_recorded": False, "git_history_status": "complete"}},
        })
        rec_no_den_sub = dc.build_cost_record(_baseline_fixture(repo="mv2sa/alpha", number=42, authorship_mode="manual_only", dev_entries=[]), benchmark_upkeep=up_unrec)
        self.assertEqual(rec_no_den_sub["categories"]["amortized_benchmark"]["subscription_usage"]["status"], "unknown")

        billing_sub_tok = dc.normalize_billing_config({
            "providers": {"github-copilot": {"billing_mode": "subscription", "subscription_included_zero_marginal": True}},
        })
        base_st = _baseline_fixture(
            repo="mv2sa/alpha",
            number=43,
            dev_entries=[{"role": "primary_author", "actor_type": "ai", "succeeded_models": ["github-copilot/gpt-6.2-sol"], "attempts_count": 1, "failed_attempts": 0}],
        )
        led_st = [{
            "pr_ref": "mv2sa/alpha#43",
            "head_sha": H2,
            "local_metrics": {"role_metrics": [{
                "role": "primary_author", "provider": "github-copilot", "model": "gpt-6.2-sol", "outcome": "succeeded",
                "tokens": {"input": 5000, "cache_read": 0, "cache_write": 0, "output": 500, "reasoning": 0}, "actual_cost_usd": 0.0,
            }]},
        }]
        priv_st = dc.build_cost_record(base_st, public_pricing=pricing, billing_config=billing_sub_tok, ledger_rows=led_st, benchmark_upkeep=upkeep, amortization_prs=10)
        priv_st_roll = dc.build_cohort_rollup([priv_st])
        self.assertEqual(priv_st_roll["overall"]["subscription_usage"]["tokens"]["input"], 5000)
        self.assertEqual(priv_st_roll["overall"]["subscription_usage"]["tokens"]["output"], 500)
        self.assertFalse(priv_st_roll["overall"]["subscription_usage"]["tokens_redacted"])
        pub_st_roll = dc.build_cohort_rollup([dc.to_public_safe(priv_st)])
        self.assertEqual(pub_st_roll["overall"]["subscription_usage"]["status"], "redacted")
        self.assertIsNone(pub_st_roll["overall"]["subscription_usage"]["tokens"])
        self.assertTrue(pub_st_roll["overall"]["subscription_usage"]["tokens_redacted"])


if __name__ == "__main__":
    unittest.main()
